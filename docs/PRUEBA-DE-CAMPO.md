# Prueba de campo de fedsec en Fedora 44/45

Qué hacer en un equipo real, en qué orden y qué se considera aprobado. Está
pensada para que la primera instalación no te deje sin SSH, sin DNS ni sin
arranque. Todo lo de aquí se puede deshacer con `fedsec restore` o `fedsec
rollback`, pero la copia de seguridad solo protege de lo que fedsec escribe:
el resto lo protege el orden de los pasos.

## 0. Antes de tocar nada (15 min)

```bash
uname -r; cat /etc/os-release | head -3          # 44 o 45, y si es atómica
[ -e /run/ostree-booted ] && echo "variante atomica"
getenforce                                        # Enforcing
systemctl is-enabled firewalld systemd-resolved
sudo dnf5 check-upgrade --refresh                 # o rpm-ostree upgrade --check
```

Anota lo que veas: el informe de fedsec se compara contra esto.

Comprobaciones que **tienen** que salir bien antes de seguir:

1. `sudo -v` funciona y tienes otra sesión de root abierta (una segunda
   terminal con `sudo -i`, o la consola del equipo). Requisito no negociable
   para el paso 4.
2. Sabes cómo arrancar con `init=/bin/sh` (teclas del firmware, GRUB) por si
   el paso 5 deja el arranque raro.
3. Tienes a mano la contraseña de tu red Wi-Fi y del firmware/UEFI.

## 1. Instalar la herramienta y auditar sin escribir (10 min)

```bash
sudo ./install.sh
sudo /opt/fedsec/install.sh --check
sudo /opt/fedsec/bin/fedsec audit --save 2>&1 | tee /tmp/audit-antes.txt
```

Aprobado si:

- `--check` dice "instalacion correcta" y, con SELinux, la línea `SELinux:`
  no contiene `default_t`.
- La auditoría **termina** y el resumen sale con números. Un `[SKIP]` de más
  es normal sin root; un `SKIP` con root, no.
- No aparece ninguna línea `fallo inesperado` ni `orden no encontrada`.
  Esas dos son bugs, no hallazgos: apúntalas y no sigas.

Guarda `/tmp/audit-antes.txt`: es la foto de partida.

## 2. La prueba en seco (5 min)

```bash
sudo /opt/fedsec/bin/fedsec diff | less
```

Aprobado si el diff no menciona ningún fichero que no esperabas. Ojo con
`openssl.cnf` y `gnutls`: en Fedora **no se instalan** (la política TLS es
`crypto-policies`), así que si aparecen es un bug.

## 3. Lo barato y reversible (10 min)

```bash
sudo /opt/fedsec/bin/fedsec install --apply sysctl modprobe
sudo /opt/fedsec/bin/fedsec audit --only sysctl
```

Aprobado: el resumen de `--only sysctl` no tiene FAIL. Si tienes un
`/etc/sysctl.conf` propio, fedsec avisa de las claves que pisa (se lee el
último): decide cuál manda y no dejes las dos.

Reversión: `sudo /opt/fedsec/bin/fedsec restore sysctl modprobe`.

## 4. Acceso (esto sí puede dejarte fuera) (15 min)

**Con la segunda sesión de root abierta.**

```bash
sudo /opt/fedsec/bin/fedsec install --apply ssh ssh-client sudoers
```

Antes de cerrar nada, en la **otra** sesión:

```bash
sudo sshd -t && sudo sshd -T | grep -E 'passwordauthentication|permitrootlogin'
sudo visudo -c
```

Aprobado si `sshd -t` calla y `visudo -c` dice "parsed OK". Solo entonces:

```bash
sudo systemctl reload sshd
```

Y desde **otra máquina**, no desde la misma: `ssh usuario@equipo`. Si no
entra, tira por la segunda sesión: `sudo systemctl stop sshd` y
`sudo /opt/fedsec/bin/fedsec restore ssh`.

> En Fedora SSH no está instalado por defecto en Workstation. Si `install`
> dice "no existe /etc/ssh/sshd_config", ese componente se salta solo y no
> hay nada que probar aquí.

## 5. Arranque (requiere reinicio) (20 min)

```bash
sudo /opt/fedsec/bin/fedsec audit --only cmdline   # qué hace cada uno y cómo elegir
sudo /opt/fedsec/bin/fedsec install --apply cmdline
sudo /opt/fedsec/bin/fedsec diff cmdline
```

Si no quieres todos (por ejemplo, usas `perf` o `bpftrace` y necesitas
debugfs), pon solo los que elijas con la orden que da el informe
(`grubby --update-kernel=ALL --args="..."` o `rpm-ostree kargs
--append-if-missing=...`).

- Tradicional: `sudo grubby --info=ALL | head -20` y comprueba que están los
  cinco parámetros (`init_on_free`, `page_alloc.shuffle`, `vsyscall=none`,
  `debugfs=off`, `iommu.strict`).
- Atómica: `rpm-ostree status` debe mostrar un despliegue nuevo pendiente de
  reinicio. **No** reinicies hasta que decidas que quieres ese despliegue.

Aprobado tras reiniciar: `cat /proc/cmdline` los tiene, el sistema arranca,
y no aparece `init_on_free` en el informe como WARN.

Reversión: la orden que imprime `install` («para deshacerlo: ...»), o en
atómica `rpm-ostree rollback`. `restore` no la deshace: `cmdline` no escribe
ningún fichero del que haya copia.

Tras la siguiente actualización (`rpm-ostree upgrade`, o un kernel nuevo con
`dnf`) y su reinicio, `cat /proc/cmdline` debe seguir teniéndolos: no hay que
volver a ponerlos. Solo desaparecen si arrancas un despliegue anterior a
ponerlos.

## 6. Cortafuegos y contenedores (20 min)

```bash
sudo firewall-cmd --state
sudo firewall-cmd --get-default-zone
sudo /opt/fedsec/bin/fedsec audit --only firewall containers
```

Aprobado si firewalld está `running`, la zona por defecto no es `trusted` y
`--list-all` no enseña servicios que no uses.

En Workstation, KDE, Silverblue y Kinoite **lo de serie es un FAIL**: la zona
por defecto es `FedoraWorkstation`, que deja pasar todos los puertos TCP y UDP
del 1025 al 65535. fedsec lista debajo lo que ya escucha en la red en ese rango
(LLMNR, KDE Connect, un servidor de desarrollo...). fedsec solo cambia el
cortafuegos si lo nombras: el componente `firewall` crea la zona `fedsec`
(entrada en DROP, salida libre, sin forward, con el ICMPv6 que IPv6 necesita),
la pone por defecto, mete `lo` en `trusted` y vacía la zona propia de los
perfiles de NetworkManager. Hazlo desde la consola, no por SSH:

```bash
# como root
/opt/fedsec/bin/fedsec diff firewall              # ficheros y perfiles de NM que cambiaría
/opt/fedsec/bin/fedsec install --apply firewall
firewall-cmd --get-active-zones                   # enp1s0/wlp2s0/wg0 en fedsec, lo en trusted
ping -6 -c1 fedoraproject.org                     # IPv6 sigue funcionando
/opt/fedsec/bin/fedsec audit --only firewall      # lo que haya quedado cerrado y uses
```

Queda cerrado lo que entraba: mDNS, KDE Connect, tu `sshd` y el ping al
equipo. Abre solo lo que uses, por ejemplo
`firewall-cmd --permanent --zone=fedsec --add-service=kdeconnect` y
`firewall-cmd --reload`. Para volver atrás: `fedsec restore firewall`,
`firewall-cmd --reload` y las órdenes `nmcli` que imprimió `install`.

O a mano, con la zona `public` de serie (abre `ssh` y `mdns`):

```bash
sudo firewall-cmd --set-default-zone=public       # ssh, mdns y dhcpv6-client
sudo firewall-cmd --permanent --zone=public --add-service=kdeconnect   # solo si lo usas
sudo firewall-cmd --reload
nmcli -f NAME,TYPE,DEVICE connection show --active
nmcli -g connection.zone connection show "NOMBRE"   # vacío = usa la zona por defecto
```

Si una conexión tiene su propia zona (`connection.zone`), no cambia con la zona
por defecto: fedsec la avisa aparte.

## 6b. Servicios de serie (5 min)

```bash
sudo /opt/fedsec/bin/fedsec audit --only services avahi
```

En una instalación de serie salen avahi-daemon (WARN: mDNS en todas las
interfaces), ModemManager si el equipo no tiene módem 4G/5G (INFO) y cupsd solo en
localhost (PASS). La orden que da para avahi incluye `avahi-daemon.socket`:
si solo deshabilitas el `.service`, el socket lo vuelve a arrancar en cuanto
algún programa busca un nombre `.local`. El resto de daemons de serie
(accounts-daemon, udisks2, tuned, pcscd, sssd-kcm, `sshd-unix-local.socket`...)
no escuchan en la red y no se avisan.

El cálculo que importa: si tienes Docker, **cada `docker run -p` es un puerto
abierto a Internet** aunque la zona diga lo contrario. fedsec lo reporta. Si
te importa, el camino es podman raíz-menos; si no, al menos no publiques con
`-p 0.0.0.0:` lo que no quieras en Internet.

## 6c. Podman, Firefox, Thunderbird y criptografía (10 min)

```bash
sudo /opt/fedsec/bin/fedsec audit --only podman desktop crypto
/opt/fedsec/bin/fedsec audit --only podman      # sin root: también lo de tu usuario
```

Podman de serie: PASS en containers.conf y en `short-name-mode`, INFO en
`policy.json` (acepta imágenes sin firma) y en `no_new_privileges`. Si tienes
Quadlets en `/etc/containers/systemd` o `~/.config/containers/systemd`, cada
uno sale con lo que tenga raro (`--privileged`, `Network=host`, sockets...).

Espacio: el informe dice cuánto ocupan las imágenes de root y las de cada
usuario, y avisa si su disco pasa del 90 %. Para limitarlo:

```bash
sudo /opt/fedsec/bin/fedsec install --apply podman podman-prune
sudo systemctl daemon-reload && sudo systemctl enable --now fedsec-podman-prune.timer
sudo systemctl --global enable fedsec-podman-prune.timer   # usuarios, próxima sesión
systemctl --user start fedsec-podman-prune.service         # pruébalo ya con tu usuario
journalctl --user -u fedsec-podman-prune; podman system df
```

Aprobado si `toolbox list` (o `distrobox list`) enseña los mismos contenedores
que antes: la limpieza solo borra imágenes que no usa ningún contenedor.

Firefox y Thunderbird salen igual del sistema que de Flatpak. El Thunderbird de
Flatpak sale como INFO en el escritorio: no lee políticas de fuera. Sus suites
TLS débiles se quitan por perfil, igual que las de Chrome y Brave:

```bash
sudo /opt/fedsec/bin/fedsec audit --only browsers   # una sección por Chromium y otra por Mozilla
sudo /opt/fedsec/bin/fedsec browsers --apply        # user.js de cada perfil que no lea la política
```

Aprobado si, tras reiniciar Thunderbird, `about:config` muestra
`security.ssl3.rsa_aes_128_sha` a `false`.

Criptografía: el informe explica la política actual y da la orden de
`DEFAULT:NO-SHA1`. Es el paso razonable antes de `FUTURE`; tras aplicarlo,
comprueba `sudo dnf check-update` (o `rpm-ostree upgrade --check`) y tus
repositorios de terceros: un repo firmado con una clave DSA/SHA-1 deja de
validar. Vuelta atrás: `sudo update-crypto-policies --set DEFAULT`.

## 7. DNS (15 min, opcional y el más delicado)

```bash
sudo /opt/fedsec/bin/fedsec install --apply dns
resolvectl status | head -30
resolvectl query ejemplo.com
```

Aprobado si `/etc/resolv.conf` sigue apuntando a
`../run/systemd/resolve/stub-resolv.conf`, `resolvectl status` da DNSSEC por
enlace y las consultas resuelven.

Si `DNSSEC=yes` te deja sin nombres (tu router o tu DNS de la LAN no firman):
`sudo sed -i 's/DNSSEC=yes/DNSSEC=allow-downgrade/' /etc/systemd/resolved.conf.d/90-fedsec.conf && sudo systemctl restart systemd-resolved`.
Es el compromiso conocido y está documentado en el propio drop-in.

Reversión: `sudo /opt/fedsec/bin/fedsec restore dns`.

## 7b. Medidas portadas de silverblue-privacy-hardening (15 min, opcional)

Solo si has aplicado alguno de los cambios nuevos (los componentes
`sysctl-privacy`, `pam-hardening`, `pwage`, `su-restrict`, `cron-allow`,
`ssh-off`, `audit-immutable` son opt-in; `journald`, `coredump`, `modprobe`,
`auditd` y las políticas de navegadores ya vienen en los componentes de serie).

```bash
sudo /opt/fedsec/bin/fedsec diff coredump journald modprobe auditd chromium mozilla
sudo /opt/fedsec/bin/fedsec diff sysctl-privacy pam-hardening pwage su-restrict cron-allow ssh-off audit-immutable
sudo /opt/fedsec/bin/fedsec audit --only sysctl logging privesc services system ssh
```

Revisa en el diff que solo cambian los ficheros esperados. Aplica uno a uno y
comprueba:

- `journald`: `MaxRetentionSec=3month` en el drop-in; tras
  `systemctl restart systemd-journald`, `journalctl --disk-usage`.
- `coredump`: el drop-in tiene `Storage=none` y `ProcessSizeMax=0`, y existe
  `/etc/security/limits.d/50-fedsec-coredump.conf`.
- `modprobe`: `modprobe dccp` no carga (o el aviso de que no existe el módulo);
  las memorias USB siguen funcionando (no se bloquea `usb-storage`).
- `auditd`/`audit-rules`: `sudo augenrules --check` sin errores y
  `sudo auditctl -l | grep -E 'io_uring|a0=38'` con las reglas nuevas.
- `sysctl-privacy`: `sysctl kernel.yama.ptrace_scope` debe dar 2 y
  `sysctl kernel.io_uring_disabled` dar 2; `gdb`/`strace` funcionan con `sudo`.
- `pam-hardening`/`pwage`/`su-restrict`: `sudo fedsec audit --only privesc system`
  deja los valores en PASS/INFO; prueba `sudo -v`, `su -` desde otra cuenta
  (debe pedir grupo `wheel`) y `sudo chage -l $USER` (sin aplicar hasta que
  decidas ejecutar los `chage`).
- `cron-allow`: `/etc/cron.allow` y `/etc/at.allow` son 0600 y solo listan
  `root` (si tu usuario necesita `crontab`, añádelo en una línea).
- `ssh-off`: `systemctl is-enabled sshd` sale `masked`; si necesitas SSH,
  revierte con `sudo /opt/fedsec/bin/fedsec restore ssh-off && sudo systemctl daemon-reload`.
- `audit-immutable`: tras reiniciar, `auditctl -s | grep enabled` muestra `2`
  (bloqueado hasta el próximo reinicio); para cambiarlo: `restore audit-immutable`.
- navegadores: `chrome://policy`, `brave://policy` y `about:policies` muestran
  las claves nuevas; `docs/NAVEGADORES-OPCIONES.md` lista las que quedan
  fuera a propósito.

Aprobado si todas las comprobaciones dan lo esperado y `fedsec audit` no gana
FAIL nuevos. Reversión: `sudo /opt/fedsec/bin/fedsec restore <componente>` (o
`rollback <id>` de la copia de ese `install`).

## 8. Auditoría programada (10 min)

```bash
sudo systemctl enable --now fedsec-audit.timer
systemctl list-timers fedsec-audit.timer
sudo systemctl start fedsec-audit.service
sudo journalctl -u fedsec-audit -n 20
tail -40 /var/log/fedsec.log
```

Aprobado si el timer aparece con su próxima ejecución y el servicio deja el
informe en `/var/log/fedsec.log` con modo 0600.

## 9. Cierre (10 min)

```bash
sudo /opt/fedsec/bin/fedsec audit --save 2>&1 | tee /tmp/audit-despues.txt
diff <(grep -c WARN /tmp/audit-antes.txt) <(grep -c WARN /tmp/audit-despues.txt)
sudo /opt/fedsec/bin/fedsec list-backups
```

Aprobado si ningún WARN nuevo es inesperado y `list-backups` lista exactamente
las operaciones que has hecho (una por `install --apply`).

Lo que **no** hay que hacer en la primera prueba de campo:

- `install --apply` de todo a la vez. Si algo rompe, no sabes qué fue.
- `install --apply crypto` y `update-crypto-policies --set FUTURE` sin tener
  a mano los servidores con los que trabajas: rompe TLS con los que no hablan
  TLS 1.2+.
- `install --apply networkmanager` si tienes reservas DHCP por MAC.
- `rpm-ostree install` de nada: crea un despliegue y no se deshace con
  `fedsec restore`.

## Anexo: si algo va mal

| Síntoma | Qué hacer |
|---|---|
| No entra por SSH | Consola o segunda sesión: `systemctl stop sshd`, `fedsec restore ssh` |
| No resuelve nombres | `fedsec restore dns`, `systemctl restart systemd-resolved` |
| No arranca | GRUB → `init=/bin/sh`, `fedsec restore cmdline`, `reboot -f` |
| Todo el sistema raro tras `install --apply` | `fedsec list-backups`, luego `fedsec rollback <id>` del último |
| Un `[SKIP]` que no entiendes | Ejecuta como root: sin root la mitad del informe no se puede hacer |
| El timer no corre | `systemctl status fedsec-audit.timer`; si `SELinux` está Enforcing, `restorecon -RF /opt/fedsec` |
