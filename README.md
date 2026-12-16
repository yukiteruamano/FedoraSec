# FedoraSec

Hardening básico y auditoría para un **puesto de trabajo Fedora 44/45**, en bash,
solo con lo que Fedora ya trae: `bash`, `coreutils`, `systemd`, `util-linux`
(`flock`), `procps` (`sysctl`), `rpm`/`dnf5`, `firewalld`, `systemd-resolved` y
`crypto-policies`. Opcionales, para validar o detallar más: `sshd`, `auditctl`,
`openssl`, `gnutls-cli`, `dockerd`/`podman`, `semanage` y `readelf`.

Funciona igual en la variante tradicional (Workstation/Server) y en la de
imagen (Silverblue, Kinoite, `bootc`): una sola ruta de código, con
`lib/platform.sh` como único sitio que sabe en cuál corre.

Lo que hace, por qué y en qué orden está en **[PLAN.md](PLAN.md)**. Cómo probarlo
en un equipo de verdad, en **[docs/PRUEBA-DE-CAMPO.md](docs/PRUEBA-DE-CAMPO.md)**.
La migración desde Slackware (qué se borró y por qué) en
[PLAN-FEDORA.md](PLAN-FEDORA.md).

## Qué NO hace

No duplica lo que Fedora ya hace. `crypto-policies` es la política TLS,
`systemd-resolved` el DNS, `firewalld` el cortafuegos y `rpm` la base de
paquetes: fedsec **audita esas piezas** en lugar de instalar alternativas
propias. Lo que sí añade está en la sección 2 de `PLAN.md`.

Tampoco instala paquetes, ni compila kernels, ni sustituye ficheros del
sistema: solo escribe drop-ins nuevos y, donde hace falta, añade líneas al
final de un fichero existente dejando comentado lo anterior.

## Estructura

```
install.sh                 instala, actualiza, comprueba o desinstala fedsec en /opt/fedsec
completions/               completado para bash (fedsec.bash) y zsh (_fedsec)
tools/chromium-ciphers.sh  quita las suites TLS débiles de Chrome, Chromium y Brave (por usuario)
tools/mozilla-ciphers.sh   lo mismo en Firefox y Thunderbird, del sistema o de Flatpak (user.js de cada perfil, salvo si ya llega la política)
bin/fedsec                 CLI: audit | kconfig | diff | install | list-backups | rollback | restore | browsers
lib/platform.sh            lo único que cambia entre tradicional y atómica (systemctl, kargs, rpm, restorecon)
lib/fedora/                lo que solo existe en Fedora (crypto-policies, resolved, dnf5/rpm-ostree, SELinux)
lib/common.sh              salida, contadores, rutas inyectables (--root, tests)
lib/sysctl.sh              auditoría/aplicación de sysctl y solapamientos con /etc/sysctl.conf
lib/kernel_cmdline.sh      parámetros de arranque que Fedora no pone: qué hace cada uno y cómo ponerlos (grubby / rpm-ostree kargs)
lib/kconfig.sh             config del kernel: requisitos de contenedores, LSM, hardening
lib/ssh.sh                 sshd y cliente ssh: drop-in, valores efectivos, guardián de bloqueo
lib/services.sh            servicios que conviene apagar (con su socket/path), cups, daemons sin hardware y puertos a la escucha
lib/system.sh              montajes, cuentas, permisos, SUID y capacidades
lib/privesc.sh             escalada local: sudoers, su, PAM, PATH de root, cuentas, homes, unidades y cron
lib/boot.sh                CPU, estado del kernel, cifrado de disco, GRUB2/BLS, Secure Boot, USB
lib/secrets.sh             permisos de credenciales de desarrollo, claves SSH y claves de sshd
lib/fstab.sh               opciones de /etc/fstab para el próximo arranque
lib/logging.sh             journald, rsyslog opcional, logrotate, AIDE y volcados de memoria
lib/postfix.sh             Postfix solo local: ediciones de main.cf, master.cf y aliases, y su auditoría
lib/editconf.sh            edición sin borrar nada (comenta lo anterior): clave=valor e INI con secciones
lib/nfs.sh                 cliente NFSv3: puertos fijos de statd/lockd en /etc/nfs.conf y su auditoría
lib/avahi.sh               Avahi limitado a tu red (allow-interfaces, check-response-ttl) y su auditoría
lib/needrestart.sh         reinicios pendientes: despliegue de ostree, kernel nuevo, bibliotecas sustituidas
lib/fedora/dnf.sh          dnf5 (firmas, repos, actualizaciones, avisos) y rpm-ostree/bootc en la atómica
lib/fedora/firewall.sh     firewalld: zona de cada interfaz, ICMPv6, forward, lo en trusted, bypass de Docker y la zona fedsec (install firewall)
lib/fedora/selinux.sh      modo, booleanos, denegaciones AVC y deriva de etiquetas
lib/fedora/resolved.sh     systemd-resolved: DNSSEC, DoT, stub y el aviso de DNS rebinding
lib/fedora/cryptopolicy.sh política TLS efectiva (crypto-policies), variables laxantes y qué hace cada subpolítica (NO-SHA1...)
lib/docker.sh              daemon.json, grupo docker, daemon por TCP y socket, almacenamiento
lib/containers.sh          contenedores en marcha: privilegiados, socket, montajes, puertos, límites
lib/podman.sh              configuración de podman (de serie en Fedora): containers.conf, registries.conf, policy.json, podman.socket, Quadlets, tope de los logs y espacio de las imágenes, del sistema y de cada usuario
lib/desktop.sh             escritorio: X11/Wayland, GNOME, polkit, políticas de Firefox, Thunderbird y Chromium
lib/flatpakpol.sh          políticas de los navegadores y de Thunderbird de Flatpak (dónde las lee cada uno)
lib/netmgr.sh              NetworkManager: permisos, perfiles Wi-Fi, MAC e IPv6
lib/nmvpn.sh               VPN de NetworkManager: WireGuard y OpenVPN
lib/state.sh               avisos aceptados y comparación con la auditoría guardada
lib/backup.sh              copias de seguridad, rollback y restore
lib/install.sh             instalación: validación previa, copia y vuelta atrás si falla
configs/                   configuraciones que se instalan (y los *-original de referencia)
tests/run.sh               tests sin root (carga tests/test_*.sh por glob)
tests/fixtures/            datos de test (configuración de Postfix, árboles /proc falsos)
docs/PRUEBA-DE-CAMPO.md    qué hacer en un equipo real, en qué orden
```

| Config del proyecto        | Destino                                          | Componente |
|----------------------------|--------------------------------------------------|------------|
| `90-local-sysctl.conf`     | `/etc/sysctl.d/90-local-sysctl.conf`             | `sysctl`   |
| —  (kargs)                 | línea de arranque: `grubby` / `rpm-ostree kargs` | `cmdline`  |
| —  (política)              | `update-crypto-policies` (sin fichero propio)    | `crypto`   |
| `resolved-fedsec.conf`     | `/etc/systemd/resolved.conf.d/90-fedsec.conf`    | `dns` (solo si se nombra) |
| `modprobe-hardening.conf`  | `/etc/modprobe.d/hardening.conf`                 | `modprobe` |
| `sshd-hardening.conf`      | `/etc/ssh/sshd_config.d/50-hardening.conf` (0600) | `ssh`     |
| `ssh-client-hardening.conf`| `/etc/ssh/ssh_config.d/50-hardening.conf`        | `ssh-client` |
| `sudoers-hardening`        | `/etc/sudoers.d/50-fedsec` (0440): `use_pty`, registro, `secure_path` | `sudoers` |
| `docker-daemon.json`       | `/etc/docker/daemon.json` (no pisa uno existente) | `docker`  |
| `podman-fedsec.conf`       | `/etc/containers/containers.conf.d/50-fedsec.conf`: `log_size_max` de 10 MiB para los logs en fichero (`k8s-file`); los del journal, lo de serie, ya los acota journald | `podman` |
| `fedsec-podman-prune.service` y `.timer` | `/etc/systemd/system/` (imágenes de root) y `/etc/systemd/user/` (las de cada usuario): cada semana `podman image prune` de las colgantes y de las que no usa ningún contenedor con más de 30 días. Nunca `system prune`: no toca contenedores (los toolbox parados se quedan) ni volúmenes. Se activa con `systemctl` (fedsec da la orden) | `podman-prune` (solo si se nombra) |
| `audit-rules`              | `/etc/audit/rules.d/50-fedsec.rules` (0640), sin las rutas que no existen. Lleva `-c` (seguir cargando si una regla falla) y las reglas no CIS `fedsec-io-uring` (`io_uring_setup`) y `fedsec-af-alg` (`socket` con `a0=38`), en 64 y 32 bits. Claves para `ausearch -i -k`: `fedsec-docker`, `fedsec-podman` (`/etc/containers`, podman como root), `fedsec-firewall` (firewalld, nftables, `firewall-cmd`), `fedsec-red` (NetworkManager, resolved, hosts, WireGuard, Avahi), `fedsec-paquetes` (repos, claves, ostree, Flatpak), `fedsec-sesion` (Plasma Login, SDDM, GDM), `fedsec-servicios` (TuneD, CUPS), `fedsec-registro` (journald, auditd), `fedsec-tiempo`, `fedsec-privilegios` (sudo, polkit), `fedsec-cuentas`, `fedsec-ssh`, `fedsec-cripto`, `fedsec-selinux`, `fedsec-arranque`, `fedsec-cron`, `fedsec-modulos`, `fedsec-root` (también run0), `fedsec-propio`. Los cambios del cortafuegos en caliente: `ausearch -i -m NETFILTER_CFG`. Pone la cola del kernel en 8192 eventos (`-b`) y comenta el `-a task,never` que Fedora deja en `/etc/audit/rules.d/audit.rules`: con él no se anota ninguna regla, tampoco las vigilancias `-w`. Después de `augenrules --load` hay que reiniciar | `auditd` |
| `fedsec-audit.service`     | `/etc/systemd/system/fedsec-audit.service`       | `cron`    |
| `fedsec-audit.timer`       | `/etc/systemd/system/fedsec-audit.timer`         | `cron`    |
| `fedsec-cron`              | `/etc/cron.weekly/fedsec` (0755), alternativa con cronie | `cron` |
| `firefox-policies.json`    | `/etc/firefox/policies/policies.json`: TLS, HTTPS obligatorio, sin DoH propio, extensiones solo de addons.mozilla.org, sin telemetría, IA bloqueada, permisos web (cámara, micrófono, ubicación, notificaciones, VR) bloqueados por defecto, tracking protection estricta y prefs de red/fingerprinting; (no pisa uno existente, salvo el que instaló una versión anterior); también en la extensión `org.mozilla.firefox.systemconfig` del Firefox de Flatpak | `mozilla` |
| `mozilla-policies.json`    | `/etc/thunderbird/policies/policies.json`: TLS 1.2 como mínimo, DNS del sistema (sin DoH), sin telemetría, extensiones solo de addons.thunderbird.net (no pisa uno existente, salvo el de la versión anterior, `mozilla-policies-v1.json`). Thunderbird se detecta por su binario; el de Flatpak no lee políticas de fuera (no tiene extensión `systemconfig`): se avisa y no se escribe nada | `mozilla` |
| `chromium-policies.json`   | HTTPS obligatorio, `DnsOverHttpsMode: off`, sin extensiones de fuera de la tienda, sin telemetría, sin IA, cookies de terceros bloqueadas, permisos web bloqueados por defecto y sin captura de cámara/micrófono/pantalla por defecto, en `/etc/chromium/policies/managed/`, `/etc/opt/chrome/policies/managed/` y `/etc/brave/policies/managed/` (`fedsec.json`), solo de los navegadores instalados; Chromium de Flatpak, en su extensión `org.chromium.Chromium.Extension.fedsec`. Claves más agresivas del origen (bloqueo total de extensiones, WebRTC, DevTools, buscador) quedan documentadas en `docs/NAVEGADORES-OPCIONES.md` | `chromium` |
| `brave-policies.json`      | Solo Brave (`/etc/brave/policies/managed/fedsec-brave.json`, también el de Flatpak): sin Tor ni VPN de Brave, sin P3A, sin Web Discovery, sin Leo ni IA local, sin Web3 y sin News/Talk | `chromium` |
| `postfix-local.cf`         | `/etc/postfix/main.cf`: **solo** cambia esos parámetros (lo anterior queda comentado) | `postfix` (solo si se nombra) |
| `nm-privacy.conf`          | `/etc/NetworkManager/conf.d/50-fedsec-privacy.conf`: MAC Wi-Fi distinta en cada red, IPv6 sin la MAC y con direcciones temporales | `networkmanager` (solo si se nombra) |
| `journald-fedsec.conf`     | `/etc/systemd/journald.conf.d/50-fedsec.conf`: registro persistente y comprimido, 1G como mucho en disco (ficheros de 128M), 64M en `/run` y 3 meses de retención (`MaxRetentionSec=3month`) | `journald` |
| `coredump-fedsec.conf`     | `/etc/systemd/coredump.conf.d/50-fedsec.conf`: `Storage=none` y `ProcessSizeMax=0`; systemd-coredump registra el fallo en el journal pero no guarda el volcado (memoria del proceso: contraseñas, claves de sesión) | `coredump` |
| `limits-coredump.conf`     | `/etc/security/limits.d/50-fedsec-coredump.conf`: `* hard core 0` para los procesos de usuario. Lo instala el mismo componente `coredump` | `coredump` |
| `91-privacy-sysctl.conf`   | `/etc/sysctl.d/91-privacy-sysctl.conf` (opt-in): endurecimiento extra portado de silverblue-privacy-hardening: `io_uring_disabled=2`, `sysrq=0`, `warn_limit`/`oops_limit=100`, `mmap_rnd_bits=32`/`mmap_rnd_compat_bits=16`, `kexec_load_disabled=1`, `bpf_jit_harden=2`, `ptrace_scope=2`. Se lee después de `90-local-sysctl.conf` | `sysctl-privacy` (solo si se nombra) |
| `pwquality-fedsec.conf`    | `/etc/security/pwquality.conf.d/90-fedsec.conf` (opt-in): `minlen = 15`, `minclass = 4`, `dictcheck = 1`. `pam-hardening` edita además `faillock.conf` (`deny=5`, `unlock_time=900`) y `pwhistory.conf` (`remember=24`); no toca `/etc/pam.d` | `pam-hardening` (solo si se nombra) |
| `cron-allow` / `at-allow`  | `/etc/cron.allow` y `/etc/at.allow` (0600, root): solo los usuarios listados pueden usar `crontab` / `at` (por defecto solo root) | `cron-allow` (solo si se nombra) |
| `audit-finalize.rules`     | `/etc/audit/rules.d/99-finalize.rules` (opt-in): `-e 2`, reglas de audit bloqueadas hasta reiniciar (para cambiarlas: `fedsec restore audit-immutable`, `augenrules --load` y reiniciar) | `audit-immutable` (solo si se nombra) |
| `firewalld-fedsec.xml`     | `/etc/firewalld/zones/fedsec.xml` (no pisa una que ya hayas cambiado): zona en `DROP`, solo `dhcpv6-client` y el ICMPv6 sin el que IPv6 no funciona (vecinos, anuncios del router, MLD, *packet too big*), sin forward ni masquerade. Además: `lo` en `trusted` (`/etc/firewalld/zones/trusted.xml`), `DefaultZone=fedsec` y, sin Docker, `StrictForwardPorts=yes` en `firewalld.conf`. Con `--apply` y firewalld en marcha: recarga, pasa los perfiles de NetworkManager con zona propia a la de por defecto e imprime la orden que lo deshace. Por SSH no se aplica sin `--force` si la zona no deja entrar a `ssh` | `firewall` (solo si se nombra) |

`install` sin componentes instala todos menos los de `INSTALL_OPTIONAL`: `dns`,
`networkmanager`, `postfix`, `nfs`, `avahi`, `firewall`, `podman-prune`,
`cmdline`, `crypto`, `sysctl-privacy`, `pam-hardening`, `pwage`, `su-restrict`,
`cron-allow`, `ssh-off` y `audit-immutable`, que solo se aplican si los nombras.

Componentes opcionales portados de silverblue-privacy-hardening (ninguno se
activa por defecto; el usuario decide):

- `sysctl-privacy`: instala `configs/91-privacy-sysctl.conf` y aplica en
  caliente (`ptrace_scope=2`: `gdb`/`strace` con `sudo` siguen funcionando).
- `pam-hardening`: `pwquality.conf.d/90-fedsec.conf` + edita con `editconf`
  `faillock.conf` (`deny=5`, `unlock_time=900`) y `pwhistory.conf`
  (`remember=24`). Si el perfil de `authselect` no carga los módulos, el
  propio `install`/el audit lo indican con el comando `authselect enable-feature`.
- `pwage`: edita `login.defs` (`PASS_MAX_DAYS=365`, `PASS_MIN_DAYS=1`,
  `PASS_WARN_AGE=14`) con `editconf`; para cuentas existentes imprime las
  órdenes `chage -M 365 -m 1 -W 14 USUARIO` (no toca `/etc/shadow`).
- `su-restrict`: añade `auth required pam_wheel.so use_uid` en `/etc/pam.d/su`
  antes de `system-auth` (lo anterior queda como estaba).
- `cron-allow`: deja `/etc/cron.allow` y `/etc/at.allow` solo con root.
- `ssh-off`: enmascara `sshd.service`, `sshd.socket`, `sshd-unix-local.socket` y
  `sshd-vsock.socket` (enlaces a `/dev/null`; revertir con `fedsec restore
  ssh-off && systemctl daemon-reload`). No toca kargs.
- `audit-immutable`: instala `99-finalize.rules` con `-e 2`.
`cmdline` y `crypto` no escriben ficheros, así que ni la copia de seguridad ni
`restore` los deshacen: `cmdline` imprime la orden que lo revierte y `crypto`
solo cambia la política que nombres
(`fedsec install --apply --crypto-policy POLÍTICA crypto`).

**Cada fichero escrito se reetiqueta** con `restorecon`: en Fedora un drop-in con
contexto `default_t` no lo lee nadie y el fallo es silencioso.

## Instalación

```bash
sudo ./install.sh                    # deja el programa en /opt/fedsec, de root
sudo /opt/fedsec/install.sh --check  # ficheros intactos + SELinux
```

Todo lo de fedsec vive bajo el prefijo (programa, librerías, configs,
completados y documentación): no se escribe nada en `/usr` ni en `/etc`. Las
copias de seguridad de lo que fedsec cambie en el sistema siguen en
`/var/lib/fedsec/backups` (son datos del sistema auditado, no del programa).

La instalación es atómica: se prepara en un directorio aparte, se verifica y
solo entonces sustituye a la anterior. Si algo falla, la anterior se queda.

Para escribir solo `fedsec` y tener completado con el tabulador:

```bash
# bash: en ~/.bashrc (también en el de root)
export PATH="$PATH:/opt/fedsec/bin"
source /opt/fedsec/completions/fedsec.bash

# zsh: en ~/.zshrc, antes de compinit
path+=(/opt/fedsec/bin)
fpath=(/opt/fedsec/completions $fpath)
```

## Uso

```
fedsec audit [--deep] [--problems] [--only SECCION...] [--save]
fedsec kconfig [FICHERO]
fedsec diff [componente...]
fedsec install [--apply] [--force] [componente...]
fedsec list-backups | rollback [--dry-run] ID | restore [--dry-run] [componente...]
fedsec browsers [--check | --apply | --undo] [usuario...]
fedsec accept TEXTO | --remove TEXTO | --list
```

`audit` solo lee. Sale con 1 si hay algún FAIL. `--problems` deja el informe en
lo que hay que mirar, `--save` guarda el resultado para que la siguiente
auditoría diga **qué es nuevo** (que es lo único que se lee de un informe
largo), y `--only` se queda con las secciones que nombres.

`install` sin `--apply` es una simulación: enseña el diff. Con `--apply`
valida todo antes de escribir, guarda copia de cada fichero que cambia y
deshace el componente entero si la validación final falla.

Secciones del informe:

```
sysctl kconfig cmdline crypto browsers system ssh services time fstab privesc
secrets boot logging mail packages firewall nfs avahi docker containers podman
desktop networkmanager dns selinux deep
```

`deep` (world-writable, SUID, binarios sin paquete) solo se hace con `--deep`.

`browsers` son dos secciones por usuario. La de Chrome, Chromium y Brave mira
el `Local State` de cada uno. La de Firefox y Thunderbird mira cada perfil de
`profiles.ini`: `~/.mozilla/firefox` o `~/.config/mozilla/firefox`,
`~/.thunderbird` y los de Flatpak en `~/.var/app/<id>`. Un perfil está bien
si la aplicación lee la política de fedsec (`DisabledCiphers`, desde
`/etc/firefox`, `/etc/thunderbird` o la extensión `systemconfig` del Firefox
de Flatpak) o si su `user.js` desactiva las mismas 11 suites. `fedsec
browsers --apply` escribe ese bloque, y `--undo` lo quita junto con las líneas
que la aplicación copió a `prefs.js` (eso necesita la aplicación cerrada). Es
la única forma de quitárselas al Thunderbird de Flatpak, que no lee ninguna
política de fuera.

## Garantías del instalador

- **Nada se reescribe entero.** Un parámetro activo con otro valor se comenta
  (`# [fedsec] … antes:`) y el nuevo va debajo. Así puedes comparar con el
  fichero nuevo del paquete y volver a ejecutar `install`.
- **Todo o nada por componente.** Se valida con la herramienta real antes de
  escribir (`sshd -t`, `visudo -c`, `postfix check`, `dockerd --validate`,
  `firewall-cmd --check-config`, `systemd-analyze verify`, `augenrules --check`)
  y si el resultado no es válido se revierte el componente.
- **Reversible.** Cada operación guarda el estado anterior y se deshace con
  `rollback <id>`; `restore` devuelve todo a como estaba antes del primer
  `install`.
- **Cortar a medias no deja el sistema a medio camino**: un error, un Ctrl-C o
  una señal deshacen lo que ya se había cambiado.

## Desarrollo

```bash
make lint    # bash -n + shellcheck -x -S warning
make test    # tests sin root contra árboles / y /proc falsos
make check   # las dos cosas
```

Los módulos se cargan por glob (`lib/*.sh`, `lib/fedora/*.sh`, `common.sh`
primero) y los tests también (`tests/test_*.sh`): añadir un módulo o un test es
dejar el fichero. Nada fuera de `lib/platform.sh` debe **ejecutar** `rpm-ostree`,
`grubby` ni `restorecon` (nombrarlos en un mensaje al usuario sí: "en una imagen
se añade con `rpm-ostree install`"), y `/etc/rc.d` no debe aparecer en ninguna
parte: Fedora es systemd.

## Kernel

Fedora no permite compilar el kernel en la variante de imagen y no lo necesita.
`fedsec kconfig` compara el `.config` del kernel en marcha (Fedora lo deja en
`/usr/lib/modules/$(uname -r)/config`; no hay `/proc/config.gz`) contra
`configs/fedora-kernel-hardening.config` y
`configs/fedora-kernel-container.config`, que se derivaron del kernel real de
Fedora 45. El endurecimiento que sí queda por hacer va por línea de arranque:
`fedsec install --apply cmdline`.

`fedsec audit --only cmdline` explica qué hace cada parámetro que falta y lo
que cuesta (`debugfs=off` deja sin `perf`/`bpftrace`; `intel_iommu=on` da
problemas en algún portátil), y da la orden para poner solo los que elijas:

```
# tradicional
grubby --update-kernel=ALL --args="init_on_free=1 vsyscall=none"
grubby --update-kernel=ALL --remove-args="init_on_free=1 vsyscall=none"
# Silverblue / Kinoite
rpm-ostree kargs --append-if-missing=init_on_free=1 --append-if-missing=vsyscall=none
rpm-ostree kargs --delete-if-present=init_on_free=1 --delete-if-present=vsyscall=none
```

**No hay que volver a ponerlos tras cada actualización.** Comprobado en el
código, no supuesto:

- Atómica: `rpm-ostree` copia los kargs del despliegue pendiente (o del
  arrancado) a cada despliegue nuevo (`rpmostree-sysroot-upgrader.cxx`, arreglo
  de rpm-ostree#1392). Pasa con `rpm-ostree upgrade`, con las actualizaciones
  automáticas y con las de Discover o GNOME Software. Se pierden al arrancar un
  despliegue anterior a ponerlos (`rpm-ostree rollback` o la entrada vieja del
  menú de GRUB), porque esos despliegues no se cambian nunca, y al reinstalar.
- Tradicional: `grubby --update-kernel=ALL` los escribe en todas las entradas
  BLS, en `/etc/kernel/cmdline` (de donde los coge cada kernel nuevo) y en
  `GRUB_CMDLINE_LINUX`.

Los que ya están puestos para el próximo arranque (`rpm-ostree kargs`,
`grubby --info=DEFAULT`) salen como INFO, «falta reiniciar», y no se vuelven a
pedir.

## Política criptográfica

`fedsec audit --only crypto` explica qué hace la política actual y qué
añadiría cada subpolítica. Se combinan con dos puntos y se cambian como root
(también en la atómica: la política vive en `/etc`):

| Política               | Qué quita                                     | Qué puede romper |
|------------------------|-----------------------------------------------|------------------|
| `DEFAULT` (de serie)   | TLS < 1.2, RSA/DH < 2048, firmas SHA-1 en TLS y certificados | nada habitual |
| `DEFAULT:NO-SHA1`      | además SHA-1 en DNSSEC, firmas de RPM, PKCS#12 y S/MIME | repos de terceros con claves viejas, zonas DNSSEC con SHA-1, `.p12` antiguos |
| `DEFAULT:NO-SHA1:NO-HMAC-SHA1` | además las suites TLS CBC-SHA1 y `hmac-sha1` de SSH | firmware y SSH muy antiguos |
| `FUTURE`               | RSA/DH < 3072, AES-128, RSA estático, CBC en SSH | certificados RSA de 2048 bits (NAS, routers) |

```
update-crypto-policies --set DEFAULT:NO-SHA1      # o:
fedsec install --apply --crypto-policy DEFAULT:NO-SHA1 crypto   # comprueba OpenSSL y sshd
update-crypto-policies --show                     # la actual
update-crypto-policies --set DEFAULT              # volver atrás
```

Entra al reiniciar (o al reiniciar cada programa). `AD-SUPPORT`, `SHA1` y
`NO-ENFORCE-EMS` aflojan la base: el informe las marca como WARN.
