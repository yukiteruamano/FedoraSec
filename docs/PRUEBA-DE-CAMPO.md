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
sudo /opt/fedsec/bin/fedsec install --apply cmdline
sudo /opt/fedsec/bin/fedsec diff cmdline
```

- Tradicional: `sudo grubby --info=ALL | head -20` y comprueba que están los
  cinco parámetros (`init_on_free`, `page_alloc.shuffle`, `vsyscall=none`,
  `debugfs=off`, `iommu.strict`).
- Atómica: `rpm-ostree status` debe mostrar un despliegue nuevo pendiente de
  reinicio. **No** reinicies hasta que decidas que quieres ese despliegue.

Aprobado tras reiniciar: `cat /proc/cmdline` los tiene, el sistema arranca,
y no aparece `init_on_free` en el informe como WARN.

Reversión: `sudo /opt/fedsec/bin/fedsec restore cmdline` (o, en atómica,
`rpm-ostree rollback`) antes o después del reinicio.

## 6. Cortafuegos y contenedores (20 min)

```bash
sudo firewall-cmd --state
sudo firewall-cmd --get-default-zone
sudo /opt/fedsec/bin/fedsec audit --only firewall containers
```

Aprobado si firewalld está `running`, la zona por defecto no es `trusted` y
`--list-all` no enseña servicios que no uses.

El cálculo que importa: si tienes Docker, **cada `docker run -p` es un puerto
abierto a Internet** aunque la zona diga lo contrario. fedsec lo reporta. Si
te importa, el camino es podman raíz-menos; si no, al menos no publiques con
`-p 0.0.0.0:` lo que no quieras en Internet.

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
