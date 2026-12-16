# Informe: portabilidad de `silverblue-privacy-hardening` a FedoraSec

Análisis de https://github.com/ghaith-bl/silverblue-privacy-hardening (commit de
`main`, 204 commits, leído el 2026-12-15) y propuesta de integración en la
estructura actual de FedoraSec. El objetivo es portar y adaptar las medidas,
dejando que **el usuario decida** cuáles aplica y cuáles no.

El repositorio de origen es la configuración personal de un portátil
Silverblue 44 (no un producto). Su `harden-workstation.sh` es un script
monolítico de 3136 líneas con 33 secciones y unas 40 variables de decisión al
principio. FedoraSec, en cambio, es modular (`lib/*.sh`, `lib/fedora/*.sh`,
carga por glob), audita antes de aplicar, nunca reescribe un fichero entero,
es reversible por componente y sirve a la vez a Fedora tradicional y atómica
a través de `lib/platform.sh`. Casi todas las ideas son portables, pero **no
como un script paralelo**: como funciones `*_audit()` + componentes de
`install` opcionales o como avisos que el usuario acepta.

---

## 0. Alcance definitivo (decisiones del usuario, 2026-12-15)

Esta sección **prevalece sobre el resto del informe**, que se conserva como
análisis de referencia.

### Fuera de alcance (no se implementa)

- **No se instalan herramientas nuevas** ni se auditan paquetes ausentes:
  nada de AIDE, nmap, Suricata ni layering. La imagen queda lo más limpia
  posible; el usuario instala lo que necesite en toolbox o VMs.
- **Fuera**: `browsevm`, `usbguard`, la sección `mullvad` (usamos WireGuard
  directo con NetworkManager, sin daemon de Mullvad), `ids`, `logseal`,
  `integrity`, `kvmlan`, `svirt`, `appunit`, `homelock`, `accounts` como
  instalación (solo se conserva la auditoría básica ya existente).
- **GNOME específico**: todo lo de `gnome` (GDM, dconf de GNOME, geoclue
  GNOME) queda fuera. FedoraSec trabaja sobre **KDE**.
- **No se desactiva USB Storage** (los USB tienen que funcionar).
- **No se toca el micrófono** ni WirePlumber/PipeWire.
- **Sin cambios** en: `netprivacy` (se queda como está en FedoraSec),
  `resolved`, `firewall`, `cmdline`/`kargs`, `time`/chrony, `autoupdate`,
  `packages`, `loopback` (ya cubierto por la zona fedsec).
- **`sudo`** ya está cubierto por `configs/sudoers-hardening`; no se toca.

### Dentro de alcance (sí se implementa)

| Medida | Decisión aplicada |
|--------|-------------------|
| `journald` | Retención **3 meses** (`MaxRetentionSec=3month`), no 1 mes ni 1 año |
| `modules` (modprobe) | Añadir módulos nuevos del origen: `freevxfs`, `squashfs`, `udf`, `dccp`. **No** `usb-storage` |
| `coredump` | Añadir `ProcessSizeMax=0` y `limits.d` (`* hard core 0`) al componente actual |
| `sysctl` | Extras del origen como **auditoría** y componente **opcional** `sysctl-privacy` (el usuario decide valores, incluido `ptrace_scope`) |
| `audit-rules` | Añadir reglas `io-uring` y `af-alg` (claves `fedsec-*`), `-c`; `-e 2` solo en componente opcional |
| `auditd` | Auditoría de valores de `auditd.conf` (ROTATE, 40×32 MiB); sin instalar nada nuevo |
| `pam` / `pwage` / `su` | Ampliar auditoría de valores; componentes **opcionales** `pam-hardening`, `pwage`, `su-restrict` |
| `cron` | Auditoría de `cron.allow`/`at.allow` y modos; componente opcional `cron-allow` |
| `sshd` | Auditoría del estado del servidor; componente opcional `ssh-off` (enmascarar unidades, **sin** kargs) |
| `services` | `passim` en `SERVICES_RISKY`; auditoría de guest tools (guía de retirada, sin ejecutar); opcionales `sin-impresion`/`sin-bluetooth` a confirmar |
| `perms` | Auditoría de permisos de `auditd.conf`, `/boot/grub2` y dotfiles (avisos) |
| `guesttools` | Solo auditoría + orden manual por plataforma |
| `browsers` | Fusionar políticas de **Chrome, Brave y Firefox** (RPM y Flatpak) desde `browsers/*/policies.json` del origen |
| KDE (equivalente a `gnome`) | Propuesta opcional de auditoría de bloqueo de pantalla y privacidad en KDE, pendiente de confirmación |

### Decisiones concretas de este alcance

1. `journald`: `MaxRetentionSec=3month` en `configs/journald-fedsec.conf`.
2. `modprobe`: añadir `freevxfs`, `squashfs`, `udf`, `dccp`; **nunca**
   `usb-storage`.
3. `netprivacy` y `networkmanager`: se mantiene MAC `stable` y el
   `nm-privacy.conf` actual.
4. `browsers`: el alcance de políticas es Chrome, Brave y Firefox; los
   settings agresivos del origen (bloqueo total de extensiones, cambios de
   buscador por defecto, WebRTC sin UDP) se marcan como opcionales y se
   aplican solo si el usuario los confirma.
5. Ninguna medida del origen que instale paquetes, borre capas de la imagen o
   cree VMs/cuentas se ejecuta automáticamente.

---

## 1. Qué es `silverblue-privacy-hardening`

- **Enfoque**: `harden-workstation.sh` se ejecuta como root y aplica por
  secciones (`sudo ./harden-workstation.sh sysctl modules ...` o `all`).
  Cada fichero sustituido se copia antes a `/var/backups/hardening/<ts>/`.
  Cada sección termina diciendo "cambios" o "sin cambios"; una segunda
  ejecución no cambia nada. Un fallo detiene la ejecución y dice qué se
  aplicó.
- **Criterio**: CIS Fedora L2 (perfil `cis_workstation_l2` de
  scap-security-guide) medido con OpenSCAP, con cada desviación documentada
  en `docs/deviations.md`. Complementa con KSPP, NIST SP 800-92, CIS
  Controls v8.1 y un modelo de amenazas propio (`docs/THREAT_MODEL.md`).
- **Dependencias**: bash, sudo, systemd, auditd, firewalld, NetworkManager,
  chrony y SELinux enforcing; nftables + Mullvad VPN para hostfw; OpenSCAP
  solo para medir. Paquetes que capa a mano con `rpm-ostree install`:
  `suricata`, `nmap`, `aide`, `usbguard`.
- **Estructura**: además del script, carpetas con piezas propias:
  `accounts/` (ficheros de arranque del admin), `audit/` (servicio de reglas
  privilegiadas), `browsers/` (políticas Brave/Firefox y auditoría de
  perfiles), `browsevm/` (VM desechable de navegación), `compliance/`
  (tailoring OpenSCAP), `docs/`, `firewall/` (hostfw: filtro de salida
  nftables), `ids/` (Suricata), `integrity/` (AIDE, `logseal`,
  `harden-check`), `netprivacy/` (dispatcher de NetworkManager), `tests/`,
  `tools/` y `usbguard/`.
- **Documentación**: README extenso con tabla de secciones, tabla de
  decisiones y orden recomendado; `docs/` con modelo de amenazas,
  desviaciones, verificación, rollback, Secure Boot, Mullvad, IDS, escaneo
  de LAN y lecciones aprendidas.
- **Lista de secciones** (en el orden de ejecución recomendado):
  `sysctl modules coredump journald gnome sudo pam pwage su accounts services
  guesttools loopback cron sshd auditd audit-rules perms mic netprivacy
  mullvad kvmlan browsevm svirt usbguard appunit time autoupdate kargs
  homelock ids logseal integrity`.

## 2. Criterios de asimilación

Cada medida del origen se clasifica en uno de cuatro niveles:

| Nivel | Significado | Cómo queda en FedoraSec |
|-------|-------------|-------------------------|
| **A · Ya cubierta** | FedoraSec ya audita o instala un equivalente | señalar solapamiento y, si acaso, cerrar la brecha concreta |
| **B · Auditar (opt-in por diseño)** | medida legítima pero que rompe algo o depende del entorno | nueva comprobación `audit` (WARN informativo); el usuario decide con `fedsec accept` o aplicándola |
| **C · Componente opcional** | drop-in/fichero reversible, validable y sin riesgo de bloqueo | nuevo componente en `INSTALL_OPTIONAL`, fichero en `configs/`, módulo en `lib/` o `lib/fedora/` |
| **D · Fuera de alcance automático** | instala paquetes, borra capas de la imagen, bloquea el sistema con `chattr`, crea VMs o cuentas | documentar y dar comando manual, o auditoría de solo lectura |

Además, el origen hace cosas que FedoraSec **no debe cambiar de criterio**:

1. **No instalar paquetes** (`suricata`, `aide`, `usbguard`, `nmap`). En
   atómica se hace con `rpm-ostree install` y requiere reinicio; FedoraSec
   solo puede detectar si están, auditarlos y decir al usuario el comando.
2. **No reescribir ficheros completos**: sus `write_file` sustituyen
   ficheros enteros. FedoraSec usa drop-ins nuevos y `editconf` que comenta
   lo anterior dejando traza.
3. **No modificar clases de cuentas ni `chattr -i`** en caliente sin
   decisión explícita: es la parte más fácil de dejarse fuera de la casa.
4. **No cambiar el modelo multi-usuario** (admin en consola + usuario diario
   sin sudo) automáticamente: FedoraSec es de un usuario/generalista. Se
   puede auditar y documentar como guía.

## 3. Tabla maestra

Leyenda de decisión: **Def.** = propuesta por defecto (auditar / opt-in
recomendado), **Opt.** = componente opcional solo si se nombra, **Doc.** =
solo documentación/comprobación manual.

| # | Sección origen | FedoraSec hoy | Destino propuesto | Nivel | Decisión |
|---|----------------|---------------|-------------------|-------|----------|
| 1 | `sysctl` | `lib/sysctl.sh` + `90-local-sysctl.conf` (valores distintos) | ampliar `lib/sysctl.sh` con avisos opt-in | B/C | Opt. |
| 2 | `modules` | `lib/system.sh` + `modprobe-hardening.conf` | añadir `freevxfs`, `squashfs`, `udf`, `dccp` (sin `usb-storage`) | A/C | Def. |
| 3 | `coredump` | `lib/logging.sh` + `coredump-fedsec.conf` (`Storage=none`) | falta `ProcessSizeMax=0` y `limits.d` | A | Def. |
| 4 | `journald` | `lib/logging.sh` + `journald-fedsec.conf` | retención **3 meses** (`MaxRetentionSec=3month`) | A/C | Def. |
| 5 | `gnome` | `lib/desktop.sh` (`desktop_audit_gnome`) | añadir claves dconf de privacidad y geoclue | C | Opt. |
| 6 | `sudo` | `lib/privesc.sh` + `sudoers-hardening` | ya cubierto (use_pty, logfile, timestamp) | A | — |
| 7 | `pam` | `lib/privesc.sh` (audita pam) | nuevo drop-in `pam-faillock/pwhistory/pwquality` opt-in | C | Opt. |
| 8 | `pwage` | `lib/system.sh` (audita `PASS_MAX_DAYS`) | nuevo componente `pwage` con valores configurables | C | Opt. |
| 9 | `su` | `lib/privesc.sh` (audita su) | nuevo componente `su` (grupo `sugroup`) | C | Opt. |
| 10 | `accounts` | `lib/privesc.sh`/`system.sh` parcial | auditoría del modelo admin/diario + guía manual | B/D | Def. (auditar) |
| 11 | `services` | `lib/services.sh` (rpcbind, nfs, avahi, cups, bluetooth) | añadir `passim`; opt-in apagado de CUPS/bluetooth | A/B | Def. |
| 12 | `guesttools` | no | auditoría de guest agents + guía `rpm-ostree override remove` | B/D | Def. (auditar) |
| 13 | `loopback` | `lib/fedora/firewall.sh` | añadir comprobación `lo` en trusted | A | Def. |
| 14 | `cron` | `lib/logging.sh`/`privesc.sh` (entradas, modos) | ampliar: `cron.allow`/`at.allow`, dirs root-only | B/C | Def. |
| 15 | `sshd` | `lib/ssh.sh` (sshd + cliente) | añadir opción "servidor SSH apagado" y `ssh_auto=no` | A/C | Opt. |
| 16 | `auditd` | `lib/logging.sh` (instalado/arranque/reglas) | auditar `auditd.conf`: ROTATE, 40×32 MiB | A/B | Def. |
| 17 | `audit-rules` | `lib/logging.sh` + `audit-rules` | añadir reglas `af-alg`/`io-uring`, sincronía setuid, `-e 2` opt-in | C | Opt. |
| 18 | `perms` | `lib/system.sh` (SUID, permisos) | añadir permisos audit config/grub/dotfiles | C | Opt. |
| 19 | `mic` | no | auditoría WirePlumber + componente opt-in `mic` | B/C | Opt. |
| 20 | `netprivacy` | `lib/netmgr.sh` + `nm-privacy.conf` (MAC estable, IPv6 privacidad) | añadir MAC aleatoria por conexión, hostname genérico, dispatcher IPv6 off, DNS off | C | Opt. |
| 21 | `mullvad` | `lib/nmvpn.sh` | auditoría de socket/grupo Mullvad (opt-in) | B | Opt. |
| 22 | `kvmlan` | no | auditoría de `kvmlan` (nftables) + guía | D | Doc. |
| 23 | `browsevm` | no | fuera de alcance (VM completa); documentar | D | Doc. |
| 24 | `svirt` | `lib/fedora/selinux.sh` | añadir booleanos `virt_use_usb`/`virt_use_nfs` y `security_require_confined` | B/C | Opt. |
| 25 | `usbguard` | no | auditoría + guía de instalación y reglas opt-in | B/D | Def. (auditar) |
| 26 | `appunit` | no | auditoría/app-unit opcional (unidad systemd por app) | D | Doc. |
| 27 | `time` | `lib/services.sh` (`services_audit_time`) | añadir chrony NTS-only como opt-in | C | Opt. |
| 28 | `autoupdate` | `lib/fedora/dnf.sh` (dnf5, avisos) | añadir auditoría/instalación de `rpm-ostreed.conf`, timers Flatpak/fwupd | C | Opt. |
| 29 | `kargs` | `lib/kernel_cmdline.sh` | ampliar `SYSTEM_CMDLINE_PARAMS` y helper por parámetro | B/C | Opt. |
| 30 | `homelock` | no | fuera de alcance automático; auditoría de inmutables | D | Doc. |
| 31 | `ids` | no | auditoría de Suricata (instalado/config/estado) + guía | B/D | Def. (auditar) |
| 32 | `logseal` | no | fuera de alcance (script propio); documentar | D | Doc. |
| 33 | `integrity` | `lib/logging.sh` (AIDE si está) | auditoría AIDE/timer + guía; `harden-check` no portable | B/D | Def. (auditar) |

También hay piezas fuera de las secciones: `firewall/hostfw` (filtro de
salida nftables propio), `browsers/` (políticas Brave/Firefox con más
claves que las de FedoraSec), `tools/` (admin-run, check-accounts,
check-tailoring, check-private-info, kargs-bench, lan-scan, lint) y
`compliance/` (tailoring OpenSCAP). Se tratan en la sección 6.

---

## 4. Análisis detallado por sección

### 4.1 `sysctl`

**Qué hace**: escribe `/etc/sysctl.d/90-hardening.conf` con endurecimiento
del kernel y red. Añade respecto a FedoraSec: `kernel.io_uring_disabled=2`,
`kernel.yama.ptrace_scope=3` (configurable a 1/2/3),
`kernel.unprivileged_bpf_disabled=1` (FedoraSec pide 2, más estricto),
`kernel.sysrq=0` (FedoraSec 176), `kernel.warn_limit`/`oops_limit=100`,
`vm.mmap_rnd_bits=32` y `mmap_rnd_compat_bits=16`, y `kernel.kexec_load_disabled=1`.
También aplica y **verifica** cada clave leyendo el valor vivo; con
`ptrace_scope=3` el kernel rechaza escrituras posteriores y lo trata como
caso esperado (una dirección, tras reinicio).

**Opciones**: `PTRACE_SCOPE=3` (nadie, ni root, hasta reiniciar; rompe
`gdb`/`strace`/antichat/crash reporters); `=2` solo root. FedoraSec hoy pide
`kernel.yama.ptrace_scope = 1` en su `90-local-sysctl.conf` (el prefijo `-`
desactiva la exigencia en la convención de FedoraSec: hay que revisar qué
está activo realmente antes de tocar).

**Propuesta**: (a) añadir a `lib/sysctl.sh` un bloque de avisos opt-in para
`io_uring_disabled`, `sysrq`, `warn_limit`/`oops_limit`, `mmap_rnd_bits`,
`kexec_load_disabled`, `ptrace_scope` con explicación del coste, siguiendo
`CMDLINE_HELP` como precedente; (b) el usuario que quiera aplicarlos los
añade a su `configs/90-local-sysctl.conf` (o a un nuevo drop-in
`configs/90-privacy-sysctl.conf` instalado por un componente `privacy-sysctl`
opcional). No poner `ptrace_scope=3` por defecto: es el caso típico de
"decisión del usuario".

**Riesgo/reversión**: `ptrace_scope=3` es unidireccional hasta reiniciar;
`io_uring_disabled=2` rompe programas que usen io_uring; `sysrq=0` quita las
teclas mágicas de recuperación. Reversión: quitar del drop-in y
`sysctl --system` + reiniciar para los de un solo sentido.

### 4.2 `modules`

**Qué hace**: `/etc/modprobe.d/90-cis-blacklist.conf` con
`install <m> /bin/false` + `blacklist <m>` para `cramfs freevxfs hfs hfsplus
jffs2 squashfs udf atm can dccp rds sctp tipc firewire-core`. Deliberadamente
no toca `overlay` (Silverblue/podman). **Decisión de este port**: `usb-storage`
queda fuera (los USB funcionan); se añaden solo los módulos que faltan en
FedoraSec: `freevxfs`, `squashfs`, `udf`, `dccp`. FedoraSec ya tiene `configs/modprobe-hardening.conf`
con una lista más amplia (sctp, rds, tipc, llc2, nfc, can-*, n_hdlc, n_gsm,
clasificadores tc, sistemas de ficheros, firewire), pero **no** bloquea
`squashfs`, `udf`, `freevxfs`, `jffs2`, `dccp`, `usb-storage`.

**Opciones**: `DISABLE_USB_STORAGE` (bloquea memorias USB; deja de funcionar
cualquier pendrive/teclado USB? no, solo almacenamiento masivo) y la lista.

**Propuesta**: (a) añadir a `modprobe-hardening.conf` los que faltan sin
riesgo (`freevxfs`, `jffs2`, `dccp`, `squashfs` solo si no se usan snaps/
tal? en Fedora no hay snaps; comprobar `squashfs` en ostree/containers antes);
(b) `udf` y `hfsplus` ya están cubiertos o son opcionales; `usb-storage`
debe ser un componente opt-in separado (`usb-storage`) porque rompe
pendrives, y su aviso de auditoría correspondiente.

**Riesgo**: bloquear un módulo que el arranque o un contenedor necesita
deja el sistema sin función (no arranca o falla un servicio). Reversión:
borrar la línea del conf (FedoraSec ya tiene backup/rollback).

### 4.3 `coredump`

**Qué hace**: drop-in `coredump.conf.d/90-cis.conf` con `Storage=none` y
`ProcessSizeMax=0`, más `limits.d/90-cis-coredump.conf` con
`* hard core 0`.

**En FedoraSec**: ya existe `coredump-fedsec.conf` con `Storage=none`
(componente `coredump`). Faltan `ProcessSizeMax=0` y el límite de
`limits.d` (el propio FedoraSec documenta que `limits.conf` no corta los
servicios, pero sí a los procesos de usuario).

**Propuesta**: añadir `ProcessSizeMax=0` al drop-in existente y un
`configs/limits-coredump.conf` (`/etc/security/limits.d/50-fedsec-coredump.conf`)
dentro del mismo componente `coredump`. Es una mejora pequeña y segura.

**Riesgo**: mínimo; `coredumpctl` seguirá listando el fallo como "missing".
Reversión: `fedsec restore coredump`.

### 4.4 `journald`

**Qué hace**: drop-in `journald.conf.d/90-cis.conf`: persistente,
comprimido, sin reenvío a syslog, `MaxRetentionSec=1month`, y un aviso si
falta el Include. FedoraSec tiene `journald-fedsec.conf` con
`SystemMaxUse=1G`, `SystemMaxFileSize=128M`, `RuntimeMaxUse=64M` y
`MaxRetentionSec=1year`.

**Opciones**: la retención de un mes (más privacidad, menos forense), tres
meses o un año (más capacidad de investigar incidentes). El origen elige un
mes.

**Decisión de este port**: retención de **3 meses**
(`MaxRetentionSec=3month` en `configs/journald-fedsec.conf`). Mantener
`Storage=persistent` y `Compress=yes`; no hay reenvío a syslog (ya lo cubre
`logging_audit_syslog`).

**Riesgo**: perder registros antiguos. Reversión trivial.

### 4.5 `gnome`

**Qué hace**: claves `dconf` bloqueadas para GDM y para el usuario:
- GDM: lista de usuarios desactivada, autenticación por contraseña solamente
  (sin passkey, web login, smartcard; huella según `FINGERPRINT`),
  `disable-user-list`.
- Usuario: sin montaje automático ni autorun
  (`automount`, `autorun-never`), bloqueo por inactividad
  (`idle-delay=900` desde `IDLE_LOCK_SECONDS`), sin ubicación ni zona
  horaria automática (`geoclue.service` enmascarado), privacidad
  (`GNOME_PRIVACY`: sin recientes, sin uso de apps, papelera/temporales
  viejos, sin informes de problemas/estadísticas, sin notificaciones en la
  pantalla de bloqueo, sin nombre en la barra), sentido de cámara/micrófono
  por portal.

**Opciones**: `FINGERPRINT=disable|keep`, `IDLE_LOCK_SECONDS`,
`LOCATION_OFF=yes|no`, `GNOME_PRIVACY=yes|no`,
`GNOME_OLD_FILES_DAYS=1`.

**En FedoraSec**: `lib/desktop.sh::desktop_audit_gnome` audita que el
bloqueo de pantalla esté activo y tenga un `idle-delay` distinto de 0, y
avisa si esas claves no están fijadas con dconf lock. No audita ninguna de
las claves de privacidad, ni montaje automático/autorun, ni GDM, ni
ubicación. No hay componente de instalación de dconf.

**Propuesta**: (a) ampliar `desktop_audit_gnome` con avisos PASS/WARN para
las claves de privacidad, sin aplicar nada por defecto; (b) un componente
opcional `gnome-privacy` que escribe un drop-in dconf de sistema
(`/etc/dconf/db/local.d/90-fedsec-privacy` + `locks/`) para todas las
cuentas o solo el usuario objetivo, con validación `dconf update`. Las
claves de GDM y la huella son más delicadas: aplicar solo si se pide y
avisar de que un dconf equivocado puede impedir el login (probar con
`dconf update` y mantener una sesión de consola abierta).

**Riesgo**: bloquear las claves de GDM mal puede dejar sin interfaz de
acceso (mitigable con consola de texto); la papelera/temporales borra
ficheros. Reversión: `dconf update` tras restaurar el drop-in.

### 4.6 `sudo`

**Qué hace**: `use_pty`, `logfile=/var/log/sudo.log`, `timestamp_timeout=5`,
`env_reset`. **FedoraSec ya lo cubre casi todo** en
`configs/sudoers-hardening` (`use_pty`, `logfile`, `secure_path`,
`timestamp_timeout=5`, `timestamp_type=tty`, `env_reset`).

**Propuesta**: nada que portar salvo comprobar el diff exacto (p.ej.
`/var/log/sudo.log` vs `/var/log/sudo.log` de FedoraSec) y, si acaso, añadir
`Defaults passwd_tries=3`. Nivel A.

### 4.7 `pam`

**Qué hace**: configura PAM (`/etc/authselect` o drop-ins de `system-auth`,
`password-auth`, `postlogin`):
- `faillock`: 5 intentos → bloqueo 15 min (`deny=5 unlock_time=900`),
- `pwhistory`: 24 contraseñas recordadas,
- `pwquality`: mínimo 15 caracteres, 4 clases, diccionario,
- sin contraseñas vacías,
- `FINGERPRINT=disable` quita `with-fingerprint` antes de activar faillock.

**En FedoraSec**: `lib/privesc.sh::privesc_audit_login` ya comprueba que PAM cargue `pam_faillock` (PASS/WARN) y `pam_pwquality`/similares (PASS/INFO), y aconseja `authselect enable-feature with-faillock`. No comprueba los valores (`deny`, `unlock_time`, `minlen`, `minclass`, `dictcheck`, `pwhistory` remember) ni instala nada.

**Propuesta**: (a) ampliar `privesc_audit_login` para leer
`/etc/security/faillock.conf`, `/etc/security/pwquality.conf` y el perfil
`authselect` activo, con WARN/INFO de los valores; (b) componente opcional
`pam-hardening` que escriba drop-ins en `/etc/security/pwquality.conf.d/` y
`/etc/security/faillock.conf` (sin tocar `/etc/pam.d`, que authselect
regenera) y use `authselect enable-feature with-faillock` como paso guiado,
validando con `authselect check`. El `with-fingerprint` se quita con
`authselect disable-feature with-fingerprint` (guiado; `FINGERPRINT=keep`
lo deja).

**Riesgo**: un `faillock` mal ajustado bloquea la cuenta del admin (de ahí
"mantener una shell root abierta"); `pwhistory` en modo demasiado estricto
impide cambiar contraseñas. Reversión: `authselect select <perfil>` de nuevo.

### 4.8 `pwage`

**Qué hace**: `PASS_MAX_DAYS=365`, `PASS_MIN_DAYS=1`,
`PASS_WARN_AGE=14` en `/etc/login.defs` y en cada cuenta (chage), saltando
cuentas cuya contraseña expire dentro del aviso. **No** bloquea cuentas
expiradas del todo (el admin se quedaría sin sudo).

**En FedoraSec**: `lib/system.sh` ya lee `PASS_MAX_DAYS` y lo muestra
como INFO comparándolo con NIST 800-63B (que no exige caducidad), sin
marcarlo WARN: la postura de FedoraSec es informar, no imponer caducidad.

**Propuesta**: componente opcional `pwage` que edite `login.defs` con
`editconf` (clave=valor) y aplique `chage` a las cuentas humanas; valores
configurables en el drop-in o en un fichero de medidas. La auditoría actual
se mantiene informativa ("decide tu política"), no se convierte en WARN.

**Riesgo**: cuentas con contraseña caducada. Reversión: `chage -M -1` y
valores anteriores de `login.defs`.

### 4.9 `su`

**Qué hace**: `/etc/pam.d/su` limitado a miembros del grupo `sugroup`
(comentando lo demás), vacío, para que `su` no sirva a nadie y se use
`sudo`. El README resume: "su limited to the empty group sugroup".

**En FedoraSec**: `lib/privesc.sh::privesc_audit_su` ya comprueba
`pam_wheel.so` en `/etc/pam.d/su` y avisa si `su` está abierto a cualquier
usuario, con la orden para descomentar `auth required pam_wheel.so use_uid`.
No instala.

**Propuesta**: componente opcional `su-restrict` que añada con `editconf`
`auth required pam_wheel.so use_uid` (grupo `wheel`, el estándar de Fedora)
o `group=sugroup` si se prefiere el grupo vacío del origen; validar con
una shell root abierta y `su -` desde otra cuenta. Mantener la auditoría
actual y, si se adopta el grupo vacío, que el aviso diga cuál es el grupo
exigido. Riesgo: bajo si sudo sigue operativo; medio si se bloquea `su` sin
una shell root abierta.

### 4.10 `accounts`

**Qué hace**: sección de CIS Controls v8.1 5.4: admin en `wheel`,
oculto y rechazado por GDM; usuario diario fuera de `wheel`, `mullvad`,
`sectop`; homes 0700; ficheros de arranque del admin inmutables y con PATH
fijo (desde `accounts/`), con `chattr +i`; los directorios superiores del
home del admin, `.config`, `.local`, `.local/share` inmutables;
`.bashrc` etc. del admin congelados. Requiere `ADMIN_USER` y `DAILY_USER`.
Dos ejecuciones (primera crea/chattr, segunda sin cambios).

**Propuesta**: no portarlo como instalación automática. Es una decisión de
vida (dos cuentas, admin solo en consola de texto) que FedoraSec no debe
imponer a un usuario general. Sí portar: (a) una auditoría `privesc` que
compruebe reglas básicas (ningún usuario normal en `wheel` salvo el
administrativo elegido; `sudo` sin contraseña; homes con `0700`; cuentas
con contraseña vacía); (b) documentación en `docs/` de cómo montar el
modelo de dos cuentas con los comandos del origen (`useradd`, `gpasswd`,
`chattr`, `useradd -m`), y (c) aprovechar el `tools/check-accounts.sh` del
origen como referencia (solo lectura).

**Riesgo**: alto (inmutabilidad + dos cuentas + PATH del admin); no debe
automatizarse en un FedoraSec de propósito general.

### 4.11 `services`

**Qué hace**: enmascara `rpcbind`, `nfs`, `avahi` + `passim` (caché LAN de
fwupd), `nftables.service` (lo sirve hostfw), y con `PRINTING=off` enmascara
`cups` + `cups-browsed`; `avahi` opcional con `DISABLE_AVAHI=yes`.

**En FedoraSec**: `lib/services.sh` ya audita `rpcbind.socket`,
`nfs-server.service`, `avahi-daemon.service`, `cups-browsed.service`,
`cups-lpd.socket`, `cups` y `bluetooth.service` (este último cuando no hay
adaptador). `lib/avahi.sh` cubre Avahi limitado a tu red. **Solo falta
`passim`** (caché LAN de fwupd); y el apagado de CUPS ya se puede
gestionar con `fedsec accept` o un opt-in explícito.

**Propuesta**: añadir `passim.service` a `SERVICES_RISKY` (si el paquete lo
trae) y, para `PRINTING=off`, un componente opcional `sin-impresion` que
enmascare `cups.service`/`cups.socket`/`cups-browsed.service` y lo diga en
`audit services`. `bluetooth-off` se puede ofrecer igual para quien no use
ni quiera el adaptador. No enmascarar `nftables.service` sin hostfw:
FedoraSec no lo instala, así que ese punto no se porta salvo que se añada
el firewall de salida (sección 6).

### 4.12 `guesttools`

**Qué hace**: con `GUEST_TOOLS=(...)`, cuando la máquina **no** es una VM,
hace `rpm-ostree override remove open-vm-tools-desktop open-vm-tools
virtualbox-guest-additions spice-vdagent` (elimina un setuid root
`vmware-user-suid-wrapper` y tres agentes que arrancan al login). En
tradicional Fedora equivaldría a `dnf remove`.

**Propuesta**: solo auditoría de solo lectura: si existen esos paquetes y
la máquina no parece VM (`/sys/class/dmi/id/product_name` sin VMware/
VirtualBox/QEMU/SPICE), dar WARN con la orden exacta según plataforma
(`rpm-ostree override remove` o `dnf remove`) y pedir confirmación del
usuario. Nivel B/D. No ejecutarlo desde FedoraSec (implica capa/reboot).

### 4.13 `loopback`

**Qué hace**: añade `lo` a la zona `trusted` de firewalld y deja
`127.0.0.1`/`::1` como origen solo hacia sí mismos.

**En FedoraSec**: `lib/fedora/firewall.sh` ya hace la zona fedsec y `lo` en
trusted (README: "pone lo en trusted"). Verificar que la auditoría del
firewall comprueba también el caso `lo` en trusted cuando se usa el
componente `firewall`; si falta, añadirlo. Nivel A.

### 4.14 `cron`

**Qué hace**: directorios de cron solo root (modos reaplicados en cada
arranque por tmpfiles), `/etc/cron.allow` y `/etc/at.allow` restrictivos
(root + usuario diario; `at` solo root).

**En FedoraSec**: `lib/logging.sh` y `lib/privesc.sh` auditan las entradas
de cron (crontab, `/etc/cron.*`, `cron.d`) y `lib/system.sh` comprueba
modos (p. ej. `/etc/crontab 600`). **No** existen `cron.allow`/`at.allow`
ni un componente de instalación.

**Propuesta**: ampliar la auditoría a `at.allow`/`at.deny`, modos de
`/etc/cron.d`, `/etc/cron.daily`, `/etc/cron.weekly`, `/var/spool/cron` y
permisos de los directorios reaplicados en arranque por tmpfiles; y un
componente opcional `cron-strict` que escriba `cron.allow` y `at.allow` con
root (y, si se pide, el usuario objetivo). Riesgo bajo.

### 4.15 `sshd`

**Qué hace**: drop-in `40-cis.conf` (solo claves, grupo `sshusers`, sin
forwarding, 3 intentos), enmascara `sshd` y el socket SSH local de systemd
(`systemd.ssh_auto=no`), con `SSH_SERVER=off|on`; si `on`, se niega a
activar mientras nadie del grupo tenga clave.

**En FedoraSec**: `lib/ssh.sh` ya instala `sshd-hardening.conf` (solo
claves, 3 intentos, sin forwarding, etc.) y audita la configuración
efectiva; `ssh_client_audit` cubre el cliente; tiene guardián de bloqueo.
Lo que **no** tiene: opción de "no servidor SSH" (enmascarar sshd + socket
local + `systemd.ssh_auto=no`).

**Propuesta**: (a) añadir a la auditoría un INFO/WARN si `sshd` está en
marcha sin necesidad y una opción `fedsec install --apply ssh-off`
(componente opcional) que enmascare sshd y el socket local (y añada el
karg por la vía de `cmdline` con aviso); (b) portar la idea del grupo
`sshusers` como opción en `sshd-hardening.conf` (ya existe la línea
comentada `#AllowGroups sshusers` — FedoraSec podría dejarla activable con
un flag). Riesgo: perder acceso remoto (por eso avisa y exige `--force` en
la sesión SSH, cosa que FedoraSec ya tiene).

### 4.16 `auditd`

**Qué hace**: `max_log_file_action = ROTATE` (no HALT) y cola de 40×32 MiB
(frente a HALT/KEEP_LOGS que rompen o llenan disco), más `SYSLOG`/`SUSPEND`
según opciones.

**En FedoraSec**: `lib/logging.sh` ya audita que `auditd` esté instalado y
arranque, que las reglas estén instaladas y cargadas, y `augenrules --check`.
No lee los valores de `/etc/audit/auditd.conf` (`max_log_file`, `num_logs`,
`max_log_file_action`, `space_left_action`).

**Propuesta**: añadir a `logging_audit_auditd` la comprobación de esos
valores (ROTATE, 40 ficheros de 32 MiB, SYSLOG/SUSPEND), con PASS/WARN y
la explicación de por qué no HALT/KEEP_LOGS (un disco lleno no debe parar
el sistema). Opcionalmente un componente `auditd-limites` que edite el
`auditd.conf` con `editconf`.

### 4.17 `audit-rules`

**Qué hace**: reglas CIS (una por ruta, por arq), reglas de la lista
generada a partir de los programas setuid de la imagen arrancada (se
reescribe en cada arranque con `audit-privileged-sync.service`, antes de
`audit-rules.service`; un fallo de escaneo conserva la lista anterior),
`-e 2` que bloquea las reglas hasta reiniciar (`MAKE_AUDIT_IMMUTABLE=yes`),
y reglas no CIS `af-alg` e `io-uring` (2 reglas cada una).
`ENABLE_NOISY_AUDIT=no` evita reglas ruidosas de DAC/delete/failed-open.

**En FedoraSec**: ya tiene `configs/audit-rules` con claves (`fedsec-*`),
`-b 8192`, comentado el `-a task,never` de Fedora, y no usa `-e 2`.

**Propuesta**: (a) añadir reglas `af-alg` e `io-uring` al `audit-rules` de
FedoraSec si las considera útiles (bajo riesgo, algo de volumen); (b) añadir
la lista de setuid sincronizada por servicio systemd como opción; (c) `-e 2`
como opción explícita (el usuario tendrá que reiniciar para cambiar
reglas): no por defecto. (d) integrar las claves de búsqueda: FedoraSec ya
usa claves propias; las del origen (`harden-...`?) no se adoptan, se mapean
a las `fedsec-*` existentes.

### 4.18 `perms`

**Qué hace**: `auditd` config `0640`, ficheros `/boot/grub2/*` `0600`
(reaplicados en arranque por tmpfiles), dotfiles de los homes `0740` o más
estrictos.

**Propuesta**: añadir a la auditoría de permisos de `lib/system.sh` la
comprobación de `0640` en `auditd.conf`, `0600` en `grub.cfg`/`grubenv`
según variante, y dotfiles de usuario no legibles por otros. Lo último puede
ser demasiado invasivo: mejor como aviso (WARN) y componente opt-in. Riesgo
bajo/medio.

### 4.19 `mic`

**Qué hace**: regla WirePlumber (`~/.config/wireplumber/wireplumber.conf.d`
o `/etc/wireplumber/...`) que desactiva nodos de captura (`MIC_DISABLE=all`
= ALSA + Bluetooth; `internal` = portátil + jack; `no`). La cámara no se
toca (no hay en ese portátil; un USB nuevo lo bloquea usbguard). Nota del
origen: intentaron bloquear a nivel de dispositivo udev y apagó también los
altavoces, por eso usan WirePlumber.

**Propuesta**: auditoría de WirePlumber: detectar micrófonos activos/disponibles
y avisar si hay captura habilitada para todas las apps; componente opcional
`mic-mute` que instala el drop-in de WirePlumber (por usuario o sistema).
Validar con `wireplumber`/`wpctl` (sin root para usuario). Riesgo: quedarte
sin micro en llamadas; reversible borrando el drop-in y reiniciando la
sesión.

### 4.20 `netprivacy`

**Qué hace**: "not CIS": MAC aleatoria en cada conexión (`MAC_MODE=random`;
`stable-ssid` mantiene una por red), sin hostname real en DHCP
(`GENERIC_HOSTNAME=localhost`, también karg), IPv6 temporal, LLMNR/mDNS
apagados, NetworkManager no entrega DNS al sistema (`dns=none`,
`systemd-resolved=false`), sin servidores DNS ni IPv6 en perfiles Wi-Fi/
cable (`UPLINK_IPV6=off`), y un hook dispatcher (`netprivacy/nm-dispatcher/
50-netprivacy`) que aplica lo mismo a una red nueva en su primer connect.

**En FedoraSec**: `configs/nm-privacy.conf` ya pone MAC estable
(`wifi.cloned-mac-address=stable`), scan rand, IPv6 `stable-privacy` y
privacidad. Es una versión más suave del origen.

**Propuesta**: (a) ampliar `lib/netmgr.sh` con opciones auditables:
`MAC_MODE=random` (frente a `stable`), `GENERIC_HOSTNAME`,
`ipv6.method=disabled` en perfiles activos, `ipv6.ip6-privacy`,
`connection.llmnr`/`multicast-dns` (NetworkManager), `dns=none`, y aviso de
"DNS del sistema sin túnel"; (b) el dispatcher `50-netprivacy` como
componente opt-in `netprivacy-dispatcher` (con validación de sintaxis y
backup; se instala en `/etc/NetworkManager/dispatcher.d/90-fedsec-netprivacy`);
(c) el karg de hostname genérico (`net.hostname`? más bien
`systemd.hostname`? En el origen va por kargs) se delega en `cmdline`.

**Riesgo**: MAC aleatoria rompe reservas DHCP/filtros del router (el propio
origen avisa); IPv6 off rompe servicios solo-IPv6; `dns=none` deja sin DNS
si no hay VPN o resolver propio. Representar cada opción por separado, con
aviso y sin activar por defecto.

### 4.21 `mullvad`

**Qué hace**: restringe el socket de gestión de Mullvad al grupo
`mullvad` (el admin), con `MULLVAD_SOCKET_GROUP=mullvad` (vacío = default,
cualquier usuario local). No CIS.

**Propuesta**: auditoría de solo lectura si Mullvad está instalado: permisos
del socket/CLI y pertenencia a grupo; aviso con la orden
(`chgrp`/`chmod` o drop-in de systemd si existe). No aplicarlo sin
preguntar porque rompe la app de otros usuarios.

### 4.22 `kvmlan`

**Qué hace**: tabla nftables `inet kvmlan` que marca (no acepta/descarta)
paquetes host↔VM en los puentes de libvirt (`MULLVAD_VM_BRIDGES`) para que
el VPN permita LAN hacia las VMs sin abrir la LAN real. Depende de Mullvad
VPN y del firewall de salida hostfw.

**Propuesta**: fuera del alcance de FedoraSec sin hostfw/Mullvad. Documentar
como guía (nftables) y, si el usuario tiene Mullvad, ofrecer el fichero
como ejemplo. Nivel D.

### 4.23 `browsevm`

**Qué hace**: VM desechable de navegación: red libvirt propia
(`virbr-browse`, sin autostart), zona firewalld `browsevm` con políticas,
imagen base Fedora mínima con `cage` kiosk, Brave con políticas y listas de
filtros, usuario kiosk confinado `user_u`, dominio con overlay en RAM,
unidad `browsevm@brave.service`, regla polkit, lanzador y timer de
actualización (semanal o si Brave es más nuevo). Visor propio (relay
Wayland en bwrap).

**Propuesta**: fuera de alcance automático (requiere KVM, virt-viewer,
imágenes de ~0.9 GB y mucho mantenimiento). Documentar en `docs/` como
receta opt-in; evaluar solo si FedoraSec quiere una sección de "navegación
desechable" en el futuro. Nivel D.

### 4.24 `svirt`

**Qué hace**: booleanos SELinux `virt_use_usb`, `virt_use_nfs` a off
(`SVIRT_OFF_BOOLEANS`) para todo proceso de VM; y
`security_require_confined=1` en `/etc/libvirt/qemu.conf` (libvirt rechaza
dominios que pidan ejecutarse sin sVirt).

**En FedoraSec**: `lib/fedora/selinux.sh` audita booleanos SELinux.

**Propuesta**: añadir a la auditoría de SELinux (o nueva `kvm`) una
comprobación opt-in de estos booleanos y de `qemu.conf` cuando haya libvirt,
con WARN informativo y guía `setsebool -P`. Aplicarlo solo si el usuario lo
pide; riesgo: VMs que esperan `virt_use_usb` o comparten NFS (Steam, discos
de VM en NFS).

### 4.25 `usbguard`

**Qué hace**: genera reglas a partir de los dispositivos presentes, CLI
solo root, `usb-allow-storage` para permitir un pendrive, desactiva GNOME
usb-protection, bloquea adaptadores Bluetooth USB (`USBGUARD_BLOCK_BLUETOOTH`).
Dos pasadas: primera arranca + test, segunda habilita.

**Propuesta**: auditoría de solo lectura (paquete instalado, servicio,
reglas, si acepta dispositivos desconocidos) y guía de instalación
`rpm-ostree install usbguard`/`dnf install usbguard`, más utilidad
`fedsec usbguard` que no existe hoy: optar por un componente opcional que
instale `rules.conf` a partir de una plantilla (no generada en caliente) o
solo documentar. Riesgo: bloquear teclado/ratón al activar (por eso el
origen pide dos pasadas y probar). Nivel B/D.

### 4.26 `appunit`

**Qué hace**: arranca apps de `APP_UNITS` (p. ej. `brave-browser`) como
`app-<id>@<pid>.service` para que tengan su propia cgroup/unidad systemd y
el firewall de salida sepa quién envía. Después de actualizar la app hay que
repetirlo.

**Propuesta**: no portable sin un firewall de salida con scope por programa
(hostfw). Documentar como idea; si se integrara hostfw, portarlo como pieza
suya. Nivel D.

### 4.27 `time`

**Qué hace**: chrony con NTS solo (Netnod + PTB), `authselectmode require`,
`minsources 2`, sin pool ni NTP de DHCP. Depende de que haya túnel (si no,
sin hora sincronizada).

**En FedoraSec**: `lib/services.sh::services_audit_time` audita chrony/
timesync (origen NTP, servidores). No instala NTS.

**Propuesta**: añadir aviso opt-in para NTS (`server ... nts` con
certificados) y un componente opcional `chrony-nts` que instale
`configs/chrony-fedsec.conf` (ya existe `configs/chrony-fedsec.conf` en el
árbol) en `/etc/chrony.conf` o drop-in `/etc/chrony/conf.d/` si Fedora lo
admite. Riesgo: sin red/túnel, sin hora (rompe TLS, Kerberos). Nivel C
opt-in.

### 4.28 `autoupdate`

**Qué hace**: CIS Controls 7.3/7.4: `/etc/rpm-ostreed.conf`
`AutomaticUpdatePolicy=stage` + timer `rpm-ostreed-automatic.timer` (diario,
aplica al reiniciar), `flatpak-update-system.timer` + timer por usuario,
`fwupd-refresh.timer` cada 2 días, y `fwupd` sin informes a LVFS
(`FIRMWARE_REPORTS=no`).

**En FedoraSec**: `lib/fedora/dnf.sh` cubre dnf5 (firmas, repos,
actualizaciones, avisos) y en atómica rpm-ostree/bootc. No toca flatpak ni
fwupd.

**Propuesta**: (a) añadir a `lib/fedora/dnf.sh` auditoría de
`AutomaticUpdatePolicy` en `/etc/rpm-ostreed.conf` y del timer
(`rpm-ostreed-automatic.timer`); (b) auditoría de actualizaciones Flatpak
(system + usuarios) y del timer fwupd; (c) componente opcional
`autoupdate` que instale los drops-in (`rpm-ostreed.conf`,
`fwupd/remotes.d/lvfs.conf` con `Disabled=true` o sin URL de reporte, y los
timers de usuario/sistema de Flatpak) con validación `systemd-analyze
verify`. Valores configurables: `AUTO_UPDATE_POLICY`, `FLATPAK_AUTO_UPDATE`,
`FIRMWARE_METADATA_REFRESH`, `FIRMWARE_REPORTS`. Riesgo: actualizaciones
inesperadas (stage no instala hasta reiniciar, seguro). Nivel C opt-in.

### 4.29 `kargs`

**Qué hace**: añade por `rpm-ostree kargs`:
`initcall_blacklist=af_alg_init page_alloc.shuffle=1 rd.shell=0 rd.emergency=halt
init_on_free=1 iommu.strict=1 hash_pointers=always proc_mem.force_override=never
module.sig_enforce=1 debugfs=off bdev_allow_write_mounted=0` (`KERNEL_ARGS`),
más `intel_iommu=on`/`amd_iommu=force_isolation` + `iommu.passthrough=0`
(`IOMMU=vendor`), `efi=disable_early_pci_dma` (`EARLY_PCI_DMA_OFF=yes`, solo
EFI; algunas máquinas no arrancan) y `ia32_emulation=off`
(`IA32_EMULATION=off`; Steam necesita `tools/ia32.sh on` + reinicio).

**En FedoraSec**: `lib/kernel_cmdline.sh` ya define
`SYSTEM_CMDLINE_PARAMS` y `CMDLINE_HELP` con `init_on_alloc=1`,
`init_on_free=1`, `slab_nomerge`, `page_alloc.shuffle=1`,
`randomize_kstack_offset=on`, `vsyscall=none`, `debugfs=off`,
`iommu.strict=1`, `intel_iommu=on`; y `kargs_apply` en `platform.sh`
(grubby/rpm-ostree). La auditoría explica cada parámetro.

**Brecha**: faltan `initcall_blacklist=af_alg_init`, `rd.shell=0`,
`rd.emergency=halt`, `hash_pointers=always`, `proc_mem.force_override=never`,
`module.sig_enforce=1`, `bdev_allow_write_mounted=0`,
`amd_iommu=force_isolation`, `iommu.passthrough=0`,
`efi=disable_early_pci_dma`, `ia32_emulation=off`. Y FedoraSec no tiene modo
`IOMMU`/`IA32_EMULATION`/`EARLY_PCI_DMA_OFF` configurables.

**Propuesta**: ampliar `SYSTEM_CMDLINE_PARAMS` con los nuevos (con su
`CMDLINE_HELP` honesto sobre coste/riesgo: `rd.emergency=halt` impide el
shell de emergencia; `hash_pointers=always` ralentiza; `module.sig_enforce`
bloquea módulos fuera de árbol como NVIDIA; `bdev_allow_write_mounted=0`
puede romper herramientas; `ia32_emulation=off` rompe Steam). Las variantes
de hardware (IOMMU vendor, early PCI DMA, IA32) como parámetros opcionales
que el usuario activa con un flag/fichero de medidas (`fedsec install
--apply cmdline` debe respetar la elección). Reutilizar `kargs_add_hint` y
la persistencia ya documentada en README.

**Riesgo**: alto (el propio origen avisa de GitHub/GRUB y del menú de
arranque); la reversión ya está resuelta por `cmdline` (`fedsec restore
cmdline` no aplica: hay que usar `kargs_undo_hint`). Documentar siempre el
"si no arranca, menú GRUB, `e`, borrar parámetro, Ctrl-X".

### 4.30 `homelock`

**Qué hace**: T1547.013/T1543.002/T1546.004: crea los lugares de arranque
del usuario diario que falten (autostart, unidades de usuario, environment.d,
tmpfiles de usuario, Quadlet, servicios D-Bus, extensiones GNOME, scripts de
Files, completions, fish, `~/.bashrc.d`, `~/bin`, exports de Flatpak, X/zsh/
pam_env) como vacíos y los hace inmutables (`chattr +i`), con ACL para que
sectop-home pueda leer metadatos. `.bashrc` y compañía inmutables tal cual.
Deja escribibles los que están en uso (`~/.local/bin`, `.desktop`, `.ssh`, git
config, podman config, site-packages). Requiere `DAILY_USER`; revertir
necesita `chattr -i`.

**Propuesta**: no automatizar. Es una técnica muy ligada a dos cuentas y a
`sectop`. Portar como guía/documentación y, si acaso, una auditoría de solo
lectura que liste lugares de arranque de usuario no triviales (autostart,
unidades de usuario, extensiones GNOME) para revisión manual (útil también
fuera del modelo de dos cuentas). Riesgo altísimo: bloquea la configuración
del usuario.

### 4.31 `ids`

**Qué hace**: Suricata 8 como IDS (nunca IPS), en la interfaz de salida y
puentes libvirt (nunca el túnel), config propia
(`/etc/suricata/harden-ids`), reglas de red reescritas en cada cambio de
red (`harden-ids sync` en dispatcher/udev/arranque), reglas locales (escaneos
a este portátil, fugas del túnel, VM→LAN/host), ET Open semanal por túnel
como usuario `suricata`, `eve.json` filtrado (alertas, anomalías app-layer,
DHCP; sin payload, sin DNS/HTTP/TLS/flow), 7 días, unidad con sandbox y
drop a `suricata`. Necesita `suricata` y `nmap` instalados a mano.

**Propuesta**: auditoría de solo lectura: si `suricata` está instalado, si la
unidad está activa, si la config es la de FedoraSec (o la del usuario), si el
timer de reglas existe y el tamaño de logs; si no está, INFO con la orden
`rpm-ostree install suricata nmap` / `dnf install`. Los ficheros de
`ids/` (config, reglas locales, timers) pueden ofrecerse como componente
opt-in `ids` si el usuario ya tiene Suricata, con validación `suricata -T`
antes de escribir (eso ya es una validación previa natural de `install`).
Riesgo: volumen de logs, CPU, y reglas que no cargan; nunca debe bloquear
tráfico (modo IDS). Nivel B/C.

### 4.32 `logseal`

**Qué hace**: sellos forward-secure de los ficheros del journal y de audit
(MAC bajo `K_i`, `K_(i+1)=SHA-256(K_i)`, `K_i` sobrescrita; Schneier-Kelsey),
timer cada 15 min, `K_0` en un disco offline la primera vez, verificación
con `logseal verify <carpeta>` y checkpoint semanal. No es CIS (NIST SP 800-92).

**Propuesta**: fuera de alcance (script y modelo criptográfico propios; no
es un drop-in). Documentar en `docs/` como referencia avanzada y quizá
incluir el script en `tools/` sin instalarlo. Nivel D.

### 4.33 `integrity`

**Qué hace**: AIDE (instalado a mano) con `/etc` (contenido, modo, dueño,
etiqueta; sin tiempos), `/boot`, `/var/usrlocal`, home de root, crontabs,
herramientas de auditoría; `aidecheck.timer` (5 min tras arranque, diario)
que ejecuta `aide --check` y después `harden-check`: compara kernel/initramfs
del arranque con las copias de la imagen, sudoers, auditd.conf, reglas
cargadas, cuentas sin contraseña, zona firewalld, `bpf_jit_harden`,
secciones aplicadas; agrupa cambios (actualización de OS con `/usr/etc`,
greeter de GDM, otros); `harden-check --list` y `--accept`; módulo SELinux
propio `harden_aide_efi` para que AIDE pueda leer la partición EFI.

**En FedoraSec**: `lib/logging.sh` ya tiene `logging_audit_integrity` que
audita AIDE si está instalado (fichero de configuración, base de datos,
timer). Faltan `harden-check` y el timing.

**Propuesta**: (a) ampliar la auditoría de AIDE para comprobar timer activo
y último informe; (b) documentar la idea de `harden-check` (comprobaciones
instantáneas de coherencia) como futura sección `postura` de solo lectura,
reutilizando los auditores existentes; (c) no portar `logseal` ni el módulo
SELinux. Nivel B/D.

---

## 5. Inventario de opciones (variables de decisión) y cómo convertirlas en decisión del usuario

El origen concentra todo en variables editables a mano en la cabecera del
script. En FedoraSec la decisión del usuario debe vivir en dos sitios que ya
existen o son naturales:

1. **Aplicar o no**: nombrar un componente opcional en
   `fedsec install --apply <componente>` (solo lo que se nombra se aplica).
   Los componentes nuevos propuestos van a `INSTALL_OPTIONAL`.
2. **Valor**: las pocas variables con valor (edades, días, umbrales,
   `ptrace_scope`, `MAC_MODE`, etc.) pueden:
   - quedarse como **constantes documentadas en el fichero de `configs/`**
     (el usuario edita el drop-in y reinstala), lo más simple y ya usado
     por FedoraSec para `sudoers-hardening`, `sshd-hardening.conf`, etc.; o
   - en un futuro, un `/etc/fedsec/medidas.conf` (root, 0600) con pares
     `CLAVE=valor`, validado al leer, que los módulos consultan; el informe
     dice qué valor está en uso y de dónde sale.

Recomendación: **empezar por lo simple** (componentes opcionales + valores
en los ficheros de `configs/`), y añadir `/etc/fedsec/medidas.conf` solo
cuando haya suficientes medidas con valor como para justificarlo.

| Variable origen | Valor por defecto | Dónde encaja en FedoraSec | Propuesta |
|-----------------|-------------------|---------------------------|-----------|
| `DISABLE_USB_STORAGE` | no | componente opcional `usb-storage` | opt-in, drop-in modprobe + aviso en audit |
| `DISABLE_BLUETOOTH` | no | auditoría `services` | WARN si bluetooth activo y no se usa; opt-in `bluetooth-off` |
| `DISABLE_AVAHI` | yes | `lib/avahi.sh` + `lib/services.sh` | ampliar el aviso existente (AVAHI no instalado/limitado) |
| `GUEST_TOOLS` | lista | auditoría `services`/`system` | WARN + orden manual por plataforma |
| `ENABLE_NOISY_AUDIT` | no | `configs/audit-rules` | no portar por defecto (ruido); documentar |
| `MAKE_AUDIT_IMMUTABLE` | yes | `lib/logging.sh` | opt-in `audit-immutable` (`-e 2`), con aviso de reinicio |
| `SSH_SERVER` | off | `lib/ssh.sh` | opt-in `ssh-off` (mask sshd + socket local + karg) |
| `PRINTING` | off | `lib/services.sh` | opt-in `sin-impresion` (mask cups + cups-browsed) |
| `FINGERPRINT` | disable | `lib/desktop.sh` | aviso informativo; sin tocar por defecto |
| `MIC_DISABLE` | all | nuevo módulo/auditoría | opt-in `mic` (WirePlumber) |
| `IDLE_LOCK_SECONDS` | 900 | `lib/desktop.sh` | auditar valor de bloqueo; valor editable en dconf propio |
| `LOCATION_OFF` | yes | `lib/desktop.sh` | aviso + opt-in `gnome-privacy` |
| `GNOME_PRIVACY` | yes | `lib/desktop.sh` | opt-in `gnome-privacy` |
| `GNOME_OLD_FILES_DAYS` | 1 | `lib/desktop.sh` | dentro de `gnome-privacy` |
| `PASS_MAX_DAYS` | 365 | opt-in `pwage` | fichero de config del componente |
| `PASS_MIN_DAYS` | 1 | opt-in `pwage` | idem |
| `PASS_WARN_AGE` | 14 | opt-in `pwage` | idem |
| `MAC_MODE` | random | `lib/netmgr.sh` | aviso y opción documentada; valor en `nm-privacy.conf` |
| `GENERIC_HOSTNAME` | localhost | `lib/netmgr.sh` + `cmdline` | opt-in, explicando que oculta el nombre real en DHCP |
| `UPLINK_IPV6` | off | `lib/netmgr.sh` | aviso; opt-in por perfil (rompe IPv6) |
| `MULLVAD_SOCKET_GROUP` | mullvad | `lib/nmvpn.sh` | auditoría de permisos del socket |
| `MULLVAD_VM_BRIDGES` | virbr0 virbr-browse | no (hostfw) | documentar |
| `BROWSEVM_*` | virbr-browse / 192.168.123 | no (browsevm) | documentar |
| `SVIRT_OFF_BOOLEANS` | virt_use_usb virt_use_nfs | `lib/fedora/selinux.sh` | aviso + opt-in `svirt` |
| `USBGUARD_BLOCK_BLUETOOTH` | yes | auditoría `usbguard` | dentro de la guía/componente `usbguard` |
| `AUTO_UPDATE_POLICY` | stage | `lib/fedora/dnf.sh` | aviso + opt-in `autoupdate` |
| `FLATPAK_AUTO_UPDATE` | yes | `lib/flatpakpol.sh`/`dnf.sh` | aviso + opt-in `autoupdate` |
| `FIRMWARE_METADATA_REFRESH` | yes | `lib/fedora/dnf.sh` | aviso + opt-in `autoupdate` |
| `FIRMWARE_METADATA_CALENDAR` | *-*-1/2 | `configs/` del componente | dentro de `autoupdate` |
| `FIRMWARE_REPORTS` | no | `autoupdate` | opt-in, desactiva URL de reporte de fwupd |
| `IDS` | on | auditoría `ids` | aviso + opt-in `ids` |
| `IDS_RULES_UPDATE` | weekly | `ids` | dentro de `ids` |
| `APP_UNITS` | brave-browser | no (hostfw) | documentar |
| `ADMIN_USER` | "" | `lib/privesc.sh` | auditoría del modelo de cuentas |
| `DAILY_USER` | "" | `lib/privesc.sh` | igual |
| `KERNEL_ARGS` | lista | `lib/kernel_cmdline.sh` | ampliar `SYSTEM_CMDLINE_PARAMS` + `CMDLINE_HELP` |
| `IOMMU` | vendor | `lib/kernel_cmdline.sh` | parámetro opcional (detecta CPU) |
| `EARLY_PCI_DMA_OFF` | yes | `lib/kernel_cmdline.sh` | parámetro opcional, con aviso de no-arranque |
| `IA32_EMULATION` | off | `lib/kernel_cmdline.sh` | parámetro opcional, con aviso de Steam |
| `PTRACE_SCOPE` | 3 | `lib/sysctl.sh` | aviso con 3 niveles y explicación; opt-in |

## 6. Piezas fuera de las secciones

| Pieza origen | Qué es | Cómo encaja |
|--------------|--------|-------------|
| `firewall/hostfw*` | filtro de salida nftables por destino/puerto/programa, servicio systemd, `hostfw.sh`, `hostfw-noscope` | Nivel D: demasiado acoplado a Mullvad y a la máquina concreta. Se puede documentar como receta opcional; FedoraSec ya tiene la zona `fedsec` de entrada (firewalld) y `cmdline`/`sysctl`. Si se quisiera, sería un componente opcional `egress` con validación `nft -c -f` previa, pero fuera de esta primera fase |
| `browsers/` + políticas Brave/Firefox y `browser-settings-report.sh` | políticas enterprise más completas (floor por perfil, `user.js` exportado, auditoría de perfiles) | FedoraSec ya tiene `mozilla` y `chromium` (`configs/*policies*.json`) y `fedsec browsers`. Comparar claves y añadir a los JSON existentes las que falten y no rompan (p. ej. permisos de dispositivo, contraseñas, prefetch, HTTPS-only ya está). El informe de perfiles (`browser-settings-report`) es una idea útil para `browsers --check` |
| `compliance/` + `tools/check-tailoring.py` | escaneo OpenSCAP y perfil tailoring | Documentar: `fedsec audit --only packages` ya avisa de oscap; añadir guía de `oscap xccdf eval --profile cis_workstation_l2` y recordar que el perfil CIS es un DRAFT. No portar tailoring (es específico de máquina y fecha) |
| `tools/check-private-info.sh`, `lint.sh`, `release-tag.sh` | herramientas del repo origen | No aplican a FedoraSec (su repo ya tiene `Makefile` lint/test y tests propios) |
| `tools/admin-run.sh`, `accounts/*` | ejecución revisada de scripts y shell del admin | Solo documentación (modelo de dos cuentas) |
| `tools/kargs-bench.sh` | medir antes/después de kargs | Idea útil para `docs/` de FedoraSec: medir antes de poner `init_on_free`/IOMMU |
| `tools/lan-scan.py` | escaneo de LAN con ventana y consentimiento | Fuera de alcance; documentar como herramienta externa |
| `tools/release-tag.sh` | etiquetas firmadas SSH | No aplica |
| `ids/` | configuración, reglas locales, timers Suricata | Ver 4.31: auditoría + componente opt-in si Suricata ya está |
| `integrity/` | AIDE, `logseal`, `harden-check`, CIL SELinux | Ver 4.32 y 4.33 |

## 7. Conflictos y solapamientos con la configuración actual de FedoraSec

Revisar antes de portar valores; no cambiar por inercia:

1. **`sysctl`**: FedoraSec pide `kernel.unprivileged_bpf_disabled = 2`
   (más estricto que el 1 del origen), `kernel.sysrq = 176` (el origen 0),
   `kernel.yama.ptrace_scope = 1` (el origen 3),
   `vm.mmap_rnd_bits`/`mmap_rnd_compat_bits` están desactivados con `-` en
   FedoraSec (el origen los exige a 32/16), y FedoraSec tiene
   `vm.mmap_min_addr=65536`, `vm.unprivileged_userfaultfd=0`,
   `user.max_user_namespaces=10000` que el origen no fija. No fusionar a
   ciegas: los del origen que mejoren pueden añadirse como opcionales; el
   resto se explica en el informe.
2. **`modprobe`**: FedoraSec ya bloquea más módulos; faltan `squashfs`,
   `udf`, `freevxfs`, `jffs2`, `dccp` y `usb-storage` (este último
   opt-in). Evitar duplicar `install`/`blacklist` en dos ficheros (FedoraSec
   usa `/etc/modprobe.d/hardening.conf`; el origen `/etc/modprobe.d/90-cis-blacklist.conf`).
3. **`journald`**: retención 1 año (FedoraSec) vs 1 mes (origen);
   `SystemMaxUse=1G` y `SystemMaxFileSize=128M` ya están.
4. **`coredump`**: FedoraSec ya tiene `Storage=none`; añadir solo
   `ProcessSizeMax=0` y `limits.d`.
5. **`sudoers`**: ya equivalente; no duplicar `use_pty` ni `logfile`.
6. **`ssh`**: `lib/ssh.sh` ya instala hardening; lo nuevo es la opción
   "servidor apagado" y el grupo `sshusers`.
7. **`auditd`/`audit-rules`**: FedoraSec ya tiene `audit-rules` propio con
   claves `fedsec-*` y backlog 8192; el origen usa claves propias y `-e 2`.
   Mapear, no sustituir; añadir `af-alg`/`io-uring` si se decide.
8. **`networkmanager`**: FedoraSec usa MAC `stable`; el origen `random` por
   conexión. Son mutuamente excluyentes en `nm-privacy.conf`: dejar
   `stable` por defecto (no rompe reservas DHCP) y ofrecer `random` como
   opción con aviso explícito.
9. **`resolved`/`dns`**: origen desactiva DNS del sistema sin túnel
   (`dns=none`, `systemd-resolved=false`); FedoraSec instala DNSSEC/DoT
   oportunista (`resolved-fedsec.conf`) y avisa de que sin resolved no pasa
   por ahí. No fusionar; son modelos distintos (el origen asume VPN siempre
   conectada).
10. **`cmdline`**: FedoraSec ya tiene 8 parámetros y `intel_iommu=on`; los
    nuevos del origen se añaden a la tabla con su coste, y los tres de
    hardware (`IOMMU=amd`, `efi=disable_early_pci_dma`, `ia32_emulation=off`)
    quedan como opt-in.
11. **`firewall`**: FedoraSec no tiene hostfw ni Mullvad; no portar
    `kvmlan`/`browsevm` sin esas piezas.
12. **`packages`**: FedoraSec no instala paquetes; Suricata/AIDE/usbguard/
    xdg/guesttools quedan como auditoría + guía.

## 8. Hoja de ruta propuesta

**Fase 0 — Base de la decisión del usuario** (sin medidas nuevas)
- Documentar en `docs/` esta clasificación y los criterios (auditar /
  opt-in / doc).
- Si se quiere: `/etc/fedsec/medidas.conf` mínimo con 3–4 claves
  (`PTRACE_SCOPE`, `MAC_MODE`, `IDS`, `MIC_DISABLE`) y validación; o
  simplemente ficheros de config por componente.

**Fase 1 — Auditoría de solo lectura y bajo riesgo** (reutiliza módulos)
- `sysctl`: avisos opt-in (`io_uring_disabled`, `sysrq`, `warn_limit`,
  `oops_limit`, `mmap_rnd_bits`, `ptrace_scope`, `kexec`).
- `coredump`: `ProcessSizeMax=0` + `limits.d` en el componente existente.
- `services`: `passim`, `cups-browsed`, `rpcbind`/NFS, `bluetooth`.
- `cron`: `at.allow`, modos de directorios de cron, `crontab`.
- `firewall`: comprobar `lo` en trusted; `auditd`: valores de rotación.
- `ssh`: aviso de sshd en marcha sin necesidad + opción `ssh-off`.
- `desktop`: avisos dconf de privacidad y bloqueo por inactividad.
- `netmgr`: avisos de MAC/IPv6/hostname/DNS.
- `selinux`: avisos de `virt_use_*` y `qemu.conf`.
- `kconfig`/`cmdline`: ampliar tabla y ayuda de parámetros.
- `privesc`: auditoría básica de cuentas/homes/grupos.

**Fase 2 — Componentes opt-in reversibles**
- `pam-hardening` (vía authselect/conf de seguridad), `pwage`,
  `su-restrict`, `usb-storage`, `gnome-privacy`, `mic-mute`,
  `netprivacy-dispatcher`, `chrony-nts`, `autoupdate`,
  `audit-immutable`, `svirt`, `journald-corto` (si se quiere).

**Fase 3 — Paquetes externos y automatización avanzada (solo auditoría + guía)**
- `usbguard`, `ids` (Suricata), `integrity` (AIDE + `harden-check`),
  `guesttools`, `mullvad`, `accounts` (dos cuentas), `homelock`, `logseal`,
  `browsevm`, `kvmlan`, `hostfw`, `appunit`.

**Esfuerzo aproximado** (sin contar pruebas de campo): Fase 1 ≈ 1 módulo
nuevo (`lib/privacy.sh` o repartir en los existentes) + ampliaciones de
`desktop`, `services`, `privesc`, `sysctl`, `netmgr`, `selinux`, `logging`;
Fase 2 ≈ 8–10 ficheros en `configs/` y sus entradas en `install_targets` +
`INSTALL_OPTIONAL`; Fase 3 ≈ documentación y, como mucho, algunos ficheros
de auditoría en `lib/fedora/` o `lib/`.

## 9. Riesgos globales y recomendaciones

- **No activar por defecto nada que el origen marque con advertencia de
  bloqueo** (`ptrace_scope=3`, `faillock`, `su`, `usbguard`, `chattr +i`,
  `-e 2`, `efi=disable_early_pci_dma`, `ia32_emulation=off`).
- **Mantener el modelo de FedoraSec**: auditar primero (PASS/WARN/FAIL/
  SKIP), aplicar solo con `install --apply` y componente nombrado, con
  validación previa y vuelta atrás por componente. Las piezas del origen
  que no validan antes de escribir (dconf, nftables, suricata, udev,
  systemd units) deben tener un `precheck` en `install_precheck` o quedarse
  en auditoría/documentación.
- **No duplicar ficheros de configuración**: un mismo parámetro en dos
  drop-ins de sitios distintos (p. ej. `modprobe`, `journald`, `resolv`).
  Integrar en los ficheros de `configs/` existentes siempre que sea posible.
- **Aprovechar lo ya hecho**: FedoraSec tiene `bind`/`accept` para avisos,
  `restore`/`rollback`, backups, `--root` para pruebas, `tests/` con árboles
  falsos y `platform.sh` para atómica. Cualquier módulo nuevo debe seguir
  esas reglas (no ejecutar `rpm-ostree`/`grubby`/`restorecon` fuera de
  `platform.sh`, no escribir en `/usr`, no depender de cron).
- **Dos usuarios**: si se adopta la auditoría de `accounts`, que sea
  informativa y no obligatoria; un FedoraSec de usuario único no debe
  fallar por no tener `DAILY_USER`.

## 10. Checklist de decisión para el usuario

- [ ] ¿Quiero las mejoras de `sysctl` del origen (`io_uring_disabled=2`,
      `sysrq=0`, `warn/oops_limit=100`, `mmap_rnd_bits=32`,
      `ptrace_scope=2/3`)? ¿Cuáles?
- [ ] ¿Bloqueo `usb-storage` (pendrives) y/o `bluetooth`?
- [ ] ¿Retención de journal de 1 mes en vez de 1 año?
- [ ] ¿Activo `pam-hardening` (faillock + pwhistory + pwquality) y
      `pwage`? ¿Con qué valores?
- [ ] ¿Restrinjo `su` a un grupo vacío (solo `sudo`)?
- [ ] ¿Apago `sshd` por completo (`ssh-off`) o solo su hardening actual?
- [ ] ¿Desactivo impresión (CUPS/cups-browsed) y `passim`?
- [ ] ¿MAC aleatoria por conexión (`random`) o estable por red (`stable`)?
- [ ] ¿IPv6 apagado en Wi-Fi/cable y hostname genérico en DHCP?
- [ ] ¿Activo el dispatcher de privacidad para redes nuevas?
- [ ] ¿NTS-only en chrony (implica depender del túnel)?
- [ ] ¿Autoactualizaciones `stage` + timers Flatpak/fwupd y sin reportes a
      LVFS?
- [ ] ¿Qué kargs del origen añado (lista por lista, con sus costes)?
- [ ] ¿Instalo Suricata, AIDE, usbguard (a mano) para que FedoraSec los
      audite?
- [ ] ¿Quiero el modelo de dos cuentas (admin en consola + diario)? ¿Guía
      o auditoría?
- [ ] ¿Alguna pieza avanzada (hostfw, browsevm, logseal, homelock) como
      documentación únicamente?

---

*Informe elaborado a partir de la lectura del repositorio clonado
(`/tmp/sbh` en esta sesión), del README y de las secciones de
`harden-workstation.sh`, contrastado con `bin/fedsec`, `lib/*.sh`,
`lib/fedora/*.sh`, `configs/` y `README.md` de FedoraSec.*
