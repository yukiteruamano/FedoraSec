# Plan de traslado: SlackwareSec → FedoraSec

Objetivo: que el mismo producto (auditoría + hardening de un puesto de trabajo con
contenedores) funcione sobre **Fedora 44/45**, tanto en la variante tradicional
(Workstation/Server, `dnf5`, kernel y `/usr` de RPM) como en la atómica
(Silverblue/Kinoite, `ostree`/`bootc`, `/usr` inmutable).

El objetivo de seguridad no cambia. Lo que cambia es **cuánto tiene que hacer la
herramienta**: Slackware llega sin SELinux, sin firewalld, sin crypto-policies, sin
firmas de módulos ni Secure Boot, así que hoy el proyecto *añade* casi todo. Fedora
ya trae una parte importante activada, así que el valor se desplaza a: (a) verificar
que no se ha degradado, (b) rellenar los huecos que Fedora deja, (c) dar el mismo
resultado en las dos variantes.

---

## 0. Inventario de lo que hay (base del traslado)

Medido sobre el árbol actual (todo sin commitear, `git status` = 100 % untracked):

| Pieza | Tamaño | Acoplamiento a Slackware |
|---|---|---|
| `bin/slacksec` | 462 líneas | nombres, rutas `/etc/slacksec`, `/var/lib/slacksec`, `/opt/slacksec` |
| `lib/*.sh` | 33 ficheros | **18 rutas `/etc/rc.d/rc.*` distintas**; `/var/lib/pkgtools`; `slackpkg`; `lilo`/`elilo`; `dnsmasq` de NM; `/etc/default/rpc`; `/etc/default/ufw` |
| `configs/` | 30 ficheros | `[system_default_sect]` de OpenSSL, `/etc/gnutls/config`, `rc.sysctl-ifaces`, `ufw-docker-after*.rules`, `kernel-config` (7.3.8 propio) |
| `install.sh` | 259 líneas | prefijo `/opt`, verificación de árbol, sin `restorecon` |
| `tests/` | 11 ficheros, 3 978 líneas | `run.sh` y los `test_*.sh` ya son **agnósticos**: raíz y `/proc` falsos por variables de entorno |
| `completions/`, `tools/` | 3 ficheros | nombres |

Veredicto por módulo (los 33):

| Destino | Módulos |
|---|---|
| **Se quedan, retocando rutas o nombres** (13) | `common` `editconf` `backup` `state` `install` `secrets` `fstab` `nmvpn` `netmgr` `containers` `docker` `desktop` `flatpakpol` |
| **Cambian de backend: `rc.d` → `systemctl`** (12) | `services` `boot` `ssh` `logging` `privesc` `system` `needrestart` `avahi` `nfs` `postfix` `ufw` `browsers` |
| **Se reescriben sobre la pieza nativa de Fedora** (6) | `openssl` y `tls` → `crypto-policies`; `dns` `dnsmasq` `dnsfixed` → `systemd-resolved`; `kconfig` → config del kernel de Fedora |
| **Se sustituyen** (2) | `packages` → `dnf5`/`rpm-ostree` + `rpm`; `sysctl` (pierde `rc.sysctl-ifaces`, gana el componente `kernel-cmdline`) |

Dos cosas que el árbol actual **no puede portar tal cual**:

1. `configs/kernel-config` (6 731 líneas) y `kernel-hardening.config` describen un
   kernel compilado a mano. Fedora no te deja compilar el kernel en la variante
   atómica y no lo necesita: la auditoría pasa a comparar contra el `.config` que
   el kernel de Fedora trae en `/usr/lib/modules/$(uname -r)/config`
   (**verificado en este equipo, Fedora 45: `CONFIG_IKCONFIG` no está activado, así
   que no hay `/proc/config.gz`**).
2. `rc.sysctl-ifaces` existe porque en Slackware las interfaces ya están arriba
   cuando se carga `90-local-sysctl.conf`. En Fedora `systemd-sysctl.service` corre
   antes de que NetworkManager cree las interfaces, así que `all` + `default`
   bastan: **el script y su gancho en `rc.local` desaparecen**.

---

## 1. Seis decisiones antes de tocar código

### D1 — ¿Un producto o dos? → **Fork a Fedora-only, en el mismo árbol**

Mantener Slackware y Fedora a la vez pide una capa de abstracción para 33 módulos,
18 scripts `rc.d`, dos bases de paquetes, dos arranques y dos pilas TLS. El coste
(duplicar cada `report_pass`/`report_warn`) supera el beneficio: el árbol se queda
en Fedora y Slackware se congela en una rama (`slackware-v1`).
**Consecuencia**: se puede borrar código sin culpa (ver §7).

### D2 — Cortafuegos → **firewalld + nftables; ufw sólo como compatibilidad documentada**

`ufw` existe en los repos de Fedora, pero convive mal: pelea con firewalld por
`/etc/sysctl.d` y las cadenas, y `ufw-docker` no está empaquetado. firewalld es la
pieza nativa, con zonas y con integración real con SELinux y con **podman**.

### D3 — Contenedores → **podman raíz-menos como camino principal; Docker como opcional**

El módulo `docker.sh` no se pierde: `daemon.json`, grupo `docker` y auditoría de
contenedores siguen valiendo. Pero el bypass del cortafuegos que hoy arregla
`ufw-docker` (D2 del `PLAN.md`, riesgo alto) **no tiene equivalente limpio en
firewalld**: Docker inserta sus propias reglas en nftables y los `-p` publicados
siguen saltándose la zona. Con podman+netavark+firewalld, cada contenedor respeta
la zona y no hay que parchear nada. Se documenta Docker con su advertimiento y una
regla `DOCKER-USER` equivalente.

### D4 — DNS → **systemd-resolved, no dnsmasq** (verificado: `/etc/resolv.conf` es
un enlace a `/run/systemd/resolve/stub-resolv.conf` y `systemd-resolved` está en
`sysinit.target.wants` en Fedora 45)

Los tres módulos de DNS se reescriben contra `/etc/systemd/resolved.conf.d/`.
Aviso honesto: `stop-dns-rebind` de dnsmasq **no tiene equivalente** en resolved;
lo que hay es validación DNSSEC (`DNSSEC=yes`) y el stub local.

### D5 — TLS → **crypto-policies, no un `openssl.cnf` propio** (verificado)

`/etc/ssl/openssl.cnf` es un enlace a `/etc/pki/tls/openssl.cnf`, que **ya**
incluye `/etc/pki/tls/openssl.d` (línea 86) y
`/etc/crypto-policies/back-ends/opensslcnf.config` (línea 95). Y
`ssl_module: system_default = crypto_policy`: la sección efectiva no es
`[system_default_sect]` sino `[crypto_policy]`. **El drop-in actual es un no-op en
Fedora.** Se borran `openssl-hardening.cnf` y `gnutls-config`; el trabajo pasa a
`update-crypto-policies` + `/etc/crypto-policies/local.d/` y a auditar la política
efectiva.

### D6 — Atómico → **una sola ruta de código y un gate `platform_is_atomic()`**

No dos productos. `lib/platform.sh` responde a las cuatro preguntas que sí difieren
(paquetes, argumentos del kernel, `/usr` de sólo lectura y despliegues pendientes) y
todo lo demás (`/etc`, `/var`, SELinux, systemd, crypto-policies, resolved) es
idéntico. Consecuencia práctica: `/etc`, `/var/lib/fedsec` y `/opt/fedsec` son
escribibles en las dos variantes; lo único que cambia de verdad son **las
actualizaciones y los kargs**.

---

## 2. Arquitectura destino

```
bin/fedsec                  CLI (audit | install | diff | restore | rollback | ...)
lib/platform.sh             NUEVO: variante, systemctl, kargs, rpm, restorecon
lib/fedora/                 NUEVO dir para lo que sólo existe en Fedora
   selinux.sh               módulo nuevo (el mayor valor añadido del traslado)
   cryptopolicy.sh          política TLS efectiva
   resolved.sh              DNS
   dnf.sh                   actualizaciones + rpm-ostree
lib/                        los 33 módulos actuales, adaptados
configs/                    configs-fc44/ y configs-fc45/ sólo donde el contenido difiere
/opt/fedsec                 programa (root, 0755, con `restorecon`)
/etc/fedsec/                estado propio (avisos aceptados)
/var/lib/fedsec/{backups,audit}
/var/log/fedsec.log
```

`lib/platform.sh` (cinco funciones, nada más):

```bash
platform_is_atomic()            # [[ -e /run/ostree-booted ]]
platform_variant()              # "fedora" | "fedora-atomic"  (va en la cabecera del informe)
svc_enabled / svc_active UNIT   # systemctl is-enabled / is-active
kargs_show / kargs_apply ARGS   # /proc/cmdline; grubby --update-kernel=ALL | rpm-ostree kargs
relabel PATH...                 # restorecon -RF, sólo si getenforce != Disabled
pkg_owner PATH                  # rpm -qf, con caché por ejecución
```

Regla de estilo que hay que respetar en todo el traslado: nada fuera de
`lib/platform.sh` puede nombrar `/etc/rc.d`, `slackpkg`, `lilo`, `rpm-ostree`,
`grubby` ni `restorecon`. Si aparece en otro módulo, es deuda.

**Etiquetas SELinux**: cada fichero que `install` escriba en `/etc` debe pasar por
`relabel`. Sin esto, un `/etc/cron.weekly/fedsec` con contexto `default_t` se queda
sin ejecutar (cronie no lo ve como `system_cron_spool_t`) y el usuario concluye que
"la herramienta no funciona". Es el fallo silencioso número uno de este traslado.

---

## 3. Fases

Cada fase se cierra con `make check` verde (hoy: `bash -n` + `shellcheck -x -S style`
+ 3 978 líneas de tests sin root).

### Fase 0 — Red de seguridad (medio día)

1. `git init` + commit inicial del árbol tal cual (no hay historial que perder).
2. Rama `slackware-v1` congelada; el traslado va en `fedora`.
3. `make check` **verde antes de empezar** (línea base medible). Si algo falla hoy,
   se arregla en `slackware-v1` primero.
4. Añadir al `Makefile`: `test-44`, `test-45` (`podman run --privileged -v $PWD:/p
   fedora:44 …`), y documentar el smoke test de §6.

**Aceptación**: `make check` verde; tres ramas/commits; `make test-45` corre los
tests dentro de Fedora 45.

### Fase 1 — Identidad y `lib/platform.sh` (1–2 días)

1. Renombrar: `bin/slacksec`→`bin/fedsec`, `SLACKSEC_*`→`FEDSEC_*`,
   `/opt/slacksec`→`/opt/fedsec`, `/etc/slacksec`→`/etc/fedsec`,
   `/var/lib/slacksec`→`/var/lib/fedsec`, `50-slacksec*`→`50-fedsec*`,
   claves de audit `slacksec-*`→`fedsec-*`, completions, `Makefile`, `README.md`.
   *Incluye* una migración real: si existe `/etc/slacksec`, `install` lo reescribe
   como `/etc/fedsec` (nadie quiere perder sus avisos aceptados).
2. Crear `lib/platform.sh` con las cinco funciones de §2 y `source`arlo el primero.
3. Perseguir hasta cero: `grep -rn '/etc/rc\.d' lib/ bin/`.

**Aceptación**: `fedsec audit` corre en Fedora 45 sin tocar ningún `/etc/rc.d`;
`tests/test_platform.sh` cubre atómico/no-atómico con `/run/ostree-booted` falso.

### Fase 2 — Arranque: sysctl y argumentos del kernel (2–3 días)

1. `sysctl.sh`: borrar `rc.sysctl-ifaces`, `sysctl_ifaces_hooked` y su instalación.
2. `sysctl.sh`: añadir a `sysctl_audit_overrides` los orígenes de Fedora que pueden
   pisar nuestras claves: `/etc/sysctl.conf` (symlink desde
   `/etc/sysctl.d/99-sysctl.conf`, se lee **después** de nuestro `90-`),
   `/usr/lib/sysctl.d/50-*` y `/etc/sysctl.d/` de tuned.
3. `configs/90-local-sysctl.conf`: revisión específica de Fedora. Cambios ya
   identificados:
   - `vm.swappiness = 60` es también el default con `tuned`; con zram (default en
     Fedora Workstation) el perfil de tuned ya lo ajusta → comentar y explicar.
   - `kernel.sched_autogroup_enabled`: no existe desde kernel 6.x → sobra.
   - `net.ipv4.ip_forward = 1` sólo si hay Docker; con podman raíz-menos no hace
     falta → mover al componente de contenedores.
   - Añadir los que Fedora sí permite: `kernel.kexec_load_disabled`,
     `kernel.io_uring_disabled`, `kernel.yama.ptrace_scope` (ya `=1` por
     `/usr/lib/sysctl.d/10-default-yama-scope.conf`: auditarlo, no reescribirlo).
4. **Componente nuevo `kernel-cmdline`** (consulta + `install --apply`). Datos ya
   medidos contra el kernel real de Fedora 45 (`7.3.8-300.fc45`): de los 8
   parámetros de `SYSTEM_CMDLINE_PARAMS`, Fedora ya trae
   `init_on_alloc=1`, `randomize_kstack_offset=on` y `slab_nomerge`
   (`CONFIG_SLAB_MERGE_DEFAULT` no está puesto) → **sobran**. Quedan cinco con
   valor real, y son el mayor endurecimiento por línea de todo el proyecto:

   | Parámetro | Fedora 45 | Efecto |
   |---|---|---|
   | `init_on_free=1` | off | borra memoria al liberar (3–5 % de coste) |
   | `page_alloc.shuffle=1` | off | aleatoriza el allocator de páginas |
   | `vsyscall=none` | off | cierra la página fija de vsyscall |
   | `debugfs=off` | off | cierra debugfs (superficie de ataque) |
   | `iommu.strict=1` | off | DMA estricto (latencia, seguridad) |

   Aplicación: `grubby --update-kernel=ALL --args` (no atómica) o
   `rpm-ostree kargs --append-if-missing` (atómica), siempre con `--dry-run` por
   defecto y vuelta atrás por `backup.sh`.

**Aceptación**: `fedsec audit --only sysctl` en Fedora 45 no reporta `rc.d`; el
informe identifica correctamente qué viene de `/etc/sysctl.conf`; `fedsec diff
kernel-cmdline` lista los 5 parámetros; `tests/test_kernel_cmdline.sh` cubre las dos
rutas de aplicación sin ejecutarlas.

### Fase 3 — TLS: crypto-policies (1 día, y se borra código)

1. Borrar `lib/openssl.sh` y `lib/tls.sh` en su forma actual y
   `configs/openssl-hardening.cnf`, `configs/openssl-original.cnf`,
   `configs/gnutls-config`, `configs/firefox-policies-v1.json`/`v2` si ya no migran.
2. `lib/fedora/cryptopolicy.sh`:
   - `crypto_audit()`: `update-crypto-policies --show` (PASS si `DEFAULT` o más
     estricta; WARN si `LEGACY`), y `openssl ciphers -s` + `gnutls-cli --list`
     efectivos.
   - `crypto_apply()`: `update-crypto-policies --set FUTURE` **opcional y con
     aviso** (rompe TLS con servidores viejos y con algunos contenedores;
     `DEFAULT:FEDORA32` es el compromiso razonable).
   - `crypto_local_dropin()`: `/etc/crypto-policies/local.d/00-fedsec-opensslcnf.txt`
     para lo que la política no expresa (p. ej. `SignatureAlgorithms`), verificando
     con `openssl ciphers` que sigue cargando.
3. Auditoría nueva que sí aporta: que ningún script de `/etc/profile.d` esté
   exportando `OPENSSL_CONF`/`SSL_CERT_FILE` a algo laxo, y que
   `/etc/pki/ca-trust` no tenga anclas añadidas a mano (`trust list --filter=ca-anchors`).

**Aceptación**: el informe da PASS/FAIL sobre la política efectiva, no sobre un
fichero; borradas ≥1 000 líneas de configs; `tests/test_crypto.sh`.

### Fase 4 — Actualizaciones y DNS (3–4 días)

**Paquetes** (`packages.sh` → `lib/fedora/dnf.sh`):
- No atómica: `dnf5` — `gpgcheck=1` en todos los repos (`dnf5 repo info`), origen de
  cada repo por HTTPS, `dnf5 check-upgrade` pendiente y su antigüedad,
  `dnf5 advisory list --security` para avisos de seguridad sin aplicar,
  `/etc/dnf/dnf.conf` (`clean_requirements_on_remove`, `keepcache=0`) y que
  `installonly_limit` no acumule kernels.
- Atómica: `rpm-ostree status` (despliegue pendiente, edad, `--pending`),
  `rpm-ostree upgrade --check` y `bootc status` si existe; aviso si hay un
  despliegue pendiente de reinicio. **Nunca** sugerir `rpm-ostree install` para
  auditd/aide: se recomienda `toolbox`/contenedor para las herramientas.
- Común: `rpm -Va` para deriva de ficheros y `rpmkeys --checksig` de las claves; el
  listado de binarios SUID de `system.sh` pasa de `/var/lib/pkgtools` a `rpm -qf`
  (con caché, porque es lo más lento del informe).

**DNS** (`dns.sh`+`dnsmasq.sh`+`dnsfixed.sh` → `lib/fedora/resolved.sh`):
- `/etc/systemd/resolved.conf.d/90-fedsec.conf`: `DNSSEC=yes`,
  `DNSOverTLS=opportunistic` (con `yes` por opción), `Cache=yes`,
  `DNSStubListener=yes`.
- Auditoría: que `/etc/resolv.conf` siga siendo el enlace al stub; que
  NetworkManager no esté en `dns=dnsmasq` ni haya un `dnsmasq` en el 53;
  `resolvectl status` por enlace (servidores, `+DNSOverTLS`, `+DNSSEC`);
  `resolvectl query` de un dominio propio para comprobar la política.
- Contenedores: verificar que `daemon.json` no apunte a `127.0.0.53` (dockerd
  detecta el stub y usa los servidores de `/run/systemd/resolve/resolv.conf`; si
  alguien lo fija a mano, los contenedores se quedan sin DNS).
- Rebind: documentar en el informe que resolved no tiene `stop-dns-rebind`, y que
  la protección real es `DNSSEC=yes` + no usar el DNS del router.

**Aceptación**: informe de DNS correcto en Fedora 45 con atómica y sin ella;
`tests/test_resolved.sh` con `resolvectl` y `/etc/systemd/resolved.conf.d` falsos.

### Fase 5 — Cortafuegos y contenedores (4–5 días; depende de D2/D3)

**5A — firewalld (camino recomendado)**
1. `ufw.sh` → `lib/fedora/firewall.sh`: estado (`firewall-cmd --state`), zona por
   defecto, que la zona por defecto tenga `target=default` y no haya servicios
   abiertos de más (`firewall-cmd --list-all`), `DropZone`/`panic` documentados.
2. Auditoría del bypass: con Docker instalado, comprobar que existe la cadena
   `DOCKER-USER` con un `drop` por defecto (`nft list chain inet firewalld
   filter_FORWARD`), y avisar en claro de que **cada `-p` publicado es un puerto
   abierto a Internet**, que es exactamente el hallazgo D1 del `PLAN.md`.
3. `configs/` para firewalld: ninguna regla propia; sólo zona por defecto y
   `--remove-service` de lo que no se use (política "denegar por defecto" sale del
   `target=DROP` de la zona `drop`).

**5B — podman (recomendado como camino principal)**
4. `containers.sh`: añadir podman junto a docker (`podman ps`, `--privileged`,
   `--pid=host`, sockets montados, `--network=host`, límites); avisar si hay
   contenedores raíz-menos con `--privileged`.
5. `docker.sh` se queda como opcional declarado, con el aviso del bypass.

**Aceptación**: `fedsec audit --only firewall` distingue "firewalld activo y sin
servicios de más" de "hay un `-p` de Docker expuesto"; el informe nombra la
alternativa podman.

### Fase 6 — Servicios, arranque, SUID y **SELinux** (5–6 días)

1. `services.sh`: la tabla `SERVICES_RISKY` pasa de `rc.*` a unidades
   (`telnet.socket`, `rpcbind`, `nfs-server`, `smb`, `sendmail`, `named`, `httpd`,
   `ypserv`, `dnsmasq`, `snmpd`, `netatalk`, `saslauthd`, `mariadb`, `postfix`,
   `dovecot`, `avahi-daemon`, `avahi-dnsconfd`, `cups-browsed`, `proftpd`,
   `vsftpd`, `rsyncd`, `slapd`, `wsdd`), con `systemctl is-enabled/is-active` y
   socket-activation (`telnet.socket`, `rpcbind.socket`, `sshd.socket`).
2. `services.sh` (hora): `chronyd` es el único que importa en Fedora
   (`chrony-wait`, `timedatectl show-timesync`); `ntp`/`openntpd` fuera.
3. `boot.sh`: borrar `lilo`/`elilo`; GRUB2 + BLS (`/boot/loader/entries/*.conf`),
   `grub2-setpassword` (`/boot/grub2/user.cfg`), y **dar la vuelta a Secure Boot**:
   en Fedora el kernel está firmado y `shim` arranca con SB activo → hoy el mensaje
   dice "es habitual tenerlo desactivado"; en Fedora es un FAIL si está apagado.
   Añadir auditoría de `mokutil --sb-state`, `bootctl status` y, en atómica,
   `bootc status`/`ostree admin status`.
4. `system.sh`: SUID/SGID vía `rpm -qf`; capacidades (`getcap -r /`) ya funciona;
   añadir montajes de la atómica (`/` y `/usr` en `ro` desde ostree, `/etc` overlay,
   `/sysroot`) para que las comprobaciones de escritura no den falsos positivos.
5. `privesc.sh`: `/etc/rc.d` fuera; quedan cron y `systemd` (`/etc/systemd/system`,
   `*.service` con `ExecStart=` en ruta escribible, `EnvironmentFile=`).
6. **`lib/fedora/selinux.sh` (módulo nuevo, la mayor ganancia del traslado)**:
   - `getenforce`/`/etc/selinux/config`; FAIL si está `Disabled` o `Permissive`.
   - Usuarios `unconfined_u` con sesión interactiva (en Fedora Workstation es lo
     normal; se reporta como INFO con el motivo, no como FAIL, o el informe pierde
     credibilidad).
   - Booleanos que sí importan en un puesto: `deny_ptrace` y
     `secure_mode_policyload` (seguro: `on`); `selinuxuser_execheap`,
     `selinuxuser_execstack`, `unprivuser_use_svirt` y
     `container_manage_cgroup` (seguro: `off`; el último sólo si hay contenedores).
   - Denegaciones recientes: `ausearch -m AVC -ts recent` resumido por dominio; si
     `auditd` no está, `journalctl -t audit`.
   - Deriva de etiquetas: `restorecon -Rn /etc /usr/local /opt 2>/dev/null` y, si
     hay deriva, ofrecer `relabel`.

**Aceptación**: sección `selinux` en el informe con PASS/WARN/FAIL reales en Fedora
45 Kinoite; `services` no menciona `rc.d`; `tests/test_selinux.sh` +
`tests/test_services_fedora.sh`.

### Fase 7 — Servicios concretos: ssh, nfs, avahi, postfix (2–3 días)

1. `ssh.sh`: quitar `@ssh_edit_main` (Fedora ya trae `Include
   /etc/ssh/sshd_config.d/*.conf`; **verificar en la primera instalación** y, si no
   estuviera, dejar el camino de edición sólo como respaldo). Validación con `sshd
   -t` (ya está). En Fedora los cripto-algoritmos de sshd ya vienen de
   `crypto-policies` (`/etc/crypto-policies/back-ends/opensshserver.config`): el
   drop-in **no debe** repetir `Ciphers`/`MACs` o se pelean.
2. `nfs.sh`: `/etc/default/rpc` → `/etc/nfs.conf` (`[statd] port=`, `[lockd] port=`)
   y tener en cuenta que Fedora ya trae `/etc/modprobe.d/lockd.conf`. El perfil de
   firewall pasa a `firewall-cmd --permanent --add-service=nfs` o puerto directo.
3. `avahi.sh`: sólo cambia el servicio (`avahi-daemon.service`) y el fichero sigue
   en `/etc/avahi/avahi-daemon.conf` (verificar que Fedora lo respeta igual).
4. `postfix.sh`: Fedora no lo instala por defecto y usa `alternatives` (MTA). El
   fichero y las ediciones valen; cambia: `newaliases` obligatorio tras editar
   `/etc/aliases` (en Slackware también, pero ahí se hace a mano) y
   `systemctl enable postfix` en lugar de `chmod +x rc.postfix`. En atómica,
   `rpm-ostree install postfix` es un despliegue: hay que avisarlo.

**Aceptación**: ninguno de estos cuatro módulos nombra `rc.d`; `postfix` valida con
`postfix check` antes de escribir.

### Fase 8 — Registro, integridad y programación (2 días)

1. `logging.sh`: `rsyslog` **no** es el camino en Fedora. Auditar
   `/etc/systemd/journald.conf` + `journald.conf.d/`: `Storage=persistent`,
   `SystemMaxUse`, `ForwardToSyslog` si hay rsyslog. `authpriv` deja de tener
   sentido (`/var/log/secure` lo crea rsyslog); se sustituye por
   `journalctl -u sshd -u sudo` y por que el journal no esté en `volatile`.
2. `logrotate`: en Fedora es `logrotate.timer` (no `/etc/cron.daily/logrotate`).
3. AIDE: `aide` está en los repos → cambiar el texto de "en SlackBuilds"; en
   atómica, `aide --init` sobre `/usr` de sólo lectura funciona, pero conviene
   limitar la base a `/etc`+`/usr/local` (es lo que cambia).
4. Cron semanal: `/etc/cron.weekly/fedsec` sólo si `cronie` está instalado →
   **ofrecer `fedsec-audit.timer` (systemd) como opción por defecto** y dejar cron
   como alternativa. El correo local necesita un MTA: en Fedora sin postfix, `mail`
   no existe; usar `logger` + `systemd-cat` y avisar por `journalctl`.
5. `needrestart.sh`: `ldconfig`/`rc.M` → `dnf5 needs-restarting -r` (no atómica) y
   `rpm-ostree status --pending`/`bootc status` (atómica); bibliotecas sustituidas
   vía `/proc/*/maps` sigue valiendo.

**Aceptación**: el informe de logging pasa en una Fedora sin rsyslog; la auditoría
semanal se instala como timer por defecto.

### Fase 9 — Escritorio y navegadores (2 días)

1. Chromium: Fedora **no** empaqueta Chromium como RPM; en la práctica es Flatpak
   (o el repo de Google para Chrome, o Brave por su repo). Comprobar que
   `/etc/chromium/policies/managed` lo lee el Flatpak (el proyecto ya contempla
   `org.chromium.Chromium.Extension.fedsec`) y que el contexto SELinux de
   `/etc/chromium` es `etc_t` legible por el sandbox.
2. Firefox: en Fedora es RPM con `/etc/firefox/policies/policies.json` ✓ y también
   Flatpak; añadir el FF de Fedora Flatpak (`app/org.mozilla.firefox/`) que usa
   `/var/lib/flatpak/extension/...`.
3. `desktop.sh`: Fedora Workstation = GNOME/Wayland (el módulo asume KDE en algún
   punto, p. ej. `kscreenlockerrc` en `boot.sh`); añadir GNOME
   (`org.gnome.desktop.screensaver lock-enabled`, `idle-activation-enabled`).
4. `browsers.sh`/`tools/chromium-ciphers.sh`: sigue valiendo (los perfiles se
   buscan en `~/.config`), pero Fedora pone `crypto-policies` también en NSS: el
   tool debe avisar si `policies.json` fuerza `security.tls.version.min` por debajo
   de lo que ya impone la política del sistema.

**Aceptación**: PASS en una Fedora 45 con Firefox RPM + Chromium Flatpak + Brave.

### Fase 10 — Atómica, documentación y release (3–4 días)

1. Recorrer los 33 módulos con `grep -L platform` buscando quien escriba fuera de
   `/etc`, `/var`, `/opt` (sólo `/usr` lo es).
2. `install.sh`: `restorecon -R /opt/fedsec` + verificación `ls -Z` de que el
   contexto es `bin_t`/`usr_t` y no `default_t`; y que el prefijo siga siendo de
   root. Añadir `--check` también para SELinux.
3. Mensajes de `install_apply` reescritos para Fedora (`systemctl restart` en lugar
   de `/etc/rc.d/rc.* restart`), con la nota de atómica cuando toque.
4. `README.md` + `PLAN.md` reescritos: separar "lo que Fedora ya hace" de "lo que
   añade fedsec"; tabla de diferencias atómica/no-atómica; y el aviso de Docker vs
   podman.
5. `configs-fc44/` y `configs-fc45/` sólo si algún fichero difiere de verdad (criterio:
   sólo si hay un cambio de esquema, no preventivo).

**Aceptación**: `fedsec audit` completo sin SKIP inesperados en las dos variantes;
`make check` verde en Fedora 44 y 45.

---

## 4. Matriz de paridad (resumen operativo)

| Capacidad | Fedora no-atómica | Fedora atómica |
|---|---|---|
| `sysctl` en `/etc/sysctl.d/90-` | igual | igual (`/etc` es escribible) |
| kargs de endurecimiento | `grubby --update-kernel=ALL` | `rpm-ostree kargs` |
| crypto-policies | igual | igual |
| resolved | igual | igual |
| firewalld | igual | igual |
| auditd / AIDE / USBGuard | `dnf5 install` | `toolbox`/`rpm-ostree install` (desaconsejado) |
| SELinux | enforcing | enforcing |
| docker | repo de Docker, bypass documentado | desaconsejado; podman |
| podman | raíz-menos | raíz-menos (nativo) |
| cron semanal | `fedsec-audit.timer` | `fedsec-audit.timer` |
| actualizaciones | `dnf5 check-upgrade`/`advisory` | `rpm-ostree status/upgrade` |
| reinicio pendiente | `needs-restarting -r` | despliegue pendiente |

## 5. Riesgos

1. **Etiquetas SELinux** (alto): un drop-in con contexto equivocado falla en
   silencio. Mitigación: `relabel` obligatorio en `install` y un test que lo
   compruebe con `matchpathcon`.
2. **`/usr` inmutable** (alto): cualquier `install` que escriba en `/usr`, `/lib` o
   `/etc/rc.d` rompe la atómica. Mitigación: lista blanca de prefijos escribibles
   (`/etc`, `/var`, `/opt`, `/run`) verificada por test.
3. **`crypto-policies` gana a nuestro drop-in** (medio): `update-crypto-policies`
   reescribe el back-end; cualquier endurecimiento a mano se pierde en el siguiente
   `--set`. Mitigación: sólo `local.d/` y auditoría de la política efectiva.
4. **Docker + firewalld** (alto): el `-p` sigue abierto. Mitigación: reportarlo como
   FAIL con el texto de D1 del `PLAN.md` y proponer podman.
5. **`/etc/sysctl.conf` pisa nuestras claves** (medio): se lee después de `90-`.
   Mitigación: `sysctl_audit_overrides` extendido.
6. **Kernel 7.3.x de Fedora cambia el `.config` entre 44 y 45** (bajo): el
   fragmento se compara por opción y ya tolera diferencias; revisar al cambiar de
   release.
7. **`toolbx`/contenedor como entorno de prueba** (medio): los tests con `/proc`
   falso son portables, pero `systemctl`, SELinux y `rpm-ostree` no existen en un
   contenedor. Mitigación: los tests unitarios siguen sin root; las rutas que tocan
   systemd se prueban en VM (ver §6).
8. **Doble mantenimiento residual** (bajo): el núcleo atómico de la herramienta es
   el mismo; el riesgo real es que vuelvan a aparecer `rc.d` dentro de módulos
   normales. Mitigación: el `grep` de la Fase 1 en `make check`.

## 6. Verificación en máquina real (checklist, por fase)

No atómica, sin root: `podman run --rm -v $PWD:/p -w /p fedora:45 tests/run.sh`.
No atómica, con systemd y root: `podman run -it --privileged --systemd=always
-v $PWD:/p fedora:45`, dentro: `dnf5 install -y selinux-policy-targeted audit
firewalld; /p/bin/fedsec audit`.
Atómica: sólo VM o `bootc`/`ostree` real. En este equipo (Fedora 45 Kinoite,
kernel `7.3.8-300.fc45.x86_64`) se puede probar `audit` de sólo lectura hoy mismo.

Criterio de cierre del traslado: `fedsec audit` en las dos variantes da **0 FAIL
inesperados** y **0 SKIP** que no sean de permisos, y `fedsec install --apply`
seguido de `fedsec restore` deja el sistema exactamente como estaba
(la garantía `backup.sh` ya existe: hay que probarla con los ficheros nuevos).

## 7. Lo que se borra (y por qué)

| Se va | Motivo |
|---|---|
| `configs/kernel-config` (6 731 líneas) | kernel propio; Fedora no compila kernel en atómica |
| `configs/rc.sysctl-ifaces` | `systemd-sysctl` corre antes de que existan las interfaces |
| `configs/openssl-hardening.cnf`, `openssl-original.cnf`, `gnutls-config` | `crypto-policies` es la pieza nativa; el `[system_default_sect]` no se lee |
| `configs/ufw-docker-after{,6}.rules` | firewalld + podman resuelven el problema en origen |
| `configs/nm-dns.conf`, `nm-dnsmasq.conf` | `systemd-resolved` |
| `configs/firefox-policies-v1.json`, `v2` | histórico de migración ya cumplido |
| `lilo`/`elilo` en `boot.sh` | no existen en Fedora |
| `slackpkg`/`pkgtools` en `packages.sh` y `system.sh` | `dnf5` + `rpm` |

Estimación: −8 000 líneas de configuración y módulos, +1 500 de código nuevo
(`platform.sh`, `selinux.sh`, `resolved.sh`, `dnf.sh`, `firewall.sh`,
`cryptopolicy.sh`), neto claramente a favor.
