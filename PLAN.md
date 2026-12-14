# Plan de hardening — FedoraSec

Qué hace `fedsec`, por qué y en qué orden. La migración desde Slackware (qué se
borró y por qué) está en [PLAN-FEDORA.md](PLAN-FEDORA.md); la prueba en un
equipo real, en [docs/PRUEBA-DE-CAMPO.md](docs/PRUEBA-DE-CAMPO.md).

## 1. Qué es fedsec en Fedora

En Slackware esta herramienta *añadía* casi todo: no había SELinux, ni
firewalld, ni crypto-policies, ni firmas de módulos, ni Secure Boot. **En Fedora
buena parte ya viene activada**, así que el producto cambia de forma:

| | Slackware | Fedora |
|---|---|---|
| Añadir lo que falta | la mayor parte del trabajo | menor |
| **Detectar que algo se ha degradado** | secundario | **el trabajo principal** |
| Rellenar los huecos que el vendor deja | poco | **lo que de verdad aporta** |
| Mismo resultado en imagen inmutable | no existía | obligatorio |

De ahí la regla de diseño: fedsec **no duplica** lo que Fedora ya hace bien.
Si una comprobación se puede satisfacer leyendo la pieza nativa
(`crypto-policies`, `systemd-resolved`, `firewalld`, `rpm -qf`), se audita esa
pieza y no se instala nada propio.

## 2. Lo que fedsec aporta de verdad en Fedora 44/45

Medido contra el kernel real de Fedora 45 (`7.3.8-300.fc45`), esto **no** lo
trae Fedora y sí lo pone fedsec:

1. **Cinco parámetros de arranque.** De los ocho clásicos, Fedora ya trae
   `init_on_alloc`, `randomize_kstack_offset` y `slab_nomerge`
   (`CONFIG_SLAB_MERGE_DEFAULT` no está puesto). Quedan apagados y con valor
   real: `init_on_free=1`, `page_alloc.shuffle=1`, `vsyscall=none`,
   `debugfs=off`, `iommu.strict=1`. Es el endurecimiento con mejor relación
   coste/beneficio que le queda a un Fedora de serie.
2. **Booleanos de SELinux** en su valor cerrado: `deny_ptrace` y
   `secure_mode_policyload` en `on`; `selinuxuser_execheap`,
   `selinuxuser_execstack` y `unprivuser_use_svirt` en `off` (en `on` abren);
   `secure_mode_insmod` solo como dato (rompe USB/Wi-Fi/VPN en un portátil). Y la
   comprobación de que las etiquetas no han derivado — el fallo silencioso
   clásico: un drop-in con contexto `default_t` que systemd no lee.
3. **Políticas de navegador** (Firefox, Chromium, Chrome, Brave): HTTPS
   obligatorio, DoH apagado para usar el DNS del sistema, sin telemetría, sin IA,
   extensiones solo de la tienda. Nada de eso lo pone Fedora.
4. **auditd con reglas propias** (Docker, sudo, cuentas, módulos, `/etc/fedsec`)
   y AIDE con una base acotada a lo que cambia (`/etc`, `/usr/local`, `/opt`).
5. **DNS con DNSSEC y DoT**: Fedora trae `systemd-resolved` con
   `DNSSEC=no` y sin cifrar. El drop-in de fedsec pone `DNSSEC=yes` y
   `DNSOverTLS=opportunistic`.
6. **sudoers con `use_pty`, registro y `secure_path`**, y el guardián de SSH
   (nadie con claves autorizadas ⇒ no se instala, para no dejarte fuera).
7. **Auditoría semanal** con comparación contra la anterior: dice qué avisos y
   qué puertos son **nuevos**, que es lo único que se lee de un informe largo.
8. **Cortafuegos de puesto** (`firewall`, opcional): la zona de serie abre
   todos los puertos altos; la de fedsec descarta la entrada, deja salir todo,
   no reenvía, mantiene IPv6 y pone `lo` en `trusted`.
9. **journald acotado y sin volcados en disco** (`journald`, `coredump`).

Lo que fedsec **no** hace y no hay que esperar de él: no compila kernels, no
gestiona repositorios, no instala paquetes, no toca particiones y no sustituye
ningún fichero de configuración del sistema (solo añade drop-ins; los originales
se conservan y lo que se edita queda comentado).

## 3. Decisiones y por qué

**Cortafuegos: firewalld, no ufw.** ufw existe en los repos de Fedora pero pelea
con firewalld por las cadenas y los sysctl, y `ufw-docker` no está empaquetado.
El agujero que ufw-docker tapaba —Docker inserta sus reglas en nftables y cada
`-p` publicado se salta la zona— lo cierra desde firewalld 2.3
`StrictForwardPorts=yes`: rechaza lo que otro redirige (DNAT) y solo deja
pasar los `--add-forward-port` de firewalld, también desde el propio equipo.
Por eso `install firewall` solo lo pone sin Docker (con él, cada `-p` dejaría
de funcionar) y solo si el `firewalld.conf` lo documenta (2.3 o posterior).
Podman raíz-menos y toolbox no redirigen en el kernel (pasta/rootlessport) y
no les afecta; podman como root con `-p`, sí.

**La zona de serie del escritorio es un FAIL.** En Workstation, KDE,
Silverblue y Kinoite el `%posttrans` de firewalld enlaza `firewalld.conf` a
`firewalld-workstation.conf` según el `VARIANT_ID`, y su zona por defecto,
`FedoraWorkstation`, abre `1025-65535` en TCP y UDP: solo filtra los puertos
bajos. La auditoría lo dice, lista lo que ya escucha en la red en ese rango y
propone el componente `firewall` (opcional: cambiar la zona es una decisión
del usuario). `samba-client` no es un servidor: sirve si hay un cliente SMB
(`libsmbclient`, que en KDE trae kio-extras).

**El cortafuegos de un puesto: entrada en DROP, salida libre, sin forward, lo
en trusted.** Es lo que pone `install firewall`, comprobado en el código de
firewalld y NetworkManager:
- *Con estado.* `filter_INPUT` acepta `ct state established,related` antes de
  mirar ninguna zona: las respuestas a lo que sale entran siempre, y la salida
  no la filtra ninguna zona. Con `target="DROP"` lo demás se descarta sin
  responder.
- *IPv6 sigue funcionando.* Con DROP firewalld no acepta ningún ICMP (no hay
  aceptación genérica: `_icmp_block_inversion` sale antes), y el
  descubrimiento de vecinos no pasa por conntrack. La zona `drop` de serie deja
  el equipo sin vecinos IPv6 ni ruta por defecto. La zona `fedsec` usa
  `icmp-block-inversion` y deja pasar solo vecinos, anuncios del router
  (NetworkManager los procesa en espacio de usuario: el sysctl
  `accept_ra=0` no le afecta), consultas MLD y *packet too big* (sin él, la
  PMTU de IPv6 se rompe). No responde a ping.
- *Sin forward.* La zona no lleva `<forward/>` ni `<masquerade/>`, y el sysctl
  ya no reenvía. Las zonas de las redes de contenedores y libvirt (`docker`,
  `libvirt`, `netavark_zone`, `nm-shared`) son de sus programas: la auditoría
  las nombra y no las toca.
- *lo en trusted.* firewalld acepta `iifname lo` antes de las zonas, así que
  ponerla en `trusted` no abre nada nuevo: deja escrito en la configuración lo
  que ya pasa, y la auditoría deja de verla en la zona por defecto.
- *Cada interfaz en la zona buena.* Una zona fijada en el perfil de
  NetworkManager (`connection.zone`) manda sobre la de por defecto, y NM la
  vuelve a poner en cada conexión. Con `--apply` se vacía en los perfiles que la
  tengan (lo de NM no es un fichero de `/etc` que la copia de seguridad cubra:
  fedsec imprime la orden `nmcli` que lo deshace) y se recarga firewalld, que
  mueve las interfaces de la zona por defecto a la nueva.
- *Lo que queda cerrado y hay que abrir a mano* si se usa: mDNS (`avahi`),
  KDE Connect, `ssh`. La auditoría da cada `firewall-cmd --permanent
  --zone=fedsec --add-service=...` y `install` no pisa la zona si ya la has
  cambiado.

**auditd: se quita el `-a task,never` de Fedora.** Comprobado en el
`audit.spec` de Fedora 45 (audit 4.2.2): en cada instalación nueva, también en
las atómicas, el `%post` de `audit-rules` crea `/etc/audit/rules.d/audit.rules`
con `10-no-audit.rules` («FESCo asked for audit to be off by default»,
rhbz#1117953): `-D` y `-a task,never`. La lista `task` se mira al crear cada
proceso; con esa regla el kernel no le da contexto de auditoría, y sin contexto
no se evalúa ninguna regla de salida: ni las de llamadas al sistema ni las
vigilancias `-w`, que son reglas de salida por dentro. Solo quedan los eventos
fijos (inicios de sesión, `USER_CMD`, AVC de SELinux, `NETFILTER_CFG`). Por eso
el componente `auditd` comenta esa línea, con copia de seguridad y `restore`:
instalar las reglas sin hacerlo no deja rastro de nada. No se puede anular
desde un fichero propio: `-A task,always` pondría *todos* los procesos en modo
«anotar cada llamada». El coste es el que FESCo quiso evitar: cada llamada al
sistema pasa por el filtro de salida. Con ~170 reglas en un escritorio no se
nota; en cargas de muchas llamadas por segundo (compilar, bases de datos)
algo sí. Al quitarla, los procesos que ya estaban en marcha siguen sin
contexto: hay que reiniciar. Y como `10-no-audit.rules` no pone `-b`, la cola
del kernel se quedaría en 64 eventos: las reglas de fedsec la suben a 8192
(lo de RHEL).

**journald acotado y sin volcados de memoria.** Fedora deja journald en
`Storage=auto` con el 10 % del sistema de ficheros como tope (hasta 4G) y
`systemd-coredump` guardando cada volcado en `/var/lib/systemd/coredump`. El
componente `journald` lo deja persistente, comprimido, en 1G y un año; el
componente `coredump` pone `Storage=none`: el fallo sigue en el journal
(`coredumpctl list`), pero la memoria del proceso, que puede llevar
contraseñas y claves de sesión, no se escribe en disco.

**Daemons de serie: solo se avisa lo que se ve desde la red.** Fedora deja
habilitados avahi-daemon, cups, ModemManager, bluetooth, smartd, tuned,
gssproxy, pcscd, sssd-kcm y muchos sockets varlink de systemd. avahi (mDNS en
todas las interfaces) es WARN; cups se audita por dónde escucha (`Listen
localhost:631` de serie: PASS); ModemManager y bluetooth sin el hardware que los
justifica son INFO. Los demás no escuchan en la red y no salen. Las órdenes de
apagado incluyen el `.socket` y el `.path`: en Fedora avahi y cups vuelven
solos si solo se deshabilita el `.service`.

**Contenedores: podman primero, Docker opcional.** `docker.sh` y
`containers.sh` siguen auditando Docker (daemon.json, grupo `docker`, socket
TCP, contenedores privilegiados, montajes, límites), pero el camino recomendado
es podman raíz-menos.

**Podman: se audita la seguridad; se instala solo lo de espacio en disco.** `podman.sh` lee
la cadena de `containers.conf` (`/usr/share`, `/etc`, sus `.d` y la del
usuario), `registries.conf` (en Fedora 45 está en `/usr/share/containers`, con
`short-name-mode="enforcing"` en `00-vendor.conf`), `policy.json`,
`podman.socket` y los Quadlets. Lo de serie da PASS: SELinux, seccomp,
namespaces propios y nombres cortos con alias. `policy.json` acepta cualquier
imagen sin firma (lo de serie): es INFO, porque exigir firmas rompe `podman
pull` de casi todo. `no_new_privileges` no se propone global: rompe sudo en
toolbox y distrobox, que son el uso principal de podman en Silverblue/Kinoite.

Espacio en disco, comprobado en la documentación de Fedora 45:
- **Logs.** Fedora manda los logs al journal (`log_driver = "journald"` en
  `00-vendor.conf`), y ahí ya los acota journald. `log_size_max` solo vale
  para los logs en fichero (`k8s-file`, que es lo que piden docker-compose con
  `json-file` o un Quadlet con `LogDriver=k8s-file`). Al llegar al tope, conmon
  vacía el fichero: no lo rota. El componente `podman` lo deja en 10 MiB.
- **Imágenes.** Podman no tiene un tope de espacio. Con overlay solo hay
  cuotas por contenedor, y solo en XFS con `pquota`; Fedora usa btrfs. Lo que
  sí hay es limpieza: `podman-prune` (opcional, porque borra) instala un timer
  semanal, de sistema y de usuario, con `podman image prune`. Primero las
  imágenes colgantes, y después las que no usa ningún contenedor y tienen más
  de 30 días. **Nunca `podman system prune`**: borra los contenedores parados,
  que son los toolbox y distrobox del usuario. fedsec no activa el timer (como
  el de la auditoría): da la orden de `systemctl`.

**Thunderbird de Flatpak: se avisa, no se escribe.** Firefox de Flatpak lee
políticas de la extensión `org.mozilla.firefox.systemconfig`; Thunderbird de
Flatpak no declara ninguna (sus políticas van dentro de
`/app/lib/thunderbird/distribution`, de solo lectura, y el sandbox no ve
`/etc/thunderbird`). Si algún día la declara, fedsec la usa sola: lee el
`metadata` de la app. Mientras tanto, la única forma de que lleve política es
el Thunderbird del sistema. Lo que sí se le puede quitar son las suites TLS
débiles, por perfil: `tools/mozilla-ciphers.sh` (`fedsec browsers --apply`)
pone en `user.js` las mismas preferencias `security.ssl3.*` que la política
`DisabledCiphers` (comprobado en su `Policies.sys.mjs`, que usa
`setAndLockPref`). No pasa por `install` por lo mismo que el de Chromium: es
estado del usuario, no del sistema.

**Parámetros de arranque: aguantan las actualizaciones.** Comprobado en el
código: rpm-ostree copia los kargs del despliegue pendiente o del arrancado a
cada despliegue nuevo (`rpmostree-sysroot-upgrader.cxx`, rpm-ostree#1392), y
grubby con `--update-kernel=ALL` escribe `/etc/kernel/cmdline`, de donde los
coge cada kernel nuevo. Lo que los pierde es arrancar un despliegue anterior
(`rpm-ostree rollback`). Por eso el informe no pide «reaplicar tras cada
actualización»: mira `/proc/cmdline` en cada pasada y separa lo que ya está
puesto para el próximo arranque (INFO, falta reiniciar) de lo que falta.

**firewall-cmd: un servicio y los puertos, en órdenes separadas.** `--add-service`
y `--add-port` no se admiten en la misma llamada (argparse de firewall-cmd), así
que las órdenes que imprime `nfs` van una por línea.

**DNS: systemd-resolved, no dnsmasq.** Es el resolver de Fedora
(`/etc/resolv.conf` enlaza al stub en `127.0.0.53`). Aviso honesto: dnsmasq
tenía `stop-dns-rebind` y resolved **no tiene equivalente**; la protección real
es `DNSSEC=yes` y no usar el DNS del router. El informe lo dice.

**TLS: crypto-policies, no un `openssl.cnf` propio.** En Fedora
`/etc/ssl/openssl.cnf` enlaza a `/etc/pki/tls/openssl.cnf`, cuya sección
efectiva es `[crypto_policy]` (no `[system_default_sect]`), así que el drop-in
que traía el proyecto era un no-op. Se borró y se audita la política efectiva
con `update-crypto-policies --show`. El informe explica qué hace la política
actual y qué añadiría `NO-SHA1` (SHA-1 fuera de DNSSEC, firmas RPM, PKCS#12 y
S/MIME: en TLS, DEFAULT ya no lo admite) o `NO-HMAC-SHA1` (suites CBC-SHA1 y
`hmac-sha1` de SSH), con la orden y la vuelta atrás; las propuestas parten de
la política actual, nunca de una más floja.

**Una sola ruta de código para tradicional y atómica.** La diferencia real son
tres cosas: cómo se actualiza (`dnf5` / `rpm-ostree`), cómo se cambian los
parámetros del kernel (`grubby` / `rpm-ostree kargs`) y que `/usr` es de solo
lectura. Todo eso vive en `lib/platform.sh`; el resto de módulos no sabe en qué
variante corre. Si un módulo nombra `rpm-ostree` fuera de `platform.sh`, es un
bug.

## 4. Orden de aplicación

Por riesgo creciente. Cada paso es reversible con `fedsec restore <componente>`.

0. `fedsec audit` (solo lectura) y `fedsec diff`.
1. **Barato y sin riesgo de bloqueo**: `sysctl`, `modprobe`, `journald`, `coredump`.
2. **Acceso**: `ssh`, `ssh-client`, `sudoers` — con otra sesión de root abierta.
3. **Arranque**: `cmdline` (requiere reinicio).
4. **Red**: `dns` (puede dejarte sin nombres: aquí está el compromiso de DNSSEC)
   y `firewall`, desde la consola: `fedsec diff firewall` primero.
5. **Contenedores**: `docker`, y decidir podman vs Docker.
6. **Escritorio**: `mozilla`, `chromium`, `browsers`.
7. **Detección**: `auditd` y el timer semanal.
8. **Lo que cambia cómo sales a la red**: `networkmanager` (MAC aleatoria: rompe
   reservas DHCP), `nfs`, `avahi`, `postfix`.

## 5. Riesgos conocidos

| Riesgo | Cuándo | Mitigación |
|---|---|---|
| Quedarte sin SSH | `install --apply ssh` sin claves autorizadas | el guardián no instala sin claves; `--force` para saltarlo |
| Quedarte sin DNS | `dns` con un DNS que no firma | `DNSSEC=allow-downgrade`; `fedsec restore dns` |
| Quedarte fuera por SSH | `install --apply firewall` desde una sesión SSH | no se aplica si la zona no abre `ssh` (lo detecta por el entorno o por un `sshd` entre los procesos padre); `--force` para saltarlo |
| Dejan de verse mDNS, KDE Connect o tu `sshd` | `firewall` | la auditoría da el `firewall-cmd` de cada uno; `fedsec restore firewall && firewall-cmd --reload` |
| `-p` de podman como root deja de entrar | `firewall` con `StrictForwardPorts=yes` | publicar con `firewall-cmd --add-forward-port` o usar podman raíz-menos; con Docker no se pone |
| Algo más lento con muchas llamadas al sistema | `auditd` (quita el `-a task,never` de Fedora) | `fedsec restore auditd`, `augenrules --load` y reiniciar lo vuelve a apagar |
| El equipo no responde a ping | `firewall` | a propósito (DROP); `firewall-cmd --permanent --zone=fedsec --add-icmp-block=echo-request` lo abre (con la inversión, bloquear es permitir) |
| Etiqueta SELinux equivocada | cualquier `install` | `relabel` tras cada escritura; el informe avisa de la deriva |
| Puertos de Docker abiertos | Docker con `-p` | lo reporta como riesgo alto; podman no lo tiene |
| `/etc/sysctl.conf` pisa claves | si tienes uno propio | se lee el último: el informe nombra las claves pisadas |
| Parámetros de arranque que no aplican | `cmdline` sin reiniciar | `fedsec diff cmdline` y `cat /proc/cmdline` |
| Contenedores sin DNS | `daemon.json` con `"dns": ["127.0.0.53"]` | falla en la auditoría: dentro del contenedor esa IP no es el host |
| `crypto_apply` rompe TLS con servidores viejos | `install --apply --crypto-policy X crypto` | por defecto solo explica; `FUTURE` es decisión explícita |

## 6. Lo que no se hace a propósito

- No se instala ni se actualiza nada: fedsec audita y escribe drop-ins.
- No se reescribe ningún fichero del sistema: solo se añaden drop-ins y, en
  `/etc/sudoers` o `/etc/aliases`, líneas nuevas al final.
- No se toca el kernel ni el gestor de arranque salvo por `cmdline`, que es
  explícito y reversible.
- No se activa `rpm-ostree install` en la atómica: si hace falta auditd o AIDE,
  se dice cómo, y el usuario decide si quiere un despliegue nuevo.
