# shellcheck shell=bash
# Servicios: unidades systemd que conviene tener apagadas y sockets a la
# escucha, cada uno con el proceso que lo tiene abierto (binario, pid, usuario).
# Los puertos salen de /proc (net/tcp*, net/udp*, <pid>/fd, comm, exe): no
# depende de ss/netstat y los tests usan un /proc falso. Las unidades se
# preguntan a lib/platform.sh (svc_exists, svc_enabled, svc_active), asi el
# mismo codigo vale en el sistema en marcha y con --root. Solo lectura.
# Depende de postfix_installed y postfix_inet_services (lib/postfix.sh),
# nfs_in_use_reason (lib/nfs.sh), avahi_get (lib/avahi.sh) y restart_audit
# (lib/needrestart.sh).

# Unidades que conviene tener apagadas salvo que se usen, con los daemons
# (nombre en /proc/<pid>/comm, 15 caracteres como mucho) que arrancan. Fedora
# no arranca ninguna en un puesto de trabajo; cups y bluetooth si son normales
# (cups solo escucha en localhost). Bases de datos y servidores web: mejor en un
# contenedor. Los nombres de unidad son los del paquete de Fedora 45.
readonly SERVICES_RISKY=(
  "telnet.socket|in.telnetd|arranca sesiones de telnet bajo demanda: sin cifrar, la contrasena viaja en claro"
  "rpcbind.socket|rpcbind|rpcbind escucha en el puerto 111 de todas las interfaces y solo hace falta para NFS"
  "nfs-server.service|rpc.mountd rpc.nfsd|comparte carpetas por NFS (sin cifrar; se fia de la IP del cliente)"
  "smb.service|smbd nmbd|comparte carpetas e impresoras con la red"
  "sendmail.service|sendmail|servidor de correo escuchando en el puerto 25 (para correo solo local: fedsec install postfix)"
  "named.service|named|servidor DNS para la red"
  "httpd.service|httpd|servidor web en el equipo (mejor en un contenedor)"
  "ypserv.service|ypserv|NIS: cuentas y contrasenas por la red sin cifrar"
  "dnsmasq.service|dnsmasq|DNS y DHCP propios: Fedora no deja ningun dnsmasq en marcha de serie (el DNS lo lleva systemd-resolved), asi que uno encendido hay que mirarlo"
  "snmpd.service|snmpd|SNMP deja leer (y a veces cambiar) el estado del equipo por la red"
  "netatalk.service|afpd cnid_metad|comparte carpetas con Mac (AFP)"
  "saslauthd.service|saslauthd|comprueba contrasenas para otros servicios de red"
  "mariadb.service|mariadbd mysqld|base de datos en el equipo (mejor en un contenedor)"
  "postfix.service|master qmgr|servidor de correo: para correo solo local, fedsec install --apply postfix"
  "dovecot.service|dovecot|servidor IMAP/POP3"
  "avahi-daemon.service|avahi-daemon|mDNS: anuncia el equipo y sus servicios a cualquier red a la que te conectes (puerto 5353); solo hace falta para descubrir impresoras o nombres .local"
  "avahi-dnsconfd.service|avahi-dnsconfd|cambia los DNS del equipo por los que anuncie cualquiera de la red local por mDNS"
  "cups-browsed.service|cups-browsed|anade impresoras que anuncia la red (fallos con ejecucion remota en 2024)"
  "cups-lpd.socket|cups-lpd|recibe trabajos de impresion por LPD (puerto 515) de cualquier equipo de la red, sin autenticar (paquete cups-lpd)"
  "proftpd.service|proftpd|servidor FTP"
  "vsftpd.service|vsftpd|servidor FTP"
  "rsyncd.service|rsync|servidor rsync (unidad del paquete rsync-daemon)"
  "slapd.service|slapd|servidor LDAP"
  "wsdd.service|wsdd|anuncia el equipo a redes Windows (WS-Discovery); con LLMNR otro equipo de la red puede suplantar nombres"
  "passim.service|passim|cache LAN de firmware de fwupd: publica y sirve metadatos por la red local sin necesidad"
)

# Agentes de invitado que solo sirven dentro de una VM: "paquete|binario que lo
# delata". En una maquina fisica solo anaden daemons y setuid de root.
readonly SERVICES_GUEST_TOOLS=(
  "open-vm-tools|/usr/bin/vmtoolsd"
  "open-vm-tools-desktop|/usr/bin/vmware-user-suid-wrapper"
  "virtualbox-guest-additions|/usr/bin/VBoxClient"
  "spice-vdagent|/usr/bin/spice-vdagent"
)

# Daemons que arranca otro programa y no su unidad, reconocidos por un texto de
# su linea de ordenes: "comm|texto|quien". Solo queda el dnsmasq de las redes de
# libvirt, que virt-install necesita para su DHCP. El dnsmasq de NetworkManager
# (dns=dnsmasq) ya no existe: el DNS lo lleva systemd-resolved, asi que un
# dnsmasq que no sea de libvirt es una anomalia y sale como aviso.
readonly SERVICES_FOREIGN=(
  "dnsmasq|/libvirt/|libvirt"
)

# Lo que Fedora Workstation/KDE (y Silverblue/Kinoite) deja habilitado de serie
# y NO se avisa, porque no escucha en la red (D-Bus o AF_UNIX) y quitarlo rompe
# el escritorio: accounts-daemon, polkit, udisks2, upower, rtkit-daemon,
# switcheroo-control, tuned y tuned-ppd, uresourced, smartd, gssproxy,
# systemd-homed/userdbd/oomd/nsresourced, pcscd.socket, sssd-kcm.socket y los
# sockets varlink de systemd (machined, importd, sysupdate, sysext, repart...).
# sshd-unix-local.socket lo crea systemd-ssh-generator: un socket AF_UNIX para
# entrar desde la propia maquina (o una VM por vsock), no un puerto de red.
# Lo de serie que si se mira: avahi-daemon (SERVICES_RISKY y lib/avahi.sh),
# chronyd (services_audit_time), systemd-resolved (lib/fedora/resolved.sh),
# firewalld (lib/fedora/firewall.sh), auditd (lib/logging.sh), cups
# (services_audit_cups), y ModemManager y bluetooth cuando no hay hardware que
# los use (services_audit_hardware).
readonly SERVICES_CUPS_CONF=/etc/cups/cupsd.conf
readonly SERVICES_CUPS_PORT=631
# Daemons de serie que solo sirven con un hardware concreto:
# "unidad|que hardware|clases de /sys que lo delatan|que hace sin el".
# ttyUSB/ttyACM tambien pueden ser un modem por USB: si los hay, no se dice nada.
readonly SERVICES_HARDWARE=(
  "ModemManager.service|ningun modem movil (WWAN, cdc-wdm, ttyUSB, ttyACM)|class/wwan/* class/net/wwan* class/usbmisc/cdc-wdm* class/tty/ttyUSB* class/tty/ttyACM*|daemon de root que sondea cada puerto serie o USB que aparece buscando un modem"
  "bluetooth.service|ningun adaptador Bluetooth|class/bluetooth/hci*|daemon de root sin nada que hacer"
)

# Sincronizacion horaria: "nombre|unidad|daemon|ficheros de config". Fedora trae
# chrony; systemd-timesyncd existe en algunas imagenes y sirve para lo basico
# (SNTP, sin historico ni NTS). En Fedora no hay ntp ni OpenNTPD.
readonly SERVICES_TIME=(
  "chrony|chronyd.service|chronyd|/etc/chrony.conf /etc/chrony/chrony.conf"
  "systemd-timesyncd|systemd-timesyncd.service|systemd-timesyncd|/etc/systemd/timesyncd.conf"
)

# /proc/net/{tcp,udp}[6] -> "proto<TAB>direccion<TAB>puerto<TAB>uid<TAB>inode"
# Escucha: TCP en LISTEN (0A) y UDP sin conectar (07), como "ss -ltun".
# Las direcciones van en palabras de 32 bits en orden del host (little-endian
# en x86/ARM). Sin strtonum, que mawk no tiene.
# shellcheck disable=SC2016  # es un programa awk, no bash
readonly SERVICES_AWK_SOCKETS='
function hex(s,   i, n) {
  n = 0; s = tolower(s)
  for (i = 1; i <= length(s); i++) n = n * 16 + index("0123456789abcdef", substr(s, i, 1)) - 1
  return n
}
function word(w) { return substr(w, 7, 2) substr(w, 5, 2) substr(w, 3, 2) substr(w, 1, 2) }
function v4(h) { h = word(h); return hex(substr(h, 1, 2)) "." hex(substr(h, 3, 2)) "." hex(substr(h, 5, 2)) "." hex(substr(h, 7, 2)) }
function v6(h,   s, g, i, best, bl, cs, cl, out) {
  s = ""
  for (i = 0; i < 4; i++) s = s word(substr(h, i * 8 + 1, 8))
  for (i = 0; i < 8; i++) { g[i] = substr(s, i * 4 + 1, 4); sub(/^0+/, "", g[i]); if (g[i] == "") g[i] = "0" }
  best = -1; bl = 0; cs = -1; cl = 0
  for (i = 0; i < 8; i++) {
    if (g[i] != "0") { cs = -1; cl = 0; continue }
    if (cs < 0) cs = i
    cl++
    if (cl > bl) { bl = cl; best = cs }
  }
  if (bl < 2) best = -1
  out = ""
  for (i = 0; i < 8; i++) {
    if (i == best) { out = out "::"; i += bl - 1; continue }
    if (out != "" && out !~ /::$/) out = out ":"
    out = out g[i]
  }
  return "[" tolower(out) "]"
}
FNR == 1 { proto = FILENAME; sub(/.*\//, "", proto); proto = substr(proto, 1, 3); next }
proto == "tcp" && $4 != "0A" { next }
proto == "udp" && $4 != "07" { next }
{
  split($2, local, ":")
  addr = length(local[1]) == 8 ? v4(local[1]) : v6(local[1])
  print proto, addr, hex(local[2]), $8, $10
}'

# usage: services_sockets -> sockets a la escucha (formato de SERVICES_AWK_SOCKETS),
# ordenados por puerto
services_sockets() {
  local name
  local -a files=()
  for name in tcp tcp6 udp udp6; do
    if [[ -r "$FEDSEC_PROC/net/$name" ]]; then files+=("$FEDSEC_PROC/net/$name"); fi
  done
  ((${#files[@]})) || return 0
  awk -v OFS='\t' "$SERVICES_AWK_SOCKETS" "${files[@]}" | sort -t $'\t' -k3,3n -k1,1 -k2,2 -u
}

# usage: services_socket_owners -> "inode<TAB>pid" de cada socket abierto.
# Sin root solo se ven los descriptores de los procesos propios.
services_socket_owners() {
  local dir
  local -a fd_dirs=()
  for dir in "$FEDSEC_PROC"/[0-9]*/fd; do
    if [[ -d "$dir" ]]; then fd_dirs+=("$dir"); fi
  done
  ((${#fd_dirs[@]})) || return 0
  { find "${fd_dirs[@]}" -mindepth 1 -maxdepth 1 -lname 'socket:\[*' -printf '%h\t%l\n' 2>/dev/null || true; } |
    sed -nE 's|^.*/([0-9]+)/fd\tsocket:\[([0-9]+)\]$|\2\t\1|p'
}

# usage: services_proc_comms -> "pid<TAB>comm" de todos los procesos
# (comm es legible por cualquier usuario)
services_proc_comms() {
  { grep -H '' "$FEDSEC_PROC"/[0-9]*/comm 2>/dev/null || true; } |
    sed -nE 's|^.*/([0-9]+)/comm:(.*)$|\1\t\2|p'
}

# usage: services_exe PID -> binario del proceso ("" si no es visible sin root).
# Acaba en " (deleted)" si el fichero se ha sustituido (paquete actualizado).
services_exe() {
  readlink -- "$FEDSEC_PROC/$1/exe" 2>/dev/null || true
}

# usage: services_user UID -> nombre en <root>/etc/passwd (o el numero)
services_user() {
  local name
  name=$(awk -F: -v uid="$1" '$3 == uid { print $1; exit }' "$(sysroot_path /etc/passwd)" 2>/dev/null) || true
  printf '%s\n' "${name:-$1}"
}

# usage: services_listeners -> una linea por socket y proceso:
#   "proto<TAB>direccion:puerto<TAB>alcance<TAB>usuario<TAB>pid<TAB>comm<TAB>exe"
# alcance: "local" (127.0.0.0/8, ::1) o "red". pid/comm/exe vacios si no se ve.
services_listeners() {
  local sockets proto addr port uid inode scope pid name row
  local -a pids
  local -A owners=() comm=() exe=() users=()
  sockets=$(services_sockets)
  [[ -n "$sockets" ]] || return 0
  while IFS=$'\t' read -r inode pid; do
    owners[$inode]+="${owners[$inode]:+ }$pid"
  done < <(awk -F'\t' 'NR == FNR { want[$5] = 1; next } want[$1]' <(printf '%s\n' "$sockets") <(services_socket_owners))
  while IFS=$'\t' read -r pid name; do comm[$pid]=$name; done < <(services_proc_comms)

  while IFS=$'\t' read -r proto addr port uid inode; do
    case "$addr" in 127.* | '[::1]') scope=local ;; *) scope=red ;; esac
    [[ -n "${users[$uid]:-}" ]] || users[$uid]=$(services_user "$uid")
    printf -v row '%s\t%s:%s\t%s\t%s' "$proto" "$addr" "$port" "$scope" "${users[$uid]}"
    read -ra pids <<<"${owners[$inode]:-}"
    if ((${#pids[@]} == 0)); then
      printf '%s\t\t\t\n' "$row"
      continue
    fi
    for pid in "${pids[@]}"; do
      if [[ -z "${exe[$pid]+set}" ]]; then exe[$pid]=$(services_exe "$pid"); fi
      printf '%s\t%s\t%s\t%s\n' "$row" "$pid" "${comm[$pid]:-}" "${exe[$pid]}"
    done
  done <<<"$sockets"
}

# usage: services_describe -> lee services_listeners y agrupa los pids de un
# mismo socket y binario: "tcp  0.0.0.0:111  red  root  rpcbind[812] /sbin/rpcbind"
services_describe() {
  local unknown='? (proceso no visible: ejecuta como root)'
  if is_root; then unknown='? (socket del kernel: nfsd, lockd, wireguard...)'; fi
  awk -F'\t' -v unknown="$unknown" '
    BEGIN { fmt = "%-5s %-26s %-7s %-10s %s\n"; printf fmt, "PROTO", "DIRECCION", "ALCANCE", "USUARIO", "PROCESO" }
    {
      key = $1 FS $2 FS $3 FS $4 FS $6 FS $7
      if (!(key in pids)) { order[++n] = key; pids[key] = $5 } else pids[key] = pids[key] "," $5
    }
    END {
      for (i = 1; i <= n; i++) {
        split(order[i], f, FS)
        who = f[5] == "" && pids[order[i]] == "" ? unknown : f[5] "[" pids[order[i]] "]" (f[6] == "" ? "" : " " f[6])
        printf fmt, f[1], f[2], f[3], f[4], who
      }
    }'
}

# usage: services_pids_of "COMM..." COMMS -> lineas de COMMS ("pid<TAB>comm",
# de services_proc_comms) de los procesos con esos nombres
services_pids_of() {
  local names=" $1 " pid comm
  [[ -n "$2" ]] || return 0
  while IFS=$'\t' read -r pid comm; do
    if [[ "$names" == *" $comm "* ]]; then printf '%s\t%s\n' "$pid" "$comm"; fi
  done <<<"$2"
}

# usage: services_risky_exempt UNIT -> 0 si ese servicio esta configurado de
# forma que no expone nada (Postfix solo local: sin servicios inet)
services_risky_exempt() {
  [[ "$1" == postfix.service ]] && postfix_installed && [[ -z "$(postfix_inet_services)" ]]
}

# usage: services_report_active UNIT MOTIVO -> WARN por tenerla activa, o INFO
# si se usa para lo que esta configurada: rpcbind.socket con montajes NFS en
# /etc/fstab, avahi-daemon.service limitado a tu red (allow-interfaces)
services_report_active() {
  local why ifaces
  case "$1" in
    rpcbind.socket)
      why=$(nfs_in_use_reason)
      if [[ -n "$why" ]]; then
        report_info "$1 activa: $why. Que el cortafuegos no deje llegar al puerto 111 desde el resto de la red (fedsec audit --only nfs)"
        return 0
      fi
      ;;
    avahi-daemon.service)
      ifaces=$(avahi_get server allow-interfaces)
      if [[ -n "$ifaces" ]]; then
        report_info "$1 activa, limitada a $ifaces (allow-interfaces): mDNS no llega a las demas interfaces (fedsec audit --only avahi)"
        return 0
      fi
      ;;
  esac
  case "$1" in
    avahi-daemon.service)
      report_warn "$1 activa ($2): $(svc_disable_hint "$1") si no lo usas, o limitalo a tu red con fedsec install --apply avahi"
      ;;
    *) report_warn "$1 activa ($2): $(svc_disable_hint "$1") si no lo usas" ;;
  esac
}

# usage: services_foreign_owner PID COMM -> programa que arranco ese daemon en
# lugar de su unidad (SERVICES_FOREIGN); vacio si no es de otro o si su linea
# de ordenes no se puede leer
services_foreign_owner() {
  local file="$FEDSEC_PROC/$1/cmdline" cmdline entry comm text owner
  [[ -r "$file" ]] || return 0
  cmdline=$(tr '\0' ' ' <"$file")
  for entry in "${SERVICES_FOREIGN[@]}"; do
    IFS='|' read -r comm text owner <<<"$entry"
    if [[ "$2" == "$comm" && "$cmdline" == *"$text"* ]]; then
      printf '%s\n' "$owner"
      return 0
    fi
  done
}

# usage: services_own_pids RUNNING -> las lineas "pid<TAB>comm" de RUNNING que
# no arranca otro programa (las que si son de su unidad)
services_own_pids() {
  local pid comm
  [[ -n "$1" ]] || return 0
  while IFS=$'\t' read -r pid comm; do
    if [[ -z "$(services_foreign_owner "$pid" "$comm")" ]]; then printf '%s\t%s\n' "$pid" "$comm"; fi
  done <<<"$1"
}

# usage: services_audit_units LISTENERS -> unidades arriesgadas: si arrancan con
# el sistema, que daemons tienen en marcha y donde escuchan; si estan
# deshabilitadas pero el proceso sigue vivo, avisa (deshabilitar no lo para),
# salvo que lo haya arrancado otro programa (el dnsmasq de libvirt)
services_audit_units() {
  local listeners=$1 entry svc rest daemons reason pid comm exe ports owner running own active comms=''
  if has_runtime; then comms=$(services_proc_comms); fi
  for entry in "${SERVICES_RISKY[@]}"; do
    svc=${entry%%|*}
    rest=${entry#*|}
    daemons=${rest%%|*}
    reason=${rest#*|}
    # una unidad que no trae ningun paquete instalado no se puede auditar
    svc_exists "$svc" || continue
    if services_risky_exempt "$svc"; then continue; fi
    running='' own='' active=0
    if has_runtime; then running=$(services_pids_of "$daemons" "$comms"); fi
    # el socket o el path que la arrancan bajo demanda cuentan como ella
    svc_active_any "$svc" && active=1
    if [[ -n "$running" ]]; then own=$(services_own_pids "$running"); fi
    if svc_enabled_any "$svc"; then
      services_report_active "$svc" "$reason"
    elif ((active)) || [[ -n "$own" ]]; then
      report_warn "$svc deshabilitada pero el proceso sigue en marcha: $(svc_disable_hint "$svc")"
    else
      continue
    fi
    has_runtime || continue
    if [[ -z "$running" ]] && ((!active)); then
      report_detail 'no esta en marcha ahora (%s); arrancara en el proximo inicio' "$daemons"
      continue
    fi
    if [[ -z "$running" ]]; then
      report_detail '%s en marcha, pero el proceso no se ve: ejecuta como root para saber cual es' "$daemons"
      continue
    fi
    while IFS=$'\t' read -r pid comm; do
      exe=$(services_exe "$pid")
      owner=$(services_foreign_owner "$pid" "$comm")
      ports=$(awk -F'\t' -v p="$pid" '$5 == p { printf "%s%s %s", sep, $1, $2; sep = ", " }' <<<"$listeners")
      report_detail '%s[%s]%s%s -> %s' "$comm" "$pid" "${exe:+ $exe}" "${owner:+ (lo arranca $owner, no $svc)}" \
        "${ports:-sin puertos a la escucha}"
    done <<<"$running"
  done
}

# usage: services_record_ports LISTENERS -> anota cada puerto abierto a la red
# en REPORT_FINDINGS (para comparar con la auditoria guardada)
services_record_ports() {
  local proto addr scope comm
  while IFS=$'\t' read -r proto addr scope _ _ comm _; do
    [[ "$scope" == red ]] || continue
    REPORT_FINDINGS+=("PUERTO"$'\t'"-"$'\t'"$proto $addr ${comm:-?}")
  done <<<"$1"
}

# usage: services_audit_ports LISTENERS -> tabla de puertos con su proceso
services_audit_ports() {
  local listeners=$1 total exposed deleted
  if [[ -z "$listeners" ]]; then
    report_pass "ningun puerto a la escucha"
    return 0
  fi
  services_record_ports "$listeners"
  total=$(cut -f1,2 <<<"$listeners" | sort -u | wc -l)
  exposed=$(awk -F'\t' '$3 == "red" { print $1, $2 }' <<<"$listeners" | sort -u | wc -l)
  report_info "puertos a la escucha: $total ($exposed accesibles desde la red; revisalos):"
  services_describe <<<"$listeners" | indent_lines
  exposed=$(awk -F'\t' '$3 == "red" && $6 != "" { print $6 }' <<<"$listeners" | sort -u | paste -sd' ' -)
  if [[ -n "$exposed" ]]; then
    report_info "programas alcanzables desde la red (cada uno es superficie de ataque; cierra en el cortafuegos los que no uses): $exposed"
  fi
  if ! is_root && awk -F'\t' '$5 == "" { found = 1 } END { exit !found }' <<<"$listeners"; then
    report_skip "sin root no se ve el proceso de los sockets de otros usuarios: ejecuta como root"
  fi
  deleted=$(awk -F'\t' '$7 ~ / \(deleted\)$/ { print $6 "[" $5 "] " $7 }' <<<"$listeners" | sort -u)
  if [[ -n "$deleted" ]]; then
    report_info "procesos que usan un binario ya sustituido en disco (actualizado): siguen con la version vieja hasta que los reinicies"
    indent_lines <<<"$deleted"
  fi
}

# usage: services_time_conf "FICHERO..." -> el primero que existe (con SYSROOT)
services_time_conf() {
  local conf
  for conf in $1; do
    conf=$(sysroot_path "$conf")
    if [[ -e "$conf" ]]; then
      printf '%s\n' "$conf"
      return 0
    fi
  done
}

# usage: services_time_server -> con que servidor sincroniza ahora. Lo lleva
# systemd-timedated (no el daemon) y solo existe en el sistema en marcha.
services_time_server() {
  local server
  is_live_system && command -v timedatectl >/dev/null 2>&1 || return 0
  server=$(timedatectl show-timesync --property=ServerName --value 2>/dev/null) || return 0
  if [[ -n "$server" ]]; then
    report_pass "sincroniza con $server (timedatectl show-timesync)"
  else
    report_info "timedatectl no da servidor de hora: o aun no ha sincronizado, o el NTP esta apagado (timedatectl set-ntp true)"
  fi
}

# usage: services_conf_has FICHERO PROGRAMA_AWK -> 0 si alguna linea (sin
# comentarios) cumple la condicion
services_conf_has() {
  awk "{ sub(/#.*/, \"\") } $2 { found = 1 } END { exit !found }" "$1"
}

# usage: services_time_check NOMBRE CONF -> la config no sirve la hora (ni
# acepta ordenes) a otros equipos. systemd-timesyncd no se revisa: sus
# servidores llegan por DHCP o de FallbackNTP.
# shellcheck disable=SC2016  # las condiciones son de awk, no de bash
services_time_check() {
  local name=$1 conf=$2 shown
  [[ -n "$conf" ]] || return 0
  shown=${conf#"$FEDSEC_SYSROOT"}
  if [[ ! -r "$conf" ]]; then
    report_skip "sin root no se lee $shown"
    return 0
  fi
  [[ "$name" == chrony ]] || return 0
  if ! services_conf_has "$conf" '$1 == "pool" || ($1 == "server" && $2 !~ /^127\.127\./)'; then
    report_warn "$shown no tiene servidores de hora (server/pool, sin contar el reloj local 127.127.x.x): chrony no sincroniza con nada"
  fi
  if services_conf_has "$conf" '$1 == "allow" || $1 == "cmdallow"'; then
    report_warn "$shown tiene 'allow' o 'cmdallow': chronyd sirve la hora (u ordenes) a otros equipos. Quitalo si este equipo solo es cliente"
  fi
  if ! services_conf_has "$conf" '($1 == "server" || $1 == "pool") && /[[:space:]]nts([[:space:]]|$)/'; then
    report_info "chrony sin NTS: la hora llega sin autenticar y alguien en tu red puede moverte el reloj (un certificado caducado volveria a parecer valido). Opcional: 'server time.cloudflare.com iburst nts'"
  fi
}

# usage: services_daemon_log UNIT -> sus 3 ultimas lineas en el journal (vacio
# si no hay journalctl o no es el sistema en marcha)
services_daemon_log() {
  is_live_system && command -v journalctl >/dev/null 2>&1 || return 0
  journalctl --no-pager -q -o cat -n 3 --unit="$1" 2>/dev/null || true
}

# usage: services_time_runtime NOMBRE UNIDAD DAEMON COMMS -> si el daemon esta
# en marcha y sus ultimos mensajes (ahi dice si sincroniza o por que se paro)
services_time_runtime() {
  local name=$1 unit=$2 daemon=$3 lines
  if svc_active "$unit"; then
    lines=$(services_daemon_log "$unit")
    if [[ -n "$lines" ]]; then
      report_info "ultimos mensajes de $daemon:"
      indent_lines <<<"$lines"
    fi
    return 0
  fi
  [[ -n "$(services_pids_of "$daemon" "$4")" ]] && return 0
  report_warn "$daemon ($name) no esta en marcha: $(svc_hint "$unit")"
  lines=$(services_daemon_log "$unit")
  if [[ -n "$lines" ]]; then
    report_detail 'sus ultimos mensajes en el journal (journalctl -u %s):' "$unit"
    indent_lines <<<"$lines"
  else
    report_detail 'sin lineas de %s en el journal: no ha arrancado desde el ultimo arranque' "$unit"
  fi
}

# usage: services_audit_time -> un unico daemon de hora que arranca con el
# sistema, esta en marcha, tiene servidores y no sirve la hora a la red. Con el
# reloj desfasado fallan los certificados y los TOTP. En Fedora: chrony (PASS) o
# systemd-timesyncd (INFO, suficiente); ninguno es un WARN con como arreglarlo.
services_audit_time() {
  local entry name unit daemon confs conf comms=''
  local -a enabled=()
  section "Sincronizacion horaria"
  if has_runtime; then comms=$(services_proc_comms); fi
  for entry in "${SERVICES_TIME[@]}"; do
    IFS='|' read -r name unit daemon confs <<<"$entry"
    # sin svc_exists: una unidad habilitada cuenta aunque su paquete no deje el
    # fichero a la vista (imagenes con /usr de solo lectura)
    conf=$(services_time_conf "$confs")
    if svc_enabled "$unit"; then
      enabled+=("$name")
      if [[ "$name" == systemd-timesyncd ]]; then
        report_info "la hora la sincroniza systemd-timesyncd (suficiente: chrony da mas control y NTS)"
      else
        report_pass "la hora se sincroniza con $name ($unit arranca con el sistema)"
      fi
      if has_runtime; then services_time_runtime "$name" "$unit" "$daemon" "$comms"; fi
      services_time_check "$name" "$conf"
    elif has_runtime && [[ -n "$(services_pids_of "$daemon" "$comms")" ]]; then
      report_warn "$daemon en marcha, pero $unit no arranca con el sistema: tras reiniciar la hora no se sincroniza ($(svc_hint "$unit"))"
    fi
  done

  if ((${#enabled[@]} > 1)); then
    report_warn "varios daemons de hora arrancan con el sistema (${enabled[*]}): se pisan el reloj; deja solo uno (timedatectl set-ntp true)"
  elif ((${#enabled[@]} == 0)); then
    report_warn "sin sincronizacion horaria: con el reloj desfasado fallan los certificados TLS y los codigos TOTP, y los logs no cuadran. Activala con 'timedatectl set-ntp true' (Fedora trae chrony: systemctl enable --now chronyd.service)"
  fi
  services_time_server
}

# usage: services_cups_listen_net FICHERO -> las directivas de cupsd.conf que
# lo abren a la red: "Port 631" (todas las interfaces) o un Listen que no es
# localhost, 127.x, [::1] ni un socket local (/run/cups/cups.sock)
services_cups_listen_net() {
  awk '{ sub(/#.*/, "") }
    tolower($1) == "port" && $2 != "" { print "Port " $2 }
    tolower($1) == "listen" && $2 != "" && $2 !~ /^(localhost|127[.]|\[::1\]|\/)/ { print "Listen " $2 }' "$1"
}

# usage: services_audit_cups LISTENERS -> cupsd solo en localhost, que es lo de
# serie en Fedora ("Listen localhost:631" y el socket de /run/cups). cupsd.conf
# es 0640 root:lp: sin root solo se ve si algo escucha en el 631 desde la red
services_audit_cups() {
  local listeners=$1 conf directives='' net='' where=''
  svc_enabled_any cups.service || return 0
  conf=$(sysroot_path "$SERVICES_CUPS_CONF")
  if [[ -r "$conf" ]]; then directives=$(services_cups_listen_net "$conf" | paste -sd, - | sed 's/,/, /g'); fi
  if [[ -n "$listeners" ]]; then
    net=$(awk -F'\t' -v port=":$SERVICES_CUPS_PORT" '$1 == "tcp" && $3 == "red" && substr($2, length($2) - length(port) + 1) == port { print $2 }' <<<"$listeners" |
      sort -u | paste -sd, - | sed 's/,/, /g')
  fi
  if [[ -n "$directives" ]]; then where="$directives en $SERVICES_CUPS_CONF"; fi
  if [[ -n "$net" ]]; then where+="${where:+; }a la escucha en $net"; fi
  if [[ -n "$where" ]]; then
    report_warn "cupsd escucha en la red ($where): cualquiera de la red llega a tus colas de impresion y a la web de administracion de CUPS. Si no compartes impresoras: cupsctl --no-share-printers --no-remote-admin --no-remote-any (deja 'Listen localhost:$SERVICES_CUPS_PORT', lo de serie)"
  elif [[ -r "$conf" ]]; then
    report_pass "cupsd solo escucha en localhost y en su socket local (lo de serie en Fedora)"
  elif [[ -n "$listeners" ]]; then
    report_pass "nada escucha ahora en el puerto $SERVICES_CUPS_PORT desde la red (sin root no se lee $SERVICES_CUPS_CONF)"
  else
    report_skip "sin root no se lee $SERVICES_CUPS_CONF: no se sabe si cupsd escucha en la red"
  fi
}

# usage: services_hardware_present "CLASES" -> 0 si alguna de esas rutas de
# /sys (con comodines) existe
services_hardware_present() {
  local pattern path
  local -a patterns=()
  read -ra patterns <<<"$1"
  for pattern in "${patterns[@]}"; do
    for path in "$FEDSEC_SYS"/$pattern; do
      if [[ -e "$path" || -L "$path" ]]; then return 0; fi
    done
  done
  return 1
}

# usage: services_audit_hardware -> daemons de serie habilitados sin el
# hardware que los justifica (SERVICES_HARDWARE). Es INFO: no exponen nada a
# la red, pero son codigo de root en marcha que no se usa
services_audit_hardware() {
  local entry unit what classes why
  has_runtime && [[ -d "$FEDSEC_SYS/class" ]] || return 0
  for entry in "${SERVICES_HARDWARE[@]}"; do
    IFS='|' read -r unit what classes why <<<"$entry"
    svc_enabled_any "$unit" || continue
    services_hardware_present "$classes" && continue
    report_info "$unit arranca con el sistema y no hay $what: es un $why. Si no lo vas a usar: $(svc_disable_hint "$unit") (se recupera con systemctl enable --now $unit)"
  done
}

# usage: services_is_vm -> 0 si esta maquina es una VM. Con arbol /sys falso
# (tests, --root) decide solo con su DMI; en vivo cae a systemd-detect-virt.
services_is_vm() {
  local dir value file
  dir=$FEDSEC_SYS/class/dmi/id
  if [[ -d "$dir" ]]; then
    for file in "$dir/product_name" "$dir/sys_vendor"; do
      [[ -r "$file" ]] || continue
      value=$(cat -- "$file" 2>/dev/null || true)
      case "$value" in
        *VMware* | *VirtualBox* | *QEMU* | *KVM* | *Xen* | *Hyper-V* | *Microsoft* | *Bochs* | *Parallels* | *OpenStack*) return 0 ;;
      esac
    done
    return 1
  fi
  if is_live_system && command -v systemd-detect-virt >/dev/null 2>&1; then
    value=$(systemd-detect-virt 2>/dev/null || true)
    [[ -n "$value" && "$value" != none ]] && return 0
  fi
  return 1
}

# usage: services_audit_guesttools -> agentes de invitado instalados fuera de
# una VM. Solo avisa: fedsec no quita paquetes; da la orden de retirada.
services_audit_guesttools() {
  local entry pkg file
  local -a found=()
  if services_is_vm; then
    report_info "esta maquina es una VM: los agentes de invitado (guest tools) son utiles y no se avisa"
    return 0
  fi
  for entry in "${SERVICES_GUEST_TOOLS[@]}"; do
    pkg=${entry%%|*}
    file=${entry#*|}
    [[ -e "$(sysroot_path "$file")" ]] || continue
    found+=("$pkg")
  done
  ((${#found[@]})) || return 0
  report_warn "agentes de invitado instalados en una maquina fisica: ${found[*]} (anaden setuid y daemons de root que no sirven aqui). Para quitarlos: $(pkg_remove_hint "${found[*]}")"
}

services_audit() {
  local listeners=''
  section "Servicios y puertos a la escucha"
  if has_runtime; then listeners=$(services_listeners); fi
  services_audit_units "$listeners"
  services_audit_cups "$listeners"
  services_audit_hardware
  services_audit_guesttools
  if has_runtime; then
    services_audit_ports "$listeners"
    restart_audit
  else
    report_skip "se omite con --root: procesos y puertos a la escucha (son los del anfitrion)"
  fi
}
