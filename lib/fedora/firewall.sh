# shellcheck shell=bash
# Cortafuegos de Fedora: firewalld (el de serie, con las zonas de
# /usr/lib/firewalld/zones: public, FedoraWorkstation, FedoraServer, trusted,
# drop...). Auditoria de solo lectura: la zona por defecto tiene que denegar lo
# que no declara y no declarar mas que lo que el puesto usa.
#
# El agujero que importa (D1 de PLAN.md): Docker inserta sus propias cadenas en
# nat/PREROUTING y FORWARD, antes de las de firewalld. Un "docker run -p
# 8080:80" abre el 8080 a cualquier red que llegue al equipo, sin que la zona lo
# vea; lo unico que puede frenarlo es una regla en DOCKER-USER (vacia de serie).
#
# De donde salen los datos:
#   en vivo    firewall-cmd (leer no pide root) -> estado y zonas efectivas
#   con --root los XML de /etc/firewalld/zones y /usr/lib/firewalld/zones, y la
#              unidad resuelta a mano por svc_enabled/svc_active
#
# La auditoria no escribe nada: imprime los "firewall-cmd --permanent ..." con
# los que se arregla cada cosa. Lo que si cambia el cortafuegos es el
# componente opcional "fedsec install firewall" (solo si se nombra):
#   - /etc/firewalld/zones/fedsec.xml: zona de puesto de trabajo, target DROP
#     (entra solo lo que responde a lo que sale), sin forward ni masquerade y
#     con el ICMPv6 sin el que IPv6 no funciona (configs/firewalld-fedsec.xml)
#   - /etc/firewalld/zones/trusted.xml: la trusted de serie con lo dentro
#   - firewalld.conf: DefaultZone=fedsec y, sin Docker, StrictForwardPorts=yes
#   - con --apply y firewalld en marcha: recarga, pasa a la zona por defecto
#     los perfiles de NetworkManager que fijan otra (connection.zone) y deja
#     el de lo en trusted (nmcli, con la orden que lo deshace)
#
# Depende de svc_exists, svc_enabled, svc_enabled_any, svc_active, svc_hint y
# pkg_remove_hint (lib/platform.sh), sysroot_path, shell_conf_get,
# is_live_system, has_runtime, report_* (lib/common.sh), services_listeners
# (lib/services.sh), docker_detected (lib/docker.sh) y conf_edit_settings
# (lib/editconf.sh).

readonly FIREWALL_CONF=/etc/firewalld/firewalld.conf
readonly FIREWALL_ZONES_ETC=/etc/firewalld/zones
readonly FIREWALL_ZONES_LIB=/usr/lib/firewalld/zones
# Restos de ufw: en Fedora sobra (firewalld es el cortafuegos del sistema)
readonly FIREWALL_UFW_CONF=/etc/ufw/ufw.conf
readonly FIREWALL_UFW_UNIT=ufw.service
# Servicios de una zona que un puesto puede declarar sin abrir nada de mas:
# estos dos van siempre; mdns solo si avahi esta habilitado y samba-client si
# hay un cliente SMB (los mira firewall_service_allowed)
readonly FIREWALL_SERVICES_OK='ssh dhcpv6-client'
# Zona de serie de Workstation, KDE, Silverblue y Kinoite: el %posttrans de
# firewalld enlaza firewalld.conf a firewalld-workstation.conf segun el
# VARIANT_ID de /etc/os-release (en el resto, firewalld-standard.conf: public).
# Declara ssh, dhcpv6-client y samba-client y, ademas, TODOS los puertos TCP y
# UDP de 1025 a 65535: solo filtra los puertos bajos.
readonly FIREWALL_ZONE_DESKTOP=FedoraWorkstation
# Bibliotecas y programas de un cliente SMB: samba-client (UDP 137-138, la
# resolucion NetBIOS) sirve a quien navega por carpetas de Windows. libsmbclient
# la usan kio-extras (Dolphin) y gvfs-smb (Nautilus); smbclient es el de consola
readonly FIREWALL_SMB_CLIENTS='/usr/bin/smbclient /usr/lib64/libsmbclient.so.0 /usr/lib/libsmbclient.so.0'
# Zona de "fedsec install firewall" y los ficheros que escribe
readonly FIREWALL_ZONE_FEDSEC=fedsec
readonly FIREWALL_FEDSEC_XML=/etc/firewalld/zones/fedsec.xml
# shellcheck disable=SC2034  # lo lee install_targets (lib/install.sh)
readonly FIREWALL_TRUSTED_XML=/etc/firewalld/zones/trusted.xml
readonly FIREWALL_NOTE='entrada en DROP y lo en trusted (fedsec install firewall)'
# ICMPv6 sin el que IPv6 no funciona: el kernel no les da estado (untracked),
# asi que en una zona DROP o REJECT solo pasan si la zona los nombra
# (icmp-block-inversion + icmp-block). Descubrimiento de vecinos y anuncios del
# router (de ahi sale la direccion: NetworkManager los lee el mismo)
readonly FIREWALL_ICMP_ND='neighbour-solicitation neighbour-advertisement router-advertisement'
# Zonas e interfaces que crean Docker, libvirt, podman como root (netavark) o
# NetworkManager al compartir la conexion: son de contenedores y maquinas
# virtuales, no redes de fuera, y las gestiona quien las crea
readonly FIREWALL_VIRTUAL_ZONES='docker libvirt libvirt-routed netavark_zone nm-shared'
readonly FIREWALL_VIRTUAL_RE='^(podman[0-9]*|cni-podman[0-9]+|docker[0-9]+|br-[0-9a-f]{12}|veth.*|virbr[0-9]+(-nic)?|vnet[0-9]+|lxcbr[0-9]+|incusbr[0-9]+|waydroid[0-9]*)$'
# KDE Connect: el daemon (kdeconnectd) y el rango que usa (1714-1764 TCP/UDP)
readonly FIREWALL_KDECONNECT='/usr/libexec/kdeconnectd /usr/bin/kdeconnectd /usr/lib64/libexec/kdeconnectd'
# Cache de --list-all-zones (solo en vivo: cada llamada tarda)
FIREWALL_ZONES_CACHE=''

# usage: firewall_cmd ARGS... -> firewall-cmd con limite de tiempo; 1 si no esta
firewall_cmd() {
  command -v firewall-cmd >/dev/null 2>&1 || return 1
  if command -v timeout >/dev/null 2>&1; then
    timeout 10 firewall-cmd "$@" 2>/dev/null
  else
    firewall-cmd "$@" 2>/dev/null
  fi
}

# usage: firewall_live -> 0 si se puede preguntar al daemon
firewall_live() {
  is_live_system && command -v firewall-cmd >/dev/null 2>&1
}

# usage: firewall_state -> running | notrunning | nolive
firewall_state() {
  local out
  if ! firewall_live; then
    printf 'nolive\n'
    return 0
  fi
  out=$(firewall_cmd --state) || out=''
  if [[ "$out" == running ]]; then
    printf 'running\n'
  else
    printf 'notrunning\n'
  fi
}

# usage: firewall_default_zone -> zona por defecto (public si no se sabe)
firewall_default_zone() {
  local file out=''
  if firewall_live; then out=$(firewall_cmd --get-default-zone) || out=''; fi
  if [[ -z "$out" ]]; then
    file=$(sysroot_path "$FIREWALL_CONF")
    out=$(shell_conf_get "$file" DefaultZone)
  fi
  printf '%s\n' "${out:-public}"
}

# usage: firewall_zone_names -> zonas conocidas (/etc gana a /usr/lib, sin repetir)
firewall_zone_names() {
  local dir file name
  for dir in "$FIREWALL_ZONES_ETC" "$FIREWALL_ZONES_LIB"; do
    for file in "$(sysroot_path "$dir")"/*.xml; do
      [[ -r "$file" ]] || continue
      name=${file##*/}
      printf '%s\n' "${name%.xml}"
    done
  done | awk '!seen[$0]++'
}

# usage: firewall_zone_xml_file ZONA -> ruta del XML de la zona (vacio si no hay)
firewall_zone_xml_file() {
  local file
  for file in "$(sysroot_path "$FIREWALL_ZONES_ETC")/$1.xml" \
    "$(sysroot_path "$FIREWALL_ZONES_LIB")/$1.xml"; do
    if [[ -r "$file" ]]; then
      printf '%s\n' "$file"
      return 0
    fi
  done
}

# usage: firewall_xml_text FICHERO -> el XML sin comentarios (<!-- ... -->):
# un comentario que nombre <forward/> no es la etiqueta
firewall_xml_text() {
  awk '{ s = s $0 "\n" }
    END {
      while ((i = index(s, "<!--")) > 0) {
        out = out substr(s, 1, i - 1)
        s = substr(s, i + 4)
        j = index(s, "-->")
        if (j == 0) { s = ""; break }
        s = substr(s, j + 3)
      }
      printf "%s", out s
    }' "$1"
}

# usage: firewall_xml_names XML ETIQUETA -> los name="..." de esa etiqueta en
# el texto XML, separados por espacios ("service" -> "ssh dhcpv6-client")
firewall_xml_names() {
  { grep -oE "<$2[[:space:]]+name=\"[^\"]+\"" <<<"$1" || true; } |
    sed 's/.*name="//; s/"$//' | tr '\n' ' ' | sed 's/ *$//'
}

# usage: firewall_zone_record ZONA -> "zona|target|servicios|puertos|interfaces|
# icmp-block-inversion|icmp-blocks|forward|masquerade" del XML (target vacio =
# el "default" de firewalld: deniega salvo lo declarado; los tres si/no como
# los escribe firewall-cmd: yes/no)
firewall_zone_record() {
  local zone=$1 file xml target services ports interfaces ibi=no blocks forward=no masq=no
  file=$(firewall_zone_xml_file "$zone")
  [[ -n "$file" ]] || return 0
  xml=$(firewall_xml_text "$file")
  target=$(sed -n 's/.*<zone[^>]*target="\([^"]*\)".*/\1/p' <<<"$xml" | head -n1)
  services=$(firewall_xml_names "$xml" service)
  # protocolo y puerto pueden ir en cualquier orden en el XML
  ports=$({ grep -oE '<port[^>]*>' <<<"$xml" || true; } | while IFS= read -r tag; do
    printf '%s/%s\n' "$(sed -n 's/.*[^a-z]port="\([^"]*\)".*/\1/p' <<<"$tag")" \
      "$(sed -n 's/.*protocol="\([^"]*\)".*/\1/p' <<<"$tag")"
  done | tr '\n' ' ' | sed 's/ *$//')
  interfaces=$(firewall_xml_names "$xml" interface)
  blocks=$(firewall_xml_names "$xml" icmp-block)
  if grep -qE '<icmp-block-inversion[[:space:]]*/?>' <<<"$xml"; then ibi=yes; fi
  if grep -qE '<forward[[:space:]]*/?>' <<<"$xml"; then forward=yes; fi
  if grep -qE '<masquerade[[:space:]]*/?>' <<<"$xml"; then masq=yes; fi
  printf '%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "$zone" "$target" "$services" "$ports" "$interfaces" \
    "$ibi" "$blocks" "$forward" "$masq"
}

# usage: firewall_zones_xml -> registros de todas las zonas, desde los XML
firewall_zones_xml() {
  local zone
  while read -r zone; do
    firewall_zone_record "$zone"
  done < <(firewall_zone_names)
}

# usage: firewall_zones_live -> registros de todas las zonas, de --list-all-zones
# (el formato de firewall_zone_record)
firewall_zones_live() {
  firewall_cmd --list-all-zones | awk '
    function trim(s) { sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s); return s }
    function val() { return trim(substr($0, index($0, ":") + 1)) }
    function out() { print z "|" t "|" s "|" p "|" i "|" b "|" k "|" f "|" m }
    /^[^[:space:]]/ { if (z != "") out()
                      z = $1; t = ""; s = ""; p = ""; i = ""; b = "no"; k = ""; f = "no"; m = "no"; next }
    $1 == "target:" { t = $2 }
    $1 == "services:" { s = val() }
    $1 == "ports:" { p = val() }
    $1 == "interfaces:" { i = val() }
    $1 == "icmp-block-inversion:" { b = $2 }
    $1 == "icmp-blocks:" { k = val() }
    $1 == "forward:" { f = $2 }
    $1 == "masquerade:" { m = $2 }
    END { if (z != "") out() }'
}

# usage: firewall_zones -> registros de las zonas (en vivo manda el daemon; se
# pregunta una vez por ejecucion)
firewall_zones() {
  if firewall_live; then
    [[ -n "$FIREWALL_ZONES_CACHE" ]] || FIREWALL_ZONES_CACHE=$(firewall_zones_live)
    printf '%s\n' "$FIREWALL_ZONES_CACHE"
  else
    firewall_zones_xml
  fi
}

# usage: firewall_zone_data ZONA -> su registro (vacio si no la documenta nadie)
firewall_zone_data() {
  local rec
  while IFS= read -r rec; do
    if [[ "$rec" == "$1|"* ]]; then
      printf '%s\n' "$rec"
      return 0
    fi
  done < <(firewall_zones)
}

# usage: firewall_active_zones -> "zona|interfaces|enp0s31f6 ..." y
# "zona|sources|10.0.0.0/8 ..." (solo en vivo; vacio si no hay daemon)
firewall_active_zones() {
  firewall_live || return 0
  firewall_cmd --get-active-zones | awk '
    /^[^[:space:]]/ { z = $1; next }
    /^[[:space:]]+interfaces:/ { v = $0; sub(/^[^:]*:[[:space:]]*/, "", v); print z "|interfaces|" v }
    /^[[:space:]]+sources:/ { v = $0; sub(/^[^:]*:[[:space:]]*/, "", v); print z "|sources|" v }'
}

# usage: firewall_smb_client -> 0 si hay un cliente SMB (o un samba que hable
# NetBIOS) que use lo que abre samba-client
firewall_smb_client() {
  local file
  for file in $FIREWALL_SMB_CLIENTS; do
    [[ -e "$(sysroot_path "$file")" ]] && return 0
  done
  svc_enabled smb.service || svc_enabled nmb.service
}

# usage: firewall_service_allowed SERVICIO -> 0 si el puesto puede declararlo
# con motivo: ssh, dhcpv6-client (el equipo coge IPv6 por DHCP), mdns si avahi
# esta habilitado (o su socket) y samba-client si hay un cliente SMB. Es un
# servicio de cliente: lo que abre son las respuestas NetBIOS, no un servidor
firewall_service_allowed() {
  if [[ " $FIREWALL_SERVICES_OK " == *" $1 "* ]]; then return 0; fi
  case "$1" in
    mdns) svc_enabled_any avahi-daemon.service ;;
    samba-client) firewall_smb_client ;;
    *) return 1 ;;
  esac
}

# usage: firewall_ports_cover PUERTO PROTO "PUERTOS" -> 0 si alguno de los
# puertos de una zona ("1025-65535/tcp 8080/udp") deja pasar PUERTO/PROTO
firewall_ports_cover() {
  local spec range proto lo hi
  for spec in $3; do
    range=${spec%/*}
    proto=${spec##*/}
    [[ "$proto" == "$2" ]] || continue
    lo=${range%-*}
    hi=${range#*-}
    [[ "$lo" =~ ^[0-9]+$ && "$hi" =~ ^[0-9]+$ ]] || continue
    if (($1 >= lo && $1 <= hi)); then return 0; fi
  done
  return 1
}

# usage: firewall_exposed_listeners "PUERTOS" -> lo que escucha ahora en la red
# en un puerto que esos rangos dejan pasar, una linea por socket:
# "udp [::]:5355 systemd-resolve" (? si el proceso no se ve sin root). Sale de
# services_listeners (lib/services.sh); vacio sin kernel en marcha.
firewall_exposed_listeners() {
  local proto addr scope comm
  has_runtime || return 0
  while IFS=$'\t' read -r proto addr scope _ _ comm _; do
    [[ "$scope" == red ]] || continue
    firewall_ports_cover "${addr##*:}" "$proto" "$1" || continue
    printf '%s %s %s\n' "$proto" "$addr" "${comm:-?}"
  done < <(services_listeners) | sort -u
}

# usage: firewall_report_exposed "PUERTOS" -> detalle de lo que ya se alcanza
# por esos puertos (nada si no hay nada escuchando o no hay kernel en marcha)
firewall_report_exposed() {
  local exposed line
  exposed=$(firewall_exposed_listeners "$1")
  if [[ -z "$exposed" ]]; then
    has_runtime && report_detail 'ahora mismo ningun programa escucha en la red en esos puertos (pero el primero que lo haga quedara expuesto)'
    return 0
  fi
  report_detail 'por esos puertos se llega ahora desde la red a:'
  while IFS= read -r line; do report_detail '  %s' "$line"; done <<<"$exposed"
}

# usage: firewall_audit_service -> firewalld instalado, habilitado y en marcha
firewall_audit_service() {
  local state
  if ! svc_exists firewalld.service; then
    report_fail "firewalld no esta instalado (paquete firewalld): es el cortafuegos de Fedora y sin el no se filtra nada. Instalalo: dnf install firewalld && systemctl enable --now firewalld"
    return 0
  fi
  if svc_enabled firewalld.service; then
    report_pass "firewalld arranca con el sistema"
  else
    report_fail "firewalld no arranca con el sistema: $(svc_hint firewalld)"
  fi
  state=$(firewall_state)
  case "$state" in
    running) report_pass "firewalld en marcha (firewall-cmd --state: running)" ;;
    notrunning) report_fail "firewalld no responde ahora mismo (firewall-cmd --state): arrancalo con $(svc_hint firewalld)" ;;
    *) report_skip "firewalld en marcha (firewall-cmd --state): con --root, o sin firewall-cmd (dentro de un contenedor), no hay daemon al que preguntar" ;;
  esac
}

# usage: firewall_nd_allowed TARGET IBI "ICMP-BLOCKS" -> 0 si una zona asi deja
# pasar el ICMPv6 de FIREWALL_ICMP_ND. firewalld solo acepta ICMP en general
# con target default o ACCEPT; con DROP o REJECT, solo lo que nombre la zona
# con icmp-block-inversion. Sin inversion, un icmp-block lo corta.
firewall_nd_allowed() {
  local target=$1 ibi=$2 blocks=" $3 " type
  for type in $FIREWALL_ICMP_ND; do
    if [[ "$ibi" == yes ]]; then
      [[ "$blocks" == *" $type "* ]] || return 1
    elif [[ "$target" == DROP || "$target" == REJECT || "$target" == '%%REJECT%%' ]]; then
      return 1
    elif [[ "$blocks" == *" $type "* ]]; then
      return 1
    fi
  done
  return 0
}

# usage: firewall_audit_icmp ZONA TARGET IBI "ICMP-BLOCKS" -> IPv6 sigue
# funcionando con esa zona: sin descubrimiento de vecinos no hay IPv6 (la zona
# "drop" de serie lo descarta: firewalld no acepta ICMP en una zona DROP)
firewall_audit_icmp() {
  local zone=$1 target=$2 ibi=$3 blocks=$4 type cmd=''
  if firewall_nd_allowed "$target" "$ibi" "$blocks"; then
    case "$target" in
      DROP | REJECT | '%%REJECT%%') report_pass "zona por defecto $zone: descarta el ICMP salvo el que IPv6 necesita (descubrimiento de vecinos y anuncios del router, icmp-block-inversion)" ;;
    esac
    return 0
  fi
  [[ "$ibi" == yes ]] || cmd="firewall-cmd --permanent --zone=$zone --add-icmp-block-inversion && "
  for type in $FIREWALL_ICMP_ND; do
    cmd+="firewall-cmd --permanent --zone=$zone --add-icmp-block=$type && "
  done
  report_warn "zona por defecto $zone (target ${target:-default}): descarta el ICMPv6 de descubrimiento de vecinos y los anuncios del router, que no tienen estado y firewalld no acepta solo en una zona DROP o REJECT. IPv6 deja de funcionar en las interfaces de esa zona (la zona drop de serie tiene este problema). La zona de fedsec ya los deja pasar: fedsec install --apply firewall. En esta zona: ${cmd}firewall-cmd --reload"
}

# usage: firewall_audit_forward ZONA FORWARD MASQUERADE -> un puesto de trabajo
# no es un router: ni reenvia entre interfaces ni hace NAT
firewall_audit_forward() {
  local zone=$1 forward=$2 masq=$3 value=''
  if [[ "$masq" == yes ]]; then
    report_warn "zona por defecto $zone con masquerade: hace NAT de lo que reenvia, como un router. Un puesto de trabajo no lo necesita: firewall-cmd --permanent --zone=$zone --remove-masquerade && firewall-cmd --reload"
  fi
  if [[ "$forward" == yes ]]; then
    report_info "zona por defecto $zone con forward: reenvia entre sus interfaces si el kernel reenvia. Un puesto no lo necesita (la zona fedsec no lo tiene; o: firewall-cmd --permanent --zone=$zone --remove-forward)"
  elif [[ "$forward" == no ]]; then
    report_pass "zona por defecto $zone sin forward ni masquerade: no reenvia trafico entre interfaces"
  fi
  if has_runtime && [[ -r "$FEDSEC_PROC_SYS/net/ipv4/ip_forward" ]]; then
    read -r value <"$FEDSEC_PROC_SYS/net/ipv4/ip_forward" || value=''
    if [[ "$value" == 1 ]]; then
      report_info "el kernel reenvia paquetes IPv4 (net.ipv4.ip_forward = 1): lo encienden Docker, libvirt, podman como root o NetworkManager al compartir la conexion. Lo que entra por una interfaz de la zona $zone para reenviarse lo decide su target${forward:+ (forward: $forward)}"
    fi
  fi
}

# usage: firewall_kdeconnect_installed -> 0 si esta el daemon de KDE Connect
firewall_kdeconnect_installed() {
  local file
  for file in $FIREWALL_KDECONNECT; do
    [[ -x "$(sysroot_path "$file")" ]] && return 0
  done
  return 1
}

# usage: firewall_audit_needs ZONA TARGET "SERVICIOS" "PUERTOS" -> lo del
# equipo que espera conexiones de fuera y la zona no deja entrar. No es un
# fallo (cerrado es lo seguro): es para que no parezca que esta roto
firewall_audit_needs() {
  local zone=$1 target=$2 services=" $3 " ports=$4 open="firewall-cmd --permanent --zone=$1 --add-service"
  [[ "$target" != ACCEPT ]] || return 0
  if [[ "$services" != *" mdns "* ]] && svc_enabled_any avahi-daemon.service; then
    report_info "avahi-daemon arranca, pero la zona $zone no deja entrar las respuestas mDNS: no se descubren impresoras ni equipos .local de la red (los que ya conoces por nombre o IP siguen funcionando). Si lo usas: $open=mdns && firewall-cmd --reload; si no: $(svc_disable_hint avahi-daemon.service)"
  fi
  if [[ "$services" != *" kdeconnect "* ]] && firewall_kdeconnect_installed && ! firewall_ports_cover 1716 tcp "$ports"; then
    report_info "KDE Connect esta instalado, pero la zona $zone no deja entrar al movil (1714-1764 TCP/UDP). Si lo usas: $open=kdeconnect && firewall-cmd --reload"
  fi
  if [[ "$services" != *" ssh "* ]] && svc_enabled_any sshd.service; then
    report_info "sshd arranca con el sistema, pero la zona $zone no deja entrar por SSH: desde fuera no se puede entrar (desde el propio equipo, si). Si lo usas: $open=ssh && firewall-cmd --reload"
  fi
}

# usage: firewall_audit_zone -> la zona por defecto: target y lo que declara
firewall_audit_zone() {
  local zone rec target services ports interfaces ibi blocks forward masq svc badsvc='' nbad=0
  zone=$(firewall_default_zone)
  rec=$(firewall_zone_data "$zone")
  if [[ -z "$rec" ]]; then
    report_skip "zona por defecto $zone: firewalld no la documenta (no hay $FIREWALL_ZONES_ETC/$zone.xml ni $FIREWALL_ZONES_LIB/$zone.xml); revisala con firewall-cmd --info-zone=$zone"
    return 0
  fi
  IFS='|' read -r _ target services ports interfaces ibi blocks forward masq <<<"$rec"
  if [[ "$zone" == trusted ]]; then
    report_fail "zona por defecto trusted (target ACCEPT): acepta todo lo que llega, el equipo esta sin cortafuegos. Vuelve a una zona que filtre: fedsec install --apply firewall (entrada en DROP), o firewall-cmd --set-default-zone=public"
    return 0
  fi
  case "$target" in
    '' | default | DROP) report_pass "zona por defecto $zone con target ${target:-default}: deniega lo que no declara" ;;
    *) report_warn "zona por defecto $zone con target $target: no filtra como una zona normal (target default o DROP). Vuelve a public: firewall-cmd --set-default-zone=public" ;;
  esac
  for svc in $services; do
    if ! firewall_service_allowed "$svc"; then
      badsvc+=" $svc"
      nbad=$((nbad + 1))
    fi
  done
  if ((nbad)); then
    report_fail "zona por defecto $zone abre servicios que un puesto no necesita:$badsvc (quita cada uno: firewall-cmd --permanent --zone=$zone --remove-service=SERVICIO && firewall-cmd --reload)"
  elif [[ -n "$services" ]]; then
    report_pass "zona por defecto $zone solo abre lo que el puesto usa ($services)"
  else
    report_pass "zona por defecto $zone no abre ningun servicio"
  fi
  if [[ -n "$ports" && "$zone" == "$FIREWALL_ZONE_DESKTOP" ]]; then
    report_fail "zona por defecto $zone, la de serie de Fedora Workstation, KDE, Silverblue y Kinoite: deja pasar $ports, asi que solo filtra los puertos 1-1024. Cualquier programa que escuche en la red por encima del 1024 (KDE Connect, LLMNR, servidores de desarrollo, juegos...) queda al alcance de cualquier red a la que te conectes, tambien una Wi-Fi publica. Pasa a la zona de fedsec (sale todo, entra solo lo que responde a lo que sale, sin reenvio): fedsec install --apply firewall. O, a mano, a public (ssh y dhcpv6-client): firewall-cmd --set-default-zone=public. Despues abre solo lo que uses (p. ej. firewall-cmd --permanent --add-service=kdeconnect && firewall-cmd --reload)"
    firewall_report_exposed "$ports"
  elif [[ -n "$ports" ]]; then
    report_fail "zona por defecto $zone abre puertos enteros a cualquier red que llegue ($ports): quita cada uno con firewall-cmd --permanent --zone=$zone --remove-port=PUERTO/PROTO && firewall-cmd --reload"
    firewall_report_exposed "$ports"
  else
    report_pass "zona por defecto $zone no abre puertos sueltos"
  fi
  firewall_audit_icmp "$zone" "$target" "$ibi" "$blocks"
  firewall_audit_forward "$zone" "$forward" "$masq"
  firewall_audit_needs "$zone" "$target" "$services" "$ports"
  if [[ -n "$interfaces" ]]; then
    report_info "la zona $zone tiene asignada: $interfaces"
  fi
  if [[ "$zone" != "$FIREWALL_ZONE_FEDSEC" && "$zone" != "$FIREWALL_ZONE_DESKTOP" ]]; then
    report_info "para que entre solo lo que responde a lo que sale (target DROP, sin forward) y lo quede en trusted: fedsec install --apply firewall"
  fi
}

# usage: firewall_is_virtual INTERFAZ ZONA -> 0 si es de contenedores o maquinas
# virtuales (FIREWALL_VIRTUAL_ZONES, FIREWALL_VIRTUAL_RE)
firewall_is_virtual() {
  [[ " $FIREWALL_VIRTUAL_ZONES " == *" $2 "* || "$1" =~ $FIREWALL_VIRTUAL_RE ]]
}

# usage: firewall_nm_connection INTERFAZ -> perfil de NetworkManager activo en
# ella (vacio si NetworkManager no la lleva)
firewall_nm_connection() {
  local name
  command -v nmcli >/dev/null 2>&1 || return 0
  name=$(nmcli -g GENERAL.CONNECTION device show "$1" 2>/dev/null) || return 0
  [[ "$name" == -- ]] || printf '%s\n' "$name"
}

# usage: firewall_move_hint INTERFAZ ZONA -> como llevar la interfaz a ZONA: por
# su perfil de NetworkManager (connection.zone; vacio = la zona por defecto) o,
# si no tiene, con firewall-cmd
firewall_move_hint() {
  local conn
  conn=$(firewall_nm_connection "$1")
  if [[ -n "$conn" ]]; then
    printf 'nmcli connection modify "%s" connection.zone "%s"' "$conn" "$2"
  else
    printf 'firewall-cmd --permanent --zone=%s --change-interface=%s && firewall-cmd --reload' "${2:-$(firewall_default_zone)}" "$1"
  fi
}

# usage: firewall_audit_iface INTERFAZ ZONA TARGET "PUERTOS" "SERVICIOS"
# DEFECTO -> 1 si esa interfaz esta en una zona que no le toca
firewall_audit_iface() {
  local iface=$1 zone=$2 target=$3 ports=$4 services=$5 default=$6 detail=''
  [[ "$iface" != lo ]] || return 0
  if firewall_is_virtual "$iface" "$zone"; then
    report_info "$iface en la zona $zone: la crean Docker, libvirt o podman (o NetworkManager al compartir la conexion) para sus contenedores y maquinas virtuales; no es una red de fuera"
    return 0
  fi
  if [[ "$zone" == trusted || "$target" == ACCEPT ]]; then
    report_fail "$iface esta en la zona $zone (todo se acepta): por ahi no filtra nada. Pasala a la zona por defecto ($default): $(firewall_move_hint "$iface" '')"
    return 1
  fi
  [[ "$zone" != "$default" ]] || return 0
  if [[ -z "$ports$services" && ("$target" == DROP || "$target" == REJECT || "$target" == '%%REJECT%%') ]]; then
    report_info "$iface esta en la zona $zone (no deja entrar nada) y no en la de por defecto ($default)"
    return 0
  fi
  [[ -z "$ports" ]] || detail="abre $ports"
  [[ -z "$services" ]] || detail+="${detail:+; }servicios: $services"
  report_warn "$iface esta en la zona $zone${detail:+ ($detail)} y no en la de por defecto ($default): un perfil de red que fija su zona la mantiene aunque cambie la de por defecto. Pasala a la de por defecto: $(firewall_move_hint "$iface" '')"
  return 1
}

# usage: firewall_audit_active -> en que zona esta cada interfaz y red activa:
# ninguna (salvo lo) en trusted o con target ACCEPT, que es no tener
# cortafuegos en esa pata, y ninguna fuera de la zona por defecto (una conexion
# de NetworkManager con su propia zona, connection.zone, sigue en ella aunque
# cambie la de por defecto). Las de contenedores y maquinas virtuales son INFO
firewall_audit_active() {
  local zone kind value rec target ports services default iface bad=0 n=0
  if ! firewall_live; then
    report_skip "interfaces en cada zona: con --root, o sin firewall-cmd (dentro de un contenedor), no hay daemon al que preguntar"
    return 0
  fi
  default=$(firewall_default_zone)
  while IFS='|' read -r zone kind value; do
    rec=$(firewall_zone_data "$zone")
    target=$(cut -d'|' -f2 <<<"$rec")
    services=$(cut -d'|' -f3 <<<"$rec")
    ports=$(cut -d'|' -f4 <<<"$rec")
    if [[ "$kind" == interfaces ]]; then
      for iface in $value; do
        [[ "$iface" != lo ]] || continue
        n=$((n + 1))
        firewall_audit_iface "$iface" "$zone" "$target" "$ports" "$services" "$default" || bad=1
      done
      continue
    fi
    n=$((n + 1))
    if [[ "$zone" == trusted || "$target" == ACCEPT ]]; then
      report_warn "la zona $zone (todo se acepta) tiene como origen $value: lo que llegue desde ahi no se filtra, por cualquier interfaz. Si es la red de los contenedores de podman como root, la pone netavark y es lo esperado; si no: firewall-cmd --permanent --zone=$zone --remove-source=ORIGEN && firewall-cmd --reload"
      bad=1
    elif [[ "$zone" != "$default" && -n "$ports" ]]; then
      report_warn "la zona $zone abre puertos enteros ($ports) a lo que llega desde $value: firewall-cmd --permanent --zone=$zone --remove-port=PUERTO/PROTO && firewall-cmd --reload"
      bad=1
    fi
  done < <(firewall_active_zones)
  if ((n == 0)); then
    report_info "ninguna interfaz de red esta en una zona de firewalld: sin red conectada, o NetworkManager no le asigno zona (nmcli connection show)"
  elif ((bad == 0)); then
    report_pass "cada interfaz de red esta en la zona por defecto ($default) o en una de contenedores; ninguna en trusted"
  fi
}

# usage: firewall_audit_loopback -> lo (127.0.0.1, ::1) en la zona trusted.
# En la practica da igual: firewalld acepta todo lo que entra por lo antes de
# mirar zonas. Asignarla lo deja explicito (y "fedsec install firewall" lo hace)
firewall_audit_loopback() {
  local rec interfaces
  rec=$(firewall_zone_data trusted)
  interfaces=$(cut -d'|' -f5 <<<"$rec")
  if [[ " $interfaces " == *" lo "* ]]; then
    report_pass "lo en la zona trusted: el trafico del propio equipo (127.0.0.1, ::1) no se filtra"
  else
    report_info "lo no esta en la zona trusted: no cambia nada en la practica (firewalld acepta lo que entra por lo antes de mirar las zonas), pero no queda dicho en la configuracion. fedsec install --apply firewall la pone ahi"
  fi
}

# usage: firewall_audit_settings -> lo de firewalld.conf que cambia el
# resultado sin tocar ninguna zona: DropZone, IPv6_rpfilter, StrictForwardPorts
# y el modo panic
firewall_audit_settings() {
  local file drop rpf strict
  file=$(sysroot_path "$FIREWALL_CONF")
  drop=$(shell_conf_get "$file" DropZone)
  case "$drop" in
    '') ;;
    drop | block) report_pass "DropZone=$drop: lo que no encaja en ninguna zona se descarta" ;;
    trusted)
      report_fail "DropZone=trusted en $FIREWALL_CONF: el trafico que no encaja en ninguna zona se acepta. Ponlo en drop (o quita la linea: sin DropZone ya se descarta)"
      ;;
    *) report_info "DropZone=$drop: lo que no encaja en ninguna zona va a la zona $drop (comprueba que esa zona filtre)" ;;
  esac
  rpf=$(shell_conf_get "$file" IPv6_rpfilter)
  if [[ "${rpf,,}" == no ]]; then
    report_warn "IPv6_rpfilter=no en $FIREWALL_CONF: firewalld acepta paquetes IPv6 con un origen que no corresponde a la interfaz por la que llegan (suplantacion). Ponlo en strict (lo de serie)"
  fi
  # StrictForwardPorts es de firewalld 2.3: su firewalld.conf lo documenta
  if grep -qs 'StrictForwardPorts' "$file"; then
    strict=$(shell_conf_get "$file" StrictForwardPorts)
    if [[ "${strict,,}" == yes ]]; then
      report_pass "StrictForwardPorts=yes: lo que Docker o podman como root publican con -p no entra salvo que se abra en firewalld (firewall-cmd --add-forward-port)"
    elif docker_detected; then
      report_info "StrictForwardPorts=${strict:-no}: cada -p de Docker entra desde cualquier red sin pasar por la zona. Con yes firewalld lo rechaza, tambien desde el propio equipo: entonces se publica con firewall-cmd --add-forward-port (fedsec install firewall no lo pone con Docker instalado)"
    else
      report_info "StrictForwardPorts=${strict:-no}: lo que podman como root (o Docker) publique con -p entraria desde cualquier red sin pasar por la zona. fedsec install --apply firewall lo pone en yes (podman raiz-menos y toolbox no se ven afectados)"
    fi
  fi
  if firewall_live && [[ "$(firewall_cmd --query-panic)" == yes ]]; then
    report_warn "firewalld esta en modo panic: descarta TODO el trafico, el equipo se queda sin red. Sal con firewall-cmd --panic-off"
  fi
}

# usage: firewall_audit_ufw -> ufw y firewalld se pelean por las mismas cadenas.
# Fedora no trae ufw (esta en los repos, pero no en ninguna edicion): si lo hay
# lo instalo alguien. Encendido (ENABLED=yes o ufw.service) es un WARN; solo
# instalado y apagado, un INFO para quitarlo.
firewall_audit_ufw() {
  local conf enabled remove
  conf=$(sysroot_path "$FIREWALL_UFW_CONF")
  [[ -e "$conf" ]] || svc_exists "$FIREWALL_UFW_UNIT" || return 0
  enabled=$(shell_conf_get "$conf" ENABLED)
  remove=$(pkg_remove_hint ufw)
  if [[ "${enabled,,}" == yes ]] || svc_enabled "$FIREWALL_UFW_UNIT"; then
    report_warn "hay restos de ufw (/etc/ufw/ufw.conf, ENABLED=${enabled:-<sin definir>}): ufw y firewalld escriben los dos en las mismas cadenas del kernel y el que recarga despues borra las reglas del otro, sin avisar. En Fedora ufw sobra: $remove y borra /etc/ufw; deja firewalld como unico dueno (si de verdad quieres ufw, deshabilita firewalld primero)"
  else
    report_info "ufw esta instalado pero apagado: Fedora usa firewalld y no lo necesita. Quitalo para que nadie lo encienda por error: $remove"
  fi
}

# usage: firewall_docker_user_state -> que hay en la cadena DOCKER-USER:
#   filtrado      tiene al menos un DROP o REJECT
#   vacia         existe pero solo el RETURN de serie
#   ausente       no existe (Docker parado, o con iptables desactivado)
#   noleido       existe pero sin permiso de leerla (hace falta root)
#   sinherramienta  ni iptables ni nft en el sistema
# La cadena la crea dockerd, no firewalld: se pregunta a iptables (iptables-nft
# en Fedora, que es donde Docker las mete) y, si no esta, a nft. No se prueba a
# ciegas: si no se puede leer, se dice (noleido/sinherramienta), no se inventa.
# shortcut: la cadena se busca en la tabla "ip filter"; no se pudo probar contra
# un Docker real en el equipo donde se escribio esto, asi que si nft e iptables
# fallan sale SKIP en vez de un resultado falso.
firewall_docker_user_state() {
  local out='' rc=0
  if command -v iptables >/dev/null 2>&1; then
    out=$(iptables -S DOCKER-USER 2>&1) || rc=$?
  elif command -v nft >/dev/null 2>&1; then
    # vista nft de la misma tabla: si iptables no esta, nft la lista igual
    out=$(nft list chain ip filter DOCKER-USER 2>&1) || rc=$?
  else
    printf 'sinherramienta\n'
    return 0
  fi
  if ((rc)); then
    case "$out" in
      *"No chain/target/match by that name"* | *"does not exist"* | *"No such file or directory"*)
        printf 'ausente\n'
        ;;
      *) printf 'noleido\n' ;;
    esac
    return 0
  fi
  if grep -qE -- '-j (DROP|REJECT)|(^|[[:space:]])(drop|reject)([[:space:]]|$)' <<<"$out"; then
    printf 'filtrado\n'
  else
    printf 'vacia\n'
  fi
}

# usage: firewall_audit_docker -> D1: los "-p" de Docker no pasan por la zona
firewall_audit_docker() {
  local state zone
  if ! docker_detected; then
    report_skip "sin Docker: no hay puertos publicados que se salten la zona de firewalld (podman raiz-menos no tiene este agujero)"
    return 0
  fi
  zone=$(firewall_default_zone)
  state=$(firewall_docker_user_state)
  case "$state" in
    filtrado)
      report_pass "la cadena DOCKER-USER filtra el trafico de los contenedores antes que las reglas de Docker (los -p no llegan a cualquier red)"
      ;;
    vacia | ausente)
      report_warn "cada \"docker run -p 8080:80\" abre ese puerto a cualquier red que llegue al equipo: Docker redirige en sus propias cadenas (nat/PREROUTING y FORWARD) antes que firewalld, asi que la zona $zone no filtra lo publicado. La cadena DOCKER-USER es donde se frena (aqui: $state). Publica solo en local (-p 127.0.0.1:8080:80, o \"ip\": \"127.0.0.1\" en /etc/docker/daemon.json) y, si algo tiene que salir a la red, filtra antes en DOCKER-USER. Docker tambien escribe sus reglas de IPv6: revisa las dos familias. Desde firewalld 2.3, StrictForwardPorts=yes en $FIREWALL_CONF lo cierra entero (rechaza lo que Docker redirige, tambien desde el propio equipo)"
      ;;
    noleido)
      report_skip "no se puede leer la cadena DOCKER-USER sin root (iptables -S DOCKER-USER): si esta vacia, cada -p abre el puerto a cualquier red"
      ;;
    *)
      report_skip "ni iptables ni nft instalados: no se puede ver si DOCKER-USER filtra algo (con Docker en marcha no deberia pasar; comprueba iptables -S DOCKER-USER)"
      ;;
  esac
  report_info "para lo que no necesita root, podman raiz-menos es la opcion: rootlessport abre el puerto como tu usuario, sin escribir cadenas del kernel, y el puerto queda sujeto a la zona de firewalld (que no lo abre si no lo declaras). Docker necesita root y escribe sus propias cadenas: el agujero de arriba es suyo"
}

# usage: firewall_audit -> seccion firewall del informe (solo lectura)
firewall_audit() {
  section "Firewall (firewalld)"
  # en el shell de la seccion: las consultas van dentro de $(...) y no la guardarian
  FIREWALL_ZONES_CACHE=''
  if firewall_live && [[ "$(firewall_state)" == running ]]; then FIREWALL_ZONES_CACHE=$(firewall_zones_live); fi
  firewall_audit_service
  firewall_audit_zone
  firewall_audit_settings
  firewall_audit_active
  firewall_audit_loopback
  firewall_audit_ufw
  firewall_audit_docker
}

# --- fedsec install firewall -------------------------------------------------

# usage: firewall_installed -> 0 si esta firewalld (su unidad o sus zonas)
firewall_installed() {
  svc_exists firewalld.service || [[ -d "$(sysroot_path "$FIREWALL_ZONES_LIB")" ]]
}

# usage: firewall_trusted_zone DESTINO CONFIGS -> trusted.xml con lo dentro:
# el de /etc si ya lo hay (se conserva lo que tenga) o el de serie de
# /usr/lib/firewalld/zones; sin ninguno, uno equivalente
firewall_trusted_zone() {
  local src=$1
  [[ -r "$src" ]] || src=$(sysroot_path "$FIREWALL_ZONES_LIB/trusted.xml")
  if [[ ! -r "$src" ]]; then
    printf '%s\n' '<?xml version="1.0" encoding="utf-8"?>' '<zone target="ACCEPT">' \
      '  <short>Trusted</short>' '  <description>All network connections are accepted.</description>' \
      '  <interface name="lo"/>' '  <forward/>' '</zone>'
    return 0
  fi
  if grep -qE '<interface[[:space:]]+name="lo"' "$src"; then
    cat -- "$src"
    return 0
  fi
  # delante del ultimo </zone>: en su propia linea si va solo (lo de serie)
  awk '
    { line[NR] = $0 }
    /<\/zone>/ { last = NR }
    END {
      for (i = 1; i <= NR; i++) {
        if (i == last) {
          if (line[i] ~ /^[[:space:]]*<\/zone>[[:space:]]*$/) print "  <interface name=\"lo\"/>"
          else sub(/<\/zone>/, "<interface name=\"lo\"/></zone>", line[i])
        }
        print line[i]
      }
    }' "$src"
}

# usage: firewall_conf_settings FIREWALLD_CONF -> "clave<TAB>valor" para
# conf_edit_settings. StrictForwardPorts solo si este firewalld lo conoce (su
# firewalld.conf lo documenta: 2.3 o posterior) y no hay Docker: con el, cada
# -p dejaria de funcionar tambien desde el propio equipo
firewall_conf_settings() {
  printf 'DefaultZone\t%s\n' "$FIREWALL_ZONE_FEDSEC"
  if grep -qs 'StrictForwardPorts' "$1" && ! docker_detected; then
    printf 'StrictForwardPorts\tyes\n'
  fi
}

# usage: firewall_edit_conf DESTINO CONFIGS -> firewalld.conf con la zona de
# fedsec por defecto (lo anterior queda comentado)
firewall_edit_conf() {
  firewall_conf_settings "$1" | conf_edit_settings "$1" = "$FIREWALL_NOTE"
}

# usage: firewall_over_ssh -> 0 si fedsec corre dentro de una sesion SSH: por
# el entorno o, si la herramienta con la que se paso a root lo ha limpiado,
# por los procesos padre (sshd o sshd-session)
firewall_over_ssh() {
  local pid=$$ comm ppid n=0
  [[ -z "${SSH_CONNECTION:-}${SSH_CLIENT:-}" ]] || return 0
  while ((pid > 1 && n < 64)); do
    comm=$(cat -- "$FEDSEC_PROC/$pid/comm" 2>/dev/null) || return 1
    [[ "$comm" != sshd* ]] || return 0
    ppid=$(awk '$1 == "PPid:" { print $2 }' "$FEDSEC_PROC/$pid/status" 2>/dev/null) || return 1
    [[ "$ppid" =~ ^[0-9]+$ ]] || return 1
    pid=$ppid
    n=$((n + 1))
  done
  return 1
}

# usage: firewall_precheck CONFIGS -> no deja aplicar la zona por SSH si la que
# va a quedar no deja entrar por SSH (salvo --force): esta sesion seguiria,
# pero una nueva no
firewall_precheck() {
  local zone
  is_live_system || return 0
  ((INSTALL_FORCE)) && return 0
  firewall_over_ssh || return 0
  zone=$(sysroot_path "$FIREWALL_FEDSEC_XML")
  [[ -r "$zone" ]] || zone="$1/firewalld-fedsec.xml"
  if grep -qsE '<service[[:space:]]+name="ssh"' "$zone"; then return 0; fi
  die "estas conectado por SSH y la zona $FIREWALL_ZONE_FEDSEC no deja abrir conexiones nuevas desde fuera, SSH incluido: esta sesion sigue, pero si se corta no podras volver a entrar. Hazlo desde la consola, o con --force si tienes otra forma de entrar (despues, para SSH: firewall-cmd --permanent --zone=$FIREWALL_ZONE_FEDSEC --add-service=ssh && firewall-cmd --reload)"
}

# usage: firewall_nm_running -> 0 si NetworkManager responde a nmcli
firewall_nm_running() {
  command -v nmcli >/dev/null 2>&1 && is_live_system &&
    [[ "$(nmcli -t -f RUNNING general 2>/dev/null)" == running ]]
}

# usage: firewall_nm_plan -> perfiles de NetworkManager cuya zona no es la que
# les toca, "uuid|tipo|zona|zona buena|nombre" (con "|": con tabuladores, read
# se comeria la zona vacia): el de lo, en
# trusted; los demas sin zona propia (connection.zone vacia: siguen a la zona
# por defecto, la de fedsec). Una zona propia la mantiene aunque cambie la de
# por defecto: NetworkManager se la pide a firewalld en cada conexion
firewall_nm_plan() {
  local uuid type zone want id
  firewall_nm_running || return 0
  while IFS=: read -r uuid type; do
    [[ -n "$uuid" ]] || continue
    zone=$(nmcli -g connection.zone connection show "$uuid" 2>/dev/null) || continue
    if [[ "$type" == loopback ]]; then
      want=trusted
    else
      want=''
      [[ -n "$zone" && "$zone" != "$FIREWALL_ZONE_FEDSEC" ]] || continue
    fi
    [[ "$zone" != "$want" ]] || continue
    id=$(nmcli -g connection.id connection show "$uuid" 2>/dev/null) || id=$uuid
    printf '%s|%s|%s|%s|%s\n' "$uuid" "$type" "$zone" "$want" "$id"
  done < <(nmcli -t -f UUID,TYPE connection show 2>/dev/null)
}

# usage: firewall_preview -> lo que "install --apply firewall" haria fuera de
# los ficheros (perfiles de NetworkManager), para la simulacion
firewall_preview() {
  local uuid type zone want id
  while IFS='|' read -r uuid type zone want id; do
    log_info "  ~ perfil de red \"$id\" ($type): zona ${zone:-<por defecto>} -> ${want:-<por defecto>} (con nmcli, al aplicar)"
  done < <(firewall_nm_plan)
}

# usage: firewall_apply_nm -> cada perfil de NetworkManager en su zona. Con
# nmcli: el cambio vale ya en la conexion activa y queda en el perfil. No es un
# fichero de fedsec: se imprime la orden que lo deshace
firewall_apply_nm() {
  local uuid type zone want id
  while IFS='|' read -r uuid type zone want id; do
    if nmcli connection modify "$uuid" connection.zone "$want" >/dev/null 2>&1; then
      log_info "  perfil de red \"$id\" ($type): zona ${zone:-<por defecto>} -> ${want:-<por defecto>}. Deshacer: nmcli connection modify $uuid connection.zone '$zone'"
    else
      log_error "no se pudo cambiar la zona del perfil de red \"$id\": nmcli connection modify $uuid connection.zone '$want'"
    fi
  done < <(firewall_nm_plan)
}

# usage: firewall_apply CHANGED -> en caliente: recarga firewalld si cambio algo,
# pone cada perfil de red en su zona, lo en trusted y dice como queda
firewall_apply() {
  local changed=$1 zone
  if [[ "$(firewall_state)" != running ]]; then
    log_info "  firewalld no esta en marcha: la zona $FIREWALL_ZONE_FEDSEC aplica al arrancarlo ($(svc_hint firewalld))"
    return 0
  fi
  if ((changed)); then
    if ! timeout 120 firewall-cmd --reload >/dev/null 2>&1; then
      log_error "firewall-cmd --reload falla: firewalld sigue con las reglas de antes. Mira journalctl -u firewalld; para volver atras: fedsec restore firewall"
      return 0
    fi
    FIREWALL_ZONES_CACHE=''
    log_info "  firewalld recargado: zona por defecto $(firewall_default_zone). Las conexiones ya abiertas siguen"
  fi
  firewall_apply_nm
  zone=$(firewall_cmd --get-zone-of-interface=lo) || zone=''
  if [[ "$zone" != trusted ]] && firewall_cmd --zone=trusted --change-interface=lo >/dev/null; then
    log_info "  lo -> trusted (${zone:-sin zona} hasta ahora)"
  fi
  log_info "  zonas en uso (firewall-cmd --get-active-zones):"
  { firewall_cmd --get-active-zones || true; } | sed 's/^/      /'
  ((changed)) || return 0
  log_info "  entra solo lo que responde a lo que sale. Lo que tenga que entrar (KDE Connect, mDNS, SSH...): firewall-cmd --permanent --zone=$FIREWALL_ZONE_FEDSEC --add-service=SERVICIO && firewall-cmd --reload (fedsec audit --only firewall dice cual usas). Para volver atras: fedsec restore firewall && firewall-cmd --reload"
}
