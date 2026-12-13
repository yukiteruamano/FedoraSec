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
# No escribe nada: imprime los "firewall-cmd --permanent ..." con los que se
# quita un servicio, pero no los ejecuta (fedsec no tiene "install firewall";
# cambiar la zona por defecto es una decision del usuario y se hace a mano).
#
# Depende de svc_exists, svc_enabled, svc_enabled_any, svc_active, svc_hint y
# pkg_remove_hint (lib/platform.sh), sysroot_path, shell_conf_get,
# is_live_system, has_runtime, report_* (lib/common.sh), services_listeners
# (lib/services.sh) y docker_detected (lib/docker.sh).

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

# usage: firewall_zone_record ZONA -> "zona|target|servicios|puertos|interfaces"
# del XML (target vacio = el "default" de firewalld: deniega salvo lo declarado)
firewall_zone_record() {
  local zone=$1 file target services ports interfaces
  file=$(firewall_zone_xml_file "$zone")
  [[ -n "$file" ]] || return 0
  target=$(sed -n 's/.*<zone[^>]*target="\([^"]*\)".*/\1/p' "$file" | head -n1)
  services=$({ grep -oE '<service[[:space:]]+name="[^"]+"' "$file" || true; } |
    sed 's/.*name="//; s/"$//' | tr '\n' ' ' | sed 's/ *$//')
  # protocolo y puerto pueden ir en cualquier orden en el XML
  ports=$({ grep -oE '<port[^>]*>' "$file" || true; } | while IFS= read -r tag; do
    printf '%s/%s\n' "$(sed -n 's/.*[^a-z]port="\([^"]*\)".*/\1/p' <<<"$tag")" \
      "$(sed -n 's/.*protocol="\([^"]*\)".*/\1/p' <<<"$tag")"
  done | tr '\n' ' ' | sed 's/ *$//')
  interfaces=$({ grep -oE '<interface[[:space:]]+name="[^"]+"' "$file" || true; } |
    sed 's/.*name="//; s/"$//' | tr '\n' ' ' | sed 's/ *$//')
  printf '%s|%s|%s|%s|%s\n' "$zone" "$target" "$services" "$ports" "$interfaces"
}

# usage: firewall_zones_xml -> registros de todas las zonas, desde los XML
firewall_zones_xml() {
  local zone
  while read -r zone; do
    firewall_zone_record "$zone"
  done < <(firewall_zone_names)
}

# usage: firewall_zones_live -> registros de todas las zonas, de --list-all-zones
firewall_zones_live() {
  firewall_cmd --list-all-zones | awk '
    function trim(s) { sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s); return s }
    /^[^[:space:]]/ { if (z != "") print z "|" t "|" s "|" p "|" i
                      z = $1; t = ""; s = ""; p = ""; i = ""; next }
    $1 == "target:" { t = $2 }
    $1 == "services:" { s = trim(substr($0, index($0, ":") + 1)) }
    $1 == "ports:" { p = trim(substr($0, index($0, ":") + 1)) }
    $1 == "interfaces:" { i = trim(substr($0, index($0, ":") + 1)) }
    END { if (z != "") print z "|" t "|" s "|" p "|" i }'
}

# usage: firewall_zones -> registros de las zonas (en vivo manda el daemon)
firewall_zones() {
  if firewall_live; then
    firewall_zones_live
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

# usage: firewall_audit_zone -> la zona por defecto: target y lo que declara
firewall_audit_zone() {
  local zone rec target services ports interfaces svc badsvc='' nbad=0
  zone=$(firewall_default_zone)
  rec=$(firewall_zone_data "$zone")
  if [[ -z "$rec" ]]; then
    report_skip "zona por defecto $zone: firewalld no la documenta (no hay $FIREWALL_ZONES_ETC/$zone.xml ni $FIREWALL_ZONES_LIB/$zone.xml); revisala con firewall-cmd --info-zone=$zone"
    return 0
  fi
  IFS='|' read -r _ target services ports interfaces <<<"$rec"
  if [[ "$zone" == trusted ]]; then
    report_fail "zona por defecto trusted (target ACCEPT): acepta todo lo que llega, el equipo esta sin cortafuegos. Vuelve a una zona que filtre: firewall-cmd --set-default-zone=public"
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
    report_fail "zona por defecto $zone, la de serie de Fedora Workstation, KDE, Silverblue y Kinoite: deja pasar $ports, asi que solo filtra los puertos 1-1024. Cualquier programa que escuche en la red por encima del 1024 (KDE Connect, LLMNR, servidores de desarrollo, juegos...) queda al alcance de cualquier red a la que te conectes, tambien una Wi-Fi publica. Pasa a public (solo ssh, mdns y dhcpv6-client): firewall-cmd --set-default-zone=public, y abre despues solo lo que uses (p. ej. firewall-cmd --permanent --zone=public --add-service=kdeconnect && firewall-cmd --reload)"
    firewall_report_exposed "$ports"
  elif [[ -n "$ports" ]]; then
    report_fail "zona por defecto $zone abre puertos enteros a cualquier red que llegue ($ports): quita cada uno con firewall-cmd --permanent --zone=$zone --remove-port=PUERTO/PROTO && firewall-cmd --reload"
    firewall_report_exposed "$ports"
  else
    report_pass "zona por defecto $zone no abre puertos sueltos"
  fi
  if [[ -n "$interfaces" ]]; then
    report_info "la zona $zone tiene asignada: $interfaces"
  fi
}

# usage: firewall_audit_active -> ninguna interfaz ni red de confianza: eso es
# la zona trusted (o un target ACCEPT), es decir, sin cortafuegos en esa pata.
# Tampoco una zona activa que no es la de por defecto y abre puertos enteros:
# una conexion de NetworkManager con su propia zona (connection.zone) sigue en
# ella aunque cambie la zona por defecto
firewall_audit_active() {
  local zone kind value rec target ports default bad=0 n=0 cmd
  if ! firewall_live; then
    report_skip "interfaces en cada zona: con --root, o sin firewall-cmd (dentro de un contenedor), no hay daemon al que preguntar"
    return 0
  fi
  default=$(firewall_default_zone)
  while IFS='|' read -r zone kind value; do
    n=$((n + 1))
    rec=$(firewall_zone_data "$zone")
    target=$(cut -d'|' -f2 <<<"$rec")
    ports=$(cut -d'|' -f4 <<<"$rec")
    cmd='--change-interface=INTERFAZ'
    [[ "$kind" == sources ]] && cmd='--change-source=ORIGEN'
    if [[ "$zone" == trusted || "$target" == ACCEPT ]]; then
      report_fail "la zona $zone (todo se acepta) tiene $kind: $value; por ahi no filtra nada. Pasala a public: firewall-cmd --zone=public $cmd"
      bad=1
    elif [[ "$zone" != "$default" && -n "$ports" ]]; then
      report_warn "la zona $zone abre puertos enteros ($ports) y tiene $kind: $value, aunque no es la zona por defecto: lo que escuche por ahi queda expuesto. Pasala a public (firewall-cmd --zone=public $cmd; si es una conexion de NetworkManager: nmcli connection modify CONEXION connection.zone public)"
      bad=1
    fi
  done < <(firewall_active_zones)
  if ((n == 0)); then
    report_info "ninguna interfaz esta en una zona de firewalld: sin red conectada, o NetworkManager no le asigno zona (nmcli connection show)"
  elif ((bad == 0)); then
    report_pass "ninguna interfaz ni red esta en la zona trusted ni en otra zona que abra puertos enteros"
  fi
}

# usage: firewall_audit_settings -> DropZone y modo panic de firewalld.conf:
# los dos cambian el resultado sin tocar ninguna zona
firewall_audit_settings() {
  local file drop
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
      report_warn "cada \"docker run -p 8080:80\" abre ese puerto a cualquier red que llegue al equipo: Docker redirige en sus propias cadenas (nat/PREROUTING y FORWARD) antes que firewalld, asi que la zona $zone no filtra lo publicado. La cadena DOCKER-USER es donde se frena (aqui: $state). Publica solo en local (-p 127.0.0.1:8080:80, o \"ip\": \"127.0.0.1\" en /etc/docker/daemon.json) y, si algo tiene que salir a la red, filtra antes en DOCKER-USER. Docker tambien escribe sus reglas de IPv6: revisa las dos familias"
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
  firewall_audit_service
  firewall_audit_zone
  firewall_audit_settings
  firewall_audit_active
  firewall_audit_ufw
  firewall_audit_docker
}
