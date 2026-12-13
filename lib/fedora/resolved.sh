# shellcheck shell=bash
# DNS de Fedora: systemd-resolved, no el dnsmasq de NetworkManager. Todo nombre
# pasa por 127.0.0.53 (/etc/resolv.conf -> /run/systemd/resolve/stub-resolv.conf)
# y es resolved quien valida DNSSEC, cifra y cachea. Se configura con drop-ins en
# /etc/systemd/resolved.conf.d/ (gana el ultimo valor de cada clave); el de este
# proyecto es 90-fedsec.conf (configs/resolved-fedsec.conf).
#
# AVISO HONESTO: dnsmasq tenia stop-dns-rebind, que descartaba las respuestas de
# Internet con IPs privadas (una web que apunta su dominio a 127.0.0.1 o a tu
# LAN y, desde el navegador, habla con lo que tengas ahi: bases de datos, paneles,
# el router). systemd-resolved NO tiene equivalente: nada filtra esas respuestas.
# Lo que protege de verdad es DNSSEC=yes (una respuesta falsificada no valida y
# un dominio sin firmar no puede suplantar a uno firmado) y no usar como DNS el
# del router ni uno de la LAN, que pueden devolver lo que quieran. Un dominio
# interno que resuelva a IPs privadas servido por un DNS local que no valide
# DNSSEC sigue siendo el punto debil, y no hay configuracion que lo arregle.
#
# Depende de svc_exists, svc_enabled (lib/platform.sh), shell_conf_get,
# sysroot_path, is_live_system, relabel, report_* (lib/common.sh) y de
# nm_conf_get (lib/netmgr.sh).

readonly RESOLVED_CONF=/etc/systemd/resolved.conf
readonly RESOLVED_CONF_DIR=/etc/systemd/resolved.conf.d
# shellcheck disable=SC2034  # lo lee install_targets (lib/install.sh)
readonly RESOLVED_DROPIN=$RESOLVED_CONF_DIR/90-fedsec.conf
readonly RESOLVED_STUB_ADDR=127.0.0.53
readonly RESOLVED_STUB_CONF=/run/systemd/resolve/stub-resolv.conf

# usage: resolved_conf_files -> resolved.conf y sus drop-ins, en el orden en que
# los lee systemd (el ultimo valor de cada clave es el que vale)
resolved_conf_files() {
  local file
  local -a dropins=()
  file=$(sysroot_path "$RESOLVED_CONF")
  if [[ -r "$file" ]]; then printf '%s\n' "$file"; fi
  for file in "$(sysroot_path "$RESOLVED_CONF_DIR")"/*.conf; do
    if [[ -r "$file" ]]; then dropins+=("$file"); fi
  done
  ((${#dropins[@]})) || return 0
  printf '%s\n' "${dropins[@]}" | LC_ALL=C sort
}

# usage: resolved_conf_get CLAVE -> valor efectivo (gana el ultimo fichero);
# vacio si no la fija nadie
resolved_conf_get() {
  local value='' file current
  while read -r file; do
    current=$(shell_conf_get "$file" "$1")
    if [[ -n "$current" ]]; then value=$current; fi
  done < <(resolved_conf_files)
  printf '%s\n' "$value"
}

# usage: resolved_bool VALOR -> yes | no | otro (systemd acepta true/false, 1/0)
resolved_bool() {
  case "${1,,}" in
    yes | true | 1) printf 'yes\n' ;;
    no | false | 0) printf 'no\n' ;;
    *) printf '%s\n' "${1,,}" ;;
  esac
}

# usage: resolved_conf_value CLAVE VALOR_DE_SYSTEMD -> valor efectivo (booleanos
# como yes/no), o el de systemd si nadie lo fija
resolved_conf_value() {
  local value
  value=$(resolved_conf_get "$1")
  if [[ -z "$value" ]]; then value=$2; fi
  resolved_bool "$value"
}

# usage: resolved_resolv_state -> stub (resolv.conf es el enlace al stub o lleva
# nameserver 127.0.0.53) | external (apunta a otros servidores) | missing
resolved_resolv_state() {
  local file target
  file=$(sysroot_path /etc/resolv.conf)
  if [[ -L "$file" ]]; then
    target=$(readlink -f -- "$file" 2>/dev/null) || target=''
    if [[ "${target#"$FEDSEC_SYSROOT"}" == "$RESOLVED_STUB_CONF" ]]; then
      printf 'stub\n'
      return 0
    fi
  fi
  if [[ ! -r "$file" ]]; then
    printf 'missing\n'
    return 0
  fi
  if grep -qE "^nameserver[[:space:]]+$RESOLVED_STUB_ADDR([[:space:]]|$)" "$file"; then
    printf 'stub\n'
    return 0
  fi
  printf 'external\n'
}

# usage: resolved_resolv_nameservers -> servidores de /etc/resolv.conf en una linea
resolved_resolv_nameservers() {
  local file
  file=$(sysroot_path /etc/resolv.conf)
  [[ -r "$file" ]] || return 0
  awk '$1 == "nameserver" { printf "%s ", $2 }' "$file"
}

# usage: resolved_audit_unit -> systemd-resolved esta y arranca con el sistema
resolved_audit_unit() {
  if ! svc_exists systemd-resolved.service; then
    report_fail "systemd-resolved no esta instalado (paquete systemd-resolved): es el resolver de Fedora y sin el no hay stub en 127.0.0.53. Instalalo y activalo: systemctl enable --now systemd-resolved"
    return 0
  fi
  if ! svc_enabled systemd-resolved.service; then
    report_fail "systemd-resolved no arranca con el sistema: el stub de 127.0.0.53 falta y /etc/resolv.conf apunta a un fichero que nadie rellena. Activalo: systemctl enable --now systemd-resolved"
    return 0
  fi
  report_pass "systemd-resolved instalado y habilitado: es quien resuelve los nombres del equipo"
}

# usage: resolved_audit_resolv_conf -> /etc/resolv.conf sigue llevando al stub de
# resolved (o a otros servidores, y entonces resolved no esta en el camino)
resolved_audit_resolv_conf() {
  local state servers
  state=$(resolved_resolv_state)
  servers=$(resolved_resolv_nameservers)
  case "$state" in
    stub)
      report_pass "/etc/resolv.conf usa el stub de systemd-resolved (nameserver $RESOLVED_STUB_ADDR): todo nombre pasa por su DNSSEC, su cifrado y su cache"
      ;;
    missing)
      report_fail "/etc/resolv.conf no existe ni se puede leer: las aplicaciones no tienen a quien preguntar. Lo normal en Fedora es un enlace al stub: ln -sf $RESOLVED_STUB_CONF /etc/resolv.conf"
      ;;
    *)
      report_warn "/etc/resolv.conf apunta a servidores externos (${servers% }): systemd-resolved no esta en el camino, asi que su configuracion (DNSSEC, DNSOverTLS, cache) no se aplica a nada. Lo normal en Fedora es el enlace a $RESOLVED_STUB_CONF (lo repone systemctl restart systemd-resolved)"
      ;;
  esac
}

# usage: resolved_audit_settings -> DNSSEC, DNSOverTLS, cache y multidifusion
# efectivos (resolved.conf mas sus drop-ins)
resolved_audit_settings() {
  local dnssec tls cache llmnr mdns stub state
  dnssec=$(resolved_conf_value DNSSEC no)
  tls=$(resolved_conf_value DNSOverTLS no)
  cache=$(resolved_conf_value Cache yes)
  llmnr=$(resolved_conf_value LLMNR resolve)
  mdns=$(resolved_conf_value MulticastDNS no)
  stub=$(resolved_conf_value DNSStubListener yes)
  state=$(resolved_resolv_state)

  case "$dnssec" in
    yes)
      report_pass "DNSSEC=yes: cada respuesta se valida aqui; una falsificada (o un DNS de tu LAN que invente nombres firmados) no se acepta"
      ;;
    allow-downgrade)
      report_warn "DNSSEC=allow-downgrade: valida si el DNS firma, pero acepta sin validar lo que venga de un DNS que no firma. DNSSEC=yes si tu DNS valida (Cloudflare, Quad9); con el del router, allow-downgrade"
      ;;
    *)
      # WARN y no FAIL: es el valor de serie de Fedora, y DNSSEC=yes en
      # systemd-resolved falla con muchos DNS de router y portales cautivos
      report_warn "DNSSEC=$dnssec: no se valida ninguna respuesta, y un DNS del router o de tu LAN puede devolver cualquier nombre. DNSSEC=yes en $RESOLVED_DROPIN (fedsec install --apply dns) si tu DNS valida (Quad9, Cloudflare); con el del router, DNSSEC=allow-downgrade"
      ;;
  esac
  # DNSSEC no protege del DNS rebinding: el dominio del atacante puede estar
  # bien firmado y apuntar a 192.168.x.x. Se dice siempre, con o sin DNSSEC.
  report_info "systemd-resolved no tiene el stop-dns-rebind de dnsmasq: nada descarta las respuestas de Internet que apuntan a 127.0.0.1 o a tu LAN, que es por donde una web habla con tus servicios locales. DNSSEC no lo evita (el dominio del atacante puede estar firmado); lo que protege es que esos servicios pidan autenticacion y que el navegador bloquee el acceso a la red privada"

  case "$tls" in
    yes) report_pass "DNSOverTLS=yes: exige DNS-over-TLS con certificado valido a todos los servidores" ;;
    opportunistic)
      report_pass "DNSOverTLS=opportunistic: cifra si el DNS lo soporta y sigue en claro si no (los DNS de la LAN y el del router se quedan como estaban)"
      ;;
    *)
      report_warn "DNSOverTLS=$tls: las consultas van sin cifrar por tu red y por Internet, y quien este en el camino las lee y puede contestar. DNSOverTLS=opportunistic no rompe nada"
      ;;
  esac

  case "$cache" in
    yes) report_pass "Cache=yes: cada nombre repetido sale de la cache (menos consultas, menos latencia; con DNSSEC el ahorro es mayor)" ;;
    no-negative) report_warn "Cache=$cache: solo se cachean las respuestas con datos y cada nombre inexistente vuelve a salir a la red. Cache=yes si no hay motivo para lo contrario" ;;
    *) report_warn "Cache=$cache: cada nombre sale a la red. Cache=yes, salvo que midas algo que lo desaconseje" ;;
  esac

  if [[ "$(resolved_bool "$stub")" == no ]]; then
    report_warn "DNSStubListener=no: nadie escucha en $RESOLVED_STUB_ADDR, asi que /etc/resolv.conf no puede llevar al stub y las aplicaciones hablan directas con el DNS de la red sin DNSSEC ni cache de resolved"
  elif [[ "$state" != stub ]]; then
    report_info "el stub escucha en $RESOLVED_STUB_ADDR (DNSStubListener=$stub) pero /etc/resolv.conf no lo usa: esta configuracion no llega a las aplicaciones"
  fi

  if [[ "$(resolved_bool "$llmnr"),$(resolved_bool "$mdns")" == no,no ]]; then
    report_pass "LLMNR=no y MulticastDNS=no: el equipo no publica su nombre ni pregunta por nombres por multidifusion en cualquier red a la que se conecte (avahi, si esta instalado, sigue dando mDNS a quien lo pida)"
  else
    report_warn "LLMNR=$llmnr y MulticastDNS=$mdns: se resuelven nombres por multidifusion en cualquier red a la que te conectes (y con yes el equipo publica el suyo). LLMNR=no y MulticastDNS=no en $RESOLVED_DROPIN si no los usas: avahi cubre impresoras y equipos de la LAN"
  fi
}

# usage: resolvectl status | resolved_status_parse -> una linea por enlace con
# servidores: "ENLACE<TAB>SERVIDORES<TAB>PROTOCOLOS". Los protocolos pueden venir
# partidos en dos lineas (+DNSOverTLS / DNSSEC=...): se juntan.
resolved_status_parse() {
  awk '
    /^Global$/ { sec = "global"; next }
    /^Link [0-9]+ \(/ {
      sec = $0
      sub(/^Link [0-9]+ \(/, "", sec)
      sub(/\)[[:space:]]*$/, "", sec)
      next
    }
    {
      line = $0
      sub(/^[[:space:]]+/, "", line)
      if (line ~ /^DNS Servers:/) {
        value = line
        sub(/^DNS Servers:[[:space:]]*/, "", value)
        if (!(sec in dns)) order[++n] = sec
        dns[sec] = value
      } else if (line ~ /^Protocols:/ ||
        line ~ /^(LLMNR=|[+-](mDNS|DNSOverTLS|LLMNR|DefaultRoute)|DNSSEC=)/) {
        proto[sec] = proto[sec] " " line
      }
    }
    END {
      for (i = 1; i <= n; i++) {
        p = proto[order[i]]
        sub(/^[[:space:]]+/, "", p)
        sub(/^Protocols:[[:space:]]*/, "", p)
        print order[i] "\t" dns[order[i]] "\t" p
      }
    }'
}

# usage: resolved_lan_name -> nombre con dominio del equipo (vacio si no tiene:
# sin punto no es un nombre de la LAN)
resolved_lan_name() {
  local name=''
  if is_live_system && command -v hostname >/dev/null 2>&1; then
    name=$(hostname -f 2>/dev/null) || name=''
  fi
  if [[ -z "$name" ]]; then
    name=$(cat -- "$(sysroot_path /etc/hostname)" 2>/dev/null) || name=''
  fi
  if [[ "$name" == *.* ]]; then printf '%s\n' "$name"; fi
}

# usage: resolved_audit_query NOMBRE ETIQUETA -> resolvectl query (solo lectura);
# sin red no es un fallo del equipo
resolved_audit_query() {
  local name=$1 label=$2 out='' rc=0
  out=$(resolvectl query --legend=no "$name" 2>&1) || rc=$?
  if ((rc == 0)); then
    report_pass "$label: $name resuelve ($(head -n1 <<<"$out" | tr -s ' '))"
    return 0
  fi
  case "$out" in
    *"All attempts to contact"* | *"Network is unreachable"* | *"No such device"*)
      report_skip "$label: sin red, no se puede comprobar $name"
      return 0
      ;;
  esac
  report_warn "$label: $name no resuelve ($(tr '\n' ' ' <<<"$out")): mira los servidores que usa (resolvectl status) y, si es un nombre de tu red, el DNS que lo sirve"
}

# usage: resolved_audit_live -> lo que solo se ve con el sistema en marcha:
# resolvectl status por enlace y dos consultas de prueba
resolved_audit_live() {
  local status summary link servers protocols lan total=0 tls_on=0
  if ! is_live_system; then
    report_skip "systemd-resolved en marcha (resolvectl status y consultas de prueba): con --root no se ejecuta"
    return 0
  fi
  if ! command -v resolvectl >/dev/null 2>&1; then
    report_skip "resolvectl no esta instalado: no se puede mirar como resuelve systemd-resolved ahora mismo"
    return 0
  fi
  if ! status=$(resolvectl status 2>&1); then
    report_warn "resolvectl status falla: systemd-resolved no responde ($(tr '\n' ' ' <<<"$status")). Arrancalo: systemctl enable --now systemd-resolved"
    return 0
  fi
  summary=$(resolved_status_parse <<<"$status")
  if [[ -z "$summary" ]]; then
    report_skip "resolvectl status no da ningun enlace con servidores DNS (sin red o sin conexion activa)"
    return 0
  fi
  while IFS=$'\t' read -r link servers protocols; do
    report_info "$link: DNS $servers ($protocols)"
  done <<<"$summary"
  while IFS=$'\t' read -r link servers protocols; do
    total=$((total + 1))
    if [[ "$protocols" == *+DNSOverTLS* ]]; then tls_on=$((tls_on + 1)); fi
  done <<<"$summary"
  if ((tls_on == total)); then
    report_pass "las consultas van cifradas en los $total enlaces con DNS (DNS-over-TLS)"
  fi
  resolved_audit_query fedoraproject.org "nombre publico"
  lan=$(resolved_lan_name)
  if [[ -n "$lan" ]]; then
    resolved_audit_query "$lan" "nombre de tu red"
  else
    report_skip "sin nombre de tu red que probar: el equipo no tiene un nombre con dominio (hostnamectl set-hostname equipo.home.arpa)"
  fi
}

# usage: resolved_audit_port -> el puerto 53 es del stub de resolved: ni dnsmasq
# ni el dnsmasq de NetworkManager tienen nada que hacer aqui
resolved_audit_port() {
  local out others
  if [[ "$(nm_conf_get '^main$' dns)" == dnsmasq ]]; then
    report_warn "NetworkManager con dns=dnsmasq: lanza su propio dnsmasq y quiere resolver el, pero aqui el dueno del 53 es el stub de systemd-resolved. Quita dns=dnsmasq de /etc/NetworkManager/NetworkManager.conf y recarga NetworkManager"
  fi
  if is_live_system && command -v ss >/dev/null 2>&1; then
    out=$(ss -Hlun 2>/dev/null; ss -Hltn 2>/dev/null) || out=''
    others=$(awk '$4 ~ /:53$/ {
        addr = $4
        sub(/%[^:]*/, "", addr)
        if (addr !~ /^127\.0\.0\.5[34]:53$/) print addr
      }' <<<"$out" | LC_ALL=C sort -u | paste -sd' ')
    if [[ -n "$others" ]]; then
      report_warn "otro resolver escucha en el puerto 53 ($others) ademas del stub de systemd-resolved ($RESOLVED_STUB_ADDR): se pelean por resolver nombres y solo uno puede ser el de /etc/resolv.conf. Desactiva el otro (dnsmasq: systemctl disable --now dnsmasq)"
    else
      report_pass "el puerto 53 es del stub de systemd-resolved: ningun dnsmasq ni otro resolver se pelea por el"
    fi
    return 0
  fi
  if svc_enabled dnsmasq.service; then
    report_warn "dnsmasq.service arranca con el sistema y su puerto 53 choca con el stub de systemd-resolved: desactivalo (systemctl disable --now dnsmasq)"
  fi
}

# usage: resolved_audit_containers -> los contenedores no pueden usar el stub:
# dentro de ellos 127.0.0.53 es el propio contenedor
resolved_audit_containers() {
  local file
  file=$(sysroot_path /etc/docker/daemon.json)
  [[ -r "$file" ]] || return 0
  if grep -qE '127\.0\.0\.5[34]' "$file"; then
    report_fail "/etc/docker/daemon.json fija como DNS de los contenedores 127.0.0.53 o 127.0.0.54 (el stub de systemd-resolved): dentro del contenedor esas direcciones son el propio contenedor, no el host, y se quedan sin DNS. Quita la clave \"dns\": dockerd detecta el stub solo y usa /run/systemd/resolve/resolv.conf"
  else
    report_pass "los contenedores no apuntan al stub de resolved (dockerd lo detecta solo y les da /run/systemd/resolve/resolv.conf)"
  fi
}

# usage: resolved_audit -> seccion dns del informe (solo lectura)
resolved_audit() {
  section "DNS"
  resolved_audit_unit
  resolved_audit_resolv_conf
  resolved_audit_settings
  resolved_audit_live
  resolved_audit_port
  resolved_audit_containers
}

# usage: resolved_write DESTINO ORIGEN -> deja ORIGEN en DESTINO de una vez (un
# corte a medias no deja el drop-in truncado)
resolved_write() {
  local tmp
  tmp=$(mktemp "$1.fedsec.XXXXXX")
  tmp_register "$tmp"
  cp -- "$2" "$tmp"
  chmod 0644 -- "$tmp"
  mv -f -- "$tmp" "$1"
}

# usage: resolved_restart -> reinicia systemd-resolved y espera a que conteste
resolved_restart() {
  local tries
  is_live_system || return 0
  command -v systemctl >/dev/null 2>&1 || return 0
  systemctl restart systemd-resolved >/dev/null 2>&1 || return 1
  command -v resolvectl >/dev/null 2>&1 || return 0
  for ((tries = 0; tries < 10; tries++)); do
    if resolvectl status >/dev/null 2>&1; then return 0; fi
    sleep 0.3
  done
  return 1
}

# usage: resolved_revert DESTINO COPIA -> deja DESTINO como estaba antes
resolved_revert() {
  if [[ -s "$2" ]]; then
    cp -- "$2" "$1"
  else
    rm -f -- "$1"
  fi
  is_live_system || return 0
  systemctl restart systemd-resolved >/dev/null 2>&1 || true
}

# usage: resolved_apply [CONFIGS] -> instala el drop-in y reinicia
# systemd-resolved; si el reinicio falla, deja la configuracion que habia
resolved_apply() {
  local configs=${1:-${CONFIGS_DIR:-}} src dest prev
  src="$configs/resolved-fedsec.conf"
  if [[ ! -r "$src" ]]; then
    die "falta ${src:-resolved-fedsec.conf}: la copia de fedsec esta incompleta (reinstala con ./install.sh)"
  fi
  require_root_for_live
  dest=$(sysroot_path "$RESOLVED_DROPIN")
  prev=$(mktemp)
  tmp_register "$prev"
  if [[ -e "$dest" ]]; then cat -- "$dest" >"$prev"; fi
  mkdir -p -- "$(dirname "$dest")"
  resolved_write "$dest" "$src"
  if ! resolved_restart; then
    resolved_revert "$dest" "$prev"
    log_error "systemd-resolved no arranca con $RESOLVED_DROPIN: se ha dejado como estaba. Mira journalctl -u systemd-resolved; si el DNS de tu red no valida DNSSEC, prueba DNSSEC=allow-downgrade"
    return 1
  fi
  relabel "$dest" || true
  log_info "  systemd-resolved reiniciado con $RESOLVED_DROPIN; comprueba con: resolvectl status"
}
