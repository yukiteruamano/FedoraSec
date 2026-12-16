# shellcheck shell=bash
# Auditoria y aplicacion de parametros sysctl.
#
# En Fedora los aplica systemd-sysctl.service al arrancar, antes de que
# NetworkManager cree las interfaces: no hace falta ningun script de rc.d que
# los repita (fijar net.ipvX.conf.all y .default cubre las que nazcan despues).
# systemd-sysctl lee /etc/sysctl.d, /run/sysctl.d, /usr/local/lib/sysctl.d,
# /usr/lib/sysctl.d y /lib/sysctl.d por nombre de fichero (gana el primer
# directorio) y /etc/sysctl.conf al final: los de vendor (10-, 50-) se aplican
# antes que nuestro 90-local-sysctl.conf, asi que solo nos pisan los ficheros
# con nombre posterior y /etc/sysctl.conf.

# Claves net.ipvX.conf.* que el kernel evalua por interfaz (all OR iface o
# solo iface), asi que fijar "all"/"default" no protege interfaces existentes.
SYSCTL_PER_IFACE_KEYS=(
  ipv4:accept_redirects
  ipv4:secure_redirects
  ipv4:send_redirects
  ipv6:accept_ra
  ipv6:accept_redirects
)

# Como se compara el valor del kernel con el del fichero. Sin entrada: igual.
#   min   numero: vale el pedido o uno mayor (mas alto = mas estricto)
#   max   numero: vale el pedido o uno menor (0 = desactivado, tambien vale)
#   limit numero: como max, pero 0 es "sin limite" y no vale
#   mask  mascara de bits: vale si no activa nada fuera de lo pedido
#   tune  ajuste de rendimiento, no de seguridad: si difiere es INFO
declare -A SYSCTL_MODE=(
  [kernel.dmesg_restrict]=min
  [kernel.kptr_restrict]=min
  [kernel.unprivileged_bpf_disabled]=min
  [net.core.bpf_jit_harden]=min
  [kernel.kexec_load_disabled]=min
  [kernel.io_uring_disabled]=min
  [kernel.perf_event_paranoid]=min
  [kernel.yama.ptrace_scope]=min
  [kernel.randomize_va_space]=min
  [vm.mmap_rnd_bits]=min
  [vm.mmap_rnd_compat_bits]=min
  [vm.mmap_min_addr]=min
  [fs.protected_hardlinks]=min
  [fs.protected_fifos]=min
  [fs.protected_regular]=min
  [fs.protected_symlinks]=min
  [user.max_user_namespaces]=max
  [kernel.oops_limit]=limit
  [kernel.warn_limit]=limit
  [kernel.sysrq]=mask
  [vm.dirty_background_bytes]=tune
  [vm.dirty_bytes]=tune
  [fs.inotify.max_queued_events]=tune
  [fs.inotify.max_user_instances]=tune
  [fs.inotify.max_user_watches]=tune
)

# usage: sysctl_value_ok KEY ACTUAL PEDIDO -> 0 si el valor del kernel es el
# pedido o uno igual de estricto (sysrq=16 cumple con 176; ptrace_scope=2
# cumple con 1)
sysctl_value_ok() {
  local key=$1 have=$2 want=$3
  [[ "$have" == "$want" ]] && return 0
  [[ "$have" =~ ^[0-9]+$ && "$want" =~ ^[0-9]+$ ]] || return 1
  case "${SYSCTL_MODE[$key]:-}" in
    min) ((have >= want)) ;;
    max) ((have <= want)) ;;
    limit) ((have > 0 && have <= want)) ;;
    mask) (((have & ~want) == 0)) ;;
    *) return 1 ;;
  esac
}

# usage: sysctl_parse_conf FILE
# Imprime "<optional 0|1> <clave.con.puntos> <valor normalizado>" por entrada.
sysctl_parse_conf() {
  local file=$1 line optional key value
  local -a value_words
  [[ -r "$file" ]] || {
    log_error "no se puede leer $file"
    return 1
  }
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%%[#;]*}"
    [[ "$line" == *=* ]] || continue
    key="${line%%=*}"
    value="${line#*=}"
    key="${key//[[:space:]]/}"
    read -r -a value_words <<<"$value"
    value="${value_words[*]}"
    optional=0
    if [[ "$key" == -* ]]; then
      optional=1
      key="${key#-}"
    fi
    [[ -n "$key" ]] || continue
    printf '%s %s %s\n' "$optional" "${key//\//.}" "$value"
  done <"$file"
}

# usage: sysctl_key_path KEY -> ruta en /proc/sys
sysctl_key_path() {
  printf '%s/%s\n' "$FEDSEC_PROC_SYS" "${1//./\/}"
}

# usage: sysctl_read_value PATH -> valor con espacios normalizados
sysctl_read_value() {
  local -a words
  read -r -a words <"$1" || true
  printf '%s\n' "${words[*]}"
}

# usage: sysctl_audit_file FILE
sysctl_audit_file() {
  local file=$1 optional key want path have
  while read -r optional key want; do
    path=$(sysctl_key_path "$key")
    if [[ ! -e "$path" ]]; then
      if ((optional)); then
        report_info "$key no existe en este kernel (opcional)"
      else
        report_fail "$key no existe en este kernel: marca la clave con '-' o quitala"
      fi
      continue
    fi
    if [[ ! -r "$path" ]]; then
      report_info "$key no legible sin root"
      continue
    fi
    have=$(sysctl_read_value "$path")
    if [[ "$have" == "$want" ]]; then
      report_pass "$key = $want"
    elif sysctl_value_ok "$key" "$have" "$want"; then
      report_pass "$key = $have (el fichero pide $want; este es igual de estricto o mas)"
    elif [[ "${SYSCTL_MODE[$key]:-}" == tune ]]; then
      report_info "$key = $have (el fichero pide $want; ajuste de rendimiento, no de seguridad)"
    else
      report_fail "$key = $have (esperado $want)"
    fi
  done < <(sysctl_parse_conf "$file")
}

# usage: sysctl_wanted_value FILE FAMILY KEY -> valor de conf.all/default o vacio
sysctl_wanted_value() {
  local file=$1 family=$2 name=$3 optional key value found=''
  while read -r optional key value; do
    case "$key" in
      "net.${family}.conf.all.${name}") found=$value ;;
      "net.${family}.conf.default.${name}") [[ -n "$found" ]] || found=$value ;;
    esac
  done < <(sysctl_parse_conf "$file")
  printf '%s\n' "$found"
}

# usage: sysctl_list_ifaces FAMILY -> interfaces reales (sin all/default)
sysctl_list_ifaces() {
  local dir
  for dir in "$FEDSEC_PROC_SYS/net/$1/conf"/*; do
    [[ -d "$dir" ]] || continue
    case "${dir##*/}" in all | default) continue ;; esac
    printf '%s\n' "${dir##*/}"
  done
}

# usage: sysctl_audit_ifaces FILE
sysctl_audit_ifaces() {
  local file=$1 entry family name want iface path have
  local -a bad
  for entry in "${SYSCTL_PER_IFACE_KEYS[@]}"; do
    family=${entry%%:*}
    name=${entry#*:}
    want=$(sysctl_wanted_value "$file" "$family" "$name")
    [[ -n "$want" ]] || continue
    bad=()
    while read -r iface; do
      path="$FEDSEC_PROC_SYS/net/$family/conf/$iface/$name"
      [[ -r "$path" ]] || continue
      # A la interfaz de bucle no le llegan Router Advertisements: su valor no importa
      if [[ "$iface" == lo && "$name" == accept_ra ]]; then continue; fi
      have=$(sysctl_read_value "$path")
      [[ "$have" == "$want" ]] || bad+=("$iface=$have")
    done < <(sysctl_list_ifaces "$family")
    if ((${#bad[@]})); then
      report_fail "net.$family.conf.<iface>.$name != $want en: ${bad[*]}. 'all' y 'default' no cambian las interfaces que ya existen: fedsec install --apply sysctl lo aplica ahora (las que nazcan despues ya heredan 'default')"
    else
      report_pass "net.$family.conf.<iface>.$name = $want en todas las interfaces"
    fi
  done
}

# usage: sysctl_audit_overrides FILE OTHER MOTIVO -> avisa de las claves de FILE
# que OTHER fija con otro valor (OTHER se aplica despues y gana)
sysctl_audit_overrides() {
  local file=$1 other=$2 reason=$3 key value
  [[ -r "$other" ]] || return 0
  declare -A ours=()
  while read -r _ key value; do
    ours[$key]=$value
  done < <(sysctl_parse_conf "$file")
  while read -r _ key value; do
    if [[ -n "${ours[$key]+x}" && "${ours[$key]}" != "$value" ]]; then
      report_warn "${other#"$FEDSEC_SYSROOT"} fija $key = $value y pisa el valor ${ours[$key]} ($reason)"
    fi
  done < <(sysctl_parse_conf "$other")
}

# Directorios de "sysctl --system" (procps-ng, sysctl.c) en orden de prioridad
readonly SYSCTL_SYSTEM_DIRS=(/etc/sysctl.d /run/sysctl.d /usr/local/lib/sysctl.d /usr/lib/sysctl.d /lib/sysctl.d)

# usage: sysctl_files_after NOMBRE -> ficheros que "sysctl --system" aplica
# despues de /etc/sysctl.d/NOMBRE, en orden. Como systemd-sysctl: los *.conf de
# SYSCTL_SYSTEM_DIRS, uno por nombre (gana el del primer directorio, aunque sea
# un enlace a /dev/null que lo anula), ordenados por nombre (strcmp), y
# /etc/sysctl.conf al final. En Fedora /etc/sysctl.d/99-sysctl.conf es un enlace
# a /etc/sysctl.conf: se devuelve una sola vez, como /etc/sysctl.conf.
sysctl_files_after() {
  local ours=$1 dir file name conf real=''
  local -A path_of=()
  for dir in "${SYSCTL_SYSTEM_DIRS[@]}"; do
    for file in "$(sysroot_path "$dir")"/*.conf; do
      [[ -e "$file" || -L "$file" ]] || continue
      name=${file##*/}
      [[ -n "${path_of[$name]+x}" ]] || path_of[$name]=$file
    done
  done
  conf=$(sysroot_path /etc/sysctl.conf)
  if [[ -f "$conf" ]]; then real=$(readlink -f -- "$conf"); fi
  while IFS= read -r name; do
    file=${path_of[$name]}
    [[ -f "$file" && -r "$file" ]] || continue
    if [[ -n "$real" && "$(readlink -f -- "$file")" == "$real" ]]; then continue; fi
    printf '%s\n' "$file"
  done < <(for name in "${!path_of[@]}"; do
    if [[ "$name" != "$ours" ]]; then printf '%s\n' "$name"; fi
  done | LC_ALL=C sort | LC_ALL=C awk -v ours="$ours" '$0 > ours')
  if [[ -f "$conf" ]]; then printf '%s\n' "$conf"; fi
}

# Endurecimiento extra que propone silverblue-privacy-hardening (KSPP) y
# fedsec no fija de serie: "clave|valor|modo|que hace". El usuario decide con
# fedsec install --apply sysctl-privacy o acepta el aviso.
readonly SYSCTL_PRIVACY_ENTRIES=(
  "kernel.io_uring_disabled|2|min|desactiva io_uring para todos (superficie de ataque del kernel)"
  "kernel.yama.ptrace_scope|2|min|solo root puede attachar a otro proceso (gdb/strace con sudo)"
  "kernel.kexec_load_disabled|1|min|impide cargar otro kernel en caliente"
  "net.core.bpf_jit_harden|2|min|endurece el JIT de eBPF"
  "kernel.warn_limit|100|limit|panic tras 100 WARN en un arranque"
  "kernel.oops_limit|100|limit|panic tras 100 Oops en un arranque"
  "vm.mmap_rnd_bits|32|min|mas bits aleatorios en mmap (64 bits)"
  "vm.mmap_rnd_compat_bits|16|min|mas bits aleatorios en mmap (32 bits)"
  "kernel.sysrq|0|mask|teclas magicas de SysRq (el origen las apaga todas)"
)

# usage: sysctl_audit_privacy -> avisos del endurecimiento extra del origen
sysctl_audit_privacy() {
  local entry key want mode desc path have ok pending=0 applied=0
  for entry in "${SYSCTL_PRIVACY_ENTRIES[@]}"; do
    IFS='|' read -r key want mode desc <<<"$entry"
    path=$(sysctl_key_path "$key")
    [[ -e "$path" && -r "$path" ]] || continue
    have=$(sysctl_read_value "$path")
    [[ "$have" =~ ^[0-9]+$ ]] || continue
    ok=0
    case "$mode" in
      min) if ((have >= want)); then ok=1; fi ;;
      limit) if ((have > 0 && have <= want)); then ok=1; fi ;;
      mask) if (((have & ~want) == 0)); then ok=1; fi ;;
    esac
    if ((ok)); then
      applied=$((applied + 1))
    elif [[ "$key" == kernel.sysrq ]]; then
      report_info "kernel.sysrq = $have (el origen lo pone a 0; fedsec deja 176 para conservar las teclas de recuperacion; si quieres 0: fedsec install --apply sysctl-privacy)"
    else
      pending=$((pending + 1))
      report_warn "$key = $have (fedsec recomienda $want: $desc). Ponlo con fedsec install --apply sysctl-privacy o aceptalo con fedsec accept"
    fi
  done
  if ((pending == 0 && applied > 0)); then
    report_pass "endurecimiento extra de sysctl del origen al dia ($applied claves)"
  fi
}

# usage: sysctl_audit FILE
sysctl_audit() {
  local other
  section "sysctl (kernel en marcha vs $(basename "$1"))"
  if has_runtime; then
    sysctl_audit_file "$1"
    sysctl_audit_ifaces "$1"
    sysctl_audit_privacy
  else
    report_skip "se omite con --root: /proc/sys es el del kernel del anfitrion (solo se revisan ficheros)"
  fi
  while IFS= read -r other; do
    if [[ "$other" == "$(sysroot_path /etc/sysctl.conf)" ]]; then
      sysctl_audit_overrides "$1" "$other" "se lee al final"
    else
      sysctl_audit_overrides "$1" "$other" "systemd-sysctl lo aplica despues"
    fi
  done < <(sysctl_files_after "$(basename "$1")")
}

# usage: sysctl_live_mismatches FILE -> claves de FILE que el kernel no tiene
# con ese valor ("clave = actual (esperado X)"); vacio si todo coincide
sysctl_live_mismatches() {
  local optional key want path have
  while read -r optional key want; do
    path=$(sysctl_key_path "$key")
    if [[ ! -e "$path" ]]; then
      ((optional)) || printf '%s no existe en este kernel\n' "$key"
      continue
    fi
    [[ -r "$path" ]] || continue
    have=$(sysctl_read_value "$path")
    sysctl_value_ok "$key" "$have" "$want" || printf '%s = %s (esperado %s)\n' "$key" "$have" "$want"
  done < <(sysctl_parse_conf "$1")
}

# usage: sysctl_apply_live FILE -> carga el fichero, propaga por interfaz y
# comprueba que el kernel ha quedado con esos valores (no basta con que
# "sysctl -p" no proteste: -e calla las claves que fallan)
sysctl_apply_live() {
  local file=$1 entry family name want iface bad
  if ! command -v sysctl >/dev/null 2>&1; then
    log_error "no hay comando sysctl (procps): los valores se aplicaran al reiniciar"
    return 0
  fi
  sysctl -e -q -p "$file" || log_error "sysctl -p devolvio error: revisa la salida"
  for entry in "${SYSCTL_PER_IFACE_KEYS[@]}"; do
    family=${entry%%:*}
    name=${entry#*:}
    want=$(sysctl_wanted_value "$file" "$family" "$name")
    [[ -n "$want" ]] || continue
    while read -r iface; do
      sysctl -q -w "net/$family/conf/$iface/$name=$want" ||
        log_error "no se pudo fijar net/$family/conf/$iface/$name"
    done < <(sysctl_list_ifaces "$family")
  done
  bad=$(sysctl_live_mismatches "$file")
  if [[ -n "$bad" ]]; then
    log_error "sysctl: $(grep -c . <<<"$bad") claves no han quedado con el valor del fichero (otro fichero o un programa las fija?):"
    printf '    %s\n' "${bad//$'\n'/$'\n    '}" >&2
  else
    log_info "  sysctl aplicado en caliente y comprobado: el kernel tiene los valores del fichero"
  fi
}
