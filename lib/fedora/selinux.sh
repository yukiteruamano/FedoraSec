# shellcheck shell=bash
# SELinux: modo, politica, booleanos, denegaciones y, lo que mas rompe en este
# proyecto, la deriva de etiquetas.
#
# Lo que hace Fedora distinto de Slackware: un fichero con los permisos
# correctos y la etiqueta equivocada no lo usa nadie (systemd no arranca la
# unidad, sshd no lee la clave, cron no ejecuta el script) y el resto del
# informe se queda en PASS. Por eso aqui se avisa de la deriva (restorecon) y de
# lo que fedsec instala fuera de /etc con contexto default_t.
#
# Lo que NO se marca como FAIL: un login en unconfined_u. En Workstation es lo
# normal (el escritorio entero vive en unconfined_t) y un FAIL ahi gastaria la
# credibilidad del informe. En un servidor es una decision a revisar: INFO.
#
# Con --root solo se pueden mirar ficheros (/etc/selinux/config y el arbol de la
# politica): el modo en caliente, sestatus, getsebool, ausearch y restorecon
# hablan del kernel en marcha, no de una imagen.
#
# Depende de selinux_mode y selinux_enforcing (lib/platform.sh).

readonly SELINUX_CONFIG_FILE=/etc/selinux/config
readonly SELINUX_DEFAULT_TYPE=targeted
# Booleanos que CIERRAN algo cuando estan en "on". Fedora los deja en off (el
# escritorio necesita ptrace y cargar politica), asi que salen como aviso: es la
# recomendacion, no un defecto de la instalacion.
#   deny_ptrace             nadie (ni root fuera de su dominio) usa ptrace: rompe
#                           gdb y strace
#   secure_mode_policyload  no se cambia la politica ni el modo en caliente
readonly SELINUX_BOOLS_ON=(deny_ptrace secure_mode_policyload)
# Booleanos que ABREN algo cuando estan en "on": su valor seguro es "off".
#   selinuxuser_execheap   el usuario puede hacer ejecutable su heap
#   selinuxuser_execstack  el usuario puede hacer ejecutable su pila (Fedora lo
#                          trae en on por binarios viejos)
#   unprivuser_use_svirt   un usuario sin privilegios lanza VMs confinadas
readonly SELINUX_BOOLS_OFF=(selinuxuser_execheap selinuxuser_execstack unprivuser_use_svirt)
# Como los OFF, pero solo se nombran si hay contenedores: container_manage_cgroup
# deja que un contenedor toque los cgroups del anfitrion.
readonly SELINUX_BOOLS_OFF_CONTAINERS=(container_manage_cgroup)
# Se cuenta como dato y no como aviso: secure_mode_insmod=on prohibe cargar
# modulos tras el arranque, y en un portatil rompe USB, Wi-Fi y VPN al enchufar.
readonly SELINUX_BOOL_INSMOD=secure_mode_insmod
# Donde se busca la deriva de etiquetas y lo que fedsec instala fuera de /etc
readonly SELINUX_LABEL_ROOTS=(/etc /usr/local /opt /var/lib/fedsec)
readonly SELINUX_OWN_PATHS=(/opt/fedsec /usr/local/bin/fedsec /usr/local/sbin/fedsec)

# usage: selinux_installed -> 0 si el sistema tiene SELinux (fichero de
# configuracion con --root, selinuxfs en el sistema en marcha)
selinux_installed() {
  [[ -r "$(sysroot_path "$SELINUX_CONFIG_FILE")" ]] && return 0
  is_live_system && [[ -e /sys/fs/selinux ]] && return 0
  return 1
}

# usage: selinux_config_key CLAVE -> su valor en /etc/selinux/config
selinux_config_key() {
  shell_conf_get "$(sysroot_path "$SELINUX_CONFIG_FILE")" "$1"
}

# usage: selinux_type -> tipo de politica configurado (targeted si no lo dice)
selinux_type() {
  local type
  type=$(selinux_config_key SELINUXTYPE)
  printf '%s\n' "${type:-$SELINUX_DEFAULT_TYPE}"
}

# usage: selinux_sestatus_value CLAVE < salida de sestatus -> valor de esa
# linea ("Loaded policy name:  targeted" -> "targeted")
selinux_sestatus_value() {
  awk -v k="$1" '
    {
      i = index($0, ":")
      if (!i) next
      key = substr($0, 1, i - 1)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", key)
      if (key != k) next
      val = substr($0, i + 1)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", val)
      print val
      exit
    }'
}

# usage: selinux_bool_value SALIDA BOOL -> on | off (vacio si el booleano no
# existe en la politica instalada)
selinux_bool_value() {
  awk -v b="$2" '$1 == b { print $3; exit }' <<<"$1"
}

# usage: selinux_containers_present -> 0 si el equipo ejecuta contenedores
selinux_containers_present() {
  command -v podman >/dev/null 2>&1 && return 0
  command -v docker >/dev/null 2>&1 && return 0
  svc_enabled podman.socket 2>/dev/null
}

# usage: selinux_bools_wrong SALIDA -> "booleano<TAB>valor-seguro" de cada uno
# que no esta como deberia (los que la politica no define se ignoran)
selinux_bools_wrong() {
  local bool value
  for bool in "${SELINUX_BOOLS_ON[@]}"; do
    value=$(selinux_bool_value "$1" "$bool")
    if [[ -n "$value" && "$value" != on ]]; then printf '%s\ton\n' "$bool"; fi
  done
  for bool in "${SELINUX_BOOLS_OFF[@]}"; do
    value=$(selinux_bool_value "$1" "$bool")
    if [[ "$value" == on ]]; then printf '%s\toff\n' "$bool"; fi
  done
  selinux_containers_present || return 0
  for bool in "${SELINUX_BOOLS_OFF_CONTAINERS[@]}"; do
    value=$(selinux_bool_value "$1" "$bool")
    if [[ "$value" == on ]]; then printf '%s\toff\n' "$bool"; fi
  done
  return 0
}

# usage: selinux_drift_paths < salida de "restorecon -Rnv" -> rutas cuya
# etiqueta no es la que dice la politica (una por linea)
selinux_drift_paths() {
  sed -n 's/^Would relabel \([^ ]*\).*/\1/p'
}

# usage: selinux_avc_summary < lineas de audit o del journal -> denegaciones
# agrupadas por origen, destino y permiso, con cuantas veces salen. systemd,
# cron y los servicios repiten el mismo AVC: agrupado se ve el patron.
selinux_avc_summary() {
  awk '
    {
      perms = "?"; sctx = "?"; tctx = "?"; class = "?"
      if (match($0, /\{[^}]*\}/)) {
        perms = substr($0, RSTART + 1, RLENGTH - 2)
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", perms)
      }
      if (match($0, /scontext=[^[:space:]]+/)) sctx = substr($0, RSTART + 9, RLENGTH - 9)
      if (match($0, /tcontext=[^[:space:]]+/)) tctx = substr($0, RSTART + 9, RLENGTH - 9)
      if (match($0, /tclass=[^[:space:]]+/)) class = substr($0, RSTART + 7, RLENGTH - 7)
      key = sctx " -> " tctx " (" class "): " perms
      n[key]++
    }
    END { for (k in n) printf "%6d  %s\n", n[k], k }' |
    sort -rn
}

# usage: selinux_denials_recent -> denegaciones AVC del registro reciente
# (ausearch si hay auditd; si no, el journal). Vacio si no hay.
selinux_denials_recent() {
  if is_root && command -v ausearch >/dev/null 2>&1 && [[ -r /var/log/audit/audit.log ]]; then
    ausearch -m AVC -ts recent 2>/dev/null | grep 'avc:' || true
    return 0
  fi
  command -v journalctl >/dev/null 2>&1 || return 0
  journalctl -t audit --since '-1 day' --no-pager -q 2>/dev/null | grep 'avc:' || true
}

# usage: selinux_audit_mode -> enforcing o no (la razon y como volver)
selinux_audit_mode() {
  local mode
  mode=$(selinux_mode)
  case "$mode" in
    enforcing) report_pass "SELinux en enforcing (la politica se aplica, no solo se registra)" ;;
    permissive)
      report_fail "SELinux en permissive: registra las denegaciones pero no bloquea nada, y un fallo de etiquetas deja de notarse. Vuelve a enforcing: SELINUX=enforcing en /etc/selinux/config y reinicia (en caliente vale hasta el proximo arranque: setenforce 1)"
      ;;
    disabled)
      report_fail "SELinux deshabilitado: es la contencion que Fedora trae de serie (cada servicio, contenedor y usuario en su dominio). Vuelve a enforcing: SELINUX=enforcing y SELINUXTYPE=targeted en /etc/selinux/config, reinicia, y si lo apago el arranque quita selinux=0 de los parametros del kernel"
      ;;
    missing | '') report_skip "no se sabe el modo de SELinux (sin /etc/selinux/config y sin getenforce)" ;;
    *) report_warn "modo de SELinux no reconocido: $mode" ;;
  esac
}

# usage: selinux_audit_store -> el arbol de la politica que pide el fichero de
# configuracion existe (esto si se comprueba en una imagen con --root)
selinux_audit_store() {
  local type dir policy
  [[ "$(selinux_mode)" != disabled ]] || return 0
  type=$(selinux_type)
  dir=$(sysroot_path "/etc/selinux/$type")
  if [[ ! -d "$dir" ]]; then
    report_fail "SELINUXTYPE=$type pero no existe /etc/selinux/$type: el sistema no arrancara con SELinux (paquete selinux-policy-$type)"
    return 0
  fi
  policy=$(find "$dir/policy" -maxdepth 1 -name 'policy.*' -printf '%f\n' 2>/dev/null | sort -V | tail -n1)
  if [[ -n "$policy" ]]; then
    report_pass "politica $type instalada ($policy)"
  else
    report_warn "/etc/selinux/$type no tiene binario de politica (policy/policy.NN): reinstala selinux-policy-$type"
  fi
}

# usage: selinux_audit_runtime -> sestatus en vivo: politica cargada, version y
# si el modo en caliente es el del fichero (si no, alguien uso setenforce)
selinux_audit_runtime() {
  local out policy version current configured
  if ! command -v sestatus >/dev/null 2>&1; then
    report_skip "sin sestatus (paquete policycoreutils): no se ve la politica cargada"
    return 0
  fi
  out=$(sestatus 2>/dev/null) || out=''
  if [[ -z "$out" ]]; then
    report_skip "sestatus no responde"
    return 0
  fi
  policy=$(selinux_sestatus_value 'Loaded policy name' <<<"$out")
  version=$(selinux_sestatus_value 'Max kernel policy version' <<<"$out")
  current=$(selinux_sestatus_value 'Current mode' <<<"$out")
  configured=$(selinux_sestatus_value 'Mode from config file' <<<"$out")
  if [[ -n "$policy" ]]; then
    report_pass "politica cargada en el kernel: $policy${version:+ (version $version)}"
  else
    report_skip "sestatus no dice que politica hay cargada (SELinux apagado)"
  fi
  if [[ -n "$current" && -n "$configured" && "$current" != "$configured" ]]; then
    report_warn "SELinux en $current ahora mismo pero $configured en /etc/selinux/config: se cambio en caliente con setenforce y al reiniciar vuelve a $configured (corrige el fichero antes)"
  fi
}

# usage: selinux_audit_logins -> que dominio tiene cada cuenta. En Workstation
# todo el escritorio va en unconfined_u: INFO, no FAIL.
selinux_audit_logins() {
  local out user selinux_user
  local -a unconfined=() confined=()
  if ! command -v semanage >/dev/null 2>&1; then
    report_skip "sin semanage (paquete policycoreutils-python-utils): no se ve el mapeo de logins"
    return 0
  fi
  out=$(semanage login -l 2>/dev/null) || out=''
  if [[ -z "$out" ]]; then
    report_skip "semanage login -l no responde (sin root no se lee el almacen de politica)"
    return 0
  fi
  while read -r user selinux_user; do
    [[ "$user" != __default__ && -n "$selinux_user" ]] || continue
    if [[ "$selinux_user" == unconfined_u ]]; then
      unconfined+=("$user")
    else
      confined+=("$user=$selinux_user")
    fi
  done < <(awk 'NF >= 2 && $1 != "Login" && $1 !~ /^-+$/ { print $1, $2 }' <<<"$out")
  if ((${#confined[@]})); then
    report_info "logins con dominio propio (${#confined[@]}): ${confined[*]}"
  fi
  if ((${#unconfined[@]})); then
    report_info "logins en unconfined_u: ${unconfined[*]} (lo normal en Workstation: el escritorio necesita ese dominio; en un servidor conviene _staff_u o _user_u)"
  elif ((${#confined[@]})); then
    report_pass "ningun login en unconfined_u: cada cuenta tiene su dominio"
  fi
}

# usage: selinux_audit_booleans -> los booleanos que abren lo que la politica
# cierra. Nunca FAIL: cada uno se abre a proposito cuando algo lo necesita.
selinux_audit_booleans() {
  local out wrong
  if ! command -v getsebool >/dev/null 2>&1; then
    report_skip "sin getsebool (paquete policycoreutils): no se leen los booleanos"
    return 0
  fi
  out=$(getsebool -a 2>/dev/null) || out=''
  if [[ -z "$out" ]]; then
    report_skip "getsebool no devuelve nada (¿SELinux apagado?)"
    return 0
  fi
  wrong=$(selinux_bools_wrong "$out")
  if [[ -n "$wrong" ]]; then
    report_warn "booleanos de SELinux por debajo del valor mas cerrado (Fedora los deja asi para que el escritorio funcione; abrelos solo si lo necesitas):"
    indent_lines <<<"$(awk -F'\t' '{ printf "%-28s setsebool -P %s %s\n", $1, $1, $2 }' <<<"$wrong")"
  else
    report_pass "booleanos de SELinux en el valor mas cerrado (o ya en el que toca)"
  fi
  if [[ "$(selinux_bool_value "$out" "$SELINUX_BOOL_INSMOD")" == off ]]; then
    report_info "$SELINUX_BOOL_INSMOD=off: se pueden cargar modulos tras el arranque. En on nadie (ni root) los carga, pero en un escritorio rompe USB, Wi-Fi y VPN que cargan el suyo al conectarse: solo para servidores con hardware fijo"
  fi
}

# usage: selinux_audit_denials -> AVC recientes agrupados. Nunca FAIL: una
# denegacion puede ser un ataque, pero tambien un servicio mal etiquetado.
selinux_audit_denials() {
  local out total
  out=$(selinux_denials_recent)
  if [[ -z "$out" ]]; then
    report_pass "sin denegaciones AVC en el registro reciente"
    return 0
  fi
  total=$(grep -c . <<<"$out") || total=0
  report_warn "$total denegaciones AVC recientes (SELinux ha bloqueado algo: o falta una regla, o alguien esta probando lo que no puede):"
  indent_lines <<<"$(selinux_avc_summary <<<"$out" | head -n 8)"
  report_detail "detalle y propuesta de regla: ausearch -m AVC -ts recent | audit2allow -m local"
}

# usage: selinux_audit_labels -> deriva de etiquetas en lo que root ejecuta y en
# lo que instala fedsec. Es el fallo silencioso clasico: permisos bien, contexto
# mal, y el servicio no arranca sin decir por que.
selinux_audit_labels() {
  local out raw total path rc=0
  local -a roots=()
  [[ "$(selinux_mode)" != disabled ]] || return 0
  if ! command -v restorecon >/dev/null 2>&1; then
    report_skip "sin restorecon (paquete policycoreutils): no se comprueba la deriva de etiquetas"
    return 0
  fi
  if ! is_root; then
    report_skip "sin root restorecon no puede leer todo /etc: deriva de etiquetas"
    return 0
  fi
  # Solo las rutas que existen: restorecon sale con error si le pasas una que
  # no esta (/var/lib/fedsec no aparece hasta la primera copia o "audit --save")
  # y con pipefail eso abortaba la auditoria entera.
  for path in "${SELINUX_LABEL_ROOTS[@]}"; do
    if [[ -e "$path" ]]; then roots+=("$path"); fi
  done
  if ((${#roots[@]} == 0)); then
    report_skip "no existe ninguna de las rutas a revisar (${SELINUX_LABEL_ROOTS[*]}): deriva de etiquetas"
    return 0
  fi
  raw=$(restorecon -Rnv "${roots[@]}" 2>/dev/null) || rc=$?
  if ((rc != 0)) && [[ -z "$raw" ]]; then
    report_skip "restorecon no pudo revisar ${roots[*]} (codigo $rc): deriva de etiquetas"
    return 0
  fi
  out=$(selinux_drift_paths <<<"$raw")
  if [[ -z "$out" ]]; then
    report_pass "etiquetas de SELinux sin deriva en ${roots[*]}"
    return 0
  fi
  total=$(grep -c . <<<"$out") || total=0
  report_warn "$total ficheros con la etiqueta de SELinux equivocada (systemd, sshd o cron no los usan aunque los permisos esten bien):"
  indent_lines <<<"$(head -n 15 <<<"$out")"
  report_detail "arreglalo con: restorecon -Rv ${roots[*]}"
}

# usage: selinux_audit_install_tree -> fedsec se instala fuera de /etc
# (/opt/fedsec): si se queda con default_t, SELinux no sabe que es
selinux_audit_install_tree() {
  local path ctx seen=0
  local -a bad=()
  case "$(selinux_mode)" in
    enforcing | permissive) ;;
    *) return 0 ;;
  esac
  for path in "${SELINUX_OWN_PATHS[@]}"; do
    [[ -e "$path" ]] || continue
    seen=1
    # shellcheck disable=SC2012  # ls -Z es la forma de preguntar el contexto
    ctx=$(ls -Zd -- "$path" 2>/dev/null | awk '{ print $1 }')
    if [[ "$ctx" == *:default_t:* ]]; then bad+=("$path ($ctx)"); fi
  done
  ((seen)) || return 0
  if ((${#bad[@]})); then
    report_warn "lo que fedsec instala fuera de /etc tiene contexto default_t (SELinux no sabe que es: un servicio o un usuario confinado no lo ejecuta):"
    indent_lines <<<"$(printf '%s\n' "${bad[@]}")"
    report_detail "arreglalo con: restorecon -Rv /opt/fedsec"
  else
    report_pass "lo que fedsec instala fuera de /etc tiene su contexto, no default_t"
  fi
}

selinux_audit() {
  section "SELinux (politica obligatoria y etiquetas)"
  if ! selinux_installed; then
    report_skip "SELinux no instalado (sin /etc/selinux/config ni selinuxfs): sin el no hay contencion entre servicios, contenedores y usuarios"
    return 0
  fi
  selinux_audit_mode
  selinux_audit_store
  if ! is_live_system; then
    report_skip "politica cargada, booleanos, denegaciones y deriva de etiquetas: solo en el sistema en marcha (con --root se leen los ficheros)"
    return 0
  fi
  selinux_audit_runtime
  selinux_audit_logins
  selinux_audit_booleans
  selinux_audit_denials
  selinux_audit_labels
  selinux_audit_install_tree
}
