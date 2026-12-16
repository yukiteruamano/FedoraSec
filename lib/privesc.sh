# shellcheck shell=bash
# Vias locales para hacerse root: sudo, su, PATH de root, cuentas, directorios
# personales, y lo que root ejecuta solo (unidades de systemd y drop-ins de
# /etc/systemd/system, cron, PAM). Solo lectura.
# Depende de loose_paths (lib/common.sh).
#
# En Fedora lo que arranca como root no son scripts del administrador sino
# unidades de systemd, tareas de cron y modulos PAM. Una unidad que ejecuta un
# fichero que otro usuario puede cambiar es root para ese usuario, y ninguna
# lista de paquetes lo ve: el ExecStart= esta en el .service, no en el binario.

# Primer UID de usuario normal (cuentas de persona) y el de "nobody"
readonly PRIVESC_FIRST_USER_UID=1000
readonly PRIVESC_NOBODY_UID=65534

# Hasta donde se siguen los include dentro de include (sudo corta los bucles)
readonly PRIVESC_SUDOERS_MAX_DEPTH=8

# usage: privesc_sudoers_logical FICHERO -> sus lineas como las lee sudo: una
# "\" al final la une con la siguiente; sin blancos delante ni comentarios
# (#include, #includedir y "#UID" no son comentarios)
privesc_sudoers_logical() {
  awk '
    { line = line $0 }
    /\\$/ { sub(/\\$/, "", line); next }
    {
      sub(/^[[:space:]]+/, "", line)
      if (line != "" && (line !~ /^#/ || line ~ /^#([0-9]|include(dir)?[[:space:]])/)) print line
      line = ""
    }' "$1" 2>/dev/null
}

# usage: privesc_sudoers_target FICHERO RUTA -> la RUTA de un include de
# FICHERO, con SYSROOT (si es relativa, desde el directorio de FICHERO)
privesc_sudoers_target() {
  local path=${2%\"}
  path=${path#\"}
  if [[ "$path" == /* ]]; then
    sysroot_path "$path"
  else
    printf '%s/%s\n' "${1%/*}" "$path"
  fi
}

# usage: privesc_sudoers_walk FICHERO [NIVEL] -> "fichero<TAB>linea" de cada
# linea de FICHERO y de lo que incluye (#include/@include,
# #includedir/@includedir), en el orden en que las lee sudo. Cada fichero
# leido empieza con una linea "fichero<TAB>".
privesc_sudoers_walk() {
  local file=$1 level=${2:-0} line is_dir target entry
  [[ -f "$file" && -r "$file" ]] || return 0
  ((level < PRIVESC_SUDOERS_MAX_DEPTH)) || return 0
  printf '%s\t\n' "$file"
  while IFS= read -r line; do
    if [[ ! "$line" =~ ^[#@]include(dir)?[[:space:]]+(.*[^[:space:]]) ]]; then
      printf '%s\t%s\n' "$file" "$line"
      continue
    fi
    is_dir=${BASH_REMATCH[1]}
    target=$(privesc_sudoers_target "$file" "${BASH_REMATCH[2]}")
    if [[ -z "$is_dir" ]]; then
      privesc_sudoers_walk "$target" $((level + 1))
      continue
    fi
    # sudo se salta los nombres con "." o acabados en "~" (copias, .rpmsave...)
    for entry in "$target"/*; do
      [[ "${entry##*/}" != *.* && "$entry" != *'~' ]] || continue
      privesc_sudoers_walk "$entry" $((level + 1))
    done
  done < <(privesc_sudoers_logical "$file")
}

# usage: privesc_sudoers_files -> los ficheros de sudo que existen: los que lee
# (/etc/sudoers y lo que incluye) y todo /etc/sudoers.d
privesc_sudoers_files() {
  local main file
  main=$(sysroot_path /etc/sudoers)
  {
    if [[ -f "$main" ]]; then printf '%s\n' "$main"; fi
    privesc_sudoers_walk "$main" | cut -f1
    for file in "$(sysroot_path /etc/sudoers.d)"/*; do
      if [[ -f "$file" ]]; then printf '%s\n' "$file"; fi
    done
  } | awk '!seen[$0]++'
}

privesc_audit_sudo() {
  local main loose lines rules
  local -a files=()
  main=$(sysroot_path /etc/sudoers)
  if [[ ! -f "$main" ]]; then
    report_info "sudo no instalado (sin /etc/sudoers)"
    return 0
  fi
  mapfile -t files < <(privesc_sudoers_files)
  loose=$(loose_paths "$(sysroot_path /etc/sudoers.d)" "${files[@]}")
  if [[ -n "$loose" ]]; then
    report_fail "sudoers que puede modificar quien no es root (se haria root):"
    indent_lines <<<"${loose//"$FEDSEC_SYSROOT"/}"
  fi
  if [[ ! -r "$main" ]]; then
    report_skip "sin root no se lee /etc/sudoers"
    return 0
  fi
  lines=$(privesc_sudoers_walk "$main" | cut -f2-)
  rules=$(grep -E 'NOPASSWD|!authenticate' <<<"$lines" || true)
  if [[ -n "$rules" ]]; then
    report_warn "reglas de sudo sin contrasena (quien tenga tu sesion abierta es root):"
    indent_lines <<<"$rules"
  else
    report_pass "sudo siempre pide contrasena"
  fi
  privesc_audit_sudo_defaults "$lines"
}

# La linea que "fedsec install sudoers" anade para cargar sudoers.d/ (el "#"
# es parte de la directiva; "@includedir" solo lo entiende sudo >= 1.9.1)
readonly PRIVESC_SUDOERS_INCLUDE='#includedir /etc/sudoers.d'

# usage: privesc_sudo_defaults < LINEAS -> cada opcion de las lineas "Defaults"
# (sin las de un usuario o comando: "Defaults:ana", "Defaults!cmd"), una por
# linea, en orden y sin espacios junto al "=" ("logfile = x" -> "logfile=x")
privesc_sudo_defaults() {
  awk '
    /^Defaults[[:space:]]/ {
      line = $0
      sub(/^Defaults[[:space:]]+/, "", line)
      n = split(line, opts, /,[[:space:]]*/)
      for (i = 1; i <= n; i++) {
        o = opts[i]
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", o)
        if (match(o, /[[:space:]]*[+-]?=[[:space:]]*/)) {
          op = substr(o, RSTART, RLENGTH)
          gsub(/[[:space:]]/, "", op)
          o = substr(o, 1, RSTART - 1) op substr(o, RSTART + RLENGTH)
        }
        if (o != "") print o
      }
    }'
}

# usage: privesc_sudo_settings < OPCIONES -> "opcion<TAB>valor" de cada opcion
# con el valor que queda (en sudo gana el ultimo): "on", "!" (desactivada) o lo
# que sigue al "="
privesc_sudo_settings() {
  awk '{
      k = $0
      v = "on"
      if (k ~ /^!/) {
        k = substr(k, 2)
        v = "!"
      } else if ((i = index(k, "=")) > 0) {
        v = substr(k, i + 1)
        k = substr(k, 1, i - 1)
        sub(/[+-]$/, "", k)
      }
      val[k] = v
    }
    END { for (k in val) print k "\t" val[k] }'
}

# usage: privesc_sudo_setting AJUSTES OPCION -> su valor en AJUSTES (de
# privesc_sudo_settings); vacio si no se pone
privesc_sudo_setting() {
  awk -F'\t' -v k="$2" '$1 == k { print $2 }' <<<"$1"
}

# usage: privesc_sudo_set AJUSTES OPCION -> 0 si OPCION queda activada o con valor
privesc_sudo_set() {
  local value
  value=$(privesc_sudo_setting "$1" "$2")
  [[ -n "$value" && "$value" != '!' ]]
}

# usage: privesc_timeout_long MINUTOS -> 0 si la contrasena de sudo vale mas de
# 15 minutos o no caduca (negativo); lo que no es un numero no se juzga
privesc_timeout_long() {
  [[ "$1" =~ ^(-?)([0-9]+)(\.[0-9]+)?$ ]] || return 1
  [[ -z "${BASH_REMATCH[1]}" ]] || return 0
  ((10#${BASH_REMATCH[2]} > 15))
}

# usage: privesc_audit_sudo_defaults LINEAS -> opciones de sudo (de las lineas
# que lee, de privesc_sudoers_walk) que limitan el dano de un comando o una
# sesion comprometidos
privesc_audit_sudo_defaults() {
  local settings missing='' timeout
  settings=$(privesc_sudo_defaults <<<"$1" | privesc_sudo_settings)
  # use_pty viene activado de serie desde sudo 1.9.14 (Fedora 44/45 trae 1.9.17):
  # solo falta si alguien lo desactiva con !use_pty
  [[ "$(privesc_sudo_setting "$settings" use_pty)" != '!' ]] || missing+=' use_pty'
  privesc_sudo_set "$settings" logfile || privesc_sudo_set "$settings" log_output ||
    privesc_sudo_set "$settings" log_input || missing+=' logfile=/var/log/sudo.log'
  privesc_sudo_set "$settings" secure_path || missing+=' secure_path=...'
  if [[ "$(privesc_sudo_setting "$settings" env_reset)" == '!' ]]; then
    report_fail "sudo con !env_reset: tus variables de entorno (LD_PRELOAD, PYTHONPATH...) llegan a los comandos de root"
  fi
  timeout=$(privesc_sudo_setting "$settings" timestamp_timeout)
  timeout=${timeout//\"/}
  if privesc_timeout_long "$timeout"; then
    report_warn "sudo recuerda la contrasena $timeout minutos (timestamp_timeout; negativo = siempre): cualquier programa tuyo puede usar sudo sin pedirla en ese tiempo"
  fi
  if [[ -n "$missing" ]]; then
    report_warn "a sudo le falta en Defaults:$missing (use_pty: un comando no escribe en tu terminal; logfile: registro de cada uso; secure_path: PATH fijo para root). fedsec install --apply sudoers"
  else
    report_pass "sudo con use_pty, registro y secure_path"
  fi
}

# usage: privesc_sudoers_includes FICHERO -> 0 si ya carga /etc/sudoers.d
privesc_sudoers_includes() {
  grep -qE '^[[:space:]]*[#@]includedir[[:space:]]+/etc/sudoers\.d/?[[:space:]]*$' "$1"
}

# usage: privesc_sudoers_edit_main FICHERO [CONFIGS] -> generador de
# lib/install.sh: /etc/sudoers intacto, con el includedir al final si falta.
# Al final porque en sudo gana el ultimo Defaults.
privesc_sudoers_edit_main() {
  cat -- "$1"
  privesc_sudoers_includes "$1" && return 0
  [[ -z $(tail -c1 -- "$1") ]] || printf '\n'
  printf '\n## Anadido por fedsec: carga los drop-in de /etc/sudoers.d (el "#" es\n'
  printf '## parte de la directiva, no un comentario).\n'
  printf '%s\n' "$PRIVESC_SUDOERS_INCLUDE"
}

# usage: privesc_sudoers_precheck REPO_DROPIN -> visudo acepta el drop-in y el
# sudoers resultante. Un sudoers roto deja sin sudo: no se instala nada.
privesc_sudoers_precheck() {
  local dir out
  is_live_system && command -v visudo >/dev/null 2>&1 || return 0
  [[ -r /etc/sudoers ]] || return 0
  dir=$(mktemp -d)
  tmp_register "$dir"
  install -m 0440 -- "$1" "$dir/dropin"
  privesc_sudoers_edit_main /etc/sudoers >"$dir/sudoers"
  chmod 0440 -- "$dir/sudoers"
  out=$(visudo -c -f "$dir/dropin" 2>&1) ||
    die "visudo rechaza sudoers-hardening ($(tr '\n' ' ' <<<"$out")): no se instala nada"
  out=$(visudo -c -f "$dir/sudoers" 2>&1) ||
    die "visudo rechaza el /etc/sudoers que resultaria ($(tr '\n' ' ' <<<"$out")): no se instala nada"
}

# usage: privesc_pwquality_get CLAVE -> valor efectivo en pwquality.conf y sus
# drop-ins pwquality.conf.d/*.conf (gana el ultimo que la fija)
privesc_pwquality_get() {
  local value file v
  value=$(conf_value_get "$(sysroot_path /etc/security/pwquality.conf)" "$1")
  for file in "$(sysroot_path /etc/security/pwquality.conf.d)"/*.conf; do
    [[ -r "$file" ]] || continue
    v=$(conf_value_get "$file" "$1")
    [[ -z "$v" ]] || value=$v
  done
  printf '%s\n' "$value"
}

# usage: privesc_audit_su -> su solo para el grupo wheel. En Fedora la unica
# puerta es /etc/pam.d/su (no hay una clave en login.defs que lo limite)
privesc_audit_su() {
  local pam
  pam=$(sysroot_path /etc/pam.d/su)
  [[ -r "$pam" ]] || return 0
  # required o requisite limitan; sufficient u optional no
  if grep -qE '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+pam_wheel\.so' "$pam"; then
    report_pass "su limitado al grupo wheel (pam_wheel)"
  else
    report_warn "su abierto a cualquier usuario: descomenta 'auth required pam_wheel.so use_uid' en /etc/pam.d/su"
  fi
}

# usage: privesc_path_problems PATH -> entradas del PATH que permiten colar un
# programa: relativas (".", vacias) o directorios que otro usuario puede cambiar
privesc_path_problems() {
  # Con ":" al final, una entrada vacia al final tambien cuenta ("read -a" la perdia)
  local dir rest=$1:
  while [[ -n "$rest" ]]; do
    dir=${rest%%:*}
    rest=${rest#*:}
    if [[ "$dir" != /* ]]; then
      printf '%s (relativa: ejecuta lo que haya en el directorio actual)\n' "${dir:-<vacia>}"
    else
      loose_paths "$(sysroot_path "$dir")"
    fi
  done
}

privesc_audit_root_path() {
  local problems
  is_live_system && is_root || return 0
  problems=$(privesc_path_problems "$PATH")
  if [[ -n "$problems" ]]; then
    report_fail "PATH de root con entradas que otro usuario controla:"
    indent_lines <<<"$problems"
  else
    report_pass "PATH de root: solo directorios de root"
  fi
}

# usage: privesc_audit_shadow -> cuentas sin contrasena y cuentas de sistema
# con contrasena y shell de login
privesc_audit_shadow() {
  local shadow passwd names
  shadow=$(sysroot_path /etc/shadow)
  passwd=$(sysroot_path /etc/passwd)
  if [[ ! -r "$shadow" || ! -r "$passwd" ]]; then
    report_skip "sin root no se lee /etc/shadow (cuentas sin contrasena)"
    return 0
  fi
  names=$(awk -F: '$2 == "" { printf "%s ", $1 }' "$shadow")
  if [[ -n "$names" ]]; then
    report_fail "cuentas SIN contrasena (entran sin autenticarse): $names"
  else
    report_pass "ninguna cuenta sin contrasena"
  fi
  names=$(awk -F: -v first="$PRIVESC_FIRST_USER_UID" '
    NR == FNR { if ($2 != "" && $2 !~ /^[!*]/) usable[$1] = 1; next }
    $3 > 0 && $3 < first && ($1 in usable) && $7 !~ /(nologin|false)$/ { printf "%s ", $1 }' "$shadow" "$passwd")
  if [[ -n "$names" ]]; then
    report_warn "cuentas de sistema con contrasena y shell de login: $names(bloquealas: passwd -l, o shell /bin/false)"
  fi
}

# usage: privesc_audit_homes -> directorios personales y claves a la vista
privesc_audit_homes() {
  local passwd name uid home info mode gid dir
  local -a open=() shared=() keys=()
  passwd=$(sysroot_path /etc/passwd)
  [[ -r "$passwd" ]] || return 0
  while IFS=: read -r name _ uid _ _ home _; do
    [[ "$uid" =~ ^[0-9]+$ ]] || continue
    ((uid >= PRIVESC_FIRST_USER_UID && uid != PRIVESC_NOBODY_UID)) || continue
    home=$(sysroot_path "$home")
    [[ -d "$home" ]] || continue
    # -L: el modo de lo que apunta un enlace (el del propio enlace es siempre 777)
    info=$(stat -L -c '%a %g' "$home")
    mode=${info% *}
    gid=${info#* }
    if ((8#$mode & 8#006)); then
      open+=("$name ($mode)")
    elif ((8#$mode & 8#060)) && privesc_group_shared "$gid" "$name"; then
      shared+=("$name ($mode, GID $gid)")
    fi
    for dir in .ssh .gnupg; do
      [[ -d "$home/$dir" ]] || continue
      mode=$(stat -L -c %a "$home/$dir")
      if ((8#$mode & 8#077)); then keys+=("~$name/$dir ($mode)"); fi
    done
  done <"$passwd"
  if ((${#open[@]})); then
    report_warn "directorios personales que otros usuarios pueden leer (chmod 750): ${open[*]}"
  fi
  if ((${#shared[@]})); then
    report_warn "directorios personales abiertos a un grupo que comparten otras cuentas (chmod 700): ${shared[*]}. Fedora da a cada usuario un grupo propio: si este GID se comparte es una decision, no el valor por defecto"
  fi
  if ((${#keys[@]})); then
    report_fail "directorios de claves accesibles por otros (chmod 700): ${keys[*]}"
  fi
  ((${#open[@]} + ${#shared[@]} + ${#keys[@]})) || report_pass "directorios personales y de claves cerrados a otros usuarios"
}

# usage: privesc_group_shared GID DUENO -> 0 si otra cuenta de persona (no
# DUENO) tiene GID como grupo principal o es miembro de el en /etc/group
privesc_group_shared() {
  local file
  local -a files=()
  for file in /etc/passwd /etc/group; do
    file=$(sysroot_path "$file")
    if [[ -r "$file" ]]; then files+=("$file"); fi
  done
  ((${#files[@]})) || return 1
  awk -F: -v gid="$1" -v owner="$2" -v first="$PRIVESC_FIRST_USER_UID" -v nobody="$PRIVESC_NOBODY_UID" '
    FILENAME ~ /passwd$/ {
      if ($3 >= first && $3 != nobody && $1 != owner) {
        person[$1] = 1
        if ($4 == gid) found = 1
      }
      next
    }
    $3 == gid {
      n = split($4, members, ",")
      for (i = 1; i <= n; i++) if (members[i] in person) found = 1
    }
    END { exit !found }' "${files[@]}"
}

# Rutas que root usa al arrancar (systemd), por cron o al autenticar (PAM).
# Quien pueda escribir en ellas no necesita ninguna otra via: cambia la unidad,
# el script o el modulo PAM y espera al reinicio.
readonly PRIVESC_ROOT_PATHS=(
  /etc/systemd/system
  /etc/crontab /etc/cron.d
  /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly
  /var/spool/cron
  /etc/pam.d
)

# usage: privesc_unit_files -> unidades y drop-ins que el administrador ha
# puesto a mano bajo /etc/systemd/system (lo que viene de un paquete lo cuida
# rpm: sus ExecStart= apuntan a rutas que solo cambia root)
privesc_unit_files() {
  local dir
  dir=$(sysroot_path /etc/systemd/system)
  [[ -d "$dir" ]] || return 0
  find "$dir" -type f \( -name '*.service' -o -name '*.socket' -o -name '*.timer' \
    -o -name '*.path' -o -name '*.conf' \) 2>/dev/null
}

# usage: privesc_unit_refs FICHERO -> "clase<TAB>ruta" de lo que la unidad
# ejecuta (exec), carga como entorno (env) o usa como directorio (wd).
# De un Exec*= solo cuenta la primera palabra: es la que se ejecuta; el resto
# son argumentos, y un /tmp dentro de un argumento no es una via de escalada.
# Se descartan los valores con % (especificadores) o $ (variables): systemd los
# expande y la ruta real no esta en el fichero.
privesc_unit_refs() {
  awk '
    {
      line = $0
      sub(/^[[:space:]]+/, "", line)
      if (line !~ /^(Exec[A-Za-z]*|EnvironmentFile|WorkingDirectory)=/) next
      key = line; sub(/=.*/, "", key)
      val = line; sub(/^[^=]*=/, "", val)
      cls = (key == "WorkingDirectory") ? "wd" : (key == "EnvironmentFile") ? "env" : "exec"
      n = split(val, tok, /[[:space:]]+/)
      lim = (cls == "exec") ? 1 : n
      for (i = 1; i <= lim; i++) {
        t = tok[i]
        sub(/^[-@:+!"]+/, "", t)   # prefijos de systemd: -@:+!
        if (t ~ /^\// && t !~ /[%$]/) print cls "\t" t
      }
    }' "$1" 2>/dev/null
}

# usage: privesc_cron_paths FICHERO -> rutas absolutas que nombran sus lineas
# (cron ejecuta la orden con "sh -c": cualquier ruta de ahi puede acabar
# ejecutada). Las primeras cinco columnas de /etc/crontab son la fecha y el
# usuario; sus rutas tambien se miran, no molestan.
privesc_cron_paths() {
  awk '
    /^[[:space:]]*(#|$)/ { next }
    {
      rest = $0
      while (match(rest, /(^|[[:space:]="])\/[A-Za-z0-9_./+-]+/)) {
        tok = substr(rest, RSTART, RLENGTH)
        sub(/^[^\/]*\//, "/", tok)
        print tok
        rest = substr(rest, RSTART + RLENGTH)
      }
    }' "$1" 2>/dev/null
}

# usage: privesc_cron_files -> ficheros de cron del sistema (las tablas de los
# usuarios de /var/spool/cron solo las lee y escribe root y su cron)
privesc_cron_files() {
  local file dir
  file=$(sysroot_path /etc/crontab)
  if [[ -f "$file" ]]; then printf '%s\n' "$file"; fi
  for dir in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
    dir=$(sysroot_path "$dir")
    for file in "$dir"/*; do
      if [[ -f "$file" ]]; then printf '%s\n' "$file"; fi
    done
  done
}

# usage: privesc_writable_target RUTA -> RUTA (o el primer directorio padre que
# existe) si alguien que no es root puede cambiarla; vacio si no. Se sube hasta
# el principio: quien controla un directorio padre cambia lo de dentro, exista
# o no el fichero. Con --root se para en la raiz indicada.
privesc_writable_target() {
  local path=$1 stop=${FEDSEC_SYSROOT%/} found
  [[ "$path" == /* ]] || return 0
  while :; do
    if [[ -n "$stop" && "$path" == "$stop" ]]; then return 0; fi
    found=$(loose_paths "$path")
    if [[ -n "$found" ]]; then
      printf '%s\n' "$found"
      return 0
    fi
    [[ "$path" != / ]] || return 0
    path=$(dirname -- "$path")
  done
}

# usage: privesc_audit_root_runs -> lo que root ejecuta o carga sin que nadie
# lo pida: unidades de systemd, cron y PAM
privesc_audit_root_runs() {
  local file path found users target cls
  local -a paths=() exec_bad=() env_bad=() wd_bad=()
  local problems=0
  for path in "${PRIVESC_ROOT_PATHS[@]}"; do
    path=$(sysroot_path "$path")
    [[ -e "$path" ]] || continue
    paths+=("$path")
    if [[ -d "$path" ]]; then paths+=("$path"/*); fi
  done
  # Lo que esas unidades y tareas ejecutan: ahi esta la escalada de verdad
  while IFS= read -r file; do
    paths+=("$file")
    while IFS=$'\t' read -r cls target; do
      found=$(privesc_writable_target "$(sysroot_path "$target")")
      [[ -n "$found" ]] || continue
      case "$cls" in
        env) env_bad+=("${found//"$FEDSEC_SYSROOT"/}") ;;
        wd) wd_bad+=("${found//"$FEDSEC_SYSROOT"/}") ;;
        *) exec_bad+=("${found//"$FEDSEC_SYSROOT"/}") ;;
      esac
    done < <(privesc_unit_refs "$file")
  done < <(privesc_unit_files)
  while IFS= read -r file; do
    while IFS= read -r target; do
      found=$(privesc_writable_target "$(sysroot_path "$target")")
      [[ -z "$found" ]] || exec_bad+=("${found//"$FEDSEC_SYSROOT"/}")
    done < <(privesc_cron_paths "$file")
  done < <(privesc_cron_files)

  found=$(loose_paths "${paths[@]}" 2>/dev/null | sort -u)
  if [[ -n "$found" ]]; then
    report_fail "root ejecuta al arrancar o por cron ficheros que otro usuario puede cambiar:"
    indent_lines <<<"${found//"$FEDSEC_SYSROOT"/}"
    problems=1
  fi
  if ((${#exec_bad[@]})); then
    report_fail "unidades de systemd o tareas de cron que ejecutan rutas que otro usuario puede cambiar (ahi no hay que ser root: se cambia el destino y se espera):"
    indent_lines <<<"$(printf '%s\n' "${exec_bad[@]}" | sort -u)"
    problems=1
  fi
  if ((${#env_bad[@]})); then
    report_fail "unidades de systemd con EnvironmentFile en una ruta que otro usuario puede cambiar (le pasa variables a un proceso de root):"
    indent_lines <<<"$(printf '%s\n' "${env_bad[@]}" | sort -u)"
    problems=1
  fi
  if ((${#wd_bad[@]})); then
    report_warn "unidades de systemd que trabajan en un directorio que otro usuario puede cambiar (WorkingDirectory; no es ejecucion, pero lo que lean o escriban ahi no es de fiar):"
    indent_lines <<<"$(printf '%s\n' "${wd_bad[@]}" | sort -u)"
    problems=1
  fi
  ((problems)) || report_pass "systemd, cron y PAM: solo root cambia lo que root ejecuta"
  path=$(sysroot_path /var/spool/cron)
  if [[ -d "$path" ]]; then
    users=$(find "$path" -maxdepth 1 -type f ! -name root -printf '%f ' 2>/dev/null || true)
    if [[ -n "$users" ]]; then report_info "usuarios con tareas de cron propias (revisalas: crontab -l -u USUARIO): $users"; fi
  fi
}

# usage: privesc_pam_files -> los ficheros de /etc/pam.d, con los enlaces
# resueltos DENTRO de la raiz auditada. En Fedora system-auth y password-auth
# son enlaces absolutos a /etc/authselect/: "grep -r" no los sigue, y con
# --root el enlace llevaria al anfitrion.
privesc_pam_files() {
  local file target
  for file in "$(sysroot_path /etc/pam.d)"/*; do
    if [[ -L "$file" ]]; then
      target=$(readlink -- "$file")
      [[ "$target" == /* ]] && file=$(sysroot_path "$target") || file="$(dirname -- "$file")/$target"
    fi
    [[ -f "$file" && -r "$file" ]] && printf '%s\n' "$file"
  done
  return 0
}

# usage: privesc_audit_login -> defensas de PAM contra adivinar contrasenas.
# En Fedora PAM lo genera authselect: los consejos van por ahi (editar
# system-auth a mano se pierde en el siguiente "authselect apply-changes").
privesc_audit_login() {
  local file v sec
  local -a files=()
  [[ -d "$(sysroot_path /etc/pam.d)" ]] || return 0
  mapfile -t files < <(privesc_pam_files)
  ((${#files[@]})) || return 0
  if grep -qsE '^[[:space:]]*auth[[:space:]].*pam_faillock\.so' "${files[@]}"; then
    report_pass "bloqueo tras intentos fallidos (pam_faillock)"
  else
    report_warn "sin bloqueo tras intentos fallidos: la contrasena local admite fuerza bruta. Activalo con authselect: authselect enable-feature with-faillock (ajusta deny/unlock_time en /etc/security/faillock.conf)"
  fi
  if grep -qsE '^[[:space:]]*password[[:space:]].*pam_(pwquality|cracklib|passwdqc)\.so' "${files[@]}"; then
    report_pass "se exige calidad a las contrasenas nuevas (PAM)"
  else
    report_info "no se exige calidad a las contrasenas nuevas: el perfil de authselect no carga pam_pwquality (authselect current; minlen en /etc/security/pwquality.conf)"
  fi
  sec=$(sysroot_path /etc/security)
  v=$(conf_value_get "$sec/faillock.conf" deny)
  if [[ "$v" =~ ^[0-9]+$ ]]; then
    if ((v <= 5)); then report_pass "faillock deny=$v (como maximo 5 intentos)"; else report_warn "faillock deny=$v: demasiados intentos antes de bloquear (recomendado <= 5 en /etc/security/faillock.conf)"; fi
  elif [[ -r "$sec/faillock.conf" ]]; then
    report_info "faillock sin deny activo en /etc/security/faillock.conf: vale el de serie. fedsec install --apply pam-hardening deja deny=5 y unlock_time=900"
  fi
  v=$(conf_value_get "$sec/faillock.conf" unlock_time)
  if [[ "$v" =~ ^[0-9]+$ ]]; then
    if ((v >= 900)); then report_pass "faillock unlock_time=$v (15 min o mas)"; else report_warn "faillock unlock_time=$v (recomendado >= 900: 15 min)"; fi
  fi
  v=$(privesc_pwquality_get minlen)
  if [[ "$v" =~ ^[0-9]+$ ]]; then
    if ((v >= 15)); then report_pass "pwquality minlen=$v"; else report_warn "pwquality minlen=$v (recomendado >= 15: fedsec install --apply pam-hardening)"; fi
  else
    report_info "pwquality sin minlen activo: vale el de serie (8); fedsec install --apply pam-hardening deja 15"
  fi
  v=$(privesc_pwquality_get minclass)
  if [[ "$v" =~ ^[0-9]+$ ]]; then
    if ((v >= 4)); then report_pass "pwquality minclass=$v (4 clases)"; else report_warn "pwquality minclass=$v (recomendado 4 clases)"; fi
  fi
  v=$(privesc_pwquality_get dictcheck)
  if [[ "$v" == 0 ]]; then report_warn "pwquality dictcheck=0: no comprueba el diccionario (fedsec install --apply pam-hardening lo activa)"; fi
  v=$(conf_value_get "$sec/pwhistory.conf" remember)
  if [[ "$v" =~ ^[0-9]+$ ]]; then
    if ((v >= 24)); then report_pass "pwhistory remember=$v"; else report_warn "pwhistory remember=$v (recomendado >= 24: fedsec install --apply pam-hardening)"; fi
  fi
  for file in "$sec/faillock.conf" "$sec/pwhistory.conf"; do
    [[ -e "$file" ]] || report_info "no existe ${file#"$FEDSEC_SYSROOT"}: los valores de PAM no se pueden comprobar"
  done
}

# usage: privesc_audit_cron -> quien puede usar crontab/at y permisos de los
# directorios de cron
privesc_audit_cron() {
  local file path dir dp mode any=0
  for dir in /etc/cron.d /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron; do
    [[ -d "$(sysroot_path "$dir")" ]] && any=1
  done
  for file in /etc/cron.allow /etc/at.allow; do
    [[ -e "$(sysroot_path "$file")" ]] && any=1
  done
  ((any)) || return 0
  for file in /etc/cron.allow /etc/at.allow; do
    path=$(sysroot_path "$file")
    if [[ -e "$path" ]]; then
      mode=$(stat -L -c '%a' "$path" 2>/dev/null || true)
      if [[ -n "$mode" ]] && ((8#$mode & 8#077)); then
        report_warn "$file modo $mode: solo root debe leerlo (chmod 600 $file)"
      else
        report_pass "$file instalado: solo los usuarios listados pueden usar cron o at"
      fi
    else
      report_info "sin $file: no se restringe quien puede usar cron/at (fedsec install --apply cron-allow lo deja solo en root)"
    fi
  done
  for dir in /etc/cron.d /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron; do
    dp=$(sysroot_path "$dir")
    [[ -d "$dp" ]] || continue
    mode=$(stat -L -c '%a' "$dp" 2>/dev/null || true)
    if [[ -n "$mode" ]] && ((8#$mode & 8#022)); then
      report_warn "$dir modo $mode: otro usuario puede escribir en tareas que ejecuta root (chmod go-w $dir)"
    fi
  done
}

privesc_audit() {
  section "Escalada de privilegios (sudo, su, systemd, cron, PAM, cuentas)"
  privesc_audit_sudo
  privesc_audit_su
  privesc_audit_login
  privesc_audit_cron
  privesc_audit_root_path
  privesc_audit_shadow
  privesc_audit_homes
  privesc_audit_root_runs
}

# --- Componentes opcionales: pam-hardening, pwage, su-restrict --------------

# usage: privesc_faillock_edit_main DESTINO [CONFIGS] -> faillock.conf con
# deny=5 y unlock_time=900 (lo anterior queda comentado)
privesc_faillock_edit_main() {
  printf 'deny\t5\nunlock_time\t900\n' | conf_edit_settings "$1" '=' 'pam-hardening' spaced
}

# usage: privesc_pwhistory_edit_main DESTINO [CONFIGS] -> pwhistory.conf con
# remember=24
privesc_pwhistory_edit_main() {
  printf 'remember\t24\n' | conf_edit_settings "$1" '=' 'pam-hardening' spaced
}

# usage: privesc_login_defs_edit_main DESTINO [CONFIGS] -> login.defs con
# PASS_MAX_DAYS=365, PASS_MIN_DAYS=1 y PASS_WARN_AGE=14
privesc_login_defs_edit_main() {
  awk '
    BEGIN {
      n = 3
      keys[1] = "PASS_MAX_DAYS"; want["PASS_MAX_DAYS"] = 365
      keys[2] = "PASS_MIN_DAYS"; want["PASS_MIN_DAYS"] = 1
      keys[3] = "PASS_WARN_AGE"; want["PASS_WARN_AGE"] = 14
    }
    {
      line = $0
      t = line; sub(/^[[:space:]]+/, "", t)
      if (t != "" && t !~ /^#/) {
        k = t; sub(/[[:space:]].*/, "", k)
        if (k in want) {
          v = t; sub(/^[^[:space:]]+[[:space:]]+/, "", v)
          if (v == want[k]) { seen[k] = 1; print; next }
          print "# [fedsec] pwage, antes:"
          print "#" line
          print k "\t" want[k]
          seen[k] = 1
          next
        }
      }
      print
    }
    END {
      for (i = 1; i <= n; i++) {
        if (!(keys[i] in seen)) print "# [fedsec] pwage\n" keys[i] "\t" want[keys[i]]
      }
    }' "$1"
}

# usage: privesc_pam_su_edit_main DESTINO [CONFIGS] -> /etc/pam.d/su con
# "auth required pam_wheel.so use_uid" antes del system-auth (lo anterior queda
# como estaba)
privesc_pam_su_edit_main() {
  awk '
    /^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+pam_wheel[.]so/ { done = 1 }
    { lines[NR] = $0 }
    END {
      if (!done) {
        for (i = 1; i <= NR; i++) {
          if (!inserted && lines[i] ~ /^[[:space:]]*auth[[:space:]]+.*(include|substack|@include)[[:space:]]+system-auth/) {
            print "# [fedsec] su-restrict: su solo para el grupo wheel"
            print "auth\t\trequired\tpam_wheel.so use_uid"
            inserted = 1
          }
          print lines[i]
        }
        if (!inserted) {
          print "# [fedsec] su-restrict: su solo para el grupo wheel"
          print "auth\t\trequired\tpam_wheel.so use_uid"
        }
      } else {
        for (i = 1; i <= NR; i++) print lines[i]
      }
    }' "$1"
}

# usage: privesc_pam_su_precheck RUTA_SU -> el /etc/pam.d/su que quedaria
# contiene pam_wheel (required o requisite)
privesc_pam_su_precheck() {
  local file=$1 out
  [[ -r "$file" ]] || return 0
  out=$(privesc_pam_su_edit_main "$file")
  grep -qE '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+pam_wheel\.so' <<<"$out" ||
    die "no se pudo preparar /etc/pam.d/su con pam_wheel: no se instala nada"
}

# usage: privesc_login_defs_precheck RUTA -> login.defs que quedaria con los
# valores de pwage
privesc_login_defs_precheck() {
  local file=$1 out
  [[ -r "$file" ]] || return 0
  out=$(privesc_login_defs_edit_main "$file")
  grep -qE '^PASS_MAX_DAYS[[:space:]]+365$' <<<"$out" &&
    grep -qE '^PASS_MIN_DAYS[[:space:]]+1$' <<<"$out" &&
    grep -qE '^PASS_WARN_AGE[[:space:]]+14$' <<<"$out" ||
    die "no se pudo preparar /etc/login.defs con PASS_MAX_DAYS/PASS_MIN_DAYS/PASS_WARN_AGE: no se instala nada"
}
