# shellcheck shell=bash
# Navegadores Chromium (Chrome, Chromium, Brave; del sistema o de Flatpak):
# quitar las suites TLS 1.2 debiles a TODOS los usuarios del equipo.
#
# Chromium no tiene fichero de sistema ni directiva de empresa para las suites:
# solo la preferencia "ssl.cipher_suites.blacklist" del "Local State" de cada
# usuario. tools/chromium-ciphers.sh la escribe para un usuario; esto lo
# recorre para todos y lo comprueba en el audit.
#
# No pasa por "install" ni por las copias de seguridad a proposito: "restore"
# devolveria el "Local State" a una copia antigua y con ella meses de estado
# del navegador. Se deshace con "browsers --undo", que solo quita la preferencia.
#
# Los perfiles de Flatpak son los mismos directorios bajo ~/.var/app/<id>, con
# los ids de Flathub (com.google.Chrome, org.chromium.Chromium, com.brave.Browser):
# los de tools/chromium-ciphers.sh.
#
# Firefox y Thunderbird (del sistema o de Flatpak): tools/mozilla-ciphers.sh
# hace lo mismo en el user.js de cada perfil, salvo donde ya llega la politica
# DisabledCiphers de fedsec (/etc/firefox, /etc/thunderbird o la extension
# systemconfig del Firefox de Flatpak). El Thunderbird de Flatpak no lee
# ninguna politica de fuera: esta es la unica forma de quitarle esas suites.
#
# Fedora aplica su politica criptografica a NSS (el TLS de Firefox), asi que un
# security.tls.version.min mas bajo que la politica del sistema no se obedece:
# lo avisa browsers_audit_crypto_policies.

readonly BROWSERS_FIRST_UID=1000
readonly BROWSERS_NOBODY_UID=65534

# usage: browsers_users [NOMBRE...] -> "nombre<TAB>home" de las cuentas de
# persona (o solo de las nombradas); muere si un nombre no existe
browsers_users() {
  local passwd name uid home wanted=" $* " found=''
  passwd=$(sysroot_path /etc/passwd)
  [[ -r "$passwd" ]] || die "no se puede leer /etc/passwd"
  while IFS=: read -r name _ uid _ _ home _; do
    [[ "$uid" =~ ^[0-9]+$ && "$home" == /* ]] || continue
    if (($#)); then
      [[ "$wanted" == *" $name "* ]] || continue
    else
      ((uid >= BROWSERS_FIRST_UID && uid != BROWSERS_NOBODY_UID)) || continue
    fi
    [[ -d "$(sysroot_path "$home")" ]] || continue
    found+=" $name "
    printf '%s\t%s\n' "$name" "$home"
  done <"$passwd"
  for name in "$@"; do
    [[ "$found" == *" $name "* ]] || die "el usuario $name no existe o no tiene directorio personal"
  done
}

# usage: browsers_run TOOL OPCION NOMBRE HOME -> ejecuta la herramienta para un
# usuario. Para escribir, como root se baja a ese usuario: su directorio lo
# controla el, y escribir en el como root se presta a enlaces simbolicos trampa.
browsers_run() {
  local tool=$1 flag=$2 name=$3 home=$4
  local -a argv=("$tool")
  if [[ -n "$flag" ]]; then argv+=("$flag"); fi
  if [[ "$flag" != --check ]]; then argv+=(--no-hints); fi
  # Solo leer, o trabajar sobre otra raiz (--root): directamente
  if [[ "$flag" == --check ]] || ! is_live_system; then
    HOME=$(sysroot_path "$home") CHROMIUM_CIPHERS_ALLOW_ROOT=1 MOZILLA_CIPHERS_ALLOW_ROOT=1 \
      MOZILLA_CIPHERS_ROOT=$FEDSEC_SYSROOT "${argv[@]}"
  elif is_root && [[ "$name" != root ]]; then
    su -s /bin/bash - "$name" -c "$(printf '%q ' "${argv[@]}")"
  elif [[ "$name" == "$(id -un)" ]]; then
    "${argv[@]}"
  else
    printf '  [SIN ROOT] hace falta root para cambiar el navegador de otro usuario\n'
    return 1
  fi
}

# Navegadores que han quedado pendientes en el ultimo browsers_cmd
BROWSERS_PENDING=0

# usage: browsers_cmd TOOL[:TOOL...] ACCION(check|apply|undo) [USUARIO...] ->
# deja en BROWSERS_PENDING cuantos usuarios tienen algun navegador pendiente
# (no lo devuelve como codigo de salida: ver install_components)
browsers_cmd() {
  local action=$2 tool name home flag list pending=0 bad
  BROWSERS_PENDING=0
  local -a users=() tools=()
  IFS=: read -ra tools <<<"$1"
  shift 2
  for tool in "${tools[@]}"; do
    [[ -x "$tool" ]] || die "falta $tool: la copia de fedsec esta incompleta"
    if [[ "$tool" == *chromium-ciphers.sh ]] && ! command -v python3 >/dev/null 2>&1; then
      die "hace falta python3 para leer el \"Local State\" de los navegadores"
    fi
  done
  case "$action" in
    check) flag=--check ;;
    apply) flag='' ;;
    undo) flag=--undo ;;
  esac
  if ! is_root && is_live_system && (($# == 0)); then set -- "$(id -un)"; fi
  # Sustitucion de comandos y no "< <(...)": el die de browsers_users (usuario
  # que no existe, /etc/passwd ilegible) debe parar todo antes de tocar nada
  list=$(browsers_users "$@") || quit 1
  if [[ -z "$list" ]]; then
    log_info "No hay cuentas de usuario con directorio personal."
    return 0
  fi
  mapfile -t users <<<"$list"
  for name in "${users[@]}"; do
    home=${name#*$'\t'}
    name=${name%%$'\t'*}
    log_info "$name:"
    bad=0
    for tool in "${tools[@]}"; do
      browsers_run "$tool" "$flag" "$name" "$home" </dev/null || bad=1
    done
    pending=$((pending + bad))
  done
  if [[ "$action" == check ]] && ((pending)); then
    log_info ""
    log_info "Para quitar las suites debiles: fedsec browsers --apply (con los navegadores cerrados)"
  fi
  if [[ "$action" == apply ]] && ((pending == 0)); then
    log_info ""
    log_info "Hecho. Abre cada navegador y comprueba las suites que ofrece. Para volver atras: fedsec browsers --undo"
  fi
  # shellcheck disable=SC2034  # lo lee cmd_browsers (bin/fedsec)
  BROWSERS_PENDING=$pending
}

# usage: browsers_policy_tls_min FICHERO -> version minima de TLS que fuerza
# ese policies.json (security.tls.version.min: 1=tls1, 2=tls1.1, 3=tls1.2,
# 4=tls1.3); vacio si no la fija
browsers_policy_tls_min() {
  [[ -r "$1" ]] || return 0
  tr -d ' \t\r\n' <"$1" |
    sed -n 's/.*"security\.tls\.version\.min":{"Value":\([0-9]\{1,\}\).*/\1/p' | tail -n1
}

# usage: browsers_tls_min_name NUMERO -> nombre (3 -> tls1.2)
browsers_tls_min_name() {
  case "$1" in
    1 | 2 | 3 | 4) printf 'tls1.%d\n' "$(($1 - 1))" ;;
    0) printf 'tls1\n' ;;
    *) printf 'desconocido (%s)\n' "$1" ;;
  esac
}

# usage: browsers_system_tls_min -> minimo de TLS de la politica criptografica
# de Fedora para NSS (3 en DEFAULT); vacio si no se puede saber
browsers_system_tls_min() {
  local name
  name=$(grep -o 'tls-version-min=tls[0-9.]*' "$(sysroot_path /etc/crypto-policies/back-ends/nss.config)" 2>/dev/null |
    tail -n1 | cut -d= -f2) || true
  case "$name" in
    tls1) printf '1\n' ;;
    tls1.1) printf '2\n' ;;
    tls1.2) printf '3\n' ;;
    tls1.3) printf '4\n' ;;
  esac
}

# usage: browsers_audit_crypto_policies FICHERO -> avisa si ese policies.json
# pide un TLS mas bajo que la politica de Fedora: NSS la aplica igual, asi que
# el navegador no baja de ahi y el minimo del fichero solo engana
browsers_audit_crypto_policies() {
  local want have
  want=$(browsers_policy_tls_min "$1")
  [[ -n "$want" ]] || return 0
  have=$(browsers_system_tls_min)
  if [[ -z "$have" ]]; then
    report_skip "no se puede leer la politica TLS del sistema (/etc/crypto-policies/back-ends/nss.config): no se compara con security.tls.version.min=$want"
    return 0
  fi
  if ((want < have)); then
    report_warn "${1##*/} fija security.tls.version.min=$want ($(browsers_tls_min_name "$want")) y la politica criptografica de Fedora exige $(browsers_tls_min_name "$have") para NSS: manda la politica (update-crypto-policies --show), asi que el navegador no baja de ahi y el fichero solo engana. Sube el minimo a $have o cambia la politica"
  else
    report_pass "security.tls.version.min=$want ($(browsers_tls_min_name "$want")) no contradice la politica TLS de Fedora ($(browsers_tls_min_name "$have"))"
  fi
}

# usage: browsers_audit TOOL -> estado por usuario y navegador
browsers_audit() {
  local tool=$1 name home line text found=0
  [[ -x "$tool" ]] && command -v python3 >/dev/null 2>&1 || return 0
  section "Navegadores Chromium (suites TLS, por usuario)"
  is_root || report_skip "sin root solo se ven los navegadores de tu usuario"
  while IFS=$'\t' read -r name home; do
    [[ -r "$(sysroot_path "$home")" ]] || continue
    while IFS= read -r line; do
      # "  [OK]    Brave: ..." -> "Brave: ..."
      text=${line#*]}
      text=${text#"${text%%[![:space:]]*}"}
      case "$line" in
        *'[OK]'*) report_pass "$name: $text" ;;
        *'[FALTA]'*) report_warn "$name: $text: fedsec browsers --apply" ;;
        *'[ERROR]'*) report_warn "$name: $text" ;;
        *) continue ;;
      esac
      found=1
    done < <(HOME=$(sysroot_path "$home") "$tool" --check 2>/dev/null || true)
  done < <(browsers_users)
  ((found)) || report_info "ningun Chrome, Chromium ni Brave con perfil creado (del sistema o de Flatpak)"
  browsers_audit_crypto_policies "$(sysroot_path /etc/firefox/policies/policies.json)"
}

# usage: browsers_audit_mozilla TOOL -> estado por usuario y perfil de Firefox
# y Thunderbird. Seccion aparte: la de Chromium conserva su nombre, que es lo
# que compara "audit --save".
browsers_audit_mozilla() {
  local tool=$1 name home line text found=0
  [[ -x "$tool" ]] || return 0
  section "Firefox y Thunderbird (suites TLS, por usuario)"
  is_root || report_skip "sin root solo se ven los perfiles de tu usuario"
  while IFS=$'\t' read -r name home; do
    [[ -r "$(sysroot_path "$home")" ]] || continue
    while IFS= read -r line; do
      text=${line#*]}
      text=${text#"${text%%[![:space:]]*}"}
      case "$line" in
        *'[OK]'*) report_pass "$name: $text" ;;
        *'[FALTA]'*) report_warn "$name: $text: fedsec browsers --apply" ;;
        *'[ERROR]'*) report_warn "$name: $text" ;;
        *) continue ;;
      esac
      found=1
    done < <(HOME=$(sysroot_path "$home") MOZILLA_CIPHERS_ROOT=$FEDSEC_SYSROOT "$tool" --check 2>/dev/null || true)
  done < <(browsers_users)
  ((found)) || report_info "ningun Firefox ni Thunderbird con perfil creado (del sistema o de Flatpak)"
}
