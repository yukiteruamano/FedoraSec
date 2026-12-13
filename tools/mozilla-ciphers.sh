#!/bin/bash
# mozilla-ciphers.sh - Quita de Firefox y Thunderbird (del sistema o de
# Flatpak) las suites TLS 1.2 debiles en los perfiles de quien lo ejecuta: las
# mismas 11 que la politica DisabledCiphers de fedsec (CBC con SHA-1, RSA
# estatico sin forward secrecy, DHE y 3DES).
#
# Donde la politica llega, ya esta hecho: el Firefox y el Thunderbird del
# sistema leen /etc/firefox y /etc/thunderbird/policies/policies.json, y el
# Firefox de Flatpak su extension org.mozilla.firefox.systemconfig; con
# DisabledCiphers fijan y bloquean esas preferencias (setAndLockPref). El
# Thunderbird de Flatpak no lee ninguna politica de fuera: para el, y para un
# Firefox o Thunderbird sin la politica de fedsec, esto escribe en el user.js
# de cada perfil un bloque con las preferencias security.ssl3.* a false (las
# mismas que pone la politica, comprobado en su Policies.sys.mjs). user.js se
# lee en cada arranque y la aplicacion no lo reescribe.
#
# Es por usuario: ejecutalo con TU usuario, no como root. Aplica al reiniciar
# la aplicacion. --undo quita el bloque y esas preferencias de prefs.js (que la
# aplicacion copia de user.js): eso si necesita la aplicacion cerrada.
set -euo pipefail

# Las de la politica DisabledCiphers de configs/firefox-policies.json y
# configs/mozilla-policies.json, con su preferencia
readonly CIPHERS=(
  "TLS_RSA_WITH_3DES_EDE_CBC_SHA|security.ssl3.deprecated.rsa_des_ede3_sha"
  "TLS_RSA_WITH_AES_128_CBC_SHA|security.ssl3.rsa_aes_128_sha"
  "TLS_RSA_WITH_AES_256_CBC_SHA|security.ssl3.rsa_aes_256_sha"
  "TLS_RSA_WITH_AES_128_GCM_SHA256|security.ssl3.rsa_aes_128_gcm_sha256"
  "TLS_RSA_WITH_AES_256_GCM_SHA384|security.ssl3.rsa_aes_256_gcm_sha384"
  "TLS_DHE_RSA_WITH_AES_128_CBC_SHA|security.ssl3.dhe_rsa_aes_128_sha"
  "TLS_DHE_RSA_WITH_AES_256_CBC_SHA|security.ssl3.dhe_rsa_aes_256_sha"
  "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA|security.ssl3.ecdhe_rsa_aes_128_sha"
  "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA|security.ssl3.ecdhe_rsa_aes_256_sha"
  "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA|security.ssl3.ecdhe_ecdsa_aes_128_sha"
  "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA|security.ssl3.ecdhe_ecdsa_aes_256_sha"
)
readonly BLOCK_BEGIN='// fedsec: suites TLS debiles desactivadas (fedsec browsers --undo lo quita)'
readonly BLOCK_END='// fin fedsec'
readonly BACKUP_SUFFIX=.antes-de-fedsec
# Raiz del sistema que se audita (fedsec --root); vacia en el equipo en marcha
readonly ROOT=${MOZILLA_CIPHERS_ROOT:-}

# "Nombre|directorio con profiles.ini (relativo a $HOME)|politica" de cada
# instalacion conocida. Firefox usa ~/.mozilla/firefox o, si no existe, el de
# XDG (~/.config/mozilla/firefox: nsXREDirProvider). En Flatpak, $HOME y
# $XDG_CONFIG_HOME son ~/.var/app/<id> y ~/.var/app/<id>/config. Politica:
# firefox, firefox-flatpak, thunderbird o "-" (no lee ninguna).
APPS=(
  "Firefox|.mozilla/firefox|firefox"
  "Firefox|.config/mozilla/firefox|firefox"
  "Firefox (Flatpak)|.var/app/org.mozilla.firefox/.mozilla/firefox|firefox-flatpak"
  "Firefox (Flatpak)|.var/app/org.mozilla.firefox/config/mozilla/firefox|firefox-flatpak"
  "Thunderbird|.thunderbird|thunderbird"
  "Thunderbird|.config/thunderbird|thunderbird"
)
# Thunderbird de Flatpak: los ids de lib/flatpakpol.sh (FLATPAK_THUNDERBIRD_IDS)
for _id in org.mozilla.Thunderbird net.thunderbird.Thunderbird org.mozilla.thunderbird; do
  APPS+=("Thunderbird (Flatpak)|.var/app/$_id/.thunderbird|-"
    "Thunderbird (Flatpak)|.var/app/$_id/config/thunderbird|-")
done
unset _id
readonly APPS

usage() {
  cat <<EOF
uso: mozilla-ciphers.sh [--check | --undo]

  (sin opciones)  Desactiva las suites debiles en los perfiles de Firefox y
                  Thunderbird (user.js) que no las tengan ya por politica.
  --check         Solo muestra el estado de cada perfil. No cambia nada.
  --undo          Quita el bloque de fedsec de user.js y esas preferencias de
                  prefs.js (con la aplicacion cerrada).
EOF
}

die() {
  printf 'mozilla-ciphers.sh: error: %s\n' "$*" >&2
  exit 1
}

# usage: prefs -> las preferencias, una por linea
prefs() {
  local entry
  for entry in "${CIPHERS[@]}"; do printf '%s\n' "${entry#*|}"; done
}

# usage: policy_files CLASE -> los policies.json que lee esa instalacion
policy_files() {
  local file
  case "$1" in
    firefox) printf '%s\n' "$ROOT/etc/firefox/policies/policies.json" ;;
    thunderbird) printf '%s\n' "$ROOT/etc/thunderbird/policies/policies.json" ;;
    firefox-flatpak)
      for file in "$ROOT"/var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/*/*/policies/policies.json; do
        if [[ -e "$file" ]]; then printf '%s\n' "$file"; fi
      done
      ;;
  esac
}

# usage: policy_covers FICHERO -> 0 si su DisabledCiphers desactiva las 11
policy_covers() {
  local json entry
  [[ -r "$1" ]] || return 1
  json=$(tr -d ' \t\r\n' <"$1")
  [[ "$json" == *'"DisabledCiphers":{'* ]] || return 1
  for entry in "${CIPHERS[@]}"; do
    [[ "$json" == *"\"${entry%%|*}\":true"* ]] || return 1
  done
}

# usage: policy_for CLASE -> el policies.json que ya lo hace (vacio si ninguno)
policy_for() {
  local file
  while IFS= read -r file; do
    if policy_covers "$file"; then
      printf '%s\n' "${file#"$ROOT"}"
      return 0
    fi
  done < <(policy_files "$1")
}

# usage: profiles DIR -> directorios de perfil de DIR/profiles.ini que existen
profiles() {
  local ini=$1/profiles.ini path
  [[ -r "$ini" ]] || return 0
  # [ProfileN] con Path= e IsRelative= (1 si falta); [Install...] no cuenta
  awk -F= '
    /^\[/ { s = $0; next }
    s ~ /^\[Profile/ && $1 == "IsRelative" { r[s] = $2 }
    s ~ /^\[Profile/ && $1 == "Path" { p[s] = substr($0, 6) }
    END { for (k in p) if (p[k] != "") print ((k in r) ? r[k] : 1) "\t" p[k] }' "$ini" | sort |
    while IFS=$'\t' read -r rel path; do
      path=${path%$'\r'}
      if [[ "$rel" == 1 ]]; then path=$1/$path; else path=$ROOT$path; fi
      if [[ -d "$path" ]]; then printf '%s\n' "$path"; fi
    done
}

# usage: effective DIR -> "pref valor" de las suites, tal como quedarian al
# arrancar: prefs.js y despues user.js (el ultimo valor gana)
effective() {
  local file
  local -a files=()
  for file in "$1/prefs.js" "$1/user.js"; do
    if [[ -r "$file" ]]; then files+=("$file"); fi
  done
  ((${#files[@]})) || return 0
  WANTED=$(prefs | paste -sd' ' -) awk '
    BEGIN { n = split(ENVIRON["WANTED"], w, " "); for (i = 1; i <= n; i++) want[w[i]] = 1 }
    /^[ \t]*user_pref\(/ {
      line = $0
      sub(/^[ \t]*user_pref\([ \t]*"/, "", line)
      name = line; sub(/".*/, "", name)
      if (!(name in want)) next
      value = line; sub(/^[^,]*,[ \t]*/, "", value); sub(/[ \t]*\).*/, "", value)
      val[name] = value
    }
    END { for (k in val) print k, val[k] }' "${files[@]}"
}

# usage: status DIR -> ok (las 11 a false), falta (algunas) o nada (ninguna)
status() {
  local off total
  total=${#CIPHERS[@]}
  off=$(effective "$1" | awk '$2 == "false"' | wc -l)
  if ((off == total)); then
    printf 'ok\n'
  elif ((off > 0)); then
    printf 'falta\n'
  else
    printf 'nada\n'
  fi
}

# usage: has_block FICHERO -> 0 si tiene el bloque de fedsec
has_block() {
  [[ -r "$1" ]] && grep -qxF -- "$BLOCK_BEGIN" "$1"
}

# usage: without_block FICHERO -> el fichero sin el bloque de fedsec
without_block() {
  BEGIN_LINE=$BLOCK_BEGIN END_LINE=$BLOCK_END awk '
    $0 == ENVIRON["BEGIN_LINE"] { skip = 1; next }
    skip && $0 == ENVIRON["END_LINE"] { skip = 0; next }
    !skip' "$1"
}

# usage: block -> el bloque de fedsec
block() {
  local pref
  printf '%s\n' "$BLOCK_BEGIN"
  while IFS= read -r pref; do printf 'user_pref("%s", false);\n' "$pref"; done < <(prefs)
  printf '%s\n' "$BLOCK_END"
}

# usage: is_running DIR -> 0 si la aplicacion tiene abierto el perfil. Deja un
# enlace "lock" -> "IP:+PID" mientras esta en marcha (y se queda si se cierra
# mal). En Flatpak el PID es el del sandbox: se da por abierto.
is_running() {
  local lock=$1/lock pid
  [[ -L "$lock" ]] || return 1
  [[ "$1" != */.var/app/* ]] || return 0
  pid=$(readlink -- "$lock")
  pid=${pid##*+}
  [[ "$pid" =~ ^[0-9]+$ ]] || return 0
  [[ -d "/proc/$pid" ]]
}

# usage: write_file FICHERO REFERENCIA -> sustituye FICHERO por la entrada
# estandar (atomico), con el modo, dueno y grupo de REFERENCIA (el propio
# fichero o, si es nuevo, el directorio del perfil)
write_file() {
  local file=$1 ref=$2 tmp
  tmp=$(mktemp "$file.XXXXXX") || return 1
  if ! cat >"$tmp"; then
    rm -f -- "$tmp"
    return 1
  fi
  if [[ ! -O "$ref" || ! -G "$ref" ]] && ! chown --reference="$ref" -- "$tmp"; then
    rm -f -- "$tmp"
    return 1
  fi
  if [[ -f "$ref" ]]; then
    chmod --reference="$ref" -- "$tmp" || {
      rm -f -- "$tmp"
      return 1
    }
  else
    chmod 0644 -- "$tmp"
  fi
  if ! mv -f -- "$tmp" "$file"; then
    rm -f -- "$tmp"
    return 1
  fi
}

# usage: apply_profile DIR -> escribe (o rehace) el bloque en user.js
apply_profile() {
  local user=$1/user.js ref=$1 content=''
  if [[ -f "$user" ]]; then
    ref=$user
    if [[ ! -e "$user$BACKUP_SUFFIX" ]] && ! cp -a -- "$user" "$user$BACKUP_SUFFIX"; then
      return 1
    fi
    content=$(without_block "$user")
  fi
  { if [[ -n "$content" ]]; then printf '%s\n' "$content"; fi; block; } | write_file "$user" "$ref"
}

# usage: undo_profile DIR -> quita el bloque de user.js (y el fichero si solo
# tenia eso) y las suites de prefs.js
undo_profile() {
  local user=$1/user.js prefsjs=$1/prefs.js content
  if has_block "$user"; then
    content=$(without_block "$user")
    if [[ -z "${content//[[:space:]]/}" ]]; then
      rm -f -- "$user" || return 1
    else
      printf '%s\n' "$content" | write_file "$user" "$user" || return 1
    fi
  fi
  [[ -f "$prefsjs" ]] || return 0
  WANTED=$(prefs | paste -sd' ' -) awk '
    BEGIN { n = split(ENVIRON["WANTED"], w, " "); for (i = 1; i <= n; i++) want[w[i]] = 1 }
    /^[ \t]*user_pref\(/ {
      name = $0; sub(/^[ \t]*user_pref\([ \t]*"/, "", name); sub(/".*/, "", name)
      if (name in want) next
    }
    { print }' "$prefsjs" | write_file "$prefsjs" "$prefsjs"
}

# usage: process ACCION NOMBRE DIR CLASE -> los perfiles de una instalacion;
# devuelve 1 si alguno quedo pendiente
process() {
  local action=$1 name=$2 dir=$3 class=$4 policy profile label st rc=0
  local -a list=()
  mapfile -t list < <(profiles "$dir")
  ((${#list[@]})) || return 0
  policy=$(policy_for "$class")
  for profile in "${list[@]}"; do
    # el mismo perfil por dos caminos (enlaces) se cuenta una vez
    if [[ " $SEEN " == *" $(readlink -f -- "$profile") "* ]]; then continue; fi
    SEEN+=" $(readlink -f -- "$profile")"
    FOUND=$((FOUND + 1))
    label="$name, perfil ${profile##*/}"
    st=$(status "$profile")
    if [[ -n "$policy" && "$action" != undo ]]; then
      printf '  [OK]    %s: suites debiles desactivadas por la politica del equipo (%s)\n' "$label" "$policy"
      continue
    fi
    case "$action:$st" in
      check:ok) printf '  [OK]    %s: suites debiles desactivadas (user.js)\n' "$label" ;;
      check:falta)
        printf '  [FALTA] %s: solo tiene desactivadas algunas suites debiles\n' "$label"
        rc=1
        ;;
      check:nada)
        printf '  [FALTA] %s: acepta las suites debiles (de serie)\n' "$label"
        rc=1
        ;;
      apply:ok)
        if has_block "$profile/user.js"; then
          printf '  [OK]    %s: ya estaba hecho\n' "$label"
        else
          printf '  [OK]    %s: ya las tiene desactivadas\n' "$label"
        fi
        ;;
      apply:*)
        if apply_profile "$profile"; then
          printf '  [HECHO] %s: suites debiles desactivadas (user.js; aplica al reiniciar %s)\n' "$label" "${name%% *}"
        else
          printf '  [ERROR] %s: no se pudo escribir %s/user.js\n' "$label" "$profile"
          rc=1
        fi
        ;;
      undo:*)
        if ! has_block "$profile/user.js" && [[ "$st" == nada ]]; then
          printf '  [OK]    %s: ya esta de serie\n' "$label"
          continue
        fi
        if is_running "$profile"; then
          printf '  [ABIERTO] %s esta en marcha: cierralo del todo y repite (al salir reescribe prefs.js). Si seguro que esta cerrado, se cerro mal: borra "%s/lock"\n' "$label" "$profile"
          rc=1
          continue
        fi
        if undo_profile "$profile"; then
          printf '  [HECHO] %s: vuelve a sus suites de serie\n' "$label"
        else
          printf '  [ERROR] %s: no se pudo quitar el cambio\n' "$label"
          rc=1
        fi
        ;;
    esac
  done
  return "$rc"
}

main() {
  local action=apply entry name dir class pending=0 hints=1
  # --no-hints (lo usa "fedsec browsers", que da sus propias indicaciones)
  if [[ "${*: -1}" == --no-hints ]]; then
    hints=0
    set -- "${@:1:$# - 1}"
  fi
  case "${1:-}" in
    '') ;;
    --check) action=check ;;
    --undo) action=undo ;;
    -h | --help)
      usage
      return 0
      ;;
    *)
      usage >&2
      die "opcion desconocida: $1"
      ;;
  esac
  (($# <= 1)) || die "sobran argumentos: ${*:2}"
  # MOZILLA_CIPHERS_ALLOW_ROOT=1: solo para trabajar sobre otra raiz (fedsec --root)
  if ((EUID == 0)) && [[ "$action" != check && -z "${MOZILLA_CIPHERS_ALLOW_ROOT:-}" ]]; then
    die "ejecutalo con tu usuario, no como root: cambia los perfiles de quien lo ejecuta"
  fi

  FOUND=0
  SEEN=''
  for entry in "${APPS[@]}"; do
    IFS='|' read -r name dir class <<<"$entry"
    process "$action" "$name" "$HOME/$dir" "$class" || pending=$((pending + 1))
  done

  if ((FOUND == 0)); then
    printf 'No se ha encontrado ningun perfil de Firefox ni de Thunderbird de este usuario (%s).\n' "$HOME"
    printf 'Si la aplicacion no se ha abierto nunca, abrela una vez, cierrala y repite.\n'
    return 0
  fi
  if [[ "$action" == apply ]] && ((pending == 0 && hints)); then
    printf '\nReinicia Firefox y Thunderbird; las suites que quedan se ven en about:config (security.ssl3.).\n'
    printf 'Para volver atras: %s --undo\n' "$0"
  fi
  ((pending == 0))
}

main "$@"
