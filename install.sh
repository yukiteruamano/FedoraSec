#!/bin/bash
# install.sh - Instala fedsec en /opt/fedsec, propiedad de root.
#
# Todo lo de fedsec vive bajo el prefijo (programa, librerias, configs,
# completados y documentacion): no se escribe nada en /usr ni en /etc. Las
# copias de seguridad de lo que fedsec cambie en el sistema siguen en
# /var/lib/fedsec/backups (son datos del sistema auditado, no del programa).
#
# La instalacion es atomica: se prepara en un directorio aparte, se verifica y
# solo entonces sustituye a la anterior. Si algo falla, la anterior se queda.
set -Eeuo pipefail

SRC=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)
readonly SRC
readonly DEFAULT_PREFIX=/opt/fedsec
# Ficheros de configs/ sin los que fedsec no funciona
readonly REQUIRED_CONFIGS=(
  90-local-sysctl.conf fedora-kernel-hardening.config fedora-kernel-container.config
  mozilla-policies.json modprobe-hardening.conf sshd-hardening.conf
  ssh-client-hardening.conf docker-daemon.json resolved-fedsec.conf
  firefox-policies.json chromium-policies.json sudoers-hardening audit-rules
  fedsec-cron nm-privacy.conf postfix-local.cf podman-fedsec.conf
  fedsec-podman-prune.service fedsec-podman-prune.timer
  limits-coredump.conf 91-privacy-sysctl.conf pwquality-fedsec.conf
  cron-allow at-allow audit-finalize.rules
)
# FEDSEC_INSTALL_TEST=1 (solo para los tests): permite instalar sin root y
# fuera de /opt. El resultado NO es de root y por tanto no es de confianza.
readonly TEST_MODE=${FEDSEC_INSTALL_TEST:-0}

STAGE=''
OLD=''
PREFIX=$DEFAULT_PREFIX

log() {
  printf '%s\n' "$*"
}

die() {
  printf 'install.sh: error: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat <<EOF
uso: ./install.sh [--prefix DIR] [--check | --uninstall]

  (sin opciones)   Instala o actualiza fedsec en $DEFAULT_PREFIX. Como root.
  --prefix DIR     Otro directorio, siempre bajo /opt (por ejemplo /opt/fedsec-pruebas).
  --check          Comprueba una instalacion: ficheros intactos (SHA-256) y que
                   solo root puede modificarla. No cambia nada.
  --uninstall      Borra el directorio de instalacion. No toca lo que fedsec
                   haya cambiado en el sistema ni sus copias de seguridad.
EOF
}

# usage: cleanup -> si la instalacion no termino, deja la anterior en su sitio
cleanup() {
  local rc=$?
  trap - ERR
  set +e
  if [[ -n "$OLD" && -d "$OLD" ]]; then
    if [[ ! -e "$PREFIX" ]]; then
      mv -- "$OLD" "$PREFIX"
      printf 'install.sh: la instalacion anterior se ha dejado como estaba\n' >&2
    else
      rm -rf -- "$OLD"
    fi
  fi
  if [[ -n "$STAGE" && -d "$STAGE" ]]; then rm -rf -- "$STAGE"; fi
  exit "$rc"
}
trap cleanup EXIT
trap 'printf "install.sh: error inesperado en la linea %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
trap 'printf "install.sh: interrumpido\n" >&2; exit 130' INT TERM HUP

# usage: owner_uid -> UID que debe ser dueno de la instalacion
owner_uid() {
  if ((TEST_MODE)); then id -u; else printf '0\n'; fi
}

require_root() {
  ((EUID == 0 || TEST_MODE)) || die "hay que ejecutarlo como root (instala en $PREFIX, que debe ser de root)"
}

# usage: check_prefix -> el prefijo es un directorio propio bajo /opt
check_prefix() {
  [[ "$PREFIX" == /* && "$PREFIX" != *..* && "$PREFIX" != */ ]] || die "prefijo no valido: $PREFIX"
  if ! ((TEST_MODE)); then
    [[ "$PREFIX" =~ ^/opt/[A-Za-z0-9._-]+$ ]] || die "el prefijo debe ser un directorio dentro de /opt (por ejemplo $DEFAULT_PREFIX): $PREFIX"
  fi
  if [[ -e "$PREFIX" ]]; then
    [[ -d "$PREFIX" && ! -L "$PREFIX" ]] || die "$PREFIX existe y no es un directorio"
    # No se borra ni se pisa nada que no sea una instalacion de fedsec
    if [[ -n "$(ls -A -- "$PREFIX")" && ! -f "$PREFIX/bin/fedsec" ]]; then
      die "$PREFIX existe y no es una instalacion de fedsec (no tiene bin/fedsec): no se toca"
    fi
  fi
}

# usage: check_source -> el origen esta completo y sus scripts son validos
check_source() {
  local file
  [[ -f "$SRC/bin/fedsec" ]] || die "falta $SRC/bin/fedsec: ejecuta install.sh desde la carpeta de fedsec"
  compgen -G "$SRC/lib/*.sh" >/dev/null || die "falta $SRC/lib/*.sh"
  for file in "${REQUIRED_CONFIGS[@]}"; do
    [[ -f "$SRC/configs/$file" ]] || die "falta $SRC/configs/$file: el origen esta incompleto, no se instala nada"
  done
  for file in fedsec.bash _fedsec; do
    [[ -f "$SRC/completions/$file" ]] || die "falta $SRC/completions/$file: el origen esta incompleto, no se instala nada"
  done
  for file in chromium-ciphers.sh mozilla-ciphers.sh; do
    [[ -f "$SRC/tools/$file" ]] || die "falta $SRC/tools/$file: el origen esta incompleto, no se instala nada"
  done
  for file in "$SRC/bin/fedsec" "$SRC"/lib/*.sh "$SRC"/lib/fedora/*.sh "$SRC/completions/fedsec.bash" "$SRC/install.sh" "$SRC"/tools/*.sh; do
    bash -n "$file" || die "$file tiene errores de sintaxis: no se instala nada"
  done
}

# usage: stage_files -> copia el origen a STAGE con modos fijos (no los del origen)
stage_files() {
  local file
  install -d -m 0755 "$STAGE/bin" "$STAGE/lib" "$STAGE/lib/fedora" "$STAGE/configs" \
    "$STAGE/completions" "$STAGE/tools"
  install -m 0755 "$SRC"/tools/*.sh "$STAGE/tools/"
  install -m 0755 "$SRC/bin/fedsec" "$STAGE/bin/fedsec"
  install -m 0644 "$SRC"/lib/*.sh "$STAGE/lib/"
  install -m 0644 "$SRC"/lib/fedora/*.sh "$STAGE/lib/fedora/"
  install -m 0644 "$SRC"/configs/* "$STAGE/configs/"
  install -m 0644 "$SRC"/completions/* "$STAGE/completions/"
  # El propio instalador, para poder comprobar o desinstalar desde el prefijo
  install -m 0755 "$SRC/install.sh" "$STAGE/install.sh"
  for file in README.md PLAN.md; do
    if [[ -f "$SRC/$file" ]]; then install -m 0644 "$SRC/$file" "$STAGE/$file"; fi
  done
  # shellcheck disable=SC2094  # MANIFEST se excluye de la lista que se suma
  (cd "$STAGE" && find . -type f ! -name MANIFEST -print0 | sort -z | xargs -0 sha256sum >MANIFEST)
  chmod 0644 "$STAGE/MANIFEST"
  chmod 0755 "$STAGE"
  if ((EUID == 0)); then chown -R 0:0 "$STAGE"; fi
}

# usage: relabel_prefix -> devuelve al prefijo la etiqueta SELinux por defecto.
# Sin esto, un fedsec instalado desde un directorio temporal puede quedarse en
# default_t: el timer de systemd lo ejecuta igual, pero restorecon -R lo
# delataria como anomalia y algunas politicas lo bloquean.
relabel_prefix() {
  command -v restorecon >/dev/null 2>&1 || return 0
  [[ -e /sys/fs/selinux/enforce ]] || return 0
  restorecon -RF -- "$PREFIX" 2>/dev/null || true
}

# usage: verify_tree DIR -> muere si DIR no es una instalacion sana: ficheros
# que no coinciden con su MANIFEST, de mas, o que no son solo de root
verify_tree() {
  local dir=$1 extra bad
  [[ -f "$dir/MANIFEST" ]] || die "$dir no tiene MANIFEST: no es una instalacion de fedsec (o es anterior a install.sh)"
  (cd "$dir" && sha256sum --quiet -c MANIFEST >/dev/null 2>&1) ||
    die "$dir: hay ficheros que faltan o que no coinciden con los instalados (cd $dir && sha256sum -c MANIFEST)"
  extra=$(cd "$dir" && comm -13 <(sed 's/^[^ ]*  //' MANIFEST | sort) <(find . -type f ! -name MANIFEST | sort))
  [[ -z "$extra" ]] || die "$dir: hay ficheros que no instalo fedsec: $(tr '\n' ' ' <<<"$extra")"
  bad=$(find "$dir" \( ! -uid "$(owner_uid)" -o \( -perm /022 ! -type l \) \) -print -quit)
  [[ -z "$bad" ]] || die "$bad no es de root o lo puede modificar otro usuario"
  "$dir/bin/fedsec" help >/dev/null || die "$dir/bin/fedsec no arranca"
}

# usage: unsafe_parents UID RUTA [TOPE] -> imprime cada directorio por encima de
# RUTA que no es de UID o que otro puede modificar (vacio si todos estan bien).
# Un enlace simbolico siempre tiene modo 0777 y eso no significa nada: de el
# cuenta quien lo posee y a donde lleva. En las variantes atomicas /opt es el
# enlace "var/opt", asi que se comprueba el enlace (de root) y despues el
# destino real (/var/opt) con todo lo que tiene por encima. TOPE (tests): no se
# sube por encima de ese directorio.
unsafe_parents() {
  local uid=$1 parent stop=${3:-}
  parent=$(dirname "$2")
  while :; do
    if [[ -L "$parent" ]]; then
      find "$parent" -maxdepth 0 ! -uid "$uid" -print
      # "$real/." -> se comprueba el propio destino y lo que tiene encima
      unsafe_parents "$uid" "$(readlink -f -- "$parent")/." "$stop"
    else
      find "$parent" -maxdepth 0 \( ! -uid "$uid" -o \( -perm /022 ! -perm -1000 \) \) -print
    fi
    [[ "$parent" != / && "$parent" != "$stop" ]] || return 0
    parent=$(dirname "$parent")
  done
}

# usage: verify_parents DIR -> los directorios por encima tambien deciden quien
# puede cambiar la instalacion
verify_parents() {
  local bad uid=0 stop=''
  if ((TEST_MODE)); then
    # En los tests no hay root: se comprueba con el usuario que los ejecuta y
    # sin subir por encima del directorio de trabajo
    [[ -n "${FEDSEC_INSTALL_PARENTS_STOP:-}" ]] || return 0
    uid=$(id -u)
    stop=$FEDSEC_INSTALL_PARENTS_STOP
  fi
  bad=$(unsafe_parents "$uid" "$1" "$stop" | head -n1)
  [[ -z "$bad" ]] ||
    die "$bad no es de root o lo puede modificar otro usuario: quien lo controle puede sustituir $1 (chown root:root $bad && chmod go-w $bad)"
}

do_install() {
  local parent
  check_prefix
  require_root
  check_source
  parent=$(dirname "$PREFIX")
  mkdir -p -- "$parent"
  verify_parents "$PREFIX"
  STAGE=$(mktemp -d "$PREFIX.nuevo.XXXXXX")
  stage_files
  verify_tree "$STAGE"
  if [[ -e "$PREFIX" ]]; then
    OLD=$(mktemp -d "$PREFIX.anterior.XXXXXX")
    rmdir -- "$OLD"
    mv -- "$PREFIX" "$OLD"
  fi
  mv -- "$STAGE" "$PREFIX"
  STAGE=''
  relabel_prefix''
  if [[ -n "$OLD" ]]; then
    rm -rf -- "$OLD"
    OLD=''
    log "fedsec actualizado en $PREFIX"
  else
    log "fedsec instalado en $PREFIX"
  fi
  cat <<EOF

Uso (como root):
  $PREFIX/bin/fedsec audit
  $PREFIX/bin/fedsec help

Para escribir solo "fedsec" y tener completado con el tabulador:
  bash  (~/.bashrc):  export PATH="\$PATH:$PREFIX/bin"
                      source $PREFIX/completions/fedsec.bash
  zsh   (~/.zshrc):   path+=($PREFIX/bin)
                      fpath=($PREFIX/completions \$fpath)   # antes de compinit

Chrome, Chromium y Brave (cada usuario, con SU usuario y el navegador cerrado):
  $PREFIX/tools/chromium-ciphers.sh
Firefox y Thunderbird, tambien de Flatpak (cada usuario, con SU usuario):
  $PREFIX/tools/mozilla-ciphers.sh
(o, como root y para todos: fedsec browsers --apply)

Comprobar la instalacion mas adelante:  $PREFIX/install.sh --check
Desinstalar:                           $PREFIX/install.sh --uninstall
EOF
}

do_check() {
  local ctx
  [[ -d "$PREFIX" ]] || die "no hay ninguna instalacion en $PREFIX"
  verify_tree "$PREFIX"
  verify_parents "$PREFIX"
  if [[ -e /sys/fs/selinux/enforce ]] && command -v stat >/dev/null 2>&1; then
    ctx=$(stat -c %C -- "$PREFIX/bin/fedsec" 2>/dev/null)
    case "$ctx" in
      *default_t*) die "$PREFIX/bin/fedsec tiene el contexto $ctx: restorecon -RF $PREFIX (un binario en default_t no es de fiar)" ;;
      *) log "  SELinux: $ctx" ;;
    esac
  fi
  log "$PREFIX: instalacion correcta ($(wc -l <"$PREFIX/MANIFEST") ficheros intactos, solo modificables por root)"
}

do_uninstall() {
  check_prefix
  require_root
  [[ -f "$PREFIX/bin/fedsec" ]] || die "no hay ninguna instalacion de fedsec en $PREFIX"
  if compgen -G "/var/lib/fedsec/backups/*/MANIFEST" >/dev/null; then
    log "Aviso: fedsec ha cambiado ficheros de este sistema y sus copias siguen en /var/lib/fedsec/backups."
    log "       Desinstalar NO los devuelve a su original. Si quieres deshacerlos, antes: $PREFIX/bin/fedsec restore"
  fi
  rm -rf -- "$PREFIX"
  log "fedsec desinstalado de $PREFIX (las copias de seguridad de /var/lib/fedsec no se tocan)"
}

main() {
  local action=install
  while (($#)); do
    case "$1" in
      --prefix)
        [[ -n "${2:-}" ]] || die "--prefix necesita un directorio"
        PREFIX=$2
        shift
        ;;
      --check) action=check ;;
      --uninstall) action=uninstall ;;
      -h | --help)
        usage
        return 0
        ;;
      *)
        usage >&2
        die "opcion desconocida: $1"
        ;;
    esac
    shift
  done
  case "$action" in
    install) do_install ;;
    check) do_check ;;
    uninstall) do_uninstall ;;
  esac
}

main "$@"
