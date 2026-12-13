# shellcheck shell=bash
# Lo unico que cambia entre Fedora tradicional y las variantes de imagen
# (Silverblue, Kinoite, bootc). El resto del codigo no debe saber cual corre:
# si necesita systemctl, kargs, rpm o etiquetas, lo pide aqui.
#
# FEDSEC_VARIANT=fedora|fedora-atomic fuerza la variante (tests).

# usage: platform_is_atomic -> 0 si el sistema es de imagen (ostree/bootc)
platform_is_atomic() {
  case "${FEDSEC_VARIANT:-}" in
    fedora-atomic) return 0 ;;
    fedora) return 1 ;;
  esac
  [[ -e "$(sysroot_path /run/ostree-booted)" ]] ||
    [[ -e "$(sysroot_path /ostree/deploy)" && -e "$(sysroot_path /usr/lib/ostree)" ]]
}

# usage: platform_variant -> etiqueta corta para la cabecera del informe
platform_variant() {
  if platform_is_atomic; then printf 'fedora-atomic'; else printf 'fedora'; fi
}

# usage: platform_name -> nombre legible (Fedora 45, Fedora 45 Kinoite...)
platform_name() {
  local file name version variant
  file=$(sysroot_path /etc/os-release)
  if [[ -r "$file" ]]; then
    name=$(shell_conf_get "$file" NAME)
    version=$(shell_conf_get "$file" VERSION_ID)
    variant=$(shell_conf_get "$file" VARIANT)
  fi
  printf '%s %s%s' "${name:-Fedora}" "${version:-?}" "${variant:+ ($variant)}"
}

# usage: platform_container -> nombre del contenedor en el que corre fedsec
# (toolbox, podman, docker...) o vacio si corre en el anfitrion. Dentro de uno,
# /proc, /etc y los servicios son los del contenedor: la auditoria no vale.
platform_container() {
  is_live_system || return 0
  if [[ -e /run/.toolboxenv ]]; then
    printf 'toolbox\n'
  elif [[ -e /run/.containerenv ]]; then
    printf 'podman\n'
  elif [[ -e /.dockerenv ]]; then
    printf 'docker\n'
  fi
  return 0
}

# usage: platform_describe -> que sistema se ha detectado, para la cabecera:
# "Fedora Linux 45 (Kinoite), variante de imagen: remoto ostree
# fedora:fedora/45/x86_64/kinoite (rpm-ostree)"
platform_describe() {
  local id kind json ref origin
  id=$(shell_conf_get "$(sysroot_path /etc/os-release)" ID 2>/dev/null) || id=''
  if platform_is_atomic; then
    kind='variante de imagen'
    if is_live_system && command -v rpm-ostree >/dev/null 2>&1; then
      json=$(rpm-ostree status --json 2>/dev/null) || json=''
      ref=$(ostree_container_ref <<<"$json")
      origin=$(sed -nE 's/^[[:space:]]*"origin"[[:space:]]*:[[:space:]]*"([^"]*)".*/\1/p' <<<"$json" | head -n1)
      if [[ -n "$ref" ]]; then
        kind+=": imagen OCI $ref (bootc/rpm-ostree)"
      else
        kind+=": remoto ostree${origin:+ $origin} (rpm-ostree)"
      fi
    else
      kind+=' (ostree)'
    fi
  else
    kind='tradicional (dnf5)'
  fi
  printf '%s, %s' "$(platform_name)" "$kind"
  [[ -z "$id" || "$id" == fedora ]] || printf ' [OJO: ID=%s, no es Fedora: los resultados pueden no valer]' "$id"
  printf '\n'
}

# --- systemd ----------------------------------------------------------------

# usage: svc_unit_file UNIT -> ruta de la unidad si existe (vacio si no)
svc_unit_file() {
  local unit=$1 dir
  for dir in /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system; do
    if [[ -e "$(sysroot_path "$dir/$unit")" ]]; then
      printf '%s\n' "$(sysroot_path "$dir/$unit")"
      return 0
    fi
  done
}

svc_exists() {
  [[ -n "$(svc_unit_file "$1")" ]]
}

# usage: svc_enabled UNIT -> 0 si arranca con el sistema. En vivo pregunta a
# systemd; con --root (imagenes, tests) resuelve los enlaces a mano.
svc_enabled() {
  local unit=$1 dir want masked=''
  if is_live_system && command -v systemctl >/dev/null 2>&1; then
    systemctl is-enabled -- "$unit" >/dev/null 2>&1
    return $?
  fi
  dir=$(sysroot_path /etc/systemd/system)
  if [[ -L "$dir/$unit" ]]; then
    masked=$(readlink -- "$dir/$unit")
    [[ "$masked" == /dev/null ]] && return 1
    return 0
  fi
  [[ -e "$dir/$unit" ]] && return 0
  for want in "$dir"/*.wants "$dir"/*.requires; do
    # -L: el enlace del .wants apunta a la unidad real, que con --root puede no
    # estar en el arbol falso; -e seguiria el enlace y diria que no existe
    if [[ -e "$want/$unit" || -L "$want/$unit" ]]; then return 0; fi
  done
  return 1
}

# usage: svc_active UNIT -> 0 si esta en marcha ahora (solo en vivo)
svc_active() {
  is_live_system || return 1
  command -v systemctl >/dev/null 2>&1 || return 1
  systemctl is-active --quiet -- "$1"
}

# usage: svc_rc_style_guess UNIT -> lo que el usuario tendria que hacer
svc_hint() {
  printf 'systemctl enable --now %s' "$1"
}

# usage: svc_family UNIT -> la unidad y las que la arrancan bajo demanda (y que
# existen): X.service con X.socket y X.path; X.socket con X.service. En Fedora
# avahi-daemon y cups llegan con las tres habilitadas: deshabilitar solo el
# .service no basta, el primer programa que abre el socket lo vuelve a arrancar.
# Orden: primero los disparadores, que es el orden en que hay que pararlos.
svc_family() {
  local base=${1%.*} type=${1##*.} unit
  local -a units=()
  case "$type" in
    service) units=("$base.socket" "$base.path" "$1") ;;
    socket) units=("$1" "$base.service") ;;
    *) units=("$1") ;;
  esac
  for unit in "${units[@]}"; do
    if [[ "$unit" == "$1" ]] || svc_exists "$unit"; then printf '%s\n' "$unit"; fi
  done
}

# usage: svc_enabled_any UNIT -> 0 si la unidad, o algo que la arranca bajo
# demanda (svc_family), arranca con el sistema
svc_enabled_any() {
  local unit
  while read -r unit; do
    svc_enabled "$unit" && return 0
  done < <(svc_family "$1")
  return 1
}

# usage: svc_active_any UNIT -> 0 si la unidad o su socket/path estan activos
svc_active_any() {
  local unit
  while read -r unit; do
    svc_active "$unit" && return 0
  done < <(svc_family "$1")
  return 1
}

# usage: svc_disable_hint UNIT -> la orden que la apaga del todo, con el socket
# y el path que la volverian a arrancar
svc_disable_hint() {
  printf 'systemctl disable --now %s' "$(svc_family "$1" | paste -sd' ' -)"
}

# --- argumentos del kernel --------------------------------------------------

# usage: kargs_raw -> linea de arranque en vigor (vacio si no se sabe)
kargs_raw() {
  [[ -r "$FEDSEC_PROC/cmdline" ]] || return 0
  tr '\n' ' ' <"$FEDSEC_PROC/cmdline"
}

# usage: kargs_next_boot -> parametros con los que arrancara el proximo inicio
# (vacio si no se sabe: --root, sin la herramienta o sin permiso). En la
# atomica, los del despliegue por defecto (rpm-ostree kargs, sin root); en la
# tradicional, los de la entrada por defecto (grubby --info=DEFAULT, con root).
kargs_next_boot() {
  is_live_system || return 0
  if platform_is_atomic; then
    command -v rpm-ostree >/dev/null 2>&1 || return 0
    timeout 15 rpm-ostree kargs 2>/dev/null || true
  else
    command -v grubby >/dev/null 2>&1 || return 0
    timeout 15 grubby --info=DEFAULT 2>/dev/null | sed -n 's/^args="\(.*\)"$/\1/p' || true
  fi
}

# usage: kargs_add_hint ARG... -> la orden que los anade (sin repetirlos) en
# esta variante: la que usa "fedsec install --apply cmdline"
kargs_add_hint() {
  local arg out=''
  if platform_is_atomic; then
    for arg in "$@"; do out+=" --append-if-missing=$arg"; done
    printf 'rpm-ostree kargs%s' "$out"
  else
    printf 'grubby --update-kernel=ALL --args="%s"' "$(kargs_join "$@")"
  fi
}

# usage: kargs_persistence_note -> lineas: cuanto duran los parametros en esta
# variante. Comprobado en el codigo de Fedora 45:
#   atomica   rpmostree-sysroot-upgrader.cxx copia los kargs del despliegue
#             pendiente (o del arrancado) a cada despliegue nuevo cuando la
#             actualizacion no pide otros (arreglo de rpm-ostree#1392); "rpm-ostree
#             kargs" dice que los despliegues anteriores no se tocan nunca
#   tradicional  /usr/bin/grubby con --update-kernel=ALL cambia todas las
#             entradas BLS, /etc/kernel/cmdline (lo que usa kernel-install para
#             cada kernel nuevo) y GRUB_CMDLINE_LINUX de /etc/default/grub
kargs_persistence_note() {
  if platform_is_atomic; then
    printf '%s\n' \
      'rpm-ostree kargs crea un despliegue nuevo con los parametros, y rpm-ostree los copia a cada despliegue posterior (rpm-ostree upgrade y rebase, las actualizaciones automaticas y las de Discover o GNOME Software, tambien si se descargan antes de reiniciar): NO hay que volver a ponerlos tras cada actualizacion.' \
      'Se pierden si arrancas un despliegue anterior a ponerlos (rpm-ostree rollback, o la entrada vieja del menu de GRUB: esos despliegues no se cambian nunca) o si reinstalas. Las de bootc (/usr/lib/bootc/kargs.d) las pone la imagen, no tu.' \
      'Comprueba: rpm-ostree kargs (lo que llevara el proximo arranque) y cat /proc/cmdline (el actual). fedsec audit los mira en cada pasada: si faltan, lo dice.'
  else
    printf '%s\n' \
      'grubby --update-kernel=ALL los escribe en todas las entradas de arranque, en /etc/kernel/cmdline (de ahi los coge cada kernel nuevo que instala dnf) y en GRUB_CMDLINE_LINUX de /etc/default/grub: aguantan las actualizaciones del kernel. Con --update-kernel=DEFAULT solo cambiaria la entrada actual y el proximo kernel no los llevaria.' \
      'Comprueba: grubby --info=ALL | grep args, cat /etc/kernel/cmdline y, tras reiniciar, cat /proc/cmdline. fedsec audit los mira en cada pasada: si faltan, lo dice.'
  fi
}

# usage: kargs_join ARG... -> los parametros en una linea, separados por espacios
# (el formato de "grubby --args")
kargs_join() {
  local IFS=' '
  printf '%s' "$*"
}

# usage: kargs_undo_hint ARG... -> la orden que quita esos parametros (cmdline
# no escribe ficheros y "fedsec restore" no lo deshace)
kargs_undo_hint() {
  local arg out=''
  if platform_is_atomic; then
    for arg in "$@"; do out+=" --delete-if-present=$arg"; done
    printf 'rpm-ostree kargs%s' "$out"
  else
    printf 'grubby --update-kernel=ALL --remove-args="%s"' "$(kargs_join "$@")"
  fi
}

# usage: kargs_apply ARG... -> añade parametros al arranque (root, en vivo)
kargs_apply() {
  local arg
  local -a ostree_args=()
  (($#)) || return 0
  require_root_for_live
  is_live_system || die "no se puede cambiar el arranque de un --root: hazlo en el sistema en marcha"
  if platform_is_atomic; then
    command -v rpm-ostree >/dev/null 2>&1 || die "rpm-ostree no esta instalado: no se pueden cambiar los parametros del kernel"
    for arg in "$@"; do ostree_args+=("--append-if-missing=$arg"); done
    rpm-ostree kargs "${ostree_args[@]}"
  else
    command -v grubby >/dev/null 2>&1 || die "grubby no esta instalado (paquete grubby): no se pueden cambiar los parametros del kernel"
    # grubby quiere UNA cadena con los parametros separados por espacios
    # ("$*" con el IFS de serie). Con comas, el kernel recibiria un unico
    # parametro y el resto no se aplicaria.
    grubby --update-kernel=ALL --args="$(kargs_join "$@")"
  fi
}

# --- SELinux ----------------------------------------------------------------

# usage: selinux_mode -> enforcing | permissive | disabled | missing
selinux_mode() {
  local file
  if is_live_system && command -v getenforce >/dev/null 2>&1; then
    getenforce 2>/dev/null | tr '[:upper:]' '[:lower:]' && return 0
  fi
  file=$(sysroot_path /etc/selinux/config)
  if [[ -r "$file" ]]; then
    shell_conf_get "$file" SELINUX
  else
    printf 'missing\n'
  fi
}

selinux_enforcing() {
  [[ "$(selinux_mode)" == enforcing ]]
}

# usage: relabel RUTA... -> devuelve la etiqueta por defecto de esas rutas.
# Sin esto, un fichero escrito en /etc se queda con el contexto del directorio
# de origen y systemd/cron no lo usan (fallo silencioso).
relabel() {
  (($#)) || return 0
  # Con --root no hay SELinux que reetiquetar: no es un error, es que no aplica
  is_live_system || return 0
  [[ "$(selinux_mode)" == disabled || "$(selinux_mode)" == missing ]] && return 0
  command -v restorecon >/dev/null 2>&1 || return 0
  restorecon -RF -- "$@" 2>/dev/null || true
}

# --- paquetes ---------------------------------------------------------------

declare -A FEDSEC_PKG_OWNER=()

# usage: pkg_owner RUTA -> paquete RPM de esa ruta ("-" si de ninguno, "?" si
# no hay rpm que preguntar). Con cache: "audit --deep" pregunta por cientos.
pkg_owner() {
  local path=$1 out
  if [[ -n "${FEDSEC_PKG_OWNER[$path]+x}" ]]; then
    printf '%s\n' "${FEDSEC_PKG_OWNER[$path]}"
    return 0
  fi
  if ! command -v rpm >/dev/null 2>&1; then
    printf '?\n'
    return 0
  fi
  out=$(rpm -qf --qf '%{NAME}\n' -- "$(sysroot_path "$path")" 2>/dev/null | head -n1) || true
  case "$out" in
    '' | *'not owned'*) out='-' ;;
  esac
  FEDSEC_PKG_OWNER[$path]=$out
  printf '%s\n' "$out"
}

# usage: pkg_install_hint PAQUETE -> la orden que lo instala en esta variante
# (en la atomica se anade a la imagen con rpm-ostree y entra al reiniciar)
pkg_install_hint() {
  if platform_is_atomic; then
    printf 'rpm-ostree install %s y reinicia' "$1"
  else
    printf 'dnf install %s' "$1"
  fi
}

# usage: pkg_remove_hint PAQUETE -> la orden que lo quita en esta variante (en
# la atomica, un paquete anadido se quita con rpm-ostree y un reinicio)
pkg_remove_hint() {
  if platform_is_atomic; then
    printf 'rpm-ostree uninstall %s (y reinicia)' "$1"
  else
    printf 'dnf remove %s' "$1"
  fi
}

# --- actualizaciones --------------------------------------------------------

# usage: ostree_staged_in < salida de "rpm-ostree status --json" -> 0 si algun
# despliegue tiene "staged" : true. Cada despliegue lleva la clave (casi
# siempre a false) y json-glib escribe un espacio antes de los dos puntos: hay
# que mirar el valor y admitir espacios a los dos lados.
ostree_staged_in() {
  grep -Eq '"staged"[[:space:]]*:[[:space:]]*true'
}

# usage: ostree_has_staged -> 0 si hay un despliegue descargado pendiente de
# reinicio (pregunta a rpm-ostree)
ostree_has_staged() {
  command -v rpm-ostree >/dev/null 2>&1 || return 1
  rpm-ostree status --json 2>/dev/null | ostree_staged_in
}

# usage: platform_pending_update -> linea con lo que falta por aplicar y
# reiniciar ("" si no hay nada). Depende de la variante.
platform_pending_update() {
  if platform_is_atomic; then
    command -v rpm-ostree >/dev/null 2>&1 || return 0
    ostree_has_staged && printf 'despliegue pendiente de reinicio (rpm-ostree)\n'
    return 0
  fi
  command -v dnf5 >/dev/null 2>&1 || return 0
  if ! dnf5 -q check-upgrade >/dev/null 2>&1; then
    printf 'hay actualizaciones sin aplicar (dnf5 upgrade)\n'
  fi
}
