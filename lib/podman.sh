# shellcheck shell=bash
# Podman: configuracion del motor de contenedores que Fedora trae de serie
# (Workstation, KDE y las atomicas: toolbox y distrobox van sobre el). Lo que
# esta en marcha lo audita lib/containers.sh ("inspect"); aqui se mira lo que
# decide como arrancaran TODOS los contenedores, de root y de cada usuario.
# Solo lee ficheros: vale igual con --root.
#
#   containers.conf   SELinux (label), seccomp, namespaces del equipo,
#                     capacidades por defecto y no_new_privileges
#                     (/usr/share/containers/containers.conf, /etc/containers/
#                     containers.conf y containers.conf.d/*.conf, y despues los
#                     de ~/.config/containers/ de cada usuario: gana el ultimo)
#   registries.conf   short-name-mode (que un "podman pull nginx" no coja la
#                     imagen del primer registro que conteste) y registros sin TLS
#   policy.json       si las imagenes se verifican por firma
#   podman.socket     la API de root: quien la abre es root del equipo
#   Quadlets          *.container de /etc/containers/systemd (de root) y de
#                     ~/.config/containers/systemd (de cada usuario):
#                     --privileged, sin SELinux, red del equipo, capacidades,
#                     montajes del equipo, UserNS y AutoUpdate sin firmas
#   logs              a donde van (journald de serie: los acota journald) y el
#                     tope de los que van a fichero (log_size_max, k8s-file)
#   almacenamiento    lo que ocupan las imagenes de root y de cada usuario, si
#                     el disco se llena y si algo borra las que no se usan
#
# Lo de seguridad no se instala: los valores de serie de Fedora ya son los
# buenos, y el que falta (no_new_privileges) rompe sudo dentro de toolbox y
# distrobox si se pone para todos. El informe dice como ponerlo en cada
# contenedor. Lo que se instala es de espacio en disco:
#   podman         configs/podman-fedsec.conf -> containers.conf.d/50-fedsec.conf
#                  (log_size_max: tope de los logs en fichero)
#   podman-prune   fedsec-podman-prune.service/.timer en /etc/systemd/system
#                  (root) y /etc/systemd/user (cada usuario): limpieza semanal
#                  con "podman image prune". Podman no tiene un tope de espacio
#                  para las imagenes; esto es lo que hay. Opcional: borra.
#
# Depende de secrets_users (lib/secrets.sh), svc_exists, svc_enabled_any,
# svc_disable_hint (lib/platform.sh), CONTAINERS_RISKY_CAPS y
# CONTAINERS_RISKY_MOUNTS (lib/containers.sh).

readonly PODMAN_BIN=/usr/bin/podman
readonly PODMAN_CONF_FILES='/usr/share/containers/containers.conf /etc/containers/containers.conf'
readonly PODMAN_CONF_DIRS='/usr/share/containers/containers.conf.d /etc/containers/containers.conf.d'
# En Fedora 45 containers-common deja registries.conf y policy.json en
# /usr/share/containers; uno en /etc/containers lo sustituye. Los
# registries.conf.d se leen de los dos sitios (el de /usr/share trae
# 00-vendor.conf con short-name-mode="enforcing" y 000-shortnames.conf)
readonly PODMAN_REGISTRIES='/etc/containers/registries.conf /usr/share/containers/registries.conf'
readonly PODMAN_REGISTRIES_DIRS='/usr/share/containers/registries.conf.d /etc/containers/registries.conf.d'
readonly PODMAN_POLICIES='/etc/containers/policy.json /usr/share/containers/policy.json'
readonly PODMAN_QUADLET_DIRS='/etc/containers/systemd /usr/share/containers/systemd'
readonly PODMAN_SOCKET=podman.socket
# Lo de cada usuario, relativo a su directorio personal
readonly PODMAN_USER_DIR=.config/containers
# Lo que instala "fedsec install podman" y "podman-prune"
# shellcheck disable=SC2034  # lo lee install_targets (lib/install.sh)
readonly PODMAN_FEDSEC_CONF=/etc/containers/containers.conf.d/50-fedsec.conf
readonly PODMAN_PRUNE=fedsec-podman-prune
readonly PODMAN_SYSTEM_UNITS=/etc/systemd/system
readonly PODMAN_USER_UNITS=/etc/systemd/user
# Donde guarda imagenes y contenedores: root (graphroot de storage.conf, este
# de serie) y cada usuario (relativo a su directorio personal)
readonly PODMAN_STORAGE_CONFS='/etc/containers/storage.conf /usr/share/containers/storage.conf'
readonly PODMAN_GRAPHROOT=/var/lib/containers/storage
readonly PODMAN_USER_STORAGE=.local/share/containers/storage
# % de uso del sistema de ficheros de las imagenes a partir del que se avisa
readonly PODMAN_DISK_FULL=90

# usage: podman_installed -> 0 si podman esta (en Fedora, de serie)
podman_installed() {
  [[ -x "$(sysroot_path "$PODMAN_BIN")" ]]
}

# usage: podman_shown FICHERO -> la ruta como se ve en el equipo (sin --root)
podman_shown() {
  printf '%s\n' "${1#"$FEDSEC_SYSROOT"}"
}

# usage: podman_conf_chain [HOME] -> los containers.conf en el orden en que
# podman los lee (el ultimo gana): los del sistema y, con HOME, los del usuario
podman_conf_chain() {
  local file dir
  for file in $PODMAN_CONF_FILES; do
    file=$(sysroot_path "$file")
    if [[ -r "$file" ]]; then printf '%s\n' "$file"; fi
  done
  for dir in $PODMAN_CONF_DIRS; do
    for file in "$(sysroot_path "$dir")"/*.conf; do
      if [[ -r "$file" ]]; then printf '%s\n' "$file"; fi
    done
  done
  [[ -n "${1:-}" ]] || return 0
  file="$1/$PODMAN_USER_DIR/containers.conf"
  if [[ -r "$file" ]]; then printf '%s\n' "$file"; fi
  for file in "$1/$PODMAN_USER_DIR/containers.conf.d"/*.conf; do
    if [[ -r "$file" ]]; then printf '%s\n' "$file"; fi
  done
}

# usage: podman_toml_values SECCION CLAVE FICHERO... -> "valor<TAB>fichero" de
# cada aparicion (en orden; el ultimo es el que vale). SECCION vacia: claves
# de arriba del todo, antes de cualquier [tabla]. Las listas pueden ocupar
# varias lineas; los valores salen sin comillas.
podman_toml_values() {
  local section=$1 key=$2
  shift 2
  (($#)) || return 0
  awk -v sec="$section" -v key="$key" '
    function out(v) { gsub(/^[ \t]+|[ \t]+$/, "", v); gsub(/^"|"$/, "", v); print v "\t" FILENAME }
    FNR == 1 { cur = ""; arr = 0 }
    arr { l = $0; sub(/#.*/, "", l); buf = buf " " l; if (l ~ /\]/) { arr = 0; out(buf) }; next }
    { line = $0; sub(/^[ \t]+/, "", line) }
    line ~ /^#/ || line == "" { next }
    line ~ /^\[\[/ { cur = "[["; next }
    line ~ /^\[/ { cur = line; gsub(/[][ \t]/, "", cur); next }
    cur == sec && match(line, "^" key "[ \t]*=") {
      v = substr(line, RLENGTH + 1); sub(/^[ \t]+/, "", v)
      if (v !~ /^"/) sub(/[ \t]*#.*$/, "", v)
      if (v ~ /^\[/ && v !~ /\]/) { arr = 1; buf = v; next }
      out(v)
    }' "$@"
}

# usage: podman_toml_last SECCION CLAVE FICHERO... -> "valor<TAB>fichero" de la
# ultima aparicion (vacio si ningun fichero la pone)
podman_toml_last() {
  podman_toml_values "$@" | tail -n1
}

# usage: podman_risky_caps LISTA -> las capacidades peligrosas de una lista de
# containers.conf o de un Quadlet ("CAP_SYS_ADMIN", "NET_ADMIN"...)
podman_risky_caps() {
  { grep -oE "(CAP_)?($CONTAINERS_RISKY_CAPS)" <<<"${1^^}" || true; } | sed 's/^CAP_//' | sort -u | paste -sd' ' -
}

# usage: podman_first_readable "RUTAS" -> la primera que existe (con --root)
podman_first_readable() {
  local file
  for file in $1; do
    file=$(sysroot_path "$file")
    if [[ -r "$file" ]]; then
      printf '%s\n' "$file"
      return 0
    fi
  done
}

# usage: podman_audit_conf QUIEN [HOME] -> el containers.conf efectivo: lo que
# quita una barrera a todos los contenedores (de root, o de ese usuario)
podman_audit_conf() {
  local who=$1 home=${2:-} value file caps ns bad=0
  local -a chain=()
  mapfile -t chain < <(podman_conf_chain "$home")
  # el de un usuario solo se mira si tiene alguno propio
  if [[ -n "$home" && " ${chain[*]} " != *" $home/"* ]]; then return 0; fi
  ((${#chain[@]})) || return 0
  IFS=$'\t' read -r value file <<<"$(podman_toml_last containers label "${chain[@]}")"
  if [[ "${value,,}" == false ]]; then
    report_warn "podman ($who): label=false en $(podman_shown "$file"): SELinux deja de separar los contenedores entre si y del equipo (un contenedor que escapa llega a tus ficheros). Quita esa linea"
    bad=1
  fi
  IFS=$'\t' read -r value file <<<"$(podman_toml_last containers seccomp_profile "${chain[@]}")"
  if [[ "${value,,}" == unconfined ]]; then
    report_fail "podman ($who): seccomp_profile=unconfined en $(podman_shown "$file"): todos los contenedores pueden hacer cualquier llamada al sistema (las que usan los exploits del kernel). Quita esa linea"
    bad=1
  fi
  for ns in netns pidns ipcns utsns cgroupns; do
    IFS=$'\t' read -r value file <<<"$(podman_toml_last containers "$ns" "${chain[@]}")"
    if [[ "${value,,}" == host ]]; then
      report_warn "podman ($who): $ns=host en $(podman_shown "$file"): todos los contenedores comparten ese espacio con el equipo$([[ "$ns" == netns ]] && printf ' (ven y abren puertos en tus interfaces, localhost incluido)'). Quita esa linea y pide --$ns=host solo en el contenedor que lo necesite"
      bad=1
    fi
  done
  IFS=$'\t' read -r value file <<<"$(podman_toml_last containers default_capabilities "${chain[@]}")"
  caps=$(podman_risky_caps "$value")
  if [[ -n "$caps" ]]; then
    report_warn "podman ($who): default_capabilities en $(podman_shown "$file") da a todos los contenedores $caps: con ellas se sale del contenedor o se controla la red del equipo. Quitalas y pidelas solo donde hagan falta (--cap-add)"
    bad=1
  fi
  ((bad)) || report_pass "podman ($who): SELinux, seccomp, namespaces propios y capacidades de serie para todos los contenedores (containers.conf)"
  IFS=$'\t' read -r value file <<<"$(podman_toml_last containers no_new_privileges "${chain[@]}")"
  if [[ "${value,,}" == true ]]; then
    report_pass "podman ($who): no_new_privileges=true: un setuid dentro del contenedor no da mas permisos"
  elif [[ -z "$home" ]]; then
    report_info "podman: no_new_privileges no esta activo para todos (lo de serie): un binario setuid dentro del contenedor puede ganar permisos. No lo pongas global si usas toolbox o distrobox (usan sudo dentro); pidelo en cada contenedor de servicio: podman run --security-opt=no-new-privileges, o NoNewPrivileges=true en su Quadlet"
  fi
}

# usage: podman_registries_chain [HOME] -> los registries.conf que lee podman:
# el del usuario sustituye al del sistema; los .d se anaden siempre
podman_registries_chain() {
  local file dir
  if [[ -n "${1:-}" && -r "$1/$PODMAN_USER_DIR/registries.conf" ]]; then
    printf '%s\n' "$1/$PODMAN_USER_DIR/registries.conf"
  else
    podman_first_readable "$PODMAN_REGISTRIES"
  fi
  for dir in $PODMAN_REGISTRIES_DIRS; do
    for file in "$(sysroot_path "$dir")"/*.conf; do
      if [[ -r "$file" ]]; then printf '%s\n' "$file"; fi
    done
  done
  [[ -n "${1:-}" ]] || return 0
  for file in "$1/$PODMAN_USER_DIR/registries.conf.d"/*.conf; do
    if [[ -r "$file" ]]; then printf '%s\n' "$file"; fi
  done
}

# usage: podman_insecure_registries FICHERO... -> "location" de cada
# [[registry]] con insecure = true que no es local
podman_insecure_registries() {
  (($#)) || return 0
  awk '
    function flush() { if (inreg && ins && loc !~ /^(localhost|127[.]|\[::1\])/) print (loc == "" ? "?" : loc); inreg = 0; ins = 0; loc = "" }
    FNR == 1 { flush() }
    { line = $0; sub(/^[ \t]+/, "", line) }
    line ~ /^\[\[registry\]\]/ { flush(); inreg = 1; next }
    line ~ /^\[/ { flush(); next }
    inreg && line ~ /^location[ \t]*=/ { v = line; sub(/^[^=]*=[ \t]*/, "", v); gsub(/"/, "", v); sub(/[ \t]*#.*$/, "", v); loc = v }
    inreg && line ~ /^insecure[ \t]*=[ \t]*true/ { ins = 1 }
    END { flush() }' "$@" | sort -u | paste -sd' ' -
}

# usage: podman_audit_registries QUIEN [HOME] -> nombres cortos y registros sin TLS
podman_audit_registries() {
  local who=$1 home=${2:-} value file search insecure
  local -a chain=()
  mapfile -t chain < <(podman_registries_chain "$home")
  if [[ -n "$home" && " ${chain[*]} " != *" $home/"* ]]; then return 0; fi
  ((${#chain[@]})) || return 0
  IFS=$'\t' read -r value file <<<"$(podman_toml_last '' short-name-mode "${chain[@]}")"
  search=$(podman_toml_last '' unqualified-search-registries "${chain[@]}" | cut -f1 | tr -d '[]"' | tr ',' ' ' | xargs)
  case "${value,,}" in
    '' | enforcing)
      report_pass "podman ($who): short-name-mode=${value:-enforcing}: un nombre corto (podman pull nginx) usa un alias conocido o te pregunta el registro${search:+ ($search)}, no coge la imagen del primero que conteste"
      ;;
    *)
      report_warn "podman ($who): short-name-mode=$value en $(podman_shown "$file"): un 'podman pull nginx' coge la imagen del primer registro de la lista que la tenga${search:+ ($search)}, y cualquiera puede subir una 'nginx' a otro registro de la lista. Pon short-name-mode=\"enforcing\" (lo de serie) o usa siempre el nombre completo (docker.io/library/nginx)"
      ;;
  esac
  insecure=$(podman_insecure_registries "${chain[@]}")
  if [[ -n "$insecure" ]]; then
    report_warn "podman ($who): registros con insecure = true ($insecure): sus imagenes se bajan sin TLS o sin comprobar el certificado y alguien en la red puede cambiarlas. Quita insecure = true y pon TLS en el registro"
  fi
}

# usage: podman_policy_default FICHERO -> el "type" de la regla por defecto de
# policy.json (insecureAcceptAnything, reject, signedBy...), vacio si no se lee
podman_policy_default() {
  [[ -r "$1" ]] || return 0
  tr -d ' \t\r\n' <"$1" | sed -nE 's/.*"default":\[\{"type":"([^"]+)".*/\1/p'
}

# usage: podman_audit_policy QUIEN [HOME] -> si las imagenes se verifican por
# firma. El policy.json de un usuario sustituye al del sistema.
podman_audit_policy() {
  local who=$1 home=${2:-} file type
  if [[ -n "$home" ]]; then
    file="$home/$PODMAN_USER_DIR/policy.json"
    [[ -r "$file" ]] || return 0
  else
    file=$(podman_first_readable "$PODMAN_POLICIES")
    [[ -n "$file" ]] || return 0
  fi
  type=$(podman_policy_default "$file")
  case "$type" in
    reject) report_pass "podman ($who): policy.json rechaza por defecto las imagenes sin una regla de firma ($(podman_shown "$file"))" ;;
    signedBy | sigstoreSigned) report_pass "podman ($who): policy.json exige firma por defecto ($type)" ;;
    insecureAcceptAnything)
      report_info "podman ($who): policy.json acepta cualquier imagen sin comprobar su firma ($(podman_shown "$file"), lo de serie en Fedora): una imagen cambiada en el registro o por el camino se ejecuta igual. Para lo que despliegues de verdad, exige firma en ese registro (podman image trust set -t signedBy -f CLAVE.pub REGISTRO, o sigstoreSigned) y usa nombres con @sha256"
      ;;
    '') report_info "podman ($who): no se entiende la regla por defecto de $(podman_shown "$file"): revisala con podman image trust show" ;;
  esac
}

# usage: podman_audit_socket -> la API de root de podman (podman.socket): quien
# abre /run/podman/podman.sock manda en el podman de root, es decir, es root
podman_audit_socket() {
  local file listen
  svc_exists "$PODMAN_SOCKET" || return 0
  # la unidad copiada a /etc o sus drop-ins: ahi se le pone un puerto TCP
  for file in "$(sysroot_path /etc/systemd/system)/$PODMAN_SOCKET" \
    "$(sysroot_path /etc/systemd/system)/$PODMAN_SOCKET.d"/*.conf; do
    [[ -r "$file" ]] || continue
    listen=$(awk -F= '$1 == "ListenStream" && ($2 ~ /^([0-9.]+:)?[0-9]+$/ || $2 ~ /^\[.*\]:[0-9]+$/) { print $2 }' "$file" | paste -sd' ' -)
    if [[ -n "$listen" ]]; then
      report_fail "podman.socket escucha por TCP ($listen, en $(podman_shown "$file")): la API de root de podman sin autenticar por la red; quien llegue a ese puerto es root del equipo. Quita ese ListenStream"
    fi
  done
  if svc_enabled_any "$PODMAN_SOCKET"; then
    report_info "podman.socket (la API de root, /run/podman/podman.sock) arranca con el sistema: quien pueda abrir ese socket es root. Solo hace falta para Cockpit, Portainer o docker-compose contra el podman de root; si no lo usas: $(svc_disable_hint "$PODMAN_SOCKET")"
  fi
}

# usage: podman_quadlet_files [HOME] -> los *.container de Quadlet (de root, o
# los de ese usuario)
podman_quadlet_files() {
  local dir
  local -a dirs=()
  if [[ -n "${1:-}" ]]; then
    dirs=("$1/$PODMAN_USER_DIR/systemd")
  else
    for dir in $PODMAN_QUADLET_DIRS; do dirs+=("$(sysroot_path "$dir")"); done
  fi
  for dir in "${dirs[@]}"; do
    [[ -d "$dir" ]] || continue
    find "$dir" -name '*.container' -type f 2>/dev/null
  done | sort
}

# usage: podman_quadlet_get FICHERO CLAVE -> los valores de CLAVE= (uno por linea)
podman_quadlet_get() {
  awk -v key="$2" 'index($0, key "=") == 1 { print substr($0, length(key) + 2) }' "$1"
}

# usage: podman_audit_quadlet FICHERO ROOTFUL(0|1) AUTOFIRMA(0|1) -> lo que le
# quita barreras a ese contenedor; AUTOFIRMA=0 si policy.json no exige firmas
podman_audit_quadlet() {
  local file=$1 rootful=$2 signed=$3 name args value caps src bad=0
  name=$(podman_shown "$file")
  args=$(podman_quadlet_get "$file" PodmanArgs | paste -sd' ' -)
  if [[ " $args " == *" --privileged "* || " $args " == *" --privileged=true "* ]]; then
    if ((rootful)); then
      report_fail "Quadlet $name: --privileged en un contenedor de root: tiene todas las capacidades y los dispositivos, es root del equipo. Quitalo y da solo lo que necesite (AddCapability=, AddDevice=)"
    else
      report_warn "Quadlet $name: --privileged (raiz-menos: no es root del equipo, pero si de todo lo de tu usuario). Quitalo y da solo lo que necesite"
    fi
    bad=1
  fi
  if [[ "$(podman_quadlet_get "$file" SecurityLabelDisable | tail -n1)" == true ]] ||
    [[ "$(podman_quadlet_get "$file" SecurityLabelType | tail -n1)" == spc_t ]] ||
    [[ "$args" == *label=disable* ]]; then
    report_warn "Quadlet $name: sin separacion de SELinux (SecurityLabelDisable=true, spc_t o label=disable): si el proceso escapa, SELinux no lo frena. Quitalo; para montar una carpeta usa Volume=...:Z"
    bad=1
  fi
  if [[ "$(podman_quadlet_get "$file" Network | tail -n1)" == host || "$args" == *--network=host* || "$args" == *--net=host* ]]; then
    report_warn "Quadlet $name: Network=host: usa las interfaces del equipo (localhost incluido) y sus puertos no pasan por ninguna regla de podman. Usa la red por defecto y PublishPort="
    bad=1
  fi
  caps=$(podman_risky_caps "$(podman_quadlet_get "$file" AddCapability | paste -sd' ' -) $args")
  if [[ -n "$caps" ]]; then
    report_warn "Quadlet $name: capacidades peligrosas ($caps): con ellas se sale del contenedor o se controla la red del equipo"
    bad=1
  fi
  while IFS= read -r value; do
    src=${value%%:*}
    case "$src" in
      */docker.sock | */podman.sock)
        report_warn "Quadlet $name monta el socket de un motor ($src): desde dentro se manda en ese motor$( ((rootful)) && printf ' (de root: es root del equipo)')"
        bad=1
        ;;
      *)
        if [[ "$CONTAINERS_RISKY_MOUNTS" == *" ${src%/} "* || "$src" == / ]]; then
          report_warn "Quadlet $name monta $src del equipo: desde el contenedor se lee (o cambia) el sistema"
          bad=1
        fi
        ;;
    esac
  done < <(podman_quadlet_get "$file" Volume)
  if ((rootful)) && [[ -z "$(podman_quadlet_get "$file" UserNS)" && -z "$(podman_quadlet_get "$file" User)" && "$args" != *--userns* ]]; then
    report_info "Quadlet $name: contenedor de root sin UserNS= ni User=: su root es el root del equipo si escapa. UserNS=auto le da UIDs propios sin cambiar la imagen"
  fi
  if [[ "$(podman_quadlet_get "$file" AutoUpdate | tail -n1)" == registry ]] && ((!signed)); then
    report_warn "Quadlet $name: AutoUpdate=registry sin firmas obligatorias en policy.json: podman-auto-update baja y arranca la imagen nueva que haya en el registro, sea de quien sea. Exige firma para ese registro (podman image trust set) o actualiza a mano"
    bad=1
  fi
  if ((!bad)); then report_pass "Quadlet $name: sin --privileged, con SELinux, red propia y sin montajes del sistema"; fi
}

# usage: podman_audit_quadlets [HOME] -> todos los Quadlets de root o de ese
# usuario
podman_audit_quadlets() {
  local home=${1:-} file rootful=1 signed=0 policy
  [[ -z "$home" ]] || rootful=0
  policy="$home/$PODMAN_USER_DIR/policy.json"
  [[ -n "$home" && -r "$policy" ]] || policy=$(podman_first_readable "$PODMAN_POLICIES")
  case "$(podman_policy_default "$policy")" in
    reject | signedBy | sigstoreSigned) signed=1 ;;
  esac
  while IFS= read -r file; do
    [[ -n "$file" ]] || continue
    podman_audit_quadlet "$file" "$rootful" "$signed"
  done < <(podman_quadlet_files "$home")
}

# usage: podman_human BYTES -> tamano legible (10485760 -> 10MiB)
podman_human() {
  numfmt --to=iec-i --suffix=B -- "$1" 2>/dev/null || printf '%s bytes\n' "$1"
}

# usage: podman_audit_logs QUIEN [HOME] -> a donde van los logs de los
# contenedores y si los que van a fichero tienen tope. Lo de un usuario solo
# si tiene containers.conf propio.
podman_audit_logs() {
  local who=$1 home=${2:-} driver dfile size sfile
  local -a chain=()
  mapfile -t chain < <(podman_conf_chain "$home")
  if [[ -n "$home" && " ${chain[*]} " != *" $home/"* ]]; then return 0; fi
  ((${#chain[@]})) || return 0
  IFS=$'\t' read -r driver dfile <<<"$(podman_toml_last containers log_driver "${chain[@]}")"
  IFS=$'\t' read -r size sfile <<<"$(podman_toml_last containers log_size_max "${chain[@]}")"
  [[ "$size" =~ ^-?[0-9]+$ ]] || size=-1
  case "${driver,,}" in
    k8s-file | json-file)
      if ((size > 0)); then
        report_pass "podman ($who): logs de los contenedores en fichero ($driver) con tope de $(podman_human "$size") cada uno (log_size_max en $(podman_shown "$sfile"))"
      else
        report_warn "podman ($who): log_driver=$driver en $(podman_shown "$dfile") sin tope (log_size_max=-1): el log de un contenedor que escribe mucho crece hasta llenar el disco. fedsec install --apply podman (10 MiB por contenedor), o log_size_max en [containers]"
      fi
      ;;
    none) report_info "podman ($who): log_driver=none en $(podman_shown "$dfile"): los contenedores no guardan logs (no ocupan, pero tampoco hay nada que mirar si algo falla)" ;;
    *)
      # journald o sin fijar (podman usa journald si el journal esta disponible)
      [[ -z "$home" || -n "$driver" ]] || return 0
      if ((size > 0)); then
        report_pass "podman ($who): logs de los contenedores al journal (lo de serie: los acota journald con SystemMaxUse) y, los que vayan a fichero, con tope de $(podman_human "$size")"
      else
        report_pass "podman ($who): logs de los contenedores al journal (log_driver=journald, lo de serie): los acota el tope de journald (SystemMaxUse; de serie el 10% del disco, como mucho 4G)"
        [[ -n "$home" ]] ||
          report_info "podman: los contenedores que escriban los logs en fichero (--log-driver k8s-file, LogDriver=k8s-file en un Quadlet, docker-compose con json-file) no tienen tope: fedsec install --apply podman (10 MiB por contenedor)"
      fi
      ;;
  esac
}

# usage: podman_storage_dirs -> "QUIEN<TAB>DIRECTORIO<TAB>HOME" de cada
# almacen de imagenes que existe: el de root (HOME vacio) y el de cada usuario
podman_storage_dirs() {
  local file root='' name home dir
  file=$(podman_first_readable "$PODMAN_STORAGE_CONFS")
  if [[ -n "$file" ]]; then root=$(podman_toml_last storage graphroot "$file" | cut -f1); fi
  dir=$(sysroot_path "${root:-$PODMAN_GRAPHROOT}")
  if [[ -d "$dir" ]]; then printf '%s\t%s\t\n' root "$dir"; fi
  while IFS=$'\t' read -r name home; do
    dir="$home/$PODMAN_USER_STORAGE"
    if [[ -d "$dir" ]]; then printf '%s\t%s\t%s\n' "$name" "$dir" "$home"; fi
  done < <(secrets_users)
}

# usage: podman_dir_size DIR -> lo que ocupa (du -sh; vacio si no se puede
# medir en 30 s). Sin root, en el almacen de un usuario hay capas de sus
# subuid que no se pueden leer: es una cifra aproximada.
podman_dir_size() {
  { timeout 30 du -sxh -- "$1" 2>/dev/null || true; } | cut -f1
}

# usage: podman_disk_use DIR -> % ocupado de su sistema de ficheros (solo en
# vivo: con --root seria el del equipo que audita)
podman_disk_use() {
  is_live_system || return 0
  { df --output=pcent -- "$1" 2>/dev/null || true; } | tail -n1 | tr -dc '0-9'
}

# usage: podman_prune_state [HOME] -> enabled, installed o missing: la
# limpieza semanal de root (sin HOME) o de ese usuario (la global de
# /etc/systemd/user o la suya en ~/.config/systemd/user)
podman_prune_state() {
  local home=${1:-} dir link
  if [[ -z "$home" ]]; then
    dir=$(sysroot_path "$PODMAN_SYSTEM_UNITS")
    if is_live_system && command -v systemctl >/dev/null 2>&1; then
      if systemctl is-enabled --quiet -- "$PODMAN_PRUNE.timer" 2>/dev/null; then
        printf 'enabled\n'
        return 0
      fi
    elif [[ -L "$dir/timers.target.wants/$PODMAN_PRUNE.timer" ]]; then
      printf 'enabled\n'
      return 0
    fi
  else
    dir=$(sysroot_path "$PODMAN_USER_UNITS")
    for link in "$dir/timers.target.wants/$PODMAN_PRUNE.timer" \
      "$home/.config/systemd/user/timers.target.wants/$PODMAN_PRUNE.timer"; do
      if [[ -L "$link" ]]; then
        printf 'enabled\n'
        return 0
      fi
    done
  fi
  if [[ -e "$dir/$PODMAN_PRUNE.timer" ]]; then printf 'installed\n'; else printf 'missing\n'; fi
}

# usage: podman_prune_enable_hint -> las ordenes que activan la limpieza
podman_prune_enable_hint() {
  printf '%s\n' \
    "systemctl daemon-reload && systemctl enable --now $PODMAN_PRUNE.timer   (las imagenes de root)" \
    "systemctl --global enable $PODMAN_PRUNE.timer   (las de cada usuario, desde su proxima sesion)" \
    "systemctl --user enable --now $PODMAN_PRUNE.timer   (la tuya ya, como tu usuario y sin sudo)"
}

# usage: podman_audit_storage -> lo que ocupan las imagenes y contenedores de
# root y de cada usuario, si su disco esta casi lleno y si algo las limpia
podman_audit_storage() {
  local who dir home size use state shown label line any=0
  while IFS=$'\t' read -r who dir home; do
    any=1
    shown=$(podman_shown "$dir")
    label="de $who"
    [[ -n "$home" ]] || label='de root'
    size=$(podman_dir_size "$dir")
    size=${size:-'(no se pudo medir)'}
    use=$(podman_disk_use "$dir")
    if [[ -n "$use" ]] && ((use >= PODMAN_DISK_FULL)); then
      report_warn "podman ($label): el disco de $shown esta al $use% (las imagenes ocupan $size). Libera lo que no se usa: podman image prune -a (no toca contenedores ni volumenes); mira el reparto con podman system df"
    fi
    state=$(podman_prune_state "$home")
    case "$state" in
      enabled) report_pass "podman ($label): imagenes y contenedores en $shown ($size); las imagenes que no usa ningun contenedor se borran cada semana ($PODMAN_PRUNE.timer)" ;;
      installed)
        report_info "podman ($label): imagenes y contenedores en $shown ($size); la limpieza semanal esta instalada pero sin activar:"
        if [[ -z "$home" ]]; then
          podman_prune_enable_hint | head -n1 | while IFS= read -r line; do report_detail '%s' "$line"; done
        else
          podman_prune_enable_hint | tail -n2 | while IFS= read -r line; do report_detail '%s' "$line"; done
        fi
        ;;
      *) report_info "podman ($label): imagenes y contenedores en $shown ($size), sin tope de espacio (podman no lo tiene) y sin nada que borre las que ya no usa ningun contenedor. Limpieza semanal: fedsec install --apply podman-prune; a mano: podman image prune -a (los contenedores, toolbox incluidos, y sus imagenes se quedan)" ;;
    esac
  done < <(podman_storage_dirs)
  ((any)) || report_info "podman: sin imagenes todavia (ni $PODMAN_GRAPHROOT ni ~/$PODMAN_USER_STORAGE)"
}

podman_audit() {
  local name home
  section "Podman (configuracion)"
  if ! podman_installed; then
    report_skip "podman no esta instalado"
    return 0
  fi
  podman_audit_conf 'del sistema'
  podman_audit_registries 'del sistema'
  podman_audit_policy 'del sistema'
  podman_audit_logs 'del sistema'
  podman_audit_socket
  podman_audit_quadlets
  # lo de cada usuario solo si tiene configuracion propia en ~/.config/containers
  while IFS=$'\t' read -r name home; do
    podman_audit_conf "de $name" "$home"
    podman_audit_registries "de $name" "$home"
    podman_audit_policy "de $name" "$home"
    podman_audit_logs "de $name" "$home"
    podman_audit_quadlets "$home"
  done < <(secrets_users)
  podman_audit_storage
}
