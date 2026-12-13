# shellcheck shell=bash
# Auditoria de Docker en un puesto Fedora. Solo lee ficheros: no habla con el
# daemon (docker info exigiria acceso al socket, que equivale a root).
# Depende de system_mount_opts (lib/system.sh), de svc_enabled y pkg_owner
# (lib/platform.sh) y de platform_is_atomic y selinux_enforcing (lib/platform.sh).
# El agujero de los "-p" frente a firewalld se audita en lib/fedora/firewall.sh
# (D1 de PLAN.md): aqui solo lo que es del daemon.
#
# /etc/docker/daemon.json (configs/docker-daemon.json) y por que cada clave (el
# fichero no lleva comentarios: dockerd valida con --validate y un JSON con
# comentarios lo rechaza):
#   "ip": "127.0.0.1"       los -p publican solo en localhost; la zona de
#                            firewalld no filtra lo publicado (D1 de PLAN.md)
#   "icc": false            docker0 no deja hablar a sus contenedores entre si
#                            (Compose usa sus propias redes y no le afecta)
#   "userland-proxy": true  es el valor de serie; a false activa route_localnet
#   "live-restore": true    una actualizacion de Docker no para los contenedores
#   "log-driver" json-file + "log-opts" 10m x 3   los logs no llenan el disco
#   sin "dns"               dockerd detecta el stub de systemd-resolved y les da
#                            /run/systemd/resolve/resolv.conf; fijar 127.0.0.53
#                            los dejaria sin DNS (dentro no es el host)
#   sin "hosts"             el daemon no escucha por TCP (eso es root por red)

# usage: docker_detected -> 0 si hay rastro de Docker en el sistema: su
# configuracion, su unidad (svc_enabled la resuelve tambien con --root) o, en
# vivo, el binario
docker_detected() {
  [[ -e $(sysroot_path /etc/docker/daemon.json) ]] && return 0
  svc_enabled docker.service && return 0
  is_live_system && command -v dockerd >/dev/null 2>&1
}

# usage: docker_package -> paquete que trae dockerd: moby-engine o docker-ce
# (los dos nombres que hay en Fedora), "-" si nadie lo reclama, "?" sin rpm
docker_package() {
  pkg_owner /usr/bin/dockerd
}

# usage: docker_json_get FILE KEY -> valor escalar (sin comillas) o vacio
# Basta para las claves planas de daemon.json; no es un parser JSON general.
docker_json_get() {
  local match
  match=$(grep -oE "\"$2\"[[:space:]]*:[[:space:]]*(\"[^\"]*\"|true|false|[0-9]+)" "$1" | head -n1) || true
  match=${match#*:}
  match=${match#"${match%%[![:space:]]*}"}
  match=${match#\"}
  printf '%s\n' "${match%\"}"
}

# usage: docker_json_list FILE KEY -> cadenas de una lista ("clave": [...]),
# una por linea. Como docker_json_get, solo para daemon.json.
docker_json_list() {
  tr -d '\n' <"$1" | grep -oE "\"$2\"[[:space:]]*:[[:space:]]*\\[[^]]*\\]" | head -n1 |
    sed 's/^[^[]*\[//; s/\]$//' | grep -oE '"[^"]*"' | tr -d '"' || true
}

# usage: docker_audit_registries FILE -> imagenes descargadas sin TLS: quien
# este en medio puede cambiarlas, y eso es ejecutar su codigo
docker_audit_registries() {
  local file=$1 entry
  local -a remote=() plain=()
  while IFS= read -r entry; do
    [[ -n "$entry" ]] || continue
    case "$entry" in
      localhost | localhost:* | 127.* | '[::1]'* | ::1*) ;;
      *) remote+=("$entry") ;;
    esac
  done < <(docker_json_list "$file" insecure-registries)
  if ((${#remote[@]})); then
    report_warn "\"insecure-registries\" con registros remotos (${remote[*]}): sus imagenes se descargan sin TLS o sin verificar el certificado, y alguien en la red puede cambiarlas. Pon TLS en el registro y quitalos"
  fi
  while IFS= read -r entry; do
    if [[ "$entry" == http://* ]]; then plain+=("$entry"); fi
  done < <(docker_json_list "$file" registry-mirrors)
  if ((${#plain[@]})); then
    report_warn "\"registry-mirrors\" por http:// (${plain[*]}): las imagenes llegan sin cifrar; usa https://"
  fi
  if [[ "$(docker_json_get "$file" seccomp-profile)" == unconfined ]]; then
    report_fail "\"seccomp-profile\": \"unconfined\" quita el filtro de llamadas al sistema a TODOS los contenedores: borra esa clave"
  fi
}

# usage: docker_audit_daemon_json FILE
docker_audit_daemon_json() {
  local file=$1 value
  value=$(docker_json_get "$file" ip)
  if [[ "$value" == 127.0.0.1 || "$value" == ::1 ]]; then
    report_pass "\"ip\": \"$value\" (los -p publican solo en localhost; ni la LAN los alcanza)"
  else
    report_fail "\"ip\" = ${value:-0.0.0.0 (por defecto)}: los -p escuchan en todas las interfaces y la zona de firewalld no los filtra (Docker los reenvia en sus propias cadenas)"
  fi

  value=$(docker_json_get "$file" icc)
  if [[ "$value" == false ]]; then
    report_pass "\"icc\": false (sin trafico libre en el bridge docker0)"
  else
    report_warn "\"icc\" = ${value:-true (por defecto)}: los contenedores del bridge docker0 se ven entre si"
  fi

  value=$(docker_json_get "$file" userland-proxy)
  if [[ "$value" == false ]]; then
    report_warn "\"userland-proxy\": false activa route_localnet en docker0 (alcance a 127.0.0.1 desde la LAN en versiones antiguas)"
  fi

  value=$(docker_json_get "$file" live-restore)
  if [[ "$value" == true ]]; then
    report_pass "\"live-restore\": true (una actualizacion de Docker no para tus contenedores)"
  else
    report_info "sin \"live-restore\": true, cada \"dnf upgrade\" de Docker para los contenedores que tengas en marcha"
  fi

  value=$(docker_json_get "$file" max-size)
  if [[ -n "$value" ]]; then
    report_pass "logs de contenedores rotados (max-size $value)"
  else
    report_warn "sin log-opts max-size: los logs json-file crecen sin limite"
  fi

  value=$(docker_json_get "$file" userns-remap)
  if [[ -n "$value" ]]; then
    report_pass "\"userns-remap\": \"$value\" (root del contenedor != root del host)"
  else
    report_info "sin userns-remap: root en un contenedor es root en el host si escapa"
  fi
  if [[ -n "$(docker_json_get "$file" dns)" ]] && grep -qE '127\.0\.0\.5[34]' "$file"; then
    report_fail "$file fija \"dns\" a 127.0.0.53 o 127.0.0.54 (el stub de systemd-resolved): dentro del contenedor esas direcciones son el propio contenedor y se queda sin DNS. Quita la clave: dockerd detecta el stub solo y usa /run/systemd/resolve/resolv.conf"
  fi
  docker_audit_registries "$file"
}

# usage: docker_audit_group -> los miembros de "docker" equivalen a root
docker_audit_group() {
  local group members
  group=$(sysroot_path /etc/group)
  [[ -r "$group" ]] || return 0
  members=$(awk -F: '$1 == "docker" { print $4 }' "$group")
  if [[ -n "$members" ]]; then
    report_warn "grupo docker: ${members//,/, } (equivale a root sin contrasena: solo quien lo necesite)"
  else
    report_pass "grupo docker vacio"
  fi
}

# usage: docker_audit_storage -> /var/lib/docker puede llenar la raiz
docker_audit_storage() {
  has_runtime || return 0
  if [[ -n $(system_mount_opts /var/lib/docker) ]]; then
    report_pass "/var/lib/docker en su propio sistema de ficheros"
  else
    report_info "/var/lib/docker comparte particion con / (es la ruta de serie en Fedora): imagenes y logs pueden llenar la raiz; si aprieta, muevelo con \"data-root\" en daemon.json"
  fi
}

# usage: docker_flag_files -> donde se le puede pasar -H u otras opciones al
# daemon: el override del servicio, sus drop-ins y el fichero de entorno del
# paquete (moby-engine lo lee de /etc/sysconfig/docker)
docker_flag_files() {
  local file
  for file in "$(sysroot_path /etc/sysconfig/docker)" \
    "$(sysroot_path /etc/systemd/system/docker.service)"; do
    if [[ -r "$file" ]]; then printf '%s\n' "$file"; fi
  done
  for file in "$(sysroot_path /etc/systemd/system/docker.service.d)"/*.conf; do
    if [[ -r "$file" ]]; then printf '%s\n' "$file"; fi
  done
}

# usage: docker_json_tcp DAEMON_JSON -> 0 si sus "hosts" tienen una direccion
# TCP: tcp://... o HOST:PUERTO sin esquema (dockerd lo toma como TCP)
docker_json_tcp() {
  awk 'NF && !/^(unix|fd|npipe):\/\// { found = 1 } END { exit !found }' <<<"$(docker_json_list "$1" hosts)"
}

# usage: docker_flags_tcp FICHERO -> 0 si una linea sin comentar da al daemon
# una direccion TCP: tcp://... o -H/--host HOST:PUERTO sin esquema
docker_flags_tcp() {
  awk '!/^[[:space:]]*#/ && (/tcp:\/\// || /(-H|--host)[=[:space:]]+[^"[:space:]\/]*:[0-9]+/) { found = 1 }
    END { exit !found }' "$1"
}

# usage: docker_flags_tls FICHERO -> 0 si una linea sin comentar pasa
# --tlsverify (o --tlsverify=true); --tlsverify=false no cuenta
docker_flags_tls() {
  awk '!/^[[:space:]]*#/ && /--tlsverify(=(1|t|T|true|TRUE|True))?([^=[:alnum:]_-]|$)/ { found = 1 }
    END { exit !found }' "$1"
}

# usage: docker_flags_selinux FICHERO -> 0 si una linea sin comentar pasa
# --selinux-enabled (sin =false): sin el, SELinux no etiqueta los contenedores
docker_flags_selinux() {
  awk '!/^[[:space:]]*#/ && /--selinux-enabled(=(1|t|T|true|TRUE|True))?([^=[:alnum:]_-]|$)/ { found = 1 }
    END { exit !found }' "$1"
}

# usage: docker_audit_exposure DAEMON_JSON -> quien puede hablar con el daemon
# es root en el equipo: ni por TCP ni con el socket abierto a todos
docker_audit_exposure() {
  local daemon_json=$1 file sock mode tcp='' tls=''
  if [[ -r "$daemon_json" ]]; then
    if docker_json_tcp "$daemon_json"; then tcp=${daemon_json#"$FEDSEC_SYSROOT"}; fi
    if [[ "$(docker_json_get "$daemon_json" tlsverify)" == true ]]; then tls=1; fi
  fi
  while IFS= read -r file; do
    if docker_flags_tcp "$file"; then tcp=${file#"$FEDSEC_SYSROOT"}; fi
    if docker_flags_tls "$file"; then tls=1; fi
  done < <(docker_flag_files)
  if [[ -z "$tcp" ]]; then
    report_pass "el daemon de Docker no escucha por TCP"
  elif [[ -n "$tls" ]]; then
    report_warn "el daemon de Docker escucha por TCP con TLS ($tcp): quien tenga un certificado de cliente es root en el equipo"
  else
    report_fail "el daemon de Docker escucha por TCP SIN TLS ($tcp): cualquiera que llegue al puerto es root en el equipo; usa DOCKER_HOST=ssh://"
  fi

  for sock in /var/run/docker.sock /run/docker.sock; do
    sock=$(sysroot_path "$sock")
    [[ -e "$sock" ]] || continue
    mode=$(stat -c %a "$sock")
    if ((8#$mode & 8#007)); then
      report_fail "el socket de Docker (modo $mode) es accesible por cualquier usuario: chmod 660"
    else
      report_pass "socket de Docker modo $mode (root y grupo docker)"
    fi
    break
  done

  if [[ -r "$daemon_json" && $(docker_json_get "$daemon_json" no-new-privileges) == true ]]; then
    report_pass "\"no-new-privileges\": true (los binarios SUID no elevan dentro de los contenedores)"
  else
    report_info "sin \"no-new-privileges\": true en daemon.json: un proceso del contenedor puede ganar privilegios con binarios SUID (activarlo rompe sudo/su dentro de los contenedores)"
  fi
}

# usage: docker_audit_selinux -> en Fedora SELinux viene en enforcing: el daemon
# tiene que etiquetar los contenedores o un bind mount llega a lo que no debe
docker_audit_selinux() {
  local file found=0
  selinux_enforcing || return 0
  while IFS= read -r file; do
    if docker_flags_selinux "$file"; then found=1; fi
  done < <(docker_flag_files)
  if ((found)); then
    report_pass "el daemon arranca con --selinux-enabled (SELinux etiqueta los contenedores)"
  else
    report_warn "SELinux esta en enforcing y no se ve --selinux-enabled en la configuracion del daemon: los contenedores quedan sin etiqueta y un bind mount llega a ficheros del equipo que su politica no dejaria (moby-engine lo pone de serie en OPTIONS; con docker-ce hay que anadirlo: \"-H fd:// --selinux-enabled\")"
  fi
}

# usage: docker_audit_atomic -> en la variante de imagen Docker no es un paquete
# mas: instalar requerimientos crea un despliegue y pide reiniciar
docker_audit_atomic() {
  local pkg
  platform_is_atomic || return 0
  report_info "Docker en la variante de imagen es un despliegue, no un paquete mas: \"rpm-ostree install moby-engine\" prepara un despliegue nuevo y hasta reiniciar el binario no esta en /usr. Podman ya viene en la imagen y es el motor que se espera aqui; para probar Docker sin tocar el sistema, un toolbox"
  pkg=$(docker_package)
  case "$pkg" in
    '' | '?' | '-') ;;
    *) report_info "el dockerd de este sistema viene del paquete $pkg" ;;
  esac
}

# usage: docker_audit -> seccion docker del informe (solo lectura)
docker_audit() {
  local daemon_json
  section "Docker"
  if ! docker_detected; then
    report_info "Docker no detectado (en Fedora el motor de serie es podman; fedsec lo audita en \"contenedores\")"
    return 0
  fi
  docker_audit_atomic
  daemon_json=$(sysroot_path /etc/docker/daemon.json)
  if [[ -r "$daemon_json" ]]; then
    docker_audit_daemon_json "$daemon_json"
  else
    report_fail "sin /etc/docker/daemon.json: los -p publican en 0.0.0.0 y la zona de firewalld no filtra lo publicado (fedsec install --apply docker)"
  fi
  docker_audit_group
  docker_audit_exposure "$daemon_json"
  docker_audit_selinux
  docker_audit_storage
}
