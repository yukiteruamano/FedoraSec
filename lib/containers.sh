# shellcheck shell=bash
# Contenedores en marcha (docker y podman): configuraciones que dan al
# contenedor el control del equipo o lo exponen a la red. Pregunta al motor
# ("inspect"): solo en el sistema en marcha y con acceso a su socket (root o
# grupo docker).
#
# Podman es el motor de serie en Fedora y su "inspect" es compatible con el de
# Docker, asi que los dos pasan por los mismos criterios. Lo que cambia es el
# rootless: en podman raiz-menos --privileged no da root del equipo (los UID
# estan mapeados) y los puertos los abre rootlessport como tu usuario, no las
# cadenas del kernel.
#
# FEDSEC_DOCKER y FEDSEC_PODMAN: clientes a usar (los tests ponen uno falso).
# Depende de docker_json_get (lib/docker.sh).

FEDSEC_DOCKER="${FEDSEC_DOCKER:-docker}"
FEDSEC_PODMAN="${FEDSEC_PODMAN:-podman}"

# Un contenedor por linea, campos separados por "|" (no por tabuladores: read
# los colapsa y los campos vacios se perderian). Es el formato de "docker
# inspect" y podman lo acepta igual:
#   nombre|privileged|red|pid|cap-add|security-opt|usuario|montajes|puertos|
#   ipc|uts|userns|cgroupns|dispositivos|memoria|pids
# montajes: "origen>destino>rw ..."; puertos: "ip:puerto/puerto-contenedor ...";
# dispositivos: "/dev/x ..."; memoria en bytes (0 = sin limite); pids vacio,
# "<nil>", 0 o -1 = sin limite
# shellcheck disable=SC2016  # plantilla de Go, no variables de bash
readonly CONTAINERS_FORMAT='{{.Name}}|{{.HostConfig.Privileged}}|{{.HostConfig.NetworkMode}}|{{.HostConfig.PidMode}}|{{json .HostConfig.CapAdd}}|{{json .HostConfig.SecurityOpt}}|{{.Config.User}}|{{range .Mounts}}{{.Source}}>{{.Destination}}>{{.RW}} {{end}}|{{range $p, $b := .NetworkSettings.Ports}}{{range $b}}{{.HostIp}}:{{.HostPort}}/{{$p}} {{end}}{{end}}|{{.HostConfig.IpcMode}}|{{.HostConfig.UTSMode}}|{{.HostConfig.UsernsMode}}|{{.HostConfig.CgroupnsMode}}|{{range .HostConfig.Devices}}{{.PathOnHost}} {{end}}|{{.HostConfig.Memory}}|{{.HostConfig.PidsLimit}}|{{index .Config.Labels "com.github.containers.toolbox"}}{{index .Config.Labels "manager"}}'
# podman llama CgroupMode a lo que Docker llama CgroupnsMode (y no tiene el
# campo de Docker: con el formato de Docker, inspect falla entero)
readonly CONTAINERS_FORMAT_PODMAN=${CONTAINERS_FORMAT//CgroupnsMode/CgroupMode}

# Capacidades con las que se sale del contenedor o se controla la red del host
readonly CONTAINERS_RISKY_CAPS='ALL|SYS_ADMIN|SYS_MODULE|SYS_PTRACE|SYS_RAWIO|SYS_BOOT|NET_ADMIN|DAC_READ_SEARCH|BPF'
# Dispositivos del host: memoria y puertos de E/S (root directo) y discos
readonly CONTAINERS_ROOT_DEVICES='^/dev/(mem|kmem|port)$'
readonly CONTAINERS_DISK_DEVICES='^/dev/(sd|hd|vd|xvd|nvme|mmcblk|dm-|loop|md|mapper/|disk/)'
# Directorios del host que un contenedor no deberia montar
readonly CONTAINERS_RISKY_MOUNTS=" / /etc /root /home /boot /dev /proc /sys /run /var/run /usr /bin /sbin /lib /lib64 /var/lib/docker "

# usage: containers_run CLIENTE ARGS... -> cliente docker o podman con limite
# de tiempo (un daemon que no contesta no cuelga el informe)
containers_run() {
  local client=$1
  shift
  if command -v timeout >/dev/null 2>&1; then
    timeout 15 "$client" "$@"
  else
    "$client" "$@"
  fi
}

# usage: containers_check_mounts NOMBRE MONTAJES -> 1 si alguno es peligroso
containers_check_mounts() {
  local name=$1 mount src rest dst mode bad=0
  local -a mounts=()
  read -r -a mounts <<<"$2"
  for mount in "${mounts[@]}"; do
    src=${mount%%>*}
    rest=${mount#*>}
    dst=${rest%%>*}
    mode=ro
    [[ "${rest##*>}" == true ]] && mode=rw
    case "$src" in
      */docker.sock | */containerd.sock)
        report_fail "$name monta el socket de Docker ($src): desde dentro se controla el daemon, que es root en el equipo"
        bad=1
        ;;
      */podman.sock)
        report_warn "$name monta el socket de podman ($src): desde dentro se controla ese podman (root del equipo si es rootful, tu usuario si es raiz-menos)"
        bad=1
        ;;
      *)
        if [[ "$CONTAINERS_RISKY_MOUNTS" == *" $src "* ]]; then
          report_warn "$name monta $src del equipo en $dst ($mode)"
          bad=1
        fi
        ;;
    esac
  done
  return "$bad"
}

# usage: containers_check_devices NOMBRE DISPOSITIVOS -> 1 si alguno da el equipo
containers_check_devices() {
  local name=$1 dev bad=0
  local -a devs=()
  read -r -a devs <<<"$2"
  for dev in "${devs[@]}"; do
    if [[ "$dev" =~ $CONTAINERS_ROOT_DEVICES ]]; then
      report_fail "$name tiene acceso a $dev: lee y escribe la memoria del equipo (equivale a root)"
      bad=1
    elif [[ "$dev" =~ $CONTAINERS_DISK_DEVICES ]]; then
      report_warn "$name tiene acceso directo al disco $dev: lee (y cambia) cualquier fichero del equipo, sin permisos que lo frenen"
      bad=1
    fi
  done
  return "$bad"
}

# usage: containers_cgroup_v2 -> 0 si el equipo usa solo cgroup v2 (unified).
# Con v1 o hibrido Docker pone --cgroupns host a todos: es lo de serie.
containers_cgroup_v2() {
  [[ -e "$FEDSEC_SYS/fs/cgroup/cgroup.controllers" ]]
}

# usage: containers_check_namespaces NOMBRE IPC UTS USERNS CGROUPNS -> 1 si
# alguno se comparte con el equipo
containers_check_namespaces() {
  local name=$1 bad=0
  if [[ "$2" == host ]]; then
    report_warn "$name usa --ipc host: comparte la memoria compartida y las colas de mensajes de los procesos del equipo"
    bad=1
  fi
  if [[ "$3" == host ]]; then
    report_warn "$name usa --uts host: comparte el nombre del equipo (con CAP_SYS_ADMIN, lo cambia)"
    bad=1
  fi
  if [[ "$4" == host ]]; then
    report_warn "$name usa --userns host: anula userns-remap, su root es root en el equipo"
    bad=1
  fi
  if [[ "$5" == host ]] && containers_cgroup_v2; then
    report_warn "$name usa --cgroupns host: ve el arbol de cgroups del equipo"
    bad=1
  fi
  return "$bad"
}

# usage: ... | containers_check [NNP_DAEMON] [ROOTLESS] -> revisa las lineas de
# CONTAINERS_FORMAT. NNP_DAEMON=1 si daemon.json pone "no-new-privileges": true
# (no sale en SecurityOpt: vale para los que no lo anulan con =false).
# ROOTLESS=1 para podman raiz-menos: alli --privileged no llega a root del equipo
containers_check() {
  local daemon_nnp=${1:-0} rootless=${2:-0}
  local name priv net pid caps secopt user mounts ports ipc uts userns cgroupns devices memory pids tool
  local port total=0 flagged=0 as_root=0 nnp=0 bad tools=0
  local -a port_list=() unlimited=()
  while IFS='|' read -r name priv net pid caps secopt user mounts ports ipc uts userns cgroupns devices memory pids tool; do
    [[ -n "$name" ]] || continue
    name=${name#/}
    # toolbox y distrobox comparten a proposito la red, los PID, /dev, / (en
    # /run/host) y tu $HOME con el equipo: es su funcion, no un descuido. Un
    # aviso por cada permiso solo seria ruido; se dice una vez lo que implica.
    if [[ "$tool" == true || "$tool" == distrobox ]]; then
      tools=$((tools + 1))
      report_info "$name es un contenedor de ${tool/true/toolbox}: comparte con el equipo tu \$HOME, la red, los procesos, /dev y / (en /run/host). Es un entorno de trabajo, no un aislamiento: lo que corras dentro llega a todo lo tuyo"
      continue
    fi
    total=$((total + 1))
    bad=0
    if [[ "$priv" == true ]]; then
      if ((rootless)); then
        report_warn "$name es --privileged en podman raiz-menos: no llega a root del equipo (los UID estan mapeados), pero dentro tiene todas las capacidades y todos los dispositivos del usuario; usalo solo con imagenes de confianza"
      else
        report_fail "$name es --privileged: tiene todas las capacidades y los dispositivos del equipo (equivale a root)"
      fi
      bad=1
    fi
    if [[ "$net" == host ]]; then
      report_warn "$name usa --network host: comparte la red del equipo, sin aislamiento ni firewall de Docker"
      bad=1
    fi
    if [[ "$pid" == host ]]; then
      report_warn "$name usa --pid host: ve (y con ptrace, controla) los procesos del equipo"
      bad=1
    fi
    # docker run guarda las capacidades con CAP_ delante; compose, como se escriban
    if [[ "$caps" =~ \"(CAP_)?($CONTAINERS_RISKY_CAPS)\" ]]; then
      report_warn "$name anade capacidades peligrosas: $caps"
      bad=1
    fi
    if [[ "$secopt" =~ seccomp[=:]unconfined ]]; then
      report_warn "$name desactiva seccomp: sin filtro de llamadas al sistema"
      bad=1
    fi
    if [[ "$secopt" =~ apparmor[=:]unconfined ]]; then
      report_warn "$name desactiva apparmor (apparmor=unconfined): si el kernel usa AppArmor, el contenedor pierde el perfil docker-default que le impide montar y escribir en /proc y /sys"
      bad=1
    fi
    containers_check_mounts "$name" "$mounts" || bad=1
    containers_check_devices "$name" "$devices" || bad=1
    containers_check_namespaces "$name" "$ipc" "$uts" "$userns" "$cgroupns" || bad=1
    read -r -a port_list <<<"$ports"
    for port in "${port_list[@]}"; do
      case "${port%:*}" in
        '' | 0.0.0.0 | '::' | '[::]')
          report_warn "$name publica el puerto ${port##*:} en todas las interfaces: usa -p 127.0.0.1:PUERTO:... (o \"ip\": \"127.0.0.1\" en daemon.json y recrea el contenedor)"
          bad=1
          ;;
      esac
    done
    case "$user" in '' | root | 0 | 0:* | root:*) as_root=$((as_root + 1)) ;; esac
    case "$secopt" in
      *no-new-privileges[:=]false*) ;;
      *no-new-privileges*) nnp=$((nnp + 1)) ;;
      *) if ((daemon_nnp)); then nnp=$((nnp + 1)); fi ;;
    esac
    # Campos vacios: cliente antiguo o datos sin esos campos; no se juzga
    if [[ "$memory" == 0 ]] || [[ -n "$pids" && ! "$pids" =~ ^[1-9][0-9]*$ ]]; then unlimited+=("$name"); fi
    flagged=$((flagged + bad))
  done
  if ((total == 0)); then
    ((tools)) || report_info "ningun contenedor en marcha"
    return 0
  fi
  ((flagged)) || report_pass "$total contenedores en marcha sin privilegios, montajes ni puertos peligrosos"
  if ((as_root)); then
    report_info "$as_root de $total contenedores corren como root dentro del contenedor (USER en el Dockerfile o --user lo evita)"
  fi
  if ((nnp < total)); then
    report_info "$((total - nnp)) de $total contenedores sin no-new-privileges: un binario SUID de dentro sube a root del contenedor (--security-opt no-new-privileges, o security_opt en compose, en los que no lo necesiten)"
  fi
  if ((${#unlimited[@]})); then
    report_info "sin limite de memoria o de procesos: ${unlimited[*]}. Una fuga de memoria o una fork bomb dentro congela el escritorio (--memory y --pids-limit; mem_limit y pids_limit en compose)"
  fi
}

# usage: containers_audit_docker -> contenedores de Docker
containers_audit_docker() {
  local ids daemon_json nnp=0
  if ! ids=$(containers_run "$FEDSEC_DOCKER" ps -q 2>/dev/null); then
    report_info "no se puede preguntar al daemon de Docker (parado, o hace falta root o el grupo docker)"
    return 0
  fi
  if [[ -z "$ids" ]]; then
    report_info "ningun contenedor en marcha"
    return 0
  fi
  daemon_json=$(sysroot_path /etc/docker/daemon.json)
  if [[ -r "$daemon_json" && "$(docker_json_get "$daemon_json" no-new-privileges)" == true ]]; then nnp=1; fi
  # Sin tuberia: en un subshell se perderian los contadores del informe
  # shellcheck disable=SC2086  # una lista de ids, uno por argumento
  containers_check "$nnp" < <(containers_run "$FEDSEC_DOCKER" inspect --format "$CONTAINERS_FORMAT" $ids 2>/dev/null)
}

# usage: containers_audit_podman -> contenedores de podman, con los mismos
# criterios que Docker y el trato propio del rootless
containers_audit_podman() {
  local ids out rootless=1
  if ! ids=$(containers_run "$FEDSEC_PODMAN" ps -q 2>/dev/null); then
    report_info "no se puede preguntar a podman (podman info lo explica)"
    return 0
  fi
  case "$(containers_run "$FEDSEC_PODMAN" info --format '{{.Host.Security.Rootless}}' 2>/dev/null)" in
    false) rootless=0 ;;
  esac
  if [[ -z "$ids" ]]; then
    if ((rootless)); then
      report_pass "podman raiz-menos sin contenedores en marcha (rootlessport no abre ningun puerto)"
    else
      report_pass "podman sin contenedores en marcha"
    fi
    return 0
  fi
  if ((rootless)); then
    report_info "podman raiz-menos: se auditan los contenedores de $(id -un); los de otros usuarios no se ven desde aqui"
  fi
  # shellcheck disable=SC2086  # una lista de ids, uno por argumento
  if ! out=$(containers_run "$FEDSEC_PODMAN" inspect --format "$CONTAINERS_FORMAT_PODMAN" $ids 2>&1); then
    report_skip "podman inspect no acepta el formato de Docker (${out:-sin salida}): revisa los contenedores con podman ps --format json"
    return 0
  fi
  containers_check 0 "$rootless" <<<"$out"
}

containers_audit() {
  local docker=0 podman=0
  is_live_system || return 0
  if command -v "$FEDSEC_DOCKER" >/dev/null 2>&1; then docker=1; fi
  if command -v "$FEDSEC_PODMAN" >/dev/null 2>&1; then podman=1; fi
  ((docker || podman)) || return 0
  section "Contenedores en marcha"
  if ((docker)); then containers_audit_docker; fi
  if ((podman)); then containers_audit_podman; fi
  return 0
}
