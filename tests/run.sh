#!/bin/bash
# Tests de fedsec: sin root, contra arboles /proc y / falsos en un tmpdir.
set -euo pipefail

TESTS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
readonly TESTS_DIR
readonly PROJECT="$TESTS_DIR/.."
readonly FEDSEC="$PROJECT/bin/fedsec"
export NO_COLOR=1
# Orden y comparaciones deterministas: sin esto el resultado depende del locale
export LC_ALL=C

WORK=$(mktemp -d "${TMPDIR:-/tmp}/fedsec-test.XXXXXX")
readonly WORK
trap 'rm -rf -- "$WORK"' EXIT

PASSED=0
FAILED=0

# usage: assert_eq DESCRIPCION ESPERADO OBTENIDO
assert_eq() {
  if [[ "$2" == "$3" ]]; then
    PASSED=$((PASSED + 1))
  else
    FAILED=$((FAILED + 1))
    printf 'FALLO: %s\n  esperado: %q\n  obtenido: %q\n' "$1" "$2" "$3"
  fi
}

# usage: assert_contains DESCRIPCION AGUJA PAJAR
assert_contains() {
  if [[ "$3" == *"$2"* ]]; then
    PASSED=$((PASSED + 1))
  else
    FAILED=$((FAILED + 1))
    printf 'FALLO: %s\n  no contiene: %s\n' "$1" "$2"
  fi
}

# usage: fake_sysctl KEY VALUE -> crea la entrada en el /proc/sys falso
fake_sysctl() {
  local path="$WORK/proc/sys/${1//./\/}"
  mkdir -p "$(dirname "$path")"
  printf '%s\n' "$2" >"$path"
}

# usage: fake_proc_from_conf CONF -> /proc/sys que cumple todo el fichero
fake_proc_from_conf() {
  local key value
  while read -r _ key value; do
    fake_sysctl "$key" "$value"
  done < <(sysctl_parse_conf "$1")
}

# shellcheck source=/dev/null
source "$PROJECT/lib/common.sh"
for _fedsec_lib in "$PROJECT"/lib/*.sh "$PROJECT"/lib/fedora/*.sh; do
  [[ -r "$_fedsec_lib" ]] || continue          # el glob sin ficheros se queda literal
  [[ "${_fedsec_lib##*/}" == common.sh ]] && continue
  # shellcheck source=/dev/null
  source "$_fedsec_lib"
done
unset _fedsec_lib

# usage: age_last_backup ROOT NEW_ID -> renombra la copia recien creada a un id
# fijo y antiguo (los ids son por segundo: asi dos operaciones seguidas no chocan)
age_last_backup() {
  local dir="$1/var/lib/fedsec/backups" last
  last=$(find "$dir" -mindepth 1 -maxdepth 1 -type d -name '2[0-9]*' ! -name '2000*' | sort | tail -n1)
  mv "$last" "$dir/$2"
}

test_parse_conf() {
  local conf="$WORK/parse.conf" out
  printf '%s\n' '# comentario' '' 'a.b = 1' '-c.d=2 # tras comentario' \
    'e/f/g =  4096	87380   6291456' '; otro comentario' >"$conf"
  out=$(sysctl_parse_conf "$conf")
  assert_eq "parse: claves, opcionales, '/' y espacios" \
    $'0 a.b 1\n1 c.d 2\n0 e.f.g 4096 87380 6291456' "$out"
}

test_project_conf_is_well_formed() {
  local bad
  bad=$(sysctl_parse_conf "$PROJECT/configs/90-local-sysctl.conf" |
    awk '$2 !~ /^[a-z0-9_.-]+$/ || NF < 3')
  assert_eq "90-local-sysctl.conf: todas las lineas son clave = valor" "" "$bad"
}

test_audit_detects_drift() {
  local out
  rm -rf "$WORK/proc"
  fake_proc_from_conf "$PROJECT/configs/90-local-sysctl.conf"
  fake_sysctl kernel.dmesg_restrict 0
  rm -f "$WORK/proc/sys/kernel/oops_limit"
  rm -f "$WORK/proc/sys/kernel/sysrq"
  fake_sysctl net.ipv4.conf.eth0.accept_redirects 1
  fake_sysctl net.ipv4.conf.eth0.send_redirects 0
  fake_sysctl net.ipv4.conf.eth0.secure_redirects 0

  out=$(FEDSEC_PROC_SYS="$WORK/proc/sys" sysctl_audit "$PROJECT/configs/90-local-sysctl.conf")
  assert_contains "audit: valor distinto => FAIL" "[FAIL] kernel.dmesg_restrict = 0 (esperado 1)" "$out"
  assert_contains "audit: opcional ausente => INFO" "[INFO] kernel.oops_limit no existe" "$out"
  assert_contains "audit: obligatorio ausente => FAIL" "[FAIL] kernel.sysrq no existe" "$out"
  assert_contains "audit: interfaz con redirects => FAIL" "accept_redirects != 0 en: eth0=1" "$out"
  assert_contains "audit: interfaz correcta => PASS" "net.ipv4.conf.<iface>.send_redirects = 0 en todas" "$out"
}

test_sysctl_conf_override_warning() {
  local out
  mkdir -p "$WORK/root/etc"
  printf 'kernel.sysrq = 1\nkernel.dmesg_restrict = 1\n' >"$WORK/root/etc/sysctl.conf"
  out=$(sysctl_audit_overrides "$PROJECT/configs/90-local-sysctl.conf" "$WORK/root/etc/sysctl.conf" "se lee al final")
  assert_contains "overrides: /etc/sysctl.conf pisa clave" "fija kernel.sysrq = 1" "$out"
  assert_eq "overrides: misma clave y valor no avisa" 1 "$(grep -c WARN <<<"$out")"
}

# Originales del sistema del usuario: instalar NUNCA debe quitarles nada
readonly SSHD_ORIG="$PROJECT/configs/sshd-original_config"

# usage: assert_keeps_original DESCRIPCION ORIGINAL NUEVO -> ninguna linea borrada
assert_keeps_original() {
  assert_eq "$1: no se borra ni cambia ninguna linea del original" "" \
    "$(diff "$2" "$3" | grep -E '^[<]' || true)"
}








test_root_audit_skips_runtime() {
  local root="$WORK/rt" out
  mkdir -p "$root/lib/modules/7.3.7-a" "$root/lib/modules/7.3.10-b" "$root/boot"
  cp "$PROJECT/configs/fedora-kernel-hardening.config" "$root/boot/config-7.3.10-b"
  assert_eq "kernel_release --root: la mas reciente de lib/modules" 7.3.10-b "$(FEDSEC_SYSROOT=$root kernel_release)"
  out=$("$FEDSEC" --root "$root" audit 2>&1) || true
  assert_contains "audit --root: sysctl en vivo omitido" "se omite con --root: /proc/sys" "$out"
  assert_contains "audit --root: cmdline omitida" "se omite con --root: la linea de arranque" "$out"
  assert_contains "audit --root: montajes omitidos" "se omite con --root: /proc/mounts" "$out"
  assert_contains "audit --root: kconfig de <root>/boot" "fuente: $root/boot/config-7.3.10-b" "$out"
  assert_eq "audit --root: no mezcla valores del kernel del anfitrion" 0 "$(grep -c 'kernel.dmesg_restrict' <<<"$out" || true)"
  assert_contains "audit --root: puertos omitidos" "se omite con --root: procesos y puertos" "$out"
}

# usage: fake_process ROOT PID COMM EXE INODE... -> /proc/PID con comm, exe y
# un descriptor socket:[INODE] por cada inode
fake_process() {
  local root=$1 pid=$2 comm=$3 exe=$4 fd=3 inode
  shift 4
  mkdir -p "$root/proc/$pid/fd"
  printf '%s\n' "$comm" >"$root/proc/$pid/comm"
  ln -s "$exe" "$root/proc/$pid/exe"
  for inode in "$@"; do
    ln -s "socket:[$inode]" "$root/proc/$pid/fd/$fd"
    fd=$((fd + 1))
  done
  ln -s /dev/null "$root/proc/$pid/fd/0"
}

# usage: fake_socket FILE LOCAL ESTADO UID INODE -> linea de /proc/net/{tcp,udp}[6]
fake_socket() {
  [[ -s "$1" ]] || printf '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n' >"$1"
  printf '   0: %s 00000000:0000 %s 00000000:00000000 00:00000000 00000000 %5s        0 %s 1 0000000000000000 100 0 0 10 0\n' \
    "$2" "$3" "$4" "$5" >>"$1"
}

test_services_listeners() {
  local root="$WORK/svc" out sockets v6zero v6one
  v6zero=00000000000000000000000000000000 v6one=00000000000000000000000001000000
  mkdir -p "$root/proc/net" "$root/etc/rc.d"
  printf 'root:x:0:0::/root:/bin/bash\navahi:x:214:214::/dev/null:/bin/false\n' >"$root/etc/passwd"
  fake_socket "$root/proc/net/tcp" 00000000:006F 0A 0 100      # 0.0.0.0:111   rpcbind
  fake_socket "$root/proc/net/tcp" 0100007F:0277 0A 0 300      # 127.0.0.1:631 cupsd
  fake_socket "$root/proc/net/tcp" 090AA8C0:0016 01 0 999      # conexion establecida: no
  fake_socket "$root/proc/net/tcp6" "$v6zero:006F" 0A 0 101    # [::]:111      rpcbind
  fake_socket "$root/proc/net/tcp6" "$v6one:1F90" 0A 0 500     # [::1]:8080    sin proceso
  fake_socket "$root/proc/net/tcp6" 000080FE000000000000000001000000:0016 0A 0 600 # [fe80::1]:22
  fake_socket "$root/proc/net/udp" 00000000:14E9 07 214 200    # 0.0.0.0:5353  avahi
  fake_socket "$root/proc/net/udp" 090AA8C0:0044 07 0 400      # 192.168.10.9:68 sin proceso
  fake_process "$root" 812 rpcbind /sbin/rpcbind 100 101
  fake_process "$root" 900 avahi-daemon /usr/sbin/avahi-daemon 200
  fake_process "$root" 1000 cupsd '/usr/sbin/cupsd (deleted)' 300
  fake_process "$root" 1001 cupsd '/usr/sbin/cupsd (deleted)' 300
  fake_process "$root" 1200 sshd /usr/sbin/sshd 600
  # systemd: rpcbind.socket habilitada y en marcha; avahi-daemon deshabilitada
  # pero con el proceso vivo; avahi-dnsconfd habilitada y sin proceso
  mkdir -p "$root/usr/lib/systemd/system" "$root/etc/systemd/system/multi-user.target.wants"
  : >"$root/usr/lib/systemd/system/rpcbind.socket"
  ln -sfn /usr/lib/systemd/system/rpcbind.socket \
    "$root/etc/systemd/system/multi-user.target.wants/rpcbind.socket"
  : >"$root/usr/lib/systemd/system/avahi-daemon.service"
  : >"$root/usr/lib/systemd/system/avahi-dnsconfd.service"
  ln -sfn /usr/lib/systemd/system/avahi-dnsconfd.service \
    "$root/etc/systemd/system/multi-user.target.wants/avahi-dnsconfd.service"

  sockets=$(FEDSEC_PROC="$root/proc" services_sockets | cut -f1-3 | tr '\t' ' ')
  assert_eq "sockets: IPv4/IPv6 decodificados, por puerto y sin las conexiones" \
    "$(printf '%s\n' 'tcp [fe80::1] 22' 'udp 192.168.10.9 68' 'tcp 0.0.0.0 111' 'tcp [::] 111' \
      'tcp 127.0.0.1 631' 'udp 0.0.0.0 5353' 'tcp [::1] 8080')" "$sockets"

  out=$(FEDSEC_SYSROOT="$root" FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 services_audit)
  assert_contains "puertos: binario, pid y usuario" "0.0.0.0:111                red     root       rpcbind[812] /sbin/rpcbind" "$out"
  assert_contains "puertos: IPv6 con su proceso" "[::]:111                   red     root       rpcbind[812]" "$out"
  assert_contains "puertos: usuario de <root>/etc/passwd" "avahi      avahi-daemon[900] /usr/sbin/avahi-daemon" "$out"
  assert_contains "puertos: pids del mismo socket agrupados" "cupsd[1000,1001]" "$out"
  assert_contains "puertos: alcance local" "127.0.0.1:631              local" "$out"
  assert_contains "puertos: sin proceso visible" "[::1]:8080                 local   root       ? (proceso no visible" "$out"
  assert_contains "puertos: recuento" "puertos a la escucha: 7 (5 accesibles desde la red" "$out"
  assert_contains "puertos: binario sustituido => WARN" "cupsd[1000] /usr/sbin/cupsd (deleted)" "$out"
  assert_contains "activo: daemon y sus puertos" "rpcbind[812] /sbin/rpcbind -> tcp 0.0.0.0:111, tcp [::]:111" "$out"
  assert_contains "deshabilitada con el proceso vivo => WARN" "deshabilitada pero el proceso sigue en marcha" "$out"
  assert_contains "deshabilitada: muestra el proceso" "avahi-daemon[900] /usr/sbin/avahi-daemon" "$out"
  assert_contains "habilitada sin proceso" "no esta en marcha ahora" "$out"
  assert_eq "conexion establecida no aparece" 0 "$(grep -c '192.168.10.9:22' <<<"$out" || true)"
}


test_install_dry_run_writes_nothing() {
  local root="$WORK/dry"
  mkdir -p "$root"
  "$FEDSEC" --root "$root" install sysctl modprobe >/dev/null
  assert_eq "install sin --apply no escribe" "" "$(find "$root" -type f)"
}

test_install_apply_and_rollback() {
  local root="$WORK/live" id out
  mkdir -p "$root/etc/modprobe.d"
  printf 'original\n' >"$root/etc/modprobe.d/hardening.conf"

  "$FEDSEC" --root "$root" install --apply sysctl modprobe >/dev/null
  assert_eq "install: sysctl instalado" 0 "$(cmp -s "$PROJECT/configs/90-local-sysctl.conf" "$root/etc/sysctl.d/90-local-sysctl.conf" && echo 0)"

  id=$(basename "$(find "$root/var/lib/fedsec/backups" -mindepth 1 -maxdepth 1 -type d)")
  out=$("$FEDSEC" --root "$root" list-backups)
  assert_contains "list-backups: muestra el id" "$id" "$out"
  assert_contains "list-backups: fichero previo como SAVED" "SAVED /etc/modprobe.d/hardening.conf" "$out"

  "$FEDSEC" --root "$root" rollback "$id" >/dev/null
  assert_eq "rollback: restaura el original" original "$(<"$root/etc/modprobe.d/hardening.conf")"
  assert_eq "rollback: borra lo que no existia" "" "$(find "$root/etc/sysctl.d" "$root/etc/rc.d" -type f 2>/dev/null)"
}

test_sysctl_docker_profile() {
  local conf="$PROJECT/configs/90-local-sysctl.conf" out
  out=$(sysctl_parse_conf "$conf")
  # ip_forward=1 en todos los equipos los convierte en routers: lo activan
  # dockerd o netavark cuando hace falta, la config no lo nombra
  assert_eq "sysctl: la config no fija ip_forward" 0 "$(grep -c 'net.ipv4.ip_forward' <<<"$out" || true)"
  assert_contains "docker: bridge-nf opcional" "1 net.bridge.bridge-nf-call-iptables 1" "$out"
  # Fedora ya lo deja en 1048576 (Proton/Steam); bajarlo no da seguridad
  assert_eq "sysctl: la config no baja max_map_count" 0 "$(grep -c 'vm.max_map_count' <<<"$out" || true)"
  assert_contains "workstation: userns no a 0" "0 user.max_user_namespaces 10000" "$out"
}




test_sysctl_value_ok_estricto() {
  local k
  sysctl_value_ok kernel.sysrq 16 176 && k=ok || k=no
  assert_eq "sysctl: sysrq 16 (solo sync) cumple con 176" ok "$k"
  sysctl_value_ok kernel.sysrq 438 176 && k=ok || k=no
  assert_eq "sysctl: sysrq con bits de mas no cumple" no "$k"
  sysctl_value_ok kernel.yama.ptrace_scope 2 1 && k=ok || k=no
  assert_eq "sysctl: ptrace_scope 2 es mas estricto que 1" ok "$k"
  sysctl_value_ok kernel.perf_event_paranoid 2 3 && k=ok || k=no
  assert_eq "sysctl: perf_event_paranoid 2 no llega a 3" no "$k"
  sysctl_value_ok kernel.warn_limit 0 100 && k=ok || k=no
  assert_eq "sysctl: warn_limit 0 es sin limite" no "$k"
  sysctl_value_ok kernel.oops_limit 10000 100 && k=ok || k=no
  assert_eq "sysctl: oops_limit mas alto no cumple" no "$k"
  sysctl_value_ok user.max_user_namespaces 0 10000 && k=ok || k=no
  assert_eq "sysctl: userns 0 es mas estricto" ok "$k"
  sysctl_value_ok net.ipv4.conf.all.rp_filter 1 2 && k=ok || k=no
  assert_eq "sysctl: sin modo, solo vale el igual" no "$k"
}

test_sysctl_audit_tuning_es_info() {
  local root="$WORK/sysctl-tune" out
  mkdir -p "$root/proc/sys/vm" "$root/proc/sys/kernel"
  printf '0\n' >"$root/proc/sys/vm/dirty_bytes"
  printf '16\n' >"$root/proc/sys/kernel/sysrq"
  printf 'vm.dirty_bytes = 805306368\nkernel.sysrq = 176\n' >"$root/conf"
  out=$(FEDSEC_PROC_SYS=$root/proc/sys sysctl_audit_file "$root/conf")
  assert_contains "sysctl: ajuste de rendimiento => INFO" "[INFO] vm.dirty_bytes = 0 (el fichero pide 805306368" "$out"
  assert_contains "sysctl: valor mas estricto => PASS" "[PASS] kernel.sysrq = 16 (el fichero pide 176" "$out"
  assert_eq "sysctl: ni ajuste ni mas estricto dan FAIL" 0 "$(grep -c FAIL <<<"$out" || true)"
}

test_modprobe_keeps_docker_modules() {
  local mod hits=''
  for mod in overlay br_netfilter bridge veth nf_nat vxlan ip_vs; do
    if grep -qE "^install[[:space:]]+${mod}[[:space:]]" "$PROJECT/configs/modprobe-hardening.conf"; then hits+="$mod "; fi
  done
  assert_eq "modprobe: no bloquea modulos de Docker" "" "$hits"
}

test_docker_json_get() {
  local f="$WORK/daemon.json"
  printf '{\n  "ip" : "127.0.0.1",\n  "icc": false,\n  "log-opts": { "max-size": "10m" }\n}\n' >"$f"
  assert_eq "json: cadena" 127.0.0.1 "$(docker_json_get "$f" ip)"
  assert_eq "json: booleano" false "$(docker_json_get "$f" icc)"
  assert_eq "json: clave anidada" 10m "$(docker_json_get "$f" max-size)"
  assert_eq "json: ausente" "" "$(docker_json_get "$f" userns-remap)"
}

test_docker_audit() {
  local root="$WORK/dk" out
  mkdir -p "$root/etc/systemd/system/multi-user.target.wants" "$root/usr/lib/systemd/system" \
    "$root/proc" "$root/etc/docker"
  : >"$root/proc/mounts"
  : >"$root/usr/lib/systemd/system/docker.service"
  ln -s /usr/lib/systemd/system/docker.service \
    "$root/etc/systemd/system/multi-user.target.wants/docker.service"
  printf 'docker:x:281:ana,luis\n' >"$root/etc/group"

  out=$(FEDSEC_SYSROOT="$root" FEDSEC_PROC="$root/proc" docker_audit "$PROJECT/configs")
  assert_contains "docker: sin daemon.json => FAIL" "[FAIL] sin /etc/docker/daemon.json" "$out"
  assert_contains "docker: grupo docker => WARN" "grupo docker: ana, luis" "$out"

  cp "$PROJECT/configs/docker-daemon.json" "$root/etc/docker/daemon.json"
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_PROC="$root/proc" docker_audit "$PROJECT/configs")
  assert_contains "docker: ip localhost => PASS" '[PASS] "ip": "127.0.0.1"' "$out"
  assert_contains "docker: icc => PASS" '[PASS] "icc": false' "$out"
  assert_contains "docker: logs rotados => PASS" "max-size 10m" "$out"
  assert_eq "docker: daemon.json correcto y sin TCP => sin FAIL" 0 \
    "$(grep -c '\[FAIL\]' <<<"$out" || true)"
}
test_mozilla_policy_is_valid_json() {
  local f="$PROJECT/configs/mozilla-policies.json"
  if command -v jq >/dev/null 2>&1; then
    assert_eq "mozilla-policies.json: JSON valido (jq)" 0 "$(jq empty "$f" >/dev/null 2>&1; echo $?)"
  elif command -v node >/dev/null 2>&1; then
    assert_eq "mozilla-policies.json: JSON valido (node)" 0 \
      "$(node -e 'JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"))' "$f" >/dev/null 2>&1; echo $?)"
  fi
}


test_mounts_workstation_profile() {
  local out
  mkdir -p "$WORK/mnt"
  printf '%s\n' 'tmpfs /tmp tmpfs rw,nosuid,nodev 0 0' 'tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0' >"$WORK/mnt/mounts"
  out=$(FEDSEC_PROC="$WORK/mnt" system_audit_mounts)
  assert_contains "mounts: /tmp sin noexec es valido" "[PASS] /tmp montado con nodev,nosuid" "$out"
  assert_contains "mounts: /dev/shm exige noexec" "[WARN] /dev/shm sin noexec" "$out"
}

test_install_docker_keeps_existing_daemon_json() {
  local root="$WORK/keep"
  mkdir -p "$root/etc/docker"
  printf '{ "data-root": "/srv/docker" }\n' >"$root/etc/docker/daemon.json"
  "$FEDSEC" --root "$root" install --apply docker >/dev/null
  assert_contains "install docker: no pisa daemon.json existente" "/srv/docker" "$(<"$root/etc/docker/daemon.json")"

  root="$WORK/fresh"
  mkdir -p "$root/usr/lib/systemd/system" "$root/etc/systemd/system/multi-user.target.wants"
  : >"$root/usr/lib/systemd/system/docker.service"
  ln -sfn /usr/lib/systemd/system/docker.service \
    "$root/etc/systemd/system/multi-user.target.wants/docker.service"
  "$FEDSEC" --root "$root" install --apply docker >/dev/null
  assert_eq "install docker: instala si no existe" 0 \
    "$(cmp -s "$PROJECT/configs/docker-daemon.json" "$root/etc/docker/daemon.json" && echo 0)"
}

# usage: merge_fragment BASE FRAGMENT OUT -> como merge_config.sh, sin dependencias
merge_fragment() {
  awk '
    function key(line) {
      if (match(line, /^CONFIG_[A-Za-z0-9_]+=/)) return substr(line, 1, RLENGTH - 1)
      if (match(line, /^# CONFIG_[A-Za-z0-9_]+ is not set$/)) return $2
      return ""
    }
    FNR == NR { k = key($0); if (k != "") { want[k] = $0; order[++n] = k }; next }
    { k = key($0); if (k in want) { print want[k]; done[k] = 1 } else print }
    END { for (i = 1; i <= n; i++) if (!(order[i] in done)) print want[order[i]] }
  ' "$2" "$1" >"$3"
}

test_kconfig_load_parses() {
  local f="$WORK/k.config"
  printf '%s\n' 'CONFIG_A=y' '# CONFIG_B is not set' 'CONFIG_LSM="x,y"' '# comentario' 'CONFIG_N=98304' >"$f"
  kconfig_load "$f"
  assert_eq "kconfig: =y" y "$(kconfig_get A)"
  assert_eq "kconfig: is not set => n" n "$(kconfig_get B)"
  assert_eq "kconfig: ausente => n" n "$(kconfig_get NOEXISTE)"
  assert_eq "kconfig: cadena con comillas" '"x,y"' "$(kconfig_get LSM)"
  gzip -c "$f" >"$f.gz"
  # shellcheck disable=SC2034  # resetea el global de lib/kconfig.sh
  KCONFIG=()
  kconfig_load "$f.gz"
  assert_eq "kconfig: lee config.gz" 98304 "$(kconfig_get N)"
  # shellcheck disable=SC2034  # resetea el global de lib/kconfig.sh
  KCONFIG=()
}







test_blocklist_vs_kernel_modules() {
  local root="$WORK/mods" out
  mkdir -p "$root/lib/modules/7.3.7-test"
  printf '%s\n' 'kernel/net/sctp/sctp.ko.zst: kernel/lib/libcrc32c.ko.zst' \
    'kernel/drivers/firewire/firewire-core.ko.zst:' >"$root/lib/modules/7.3.7-test/modules.dep"
  printf 'kernel/fs/cramfs/cramfs.ko\n' >"$root/lib/modules/7.3.7-test/modules.builtin"
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_KREL=7.3.7-test system_audit_blocklist "$PROJECT/configs/modprobe-hardening.conf")
  assert_contains "blocklist: modulos cargables (incluye guion)" "[PASS] 2 modulos de la lista" "$out"
  assert_contains "blocklist: compilado dentro => WARN" "no los bloquea: cramfs" "$out"
  assert_contains "blocklist: ausentes => INFO" "[INFO] no existen en 7.3.7-test" "$out"
}



test_audit_deep_completes() {
  local root="$WORK/deep" out rc=0
  mkdir -p "$root/abierto" "$root/cerrado/dentro"
  chmod 777 "$root/abierto"
  chmod 000 "$root/cerrado"
  out=$("$FEDSEC" --root "$root" audit --deep 2>&1) || rc=$?
  chmod 755 "$root/cerrado"
  assert_contains "deep: directorio sin sticky => FAIL" "directorios escribibles por todos sin sticky bit:" "$out"
  assert_contains "deep: llega al resumen pese a directorios ilegibles" "Resumen:" "$out"
  assert_eq "deep: sin errores inesperados" 0 "$(grep -c 'fallo inesperado' <<<"$out" || true)"
  assert_eq "deep: sale con 1 por los FAIL, no por un error" 1 "$rc"
}

test_audit_survives_missing_proc() {
  local out rc=0
  # Un /proc que no existe ya no revienta la auditoria: cada seccion que lo
  # necesita sale como SKIP o INFO
  out=$(FEDSEC_PROC="$WORK/no-existe" "$FEDSEC" --root "$WORK" audit 2>&1) || rc=$?
  assert_contains "sin /proc: el informe sigue" "Resumen:" "$out"
  assert_eq "sin /proc: sin fallos inesperados" 0 "$(grep -c 'fallo inesperado' <<<"$out" || true)"
  out=$("$FEDSEC" --root "$WORK" install nope 2>&1) || true
  assert_eq "error previsto: sin aviso extra" 0 "$(grep -c inesperado <<<"$out" || true)"
}

test_install_backup_is_exact() {
  local root="$WORK/bk" out dir
  mkdir -p "$root/etc/modprobe.d"
  printf 'original\n' >"$root/etc/modprobe.d/hardening.conf"
  chmod 640 "$root/etc/modprobe.d/hardening.conf"
  out=$("$FEDSEC" --root "$root" install --apply modprobe sysctl)
  dir=$(find "$root/var/lib/fedsec/backups" -mindepth 1 -maxdepth 1 -type d)
  assert_contains "backup: id anunciado antes de escribir" "Copia de seguridad de lo que cambie: ${dir##*/}" "$(head -n1 <<<"$out")"
  assert_eq "backup: copia identica al original" original "$(<"$dir/files/etc/modprobe.d/hardening.conf")"
  assert_eq "backup: conserva el modo" 640 "$(stat -c %a "$dir/files/etc/modprobe.d/hardening.conf")"
  assert_eq "backup: raiz de copias 0700" 700 "$(stat -c %a "$root/var/lib/fedsec/backups")"
  assert_eq "backup: MANIFEST con cada fichero cambiado" \
    $'SAVED /etc/modprobe.d/hardening.conf\nNEW /etc/sysctl.d/90-local-sysctl.conf\nNEWDIR /etc/sysctl.d' \
    "$(<"$dir/MANIFEST")"

  out=$("$FEDSEC" --root "$root" install --apply modprobe sysctl 2>&1) || true
  assert_contains "backup: sin cambios no deja copia vacia" "Nada que cambiar" "$out"
  assert_eq "backup: solo la primera copia" 1 "$(find "$root/var/lib/fedsec/backups" -mindepth 1 -maxdepth 1 -type d | wc -l)"
}

test_restore_returns_everything_to_original() {
  local root="$WORK/rst" out conf="$WORK/rst/etc/modprobe.d/hardening.conf"
  mkdir -p "$root/etc/modprobe.d"
  printf 'original\n' >"$conf"

  "$FEDSEC" --root "$root" install --apply sysctl modprobe >/dev/null
  age_last_backup "$root" 20000101-000001
  printf 'editado a mano\n' >"$conf"
  "$FEDSEC" --root "$root" install --apply modprobe >/dev/null
  age_last_backup "$root" 20000101-000002

  out=$("$FEDSEC" --root "$root" restore --dry-run)
  assert_contains "restore --dry-run: anuncia el borrado de lo nuevo" "- /etc/sysctl.d/90-local-sysctl.conf (se eliminaria" "$out"
  assert_contains "restore --dry-run: usa la copia mas antigua" "hardening.conf (se restauraria desde la copia 20000101-000001)" "$out"
  assert_eq "restore --dry-run: no escribe" 0 "$(cmp -s "$PROJECT/configs/modprobe-hardening.conf" "$conf" && echo 0)"

  "$FEDSEC" --root "$root" --restore >/dev/null
  assert_eq "restore: original anterior al primer install" original "$(<"$conf")"
  assert_eq "restore: borra lo que no existia" "" "$(find "$root/etc/sysctl.d" "$root/etc/rc.d" -type f 2>/dev/null)"
  assert_contains "restore: deja copia del estado previo" "(restore: estado previo a ese restore)" "$("$FEDSEC" --root "$root" list-backups)"
  age_last_backup "$root" 20000101-000003

  out=$("$FEDSEC" --root "$root" restore)
  assert_contains "restore: idempotente" "Nada que restaurar" "$out"

  "$FEDSEC" --root "$root" rollback 20000101-000003 >/dev/null
  assert_eq "rollback del restore: vuelve el hardening" 0 "$(cmp -s "$PROJECT/configs/modprobe-hardening.conf" "$conf" && echo 0)"
  assert_eq "rollback del restore: vuelve el sysctl" 0 "$(cmp -s "$PROJECT/configs/90-local-sysctl.conf" "$root/etc/sysctl.d/90-local-sysctl.conf" && echo 0)"
  "$FEDSEC" --root "$root" restore >/dev/null
  assert_eq "restore tras rollback: otra vez el original" original "$(<"$conf")"
}

test_install_prechecks_before_writing() {
  local root="$WORK/pre" rc=0
  mkdir -p "$root"
  (
    install_precheck() { [[ $2 != ssh ]] || die "precheck de prueba"; }
    FEDSEC_SYSROOT=$root install_components "$PROJECT/configs" 1 sysctl ssh
  ) >/dev/null 2>&1 || rc=$?
  assert_eq "precheck: falla => sale con 1" 1 "$rc"
  assert_eq "precheck: fallo en ssh => no escribe ni sysctl ni copias" "" "$(find "$root" -mindepth 1)"
}

test_install_reverts_failed_postcheck() {
  local root="$WORK/post" rc=0 out
  mkdir -p "$root/etc/ssh/sshd_config.d"
  cp "$SSHD_ORIG" "$root/etc/ssh/sshd_config"
  printf 'original\n' >"$root/etc/ssh/sshd_config.d/50-hardening.conf"
  out=$(
    install_verify() { [[ $1 != ssh ]]; }
    FEDSEC_SYSROOT=$root install_components "$PROJECT/configs" 1 sysctl ssh 2>&1
    ((${#INSTALL_FAILED[@]} == 0))
  ) || rc=$?
  assert_eq "postcheck: sshd -t falla => sale con 1" 1 "$rc"
  assert_eq "postcheck: devuelve el drop-in anterior" original "$(<"$root/etc/ssh/sshd_config.d/50-hardening.conf")"
  assert_eq "postcheck: devuelve el sshd_config original" 0 "$(cmp -s "$SSHD_ORIG" "$root/etc/ssh/sshd_config" && echo 0)"
  assert_eq "postcheck: lo demas se queda instalado" 0 "$(cmp -s "$PROJECT/configs/90-local-sysctl.conf" "$root/etc/sysctl.d/90-local-sysctl.conf" && echo 0)"
  assert_contains "postcheck: dice que se deshace" "ssh: la validacion final falla; se deshacen sus cambios" "$out"
  assert_contains "postcheck: resumen final" "no validan: ssh" "$out"

  rm -rf "$root"
  mkdir -p "$root/etc/ssh"
  cp "$SSHD_ORIG" "$root/etc/ssh/sshd_config"
  (
    install_verify() { [[ $1 != ssh ]]; }
    FEDSEC_SYSROOT=$root install_components "$PROJECT/configs" 1 ssh
  ) >/dev/null 2>&1 || true
  assert_eq "postcheck: drop-in nuevo que no valida => se borra (y su directorio)" "sshd_config" \
    "$(cd "$root/etc/ssh" && find . -mindepth 1 -printf '%P\n' | sort | xargs)"

  # Ya estaba instalado e igual: si no valida, no es culpa de este install
  rm -rf "$root"
  mkdir -p "$root/etc/ssh"
  cp "$SSHD_ORIG" "$root/etc/ssh/sshd_config"
  "$FEDSEC" --root "$root" install --apply ssh >/dev/null
  rc=0
  out=$(
    install_verify() { [[ $1 != ssh ]]; }
    FEDSEC_SYSROOT=$root install_components "$PROJECT/configs" 1 ssh 2>&1
    ((${#INSTALL_FAILED[@]} == 0))
  ) || rc=$?
  assert_contains "postcheck sin cambios: no deshace nada" "no es por este install" "$out"
  assert_eq "postcheck sin cambios: el drop-in sigue" 0 \
    "$(cmp -s "$PROJECT/configs/sshd-hardening.conf" "$root/etc/ssh/sshd_config.d/50-fedsec.conf" && echo 0)"
}

test_install_rejects_unknown_component() {
  local rc=0
  "$FEDSEC" --root "$WORK" install nope >/dev/null 2>&1 || rc=$?
  assert_eq "install: componente desconocido falla" 1 "$rc"
}


test_rollback_saves_current_state() {
  # modprobe guarda un original; el componente ssh ya no edita ningun fichero
  local root="$WORK/rbk" conf="$WORK/rbk/etc/modprobe.d/hardening.conf" id out orig="$WORK/rbk-orig"
  mkdir -p "$root/etc/modprobe.d"
  printf 'original\n' >"$conf"
  cp "$conf" "$orig"
  "$FEDSEC" --root "$root" install --apply modprobe >/dev/null
  id=$(basename "$(find "$root/var/lib/fedsec/backups" -mindepth 1 -maxdepth 1 -type d)")
  age_last_backup "$root" 20000101-000001
  printf '# edicion manual\n' >>"$conf"
  out=$("$FEDSEC" --root "$root" rollback 20000101-000001)
  assert_eq "rollback: devuelve el original" 0 "$(cmp -s "$orig" "$conf" && echo 0)"
  assert_contains "rollback: anuncia la copia del estado anterior" "Estado anterior en la copia" "$out"
  assert_contains "rollback: la copia aparece como rollback" "(rollback: estado previo a ese rollback)" \
    "$("$FEDSEC" --root "$root" list-backups)"
  id=$(sed -n 's/.*Estado anterior en la copia \([0-9-]*\).*/\1/p' <<<"$out")
  "$FEDSEC" --root "$root" rollback "$id" >/dev/null
  assert_eq "rollback del rollback: recupera la edicion manual" 1 "$(grep -c '^# edicion manual' "$conf")"
}

test_install_skips_absent_programs_and_restore_cleans_dirs() {
  local root="$WORK/absent" out
  mkdir -p "$root/etc/keepme"
  out=$("$FEDSEC" --root "$root" install --apply)
  assert_eq "install sin programas: sysctl, modprobe y el timer" \
    "etc/modprobe.d/hardening.conf etc/sysctl.d/90-local-sysctl.conf etc/systemd/system/fedsec-audit.service etc/systemd/system/fedsec-audit.timer" \
    "$(cd "$root" && find etc -type f | sort | xargs)"
  assert_contains "install: explica lo que omite (Docker)" "Docker no esta instalado, no se instala" "$out"
  assert_contains "install: explica lo que omite (Firefox)" "firefox no esta instalado, no se instala" "$out"
  assert_eq "install: sin temporales olvidados" "" "$(find "$root" -name '*.fedsec.*')"
  "$FEDSEC" --root "$root" restore >/dev/null
  assert_eq "restore: borra los directorios que creo y deja los que habia" "etc etc/keepme" \
    "$(cd "$root" && find etc -type d | sort | xargs)"
}

test_ssh_lockout_guard() {
  local root="$WORK/lock" out rc=0
  mkdir -p "$root/etc/ssh" "$root/etc/rc.d" "$root/home/ana/.ssh" "$root/root/.ssh"
  cp "$SSHD_ORIG" "$root/etc/ssh/sshd_config"
  install -m 0755 /dev/null "$root/etc/rc.d/rc.sshd"
  printf 'root:x:0:0::/root:/bin/bash\nana:x:1000:100::/home/ana:/bin/bash\n' >"$root/etc/passwd"
  printf 'ssh-ed25519 AAAA root@pc\n' >"$root/root/.ssh/authorized_keys"
  printf '# sin claves\n' >"$root/home/ana/.ssh/authorized_keys"

  out=$("$FEDSEC" --root "$root" install --apply sysctl ssh 2>&1) || rc=$?
  assert_eq "ssh sin claves de usuario: install falla" 1 "$rc"
  assert_contains "ssh sin claves: explica el motivo" "te quedarias sin entrar por SSH" "$out"
  assert_eq "ssh sin claves: no se escribe nada (ni sysctl)" 0 \
    "$([[ -e "$root/etc/sysctl.d" || -e "$root/etc/ssh/sshd_config.d" ]] && echo 1 || echo 0)"

  "$FEDSEC" --root "$root" install --apply --force ssh >/dev/null
  assert_eq "ssh --force: instala" 0 "$([[ -e "$root/etc/ssh/sshd_config.d/50-hardening.conf" ]] && echo 0)"
  "$FEDSEC" --root "$root" restore >/dev/null

  printf 'ssh-ed25519 AAAA ana@portatil\n' >>"$root/home/ana/.ssh/authorized_keys"
  assert_eq "ssh: detecta al usuario con clave (root no cuenta)" ana "$(FEDSEC_SYSROOT=$root ssh_authorized_users)"
  rc=0
  "$FEDSEC" --root "$root" install --apply ssh >/dev/null 2>&1 || rc=$?
  assert_eq "ssh con clave de usuario: instala" 0 "$rc"
}

test_untrusted_path() {
  local dir="$WORK/trust/app"
  mkdir -p "$dir/lib"
  : >"$dir/lib/x.sh"
  chmod -R go-w "$WORK/trust"
  assert_eq "confianza: carpeta de otro usuario (no root) => no fiable" "$dir" "$(untrusted_path "$dir")"
  chmod g+w "$dir/lib/x.sh"
  assert_eq "confianza: fichero escribible por el grupo" "$dir/lib/x.sh" "$(untrusted_path "$dir" "$(id -u)")"
  chmod g-w "$dir/lib/x.sh"
  chmod o+w "$WORK/trust"
  assert_eq "confianza: directorio padre escribible por otros" "$WORK/trust" "$(untrusted_path "$dir" "$(id -u)")"
  chmod o-w "$WORK/trust"
}

test_concurrent_runs_are_locked() {
  local root="$WORK/flock" out rc=0
  command -v flock >/dev/null 2>&1 || return 0
  mkdir -p "$root/var/lib/fedsec/backups"
  exec {fd}>"$root/var/lib/fedsec/backups/.lock"
  flock -n "$fd"
  out=$("$FEDSEC" --root "$root" install --apply sysctl 2>&1) || rc=$?
  exec {fd}>&-
  assert_eq "bloqueo: una segunda ejecucion no escribe" "1 0" "$rc $([[ -e "$root/etc" ]] && echo 1 || echo 0)"
  assert_contains "bloqueo: lo explica" "otra ejecucion de fedsec" "$out"
}

test_rollback_rejects_bad_id() {
  local rc=0
  "$FEDSEC" --root "$WORK" rollback '../../etc' >/dev/null 2>&1 || rc=$?
  assert_eq "rollback: id con ruta rechazado" 1 "$rc"
}

# Los tests se descubren por glob: anadir tests/test_algo.sh es dejarlo.
for _fedsec_test in "$TESTS_DIR"/test_*.sh; do
  [[ -r "$_fedsec_test" ]] || continue
  # shellcheck source=/dev/null
  source "$_fedsec_test"
done
unset _fedsec_test

main() {
  local t
  for t in $(declare -F | awk '$3 ~ /^test_/ { print $3 }'); do
    "$t"
  done
  printf '%d asserts OK, %d fallos\n' "$PASSED" "$FAILED"
  ((FAILED == 0))
}

main "$@"
