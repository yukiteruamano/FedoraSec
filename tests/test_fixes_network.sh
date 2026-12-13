# shellcheck shell=bash
# Tests de las correcciones de la revision del 2026-12-11, grupo B (dns, ufw, nfs, services, docker, containers).
# Lo carga run.sh. Funciones: test_fx_network_*

# usage: fx_network_container CAPS SECOPT CGROUPNS -> linea de CONTAINERS_FORMAT
fx_network_container() {
  printf '/c|false|bridge||%s|%s|1000||127.0.0.1:8080/80/tcp |private|||%s||536870912|100\n' "$1" "$2" "$3"
}

# usage: fx_network_ufw_rules ROOT TUPLA... -> user.rules con esas tuplas
fx_network_ufw_rules() {
  local root=$1
  shift
  mkdir -p "$root/etc/ufw"
  printf 'ENABLED=yes\n' >"$root/etc/ufw/ufw.conf"
  {
    printf '*filter\n### RULES ###\n'
    printf '### tuple ### %s\n' "$@"
    printf '### END RULES ###\nCOMMIT\n'
  } >"$root/etc/ufw/user.rules"
}

test_fx_network_cap_prefix() {
  local out
  out=$(fx_network_container '["CAP_SYS_ADMIN"]' null private | containers_check)
  assert_contains "contenedores: CAP_SYS_ADMIN (docker run normaliza) => WARN" \
    '[WARN] c anade capacidades peligrosas: ["CAP_SYS_ADMIN"]' "$out"
  out=$(fx_network_container '["CAP_CHOWN"]' null private | containers_check)
  assert_eq "contenedores: CAP_CHOWN no se marca" 0 "$(grep -c 'capacidades peligrosas' <<<"$out" || true)"
}

test_fx_network_cgroupns_v1() {
  local sys="$WORK/fxn-cg" out
  mkdir -p "$sys/v1/fs/cgroup/cpu" "$sys/v2/fs/cgroup"
  : >"$sys/v2/fs/cgroup/cgroup.controllers"
  out=$(fx_network_container null null host | FEDSEC_SYS="$sys/v1" containers_check)
  assert_eq "contenedores: cgroupns host en cgroup v1 (lo de serie) => sin WARN" 0 "$(grep -c 'cgroupns' <<<"$out" || true)"
  out=$(fx_network_container null null host | FEDSEC_SYS="$sys/v2" containers_check)
  assert_contains "contenedores: cgroupns host en cgroup v2 => WARN" "[WARN] c usa --cgroupns host" "$out"
}








test_fx_network_docker_tcp_tls() {
  local root="$WORK/fxn-dtcp" out
  mkdir -p "$root/etc/docker" "$root/etc/sysconfig"
  printf '{ "hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2376"], "tlsverify": false }\n' >"$root/etc/docker/daemon.json"
  out=$(FEDSEC_SYSROOT=$root docker_audit_exposure "$root/etc/docker/daemon.json")
  assert_contains "docker: tlsverify false => FAIL sin TLS" "[FAIL] el daemon de Docker escucha por TCP SIN TLS (/etc/docker/daemon.json)" "$out"
  printf '{ "hosts": ["tcp://0.0.0.0:2376"], "tlsverify": true }\n' >"$root/etc/docker/daemon.json"
  out=$(FEDSEC_SYSROOT=$root docker_audit_exposure "$root/etc/docker/daemon.json")
  assert_contains "docker: tlsverify true => WARN con TLS" "[WARN] el daemon de Docker escucha por TCP con TLS" "$out"
  printf '{ "hosts": ["0.0.0.0:2375"] }\n' >"$root/etc/docker/daemon.json"
  out=$(FEDSEC_SYSROOT=$root docker_audit_exposure "$root/etc/docker/daemon.json")
  assert_contains "docker: hosts sin esquema => TCP" "[FAIL] el daemon de Docker escucha por TCP SIN TLS" "$out"
  printf '{}\n' >"$root/etc/docker/daemon.json"
  printf 'DOCKER_OPTS="-H 0.0.0.0:2375 --tlsverify=false"\n' >"$root/etc/sysconfig/docker"
  out=$(FEDSEC_SYSROOT=$root docker_audit_exposure "$root/etc/docker/daemon.json")
  assert_contains "docker: -H HOST:PUERTO sin tcp:// => FAIL" "[FAIL] el daemon de Docker escucha por TCP SIN TLS (/etc/sysconfig/docker)" "$out"
  printf 'DOCKER_OPTS="--host=127.0.0.1:2376 --tlsverify"\n' >"$root/etc/sysconfig/docker"
  out=$(FEDSEC_SYSROOT=$root docker_audit_exposure "$root/etc/docker/daemon.json")
  assert_contains "docker: --host= y --tlsverify => WARN con TLS" "[WARN] el daemon de Docker escucha por TCP con TLS (/etc/sysconfig/docker)" "$out"
  printf 'DOCKER_OPTS="-H unix:///var/run/docker.sock"\n' >"$root/etc/sysconfig/docker"
  out=$(FEDSEC_SYSROOT=$root docker_audit_exposure "$root/etc/docker/daemon.json")
  assert_contains "docker: solo unix:// => sin TCP" "[PASS] el daemon de Docker no escucha por TCP" "$out"
}

test_fx_network_daemon_nnp() {
  local out
  out=$(fx_network_container null null private | containers_check 1)
  assert_eq "contenedores: no-new-privileges en daemon.json cuenta" 0 "$(grep -c 'sin no-new-privileges' <<<"$out" || true)"
  out=$(fx_network_container null '["no-new-privileges=false"]' private | containers_check 1)
  assert_contains "contenedores: no-new-privileges=false anula el del daemon" "[INFO] 1 de 1 contenedores sin no-new-privileges" "$out"
}

test_fx_network_apparmor_message() {
  local out
  out=$(fx_network_container null '["apparmor=unconfined"]' private | containers_check)
  assert_eq "contenedores: apparmor no se describe como seccomp" 0 "$(grep -c 'llamadas al sistema' <<<"$out" || true)"
  assert_contains "contenedores: apparmor=unconfined => WARN propio" "[WARN] c desactiva apparmor" "$out"
  out=$(fx_network_container null '["apparmor=unconfined","seccomp=unconfined"]' private | containers_check)
  assert_contains "contenedores: seccomp tambien con apparmor" "[WARN] c desactiva seccomp" "$out"
}

test_fx_network_reinstall_keeps_edits() {
  local root="$WORK/fxn-keep" drop before
  mkdir -p "$root/etc"
  drop="$root/etc/systemd/resolved.conf.d/90-fedsec.conf"
  "$FEDSEC" --root "$root" install --apply dns >/dev/null
  before=$(cat "$drop")
  "$FEDSEC" --root "$root" install --apply dns >/dev/null
  assert_eq "dns: reinstalar no cambia el drop-in" "$before" "$(cat "$drop")"
  assert_contains "dns: DNSSEC puesto" "DNSSEC=yes" "$(cat "$drop")"
  assert_contains "dns: LLMNR apagado" "LLMNR=no" "$(cat "$drop")"
  assert_eq "nm keyfile: clave con espacios junto al =" "a;b" \
    "$(nm_keyfile_get <(printf '[vpn]\n remote-cert-tls = a;b \n') vpn remote-cert-tls)"
}
