# shellcheck shell=bash
# Tests de contenedores (lib/containers.sh) en Fedora: podman raiz-menos junto a
# Docker, con clientes falsos (FEDSEC_PODMAN / FEDSEC_DOCKER) y un /sys falso
# para los namespaces de cgroup. Lo carga run.sh.

# usage: fake_podman FICHERO ROOTLESS SALIDA_INSPECT -> podman falso
# ROOTLESS: true | false (lo que responde "podman info")
fake_podman() {
  {
    printf '#!/bin/sh\n'
    printf 'case "$1" in\n'
    printf '  ps) %s ;;\n' "${4:-echo 1a2b}"
    printf '  info) echo %s ;;\n' "$2"
    printf '  inspect) printf "%%s\\n" %s ;;\n' "'$3'"
    printf 'esac\n'
  } >"$1"
  chmod +x "$1"
}

test_containers_podman_privilegiado() {
  local fake="$WORK/fake-podman" out
  # rootless: --privileged no llega a root del equipo
  fake_podman "$fake" true '/web|true|slirp4netns||null|null|101000|/home/ana/datos>/datos>true |127.0.0.1:8080/80/tcp '
  out=$(FEDSEC_PODMAN=$fake containers_audit_podman)
  assert_contains "podman: raiz-menos y --privileged => WARN" "[WARN] web es --privileged en podman raiz-menos" "$out"
  assert_eq "podman: rootless no cuenta como FAIL" 0 "$(grep -c FAIL <<<"$out" || true)"
  assert_contains "podman: dice de quien son los contenedores" "se auditan los contenedores de" "$out"

  # rootful: es root en el equipo
  fake_podman "$fake" false '/web|true|bridge||null|null|0||'
  out=$(FEDSEC_PODMAN=$fake containers_audit_podman)
  assert_contains "podman: rootful y --privileged => FAIL" "[FAIL] web es --privileged: tiene todas las capacidades" "$out"

  # sin contenedores
  fake_podman "$fake" true '' 'echo -n'
  out=$(FEDSEC_PODMAN=$fake containers_audit_podman)
  assert_contains "podman: raiz-menos sin contenedores => PASS" "[PASS] podman raiz-menos sin contenedores en marcha" "$out"

  # el motor no contesta
  printf '#!/bin/sh\nexit 1\n' >"$fake"
  chmod +x "$fake"
  out=$(FEDSEC_PODMAN=$fake containers_audit_podman)
  assert_contains "podman: sin respuesta => INFO, sin abortar" "no se puede preguntar a podman" "$out"
}

test_containers_docker_pid_host() {
  local sys="$WORK/ctr-sys" out
  rm -rf "$sys"
  mkdir -p "$sys/fs/cgroup"
  : >"$sys/fs/cgroup/cgroup.controllers"

  out=$(printf '%s\n' '/dev|false|bridge|host|null|null|1000||127.0.0.1:8080/80/tcp ' | containers_check)
  assert_contains "contenedores: --pid host => WARN" "[WARN] dev usa --pid host" "$out"
  assert_contains "contenedores: explica que ve los procesos del equipo" "controla) los procesos del equipo" "$out"

  # /sys falso con cgroup v2: --cgroupns host ya no es el valor de serie
  out=$(printf '%s\n' '/dev|false|bridge||null|null|1000|||none|none|private|host|||' | FEDSEC_SYS=$sys containers_check)
  assert_contains "contenedores: --cgroupns host con cgroup v2 => WARN" "[WARN] dev usa --cgroupns host" "$out"
  out=$(printf '%s\n' '/dev|false|bridge||null|null|1000|||none|none|private|host|||' |
    FEDSEC_SYS=$WORK/ctr-sys-vacio containers_check)
  assert_eq "contenedores: --cgroupns host con cgroup v1 no se juzga" 0 "$(grep -c 'cgroupns' <<<"$out" || true)"
}

test_containers_socket_podman() {
  local fake="$WORK/fake-docker3" out
  printf '#!/bin/sh\ncase "$1" in ps) echo abc ;; inspect) echo "/x|false|bridge||null|null|1000|/run/podman/podman.sock>/sock>true |" ;; esac\n' >"$fake"
  chmod +x "$fake"
  out=$(FEDSEC_DOCKER=$fake containers_audit)
  assert_contains "contenedores: socket de podman montado => WARN" \
    "[WARN] x monta el socket de podman (/run/podman/podman.sock)" "$out"
}

# podman de verdad rechaza el formato entero si lleva CgroupnsMode (es de
# Docker; podman lo llama CgroupMode). Y un toolbox se resume en una linea.
test_containers_podman_formato_y_toolbox() {
  local fake="$WORK/fake-podman-real" out
  cat >"$fake" <<'SH'
#!/bin/sh
case "$1" in
  ps) echo 1a2b ;;
  info) echo true ;;
  inspect)
    case "$*" in *CgroupnsMode*) echo 'Error: template: cant evaluate field CgroupnsMode' >&2; exit 125 ;; esac
    echo 'fedora-devel|true|host|host|[]|["label=disable"]|root:root|/>/run/host>true /dev>/dev>true |  |host|host|host|host||0|0|true'
    ;;
esac
SH
  chmod +x "$fake"
  out=$(FEDSEC_PODMAN=$fake containers_audit_podman)
  assert_eq "podman: el formato no lleva el campo de Docker" 0 "$(grep -c 'no acepta el formato' <<<"$out" || true)"
  assert_contains "podman: toolbox => una INFO" "[INFO] fedora-devel es un contenedor de toolbox" "$out"
  assert_eq "podman: toolbox no da WARN por cada permiso" 0 "$(grep -c WARN <<<"$out" || true)"
  assert_eq "podman: solo toolbox => no dice 'ningun contenedor'" 0 "$(grep -c 'ningun contenedor' <<<"$out" || true)"
}
