# shellcheck shell=bash
# shellcheck disable=SC2317  # los stubs de rpm-ostree/bootc simulan comandos
# Tests de la seccion de paquetes (lib/fedora/dnf.sh): repos de dnf5, limites
# de kernels, deriva de rpm y la rama de imagen (rpm-ostree/bootc). Lo carga
# run.sh, que ya ha leido todas las libs.

# usage: fake_repo CONF CONTENIDO -> deja un arbol con ese /etc/yum.repos.d
fake_dnf_root() {
  local root=$1
  mkdir -p "$root/etc/yum.repos.d" "$root/etc/dnf"
  printf '[main]\n' >"$root/etc/dnf/dnf.conf"
}

test_dnf_repo_gpgcheck_off() {
  local root="$WORK/dnf-gpg" out
  fake_dnf_root "$root"
  printf '[base]\nname=base\nmetalink=https://mirrors.example/metalink\nenabled=1\ngpgcheck=0\n' \
    >"$root/etc/yum.repos.d/fedora.repo"

  out=$(FEDSEC_SYSROOT=$root packages_audit)
  assert_contains "dnf: gpgcheck=0 en repo activo => FAIL" \
    "[FAIL] repo base (/etc/yum.repos.d/fedora.repo): gpgcheck=0" "$out"
  assert_contains "dnf: el FAIL no se queda en la seccion de repos" \
    "== Paquetes y actualizaciones ==" "$out"

  printf '[base]\nname=base\nmetalink=https://mirrors.example/metalink\nenabled=1\ngpgcheck=1\n' \
    >"$root/etc/yum.repos.d/fedora.repo"
  out=$(FEDSEC_SYSROOT=$root packages_audit)
  assert_contains "dnf: gpgcheck=1 por https => PASS" \
    "[PASS] repos activos: 1, todos con gpgcheck=1 y por https" "$out"
  assert_eq "dnf: correcto, sin FAIL" 0 "$(grep -c 'FAIL' <<<"$out" || true)"
}

test_dnf_repo_http_cleartext() {
  local root="$WORK/dnf-http" out
  fake_dnf_root "$root"
  printf '[base]\nname=base\nbaseurl=http://mirror.example/fedora/\nenabled=1\ngpgcheck=1\n' \
    >"$root/etc/yum.repos.d/mirror.repo"

  out=$(FEDSEC_SYSROOT=$root packages_audit)
  assert_contains "dnf: repo por http:// => WARN" \
    "[WARN] repo base (/etc/yum.repos.d/mirror.repo): se descarga por http://" "$out"
  assert_contains "dnf: el WARN dice como arreglarlo" "usa https://" "$out"
  assert_eq "dnf: http no es FAIL" 0 "$(grep -c 'FAIL' <<<"$out" || true)"
}

test_dnf_repo_sections_y_herencia() {
  local root="$WORK/dnf-sec" out
  fake_dnf_root "$root"
  # dos secciones en un fichero: la desactivada no cuenta aunque tenga gpgcheck=0
  printf '[apagado]\nname=apagado\nbaseurl=http://off.example/\nenabled=0\ngpgcheck=0\n\n[encendido]\nname=encendido\nbaseurl=https://on.example/\nenabled=1\ngpgcheck=0\n' \
    >"$root/etc/yum.repos.d/varios.repo"

  out=$(FEDSEC_SYSROOT=$root packages_audit)
  assert_contains "dnf: la seccion activa con gpgcheck=0 => FAIL" "[FAIL] repo encendido" "$out"
  assert_eq "dnf: la seccion desactivada no se audita" 0 "$(grep -c 'apagado' <<<"$out" || true)"

  # gpgcheck del [main] se hereda cuando el repo no lo dice
  printf '[main]\ngpgcheck=0\n' >"$root/etc/dnf/dnf.conf"
  printf '[base]\nname=base\nbaseurl=https://on.example/\nenabled=1\n' >"$root/etc/yum.repos.d/varios.repo"
  out=$(FEDSEC_SYSROOT=$root packages_audit)
  assert_contains "dnf: gpgcheck=0 en [main] se hereda => FAIL" "[FAIL] repo base" "$out"
}

test_dnf_installonly_limit() {
  local root="$WORK/dnf-kernels" out
  fake_dnf_root "$root"
  assert_eq "dnf: sin repos no hay FAIL" 0 "$(FEDSEC_SYSROOT=$root packages_audit | grep -c 'FAIL' || true)"

  printf '[main]\ninstallonly_limit=0\n' >"$root/etc/dnf/dnf.conf"
  out=$(FEDSEC_SYSROOT=$root packages_audit)
  assert_contains "dnf: installonly_limit=0 => WARN" \
    "[WARN] installonly_limit=0 en /etc/dnf/dnf.conf: se acumulan kernels" "$out"

  printf '[main]\ninstallonly_limit=9\n' >"$root/etc/dnf/dnf.conf"
  out=$(FEDSEC_SYSROOT=$root packages_audit)
  assert_contains "dnf: installonly_limit=9 => WARN" "installonly_limit=9" "$out"

  printf '[main]\ninstallonly_limit=2\n' >"$root/etc/dnf/dnf.conf"
  out=$(FEDSEC_SYSROOT=$root packages_audit)
  assert_contains "dnf: installonly_limit=2 => PASS" "[PASS] installonly_limit=2" "$out"

  printf '[main]\n' >"$root/etc/dnf/dnf.conf"
  out=$(FEDSEC_SYSROOT=$root packages_audit)
  assert_contains "dnf: sin installonly_limit usa el defecto de dnf" \
    "[PASS] installonly_limit: sin definir" "$out"

  printf '[main]\ninstallonly_limit=no-es-un-numero\n' >"$root/etc/dnf/dnf.conf"
  out=$(FEDSEC_SYSROOT=$root packages_audit)
  assert_contains "dnf: installonly_limit no numerico => WARN" \
    "installonly_limit='no-es-un-numero' no es un numero" "$out"
}

test_dnf_deriva_filtra_fedsec() {
  local out
  out=$(rpm_drift_filter <<'EOF'
..5......  c /etc/foo.conf
missing     /usr/bin/bar
SM5DLUGTP  c /etc/baz
.......T.  c /etc/dnf/dnf.conf
..5......  c /etc/fedsec/aceptados
..5......  c /etc/sysctl.d/90-local-sysctl.conf
..5......  c /etc/ssh/sshd_config.d/10-fedsec.conf
..5......  c /etc/sudoers.d/50-fedsec
EOF
  )
  assert_eq "dnf: deriva solo con 5 o missing, sin lo que cambia fedsec" \
    "$(printf '%s\n%s\n%s' '..5......  c /etc/foo.conf' \
      'missing     /usr/bin/bar' 'SM5DLUGTP  c /etc/baz')" "$out"
}

test_dnf_atomico_sin_herramientas() {
  local root="$WORK/dnf-atomic" out
  fake_dnf_root "$root"
  mkdir -p "$root/run"
  : >"$root/run/ostree-booted"

  out=$(FEDSEC_SYSROOT=$root packages_audit)
  assert_contains "dnf: /run/ostree-booted => rama de imagen" \
    "== Paquetes y actualizaciones ==" "$out"
  assert_eq "dnf: rama atomica sin rpm-ostree ni bootc: sin FAIL" 0 \
    "$(grep -c 'FAIL' <<<"$out" || true)"
  assert_eq "dnf: rama atomica no consulta dnf5 (no es un --root suyo)" 0 \
    "$(grep -c 'repos activos' <<<"$out" || true)"
}

# usage: fake_atomic_tools DIR [REFERENCIA] -> rpm-ostree falso con el formato
# real de Fedora 45: un despliegue preparado pendiente de reinicio, el que esta
# en marcha (Commit:) y uno anterior con paquetes locales (BaseCommit:).
# REFERENCIA: imagen de contenedor del despliegue (bootc/OCI); sin ella, remoto
# ostree. bootc no responde sin root, como en el sistema real.
fake_atomic_tools() {
  local dir=$1 ref=${2:-}
  mkdir -p "$dir"
  {
    printf '#!/bin/bash\nREF=%q\n' "$ref"
    cat <<'R'
case "$*" in
  *--json*)
    printf '{\n  "deployments" : [\n    {\n'
    [[ -n "$REF" ]] && printf '      "container-image-reference" : "%s",\n' "$REF"
    printf '      "booted" : false,\n      "staged" : true\n    },\n    {\n      "booted" : true,\n      "staged" : false\n    }\n  ]\n}\n'
    ;;
  *--check*)
    printf 'No upgrade available.\n'
    ;;
  status)
    cat <<'S'
State: idle
Deployments:
  fedora:fedora/45/x86_64/kinoite
                  Version: 45.20261212.0 (2026-12-12T00:54:10Z)
                   Commit: 134f260f6dc3baaec9052bfa2f06234f976dd408236de41f8fe29ff7ff213bcd
             GPGSignature: Valid signature by 4F50A6114CD5C6976A7F1179655A4B02F577861E
                     Diff: 238 upgraded, 1 removed, 1 added

● fedora:fedora/45/x86_64/kinoite
                  Version: 45.20261211.0 (2026-12-11T00:59:52Z)
                   Commit: 2e24cf8c4492ab7dbb1654be10d082acb21e2622557d2e06d464cf7506a860f3
             GPGSignature: Valid signature by 4F50A6114CD5C6976A7F1179655A4B02F577861E

  fedora:fedora/45/x86_64/kinoite
                  Version: 45.20261211.0 (2026-12-11T00:59:52Z)
               BaseCommit: 2e24cf8c4492ab7dbb1654be10d082acb21e2622557d2e06d464cf7506a860f3
             GPGSignature: Valid signature by 4F50A6114CD5C6976A7F1179655A4B02F577861E
            LocalPackages: rpmfusion-free-release-45-2.noarch
S
    ;;
  *) exit 1 ;;
esac
R
  } >"$dir/rpm-ostree"
  printf '#!/bin/bash\necho "error: This command must be executed as the root user" >&2\nexit 1\n' >"$dir/bootc"
  chmod +x "$dir/rpm-ostree" "$dir/bootc"
}

test_dnf_atomico_con_rpm_ostree() {
  local root="$WORK/dnf-ostree" out
  fake_dnf_root "$root"
  mkdir -p "$root/run"
  : >"$root/run/ostree-booted"
  fake_atomic_tools "$WORK/stubs"

  # bootc instalado pero sin root (o sin imagen OCI) no debe romper la auditoria
  out=$(PATH="$WORK/stubs:$PATH" FEDSEC_SYSROOT=$root packages_audit)
  assert_contains "dnf: remoto ostree, con su origen" \
    "despliegues de un remoto ostree firmado con GPG (rpm-ostree): fedora:fedora/45/x86_64/kinoite" "$out"
  assert_contains "dnf: paquetes locales del despliegue" "LocalPackages: rpmfusion-free-release-45-2.noarch" "$out"
  assert_contains "dnf: despliegue descargado => WARN" \
    "[WARN] hay un despliegue descargado pendiente de reinicio" "$out"
  assert_contains "dnf: Commit y BaseCommit cuentan como commits" \
    "[PASS] despliegues: 3; hay uno anterior al que volver con rpm-ostree rollback" "$out"
  assert_contains "dnf: firmas GPG validas" "[PASS] todos los despliegues con firma GPG valida" "$out"
  assert_contains "dnf: auditd/aide van en el sistema, no en un toolbox" "no en un toolbox" "$out"
  assert_eq "dnf: imagen sin problemas no da FAIL" 0 "$(grep -c 'FAIL' <<<"$out" || true)"
  assert_contains "dnf: en una imagen no se lanza rpm -Va (tarda minutos)" "no hace falta rpm -Va" "$out"
  assert_eq "dnf: en una imagen no se anuncia rpm -Va" 0 "$(grep -c 'comprobando la deriva' <<<"$out" || true)"

  fake_atomic_tools "$WORK/stubs-oci" "ostree-unverified-registry:quay.io/fedora/fedora-kinoite:45"
  out=$(PATH="$WORK/stubs-oci:$PATH" FEDSEC_SYSROOT=$root packages_audit)
  assert_contains "dnf: imagen OCI sin verificar la firma => WARN" \
    "[WARN] la imagen se descarga sin verificar su firma (ostree-unverified-registry:" "$out"
  fake_atomic_tools "$WORK/stubs-sig" "ostree-image-signed:docker://quay.io/fedora/fedora-kinoite:45"
  out=$(PATH="$WORK/stubs-sig:$PATH" FEDSEC_SYSROOT=$root packages_audit)
  assert_contains "dnf: imagen OCI firmada => PASS" "[PASS] imagen de contenedor con firma verificada" "$out"
}

test_dnf_raiz_vacia_no_revienta() {
  local root="$WORK/dnf-empty" out rc=0
  mkdir -p "$root"
  out=$(FEDSEC_SYSROOT=$root packages_audit) || rc=$?
  assert_eq "dnf: raiz vacia sale bien" 0 "$rc"
  assert_eq "dnf: raiz vacia sin FAIL" 0 "$(grep -c 'FAIL' <<<"$out" || true)"
  assert_contains "dnf: raiz vacia avisa de que no hay repos" "sin ficheros .repo" "$out"
}

# El JSON de rpm-ostree lo escribe json-glib: '"staged" : true', con espacio
# antes de los dos puntos, y la clave esta en TODOS los despliegues
test_dnf_ostree_staged_formato_real() {
  local json_staged json_none
  json_staged=$(printf '%s\n' '{' '  "deployments" : [' '    {' '      "staged" : true,' \
    '      "booted" : false' '    },' '    {' '      "staged" : false,' '      "booted" : true' '    }' '  ]' '}')
  json_none=$(printf '%s\n' '{' '  "deployments" : [' '    {' '      "staged" : false,' \
    '      "booted" : true' '    }' '  ]' '}')
  assert_eq "ostree: despliegue staged con el formato de json-glib" 0 \
    "$(ostree_staged_in <<<"$json_staged" && echo 0 || echo 1)"
  assert_eq "ostree: la clave staged a false no es un despliegue pendiente" 1 \
    "$(ostree_staged_in <<<"$json_none" && echo 0 || echo 1)"
  assert_eq "ostree: tambien sin espacios" 0 \
    "$(ostree_staged_in <<<'{"staged":true}' && echo 0 || echo 1)"
}

# "ostree admin config-diff": estado y ruta relativa a /etc; lo de fedsec fuera
test_dnf_ostree_config_drift() {
  local out
  out=$(printf '%s\n' 'M    ssh/sshd_config' 'A    fedsec/state' 'D    cron.deny' \
    'A    sysctl.d/90-local-sysctl.conf' 'M    hostname' | ostree_config_drift)
  assert_eq "ostree: config-diff con ruta absoluta" "M /etc/ssh/sshd_config" "$(head -n1 <<<"$out")"
  assert_contains "ostree: los borrados tambien cuentan" "D /etc/cron.deny" "$out"
  assert_eq "ostree: lo que pone fedsec no es deriva" 3 "$(grep -c . <<<"$out")"
  assert_eq "ostree: sin cambios, vacio" "" "$(ostree_config_drift </dev/null)"
}
