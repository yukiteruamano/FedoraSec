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

# usage: fake_atomic_tools DIR -> rpm-ostree y bootc falsos con un despliegue
# descargado pendiente de reinicio y otro anterior al que volver
fake_atomic_tools() {
  local dir=$1
  mkdir -p "$dir"
  cat >"$dir/rpm-ostree" <<'R'
#!/bin/bash
case "$*" in
  *--json*)
    printf '{\n  "deployments" : [\n    {\n      "booted" : true,\n      "staged" : true\n    },\n    {\n      "booted" : false,\n      "staged" : false\n    }\n  ]\n}\n'
    ;;
  *--check*)
    printf 'No upgrade available.\n'
    ;;
  status)
    cat <<'S'
State: idle
Deployments:
  fedora:fedora/45/x86_64/silverblue
           Version: 45.20251212.0 (2025-12-12T00:00:00Z)
        BaseCommit: 1111111111111111111111111111111111111111111111111111111111111111
   LayeredPackages: audit aide
  fedora:fedora/45/x86_64/silverblue
           Version: 45.20251128.0 (2025-11-28T00:00:00Z)
        BaseCommit: 2222222222222222222222222222222222222222222222222222222222222222
S
    ;;
  *) exit 1 ;;
esac
R
  cat >"$dir/bootc" <<'R'
#!/bin/bash
printf 'Booted image: quay.io/fedora/fedora-silverblue:45\n  Version: 45.20251212.0\n'
R
  chmod +x "$dir/rpm-ostree" "$dir/bootc"
}

test_dnf_atomico_con_rpm_ostree() {
  local root="$WORK/dnf-ostree" out
  fake_dnf_root "$root"
  mkdir -p "$root/run"
  : >"$root/run/ostree-booted"
  fake_atomic_tools "$WORK/stubs"

  out=$(PATH="$WORK/stubs:$PATH" FEDSEC_SYSROOT=$root packages_audit)
  assert_contains "dnf: con bootc instalado, manda bootc" "manda bootc" "$out"
  assert_contains "dnf: capa de paquetes del despliegue" "LayeredPackages: audit aide" "$out"
  assert_contains "dnf: despliegue descargado => WARN" \
    "[WARN] hay un despliegue descargado pendiente de reinicio" "$out"
  assert_contains "dnf: dos commits distintos => se puede volver" \
    "[PASS] despliegues: 2; hay uno anterior al que volver con rpm-ostree rollback" "$out"
  assert_contains "dnf: avisa de que rpm-ostree install no es gratis" \
    "rpm-ostree install abre un despliegue nuevo" "$out"
  assert_contains "dnf: recomienda toolbox para auditd/aide" "usa toolbox o un contenedor" "$out"
  assert_eq "dnf: imagen sin problemas no da FAIL" 0 "$(grep -c 'FAIL' <<<"$out" || true)"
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
