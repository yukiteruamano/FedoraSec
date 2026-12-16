# shellcheck shell=bash
# Tests de lib/fedora/selinux.sh: el modo, la politica del fichero de
# configuracion y los analizadores que se comen la salida de sestatus,
# getsebool, ausearch y restorecon. Sin SELinux en marcha: todo con --root (una
# raiz falsa) o con texto simulado. Lo carga run.sh.

# usage: ts_root MODO -> raiz falsa con /etc/selinux/config y la politica
ts_root() {
  local root="$WORK/selinux-$1"
  rm -rf "$root"
  mkdir -p "$root/etc/selinux/targeted/policy"
  printf 'SELINUX=%s\nSELINUXTYPE=targeted\n' "$1" >"$root/etc/selinux/config"
  printf 'politica\n' >"$root/etc/selinux/targeted/policy/policy.33"
  printf '%s\n' "$root"
}

test_selinux_deshabilitado_es_fail() {
  local root out
  root=$(ts_root disabled)
  out=$(FEDSEC_SYSROOT="$root" selinux_audit)
  assert_contains "selinux: disabled => FAIL" "[FAIL] SELinux deshabilitado" "$out"
  assert_contains "selinux: dice que poner en /etc/selinux/config" "SELINUXTYPE=targeted" "$out"
  assert_contains "selinux: nombra selinux=0 del arranque" "selinux=0" "$out"
  assert_eq "selinux: con disabled no se audita el arbol de la politica" 0 \
    "$(grep -c 'politica targeted instalada' <<<"$out" || true)"
  assert_contains "selinux: con --root se omite lo que es del kernel en marcha" \
    "[SKIP] politica cargada" "$out"
}

test_selinux_permissive_es_fail() {
  local root out
  root=$(ts_root permissive)
  out=$(FEDSEC_SYSROOT="$root" selinux_audit)
  assert_contains "selinux: permissive => FAIL" "[FAIL] SELinux en permissive" "$out"
  assert_contains "selinux: dice como volver en caliente" "setenforce 1" "$out"
  assert_contains "selinux: la politica del fichero si se comprueba" \
    "[PASS] politica targeted instalada (policy.33)" "$out"
}

test_selinux_enforcing_pasa() {
  local root out
  root=$(ts_root enforcing)
  out=$(FEDSEC_SYSROOT="$root" selinux_audit)
  assert_contains "selinux: enforcing => PASS" "[PASS] SELinux en enforcing" "$out"
  assert_eq "selinux: enforcing sin FAIL" 0 "$(grep -c '\[FAIL\]' <<<"$out" || true)"
  assert_eq "selinux: con --root una sola linea de omitidas, no seis" 1 \
    "$(grep -c '\[SKIP\]' <<<"$out" || true)"
}

test_selinux_sin_politica_instalada() {
  local root="$WORK/selinux-sin-politica" out
  mkdir -p "$root/etc/selinux"
  printf 'SELINUX=enforcing\nSELINUXTYPE=mls\n' >"$root/etc/selinux/config"
  out=$(FEDSEC_SYSROOT="$root" selinux_audit)
  assert_contains "selinux: SELINUXTYPE sin arbol => FAIL" \
    "[FAIL] SELINUXTYPE=mls pero no existe /etc/selinux/mls" "$out"
}

test_selinux_ausente_es_skip() {
  local root="$WORK/selinux-ausente" out
  mkdir -p "$root/etc"
  out=$(FEDSEC_SYSROOT="$root" selinux_audit)
  assert_contains "selinux: sin SELinux instalado => SKIP" "[SKIP] SELinux no instalado" "$out"
  assert_eq "selinux: no instalado no es un FAIL" 0 "$(grep -c '\[FAIL\]' <<<"$out" || true)"
}

test_selinux_deriva_de_etiquetas() {
  local out
  out=$(printf '%s\n' \
    'Would relabel /etc/foo.conf from unconfined_u:object_r:etc_t:s0 to system_u:object_r:etc_t:s0' \
    'Relabeled /etc/bar.conf from a to b' \
    'Would relabel /opt/fedsec' | selinux_drift_paths)
  assert_eq "selinux: la deriva simulada sale como rutas" $'/etc/foo.conf\n/opt/fedsec' "$out"
}

test_selinux_resumen_de_denegaciones() {
  local out
  out=$(printf '%s\n' \
    'type=AVC msg=audit(1.1:1): avc:  denied  { read } for  pid=1 comm="a" scontext=system_u:system_r:x_t:s0 tcontext=system_u:object_r:etc_t:s0 tclass=file permissive=0' \
    'type=AVC msg=audit(1.1:2): avc:  denied  { read } for  pid=2 comm="a" scontext=system_u:system_r:x_t:s0 tcontext=system_u:object_r:etc_t:s0 tclass=file permissive=0' \
    'type=AVC msg=audit(1.1:3): avc:  denied  { write } for  pid=3 comm="b" scontext=system_u:system_r:y_t:s0 tcontext=system_u:object_r:var_t:s0 tclass=dir permissive=0' |
    selinux_avc_summary)
  assert_contains "selinux: agrupa las denegaciones iguales" \
    "2  system_u:system_r:x_t:s0 -> system_u:object_r:etc_t:s0 (file): read" "$out"
  assert_contains "selinux: la distinta sale con su cuenta" \
    "1  system_u:system_r:y_t:s0 -> system_u:object_r:var_t:s0 (dir): write" "$out"
}

test_selinux_sestatus() {
  local out
  out=$(printf '%s\n' \
    'SELinux status:                 enabled' \
    'Loaded policy name:             targeted' \
    'Current mode:                   permissive' \
    'Mode from config file:          enforcing' \
    'Max kernel policy version:      33')
  assert_eq "sestatus: politica cargada" "targeted" \
    "$(selinux_sestatus_value 'Loaded policy name' <<<"$out")"
  assert_eq "sestatus: modo del fichero" "enforcing" \
    "$(selinux_sestatus_value 'Mode from config file' <<<"$out")"
  assert_eq "sestatus: clave que no esta" "" \
    "$(selinux_sestatus_value 'No existe' <<<"$out")"
}

test_selinux_booleanos() {
  local fake out
  # Valores de serie de Fedora: los "on" de execstack y svirt ABREN algo
  fake=$(printf '%s\n' \
    'deny_ptrace                  --> off' \
    'secure_mode_policyload       --> on' \
    'secure_mode_insmod           --> off' \
    'unprivuser_use_svirt         --> on' \
    'selinuxuser_execheap         --> off' \
    'selinuxuser_execstack        --> on' \
    'container_manage_cgroup      --> off')
  out=$(selinux_bools_wrong "$fake")
  assert_contains "selinux: deny_ptrace off sale con su valor seguro (on)" $'deny_ptrace\ton' "$out"
  assert_contains "selinux: selinuxuser_execstack on se cierra con off" $'selinuxuser_execstack\toff' "$out"
  assert_contains "selinux: unprivuser_use_svirt on se cierra con off" $'unprivuser_use_svirt\toff' "$out"
  assert_eq "selinux: nunca se recomienda abrir execheap/execstack/svirt" 0 \
    "$(grep -cE $'(execheap|execstack|svirt)\ton' <<<"$out" || true)"
  assert_eq "selinux: los que ya estan cerrados no salen" 0 \
    "$(grep -cE 'secure_mode_policyload|selinuxuser_execheap' <<<"$out" || true)"
  assert_eq "selinux: secure_mode_insmod no es un aviso (rompe el escritorio)" 0 \
    "$(grep -c insmod <<<"$out" || true)"
  assert_eq "selinux: container_manage_cgroup en off es lo seguro" 0 \
    "$(grep -c container <<<"$out" || true)"

  fake=$(printf '%s\n' 'container_manage_cgroup      --> on')
  out=$(selinux_bools_wrong "$fake")
  if selinux_containers_present; then
    assert_contains "selinux: con contenedores se avisa de container_manage_cgroup" \
      $'container_manage_cgroup\toff' "$out"
  else
    assert_eq "selinux: sin contenedores no se nombra container_manage_cgroup" 0 \
      "$(grep -c container <<<"$out" || true)"
  fi
  assert_eq "selinux: un booleano que la politica no define se ignora" 0 \
    "$(selinux_bools_wrong 'deny_ptrace                  --> on' | grep -c . || true)"
}

# usage: se_labels_stub CUERPO -> selinux_audit_labels como root simulado con
# un restorecon de mentira (por delante en PATH). Devuelve su salida y, en la
# ultima linea, "rc=N" (strict, como en fedsec).
se_labels_stub() {
  local stubs="$WORK/se-labels-bin" out
  rm -rf "$stubs"
  mkdir -p "$stubs"
  printf '#!/bin/sh\n%s\n' "$1" >"$stubs/restorecon"
  chmod +x "$stubs/restorecon"
  out=$(
    # shellcheck disable=SC2329  # las llama selinux_audit_labels en el subshell
    is_root() { return 0; }
    # shellcheck disable=SC2329
    selinux_mode() { printf 'enforcing\n'; }
    PATH="$stubs:$PATH" strict selinux_audit_labels
  )
  printf '%s\n' "$out"
}

# El caso real: /var/lib/fedsec no existe hasta la primera copia o --save, y
# restorecon sale con 255 si le pasas una ruta que no esta. Con pipefail eso
# abortaba la auditoria entera ("fallo inesperado" en selinux.sh:303).
test_selinux_deriva_ignora_rutas_que_no_existen() {
  local out
  out=$(se_labels_stub 'for a in "$@"; do
  case "$a" in -*) continue ;; esac
  [ -e "$a" ] || { echo "lstat($a) failed: No such file or directory" >&2; exit 255; }
done
echo "Would relabel /etc/foo from a to b"')
  assert_contains "selinux: la deriva se sigue listando" "/etc/foo" "$out"
  assert_contains "selinux: cuenta 1 fichero con deriva" "[WARN] 1 ficheros" "$out"
  assert_eq "selinux: rutas inexistentes no abortan" "rc=0" "$(tail -n1 <<<"$out")"
}

test_selinux_deriva_no_aborta_si_restorecon_falla() {
  local out
  out=$(se_labels_stub 'echo "lstat(/etc/foo) failed: Permission denied" >&2
exit 255')
  assert_eq "selinux: restorecon que falla no aborta la auditoria" "rc=0" "$(tail -n1 <<<"$out")"
  assert_contains "selinux: restorecon que falla se dice con SKIP" \
    "[SKIP] restorecon no pudo revisar" "$out"
  assert_eq "selinux: sin fallo inesperado" 0 \
    "$(grep -c 'inesperado' <<<"$out" || true)"
}
