# shellcheck shell=bash
# Tests de lib/needrestart.sh en Fedora: reinicio pendiente por needs-restarting
# o por rpm-ostree, kernel nuevo, bibliotecas sustituidas en /proc/PID/maps y
# unidades de systemd cambiadas sin recargar.

# usage: needrestart_fake_proc ROOT -> /proc falso con un sshd que usa una
# biblioteca sustituida y un proceso con el ld.so.cache (que no cuenta)
needrestart_fake_proc() {
  local dir="$1/proc"
  mkdir -p "$dir/sys/kernel" "$dir/4242" "$dir/99"
  printf '6.12.5\n' >"$dir/sys/kernel/osrelease"
  printf 'sshd\n' >"$dir/4242/comm"
  printf '%s\n' \
    '7f00-7f01 r-xp 00000000 08:02 1234 /usr/lib64/libcrypto.so.3 (deleted)' \
    '7f01-7f02 r--p 00000000 08:02 1234 /usr/lib64/libcrypto.so.3 (deleted)' \
    '7f02-7f03 r-xp 00000000 08:02 99 /usr/lib64/libc.so.6' \
    '7f03-7f04 rw-s 00000000 00:01 77 /memfd:wayland.so (deleted)' \
    '7f04-7f05 r--p 00000000 08:02 55 /etc/ld.so.cache (deleted)' >"$dir/4242/maps"
  printf '7f00-7f01 r--p 00000000 08:02 55 /etc/ld.so.cache (deleted)\n' >"$dir/99/maps"
}

test_needrestart_deleted_library_is_reported() {
  local root="$WORK/nr-lib" out
  needrestart_fake_proc "$root"
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 restart_audit)
  assert_contains "needrestart: biblioteca sustituida => aviso con proceso y biblioteca" \
    "sshd[4242]: libcrypto.so.3" "$out"
  assert_contains "needrestart: cuenta los procesos afectados" \
    "[INFO] 1 procesos usan bibliotecas ya actualizadas en disco" "$out"
  assert_eq "needrestart: el ld.so.cache (lo rehace ldconfig) no cuenta" 0 \
    "$(grep -c 'ld.so.cache' <<<"$out" || true)"
  assert_eq "needrestart: memfd no cuenta" 0 "$(grep -c 'memfd' <<<"$out" || true)"
  # informativo a proposito: no es un fallo del sistema, es una tarea pendiente
  assert_eq "needrestart: no lo convierte en WARN ni FAIL" 0 \
    "$(grep -cE 'WARN|FAIL' <<<"$out" || true)"
}

test_needrestart_nothing_pending() {
  local root="$WORK/nr-ok" out
  mkdir -p "$root/proc/sys/kernel" "$root/proc/7"
  printf '6.12.5\n' >"$root/proc/sys/kernel/osrelease"
  printf 'bash\n' >"$root/proc/7/comm"
  printf '7f00-7f01 r-xp 00000000 08:02 99 /usr/lib64/libc.so.6\n' >"$root/proc/7/maps"
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 restart_audit)
  assert_eq "needrestart: sin nada pendiente no dice nada" "" "$out"
}

test_needrestart_kernel_newer_installed() {
  local root="$WORK/nr-kernel" out
  mkdir -p "$root/proc/sys/kernel" "$root/lib/modules/6.12.5" "$root/lib/modules/6.12.10"
  printf '6.12.5\n' >"$root/proc/sys/kernel/osrelease"
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 restart_audit_kernel)
  assert_contains "needrestart: kernel instalado mas nuevo => INFO" \
    "[INFO] kernel en marcha 6.12.5; el mas reciente instalado es 6.12.10" "$out"
  rm -r "$root/lib/modules/6.12.10"
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 restart_audit_kernel)
  assert_eq "needrestart: al dia no avisa" "" "$out"
}

test_needrestart_with_root_does_not_ask_the_host() {
  local root="$WORK/nr-root" out
  mkdir -p "$root"
  # con --root no se consulta nada del sistema en marcha (dnf5, systemctl,
  # rpm-ostree): dirian lo del anfitrion, no lo de esa raiz
  out=$(FEDSEC_SYSROOT="$root" restart_audit_pending)
  assert_eq "needrestart: con --root no se pregunta por el reinicio pendiente" "" "$out"
  out=$(FEDSEC_SYSROOT="$root" restart_stale_units)
  assert_eq "needrestart: con --root no se pregunta a systemctl" "" "$out"
}

test_needrestart_atomic_reports_pending_deployment() {
  local root="$WORK/nr-atomic" out
  mkdir -p "$root"
  # sin rpm-ostree (o sin despliegue pendiente) no hay nada que decir: lo que se
  # comprueba aqui es que la variante atomica no llama a needs-restarting
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_VARIANT=fedora-atomic restart_audit_pending)
  assert_eq "needrestart: en la atomica solo se mira rpm-ostree" "" "$out"
  assert_eq "needrestart: en la atomica no se habla de needs-restarting" 0 \
    "$(grep -c 'needs-restarting' <<<"$out" || true)"
}

test_needrestart_no_slackware_leftovers() {
  local bad
  bad=$(grep -nE 'rc\.M|/etc/rc\.d' "$PROJECT/lib/needrestart.sh" | grep -v '^[0-9]*: *#' || true)
  assert_eq "needrestart: cero referencias a rc.M y /etc/rc.d" "" "$bad"
  assert_contains "needrestart: menciona needs-restarting como fuente" \
    "needs-restarting" "$(cat "$PROJECT/lib/needrestart.sh")"
  assert_contains "needrestart: en la atomica pregunta a la plataforma" \
    "platform_pending_update" "$(cat "$PROJECT/lib/needrestart.sh")"
  assert_contains "needrestart: mira NeedDaemonReload de systemd" \
    "NeedDaemonReload" "$(cat "$PROJECT/lib/needrestart.sh")"
}
