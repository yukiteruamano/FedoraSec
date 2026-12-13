# shellcheck shell=bash
# Tests de sysctl en Fedora: orden de systemd-sysctl, solapamientos de los
# ficheros de vendor y ausencia del script de rc.d (ya no hace falta).

test_sysctl_files_after_order() {
  local root="$WORK/sys-order" out
  mkdir -p "$root/etc/sysctl.d" "$root/run/sysctl.d" "$root/usr/lib/sysctl.d"
  : >"$root/etc/sysctl.d/90-local-sysctl.conf"
  : >"$root/etc/sysctl.d/99-tuned.conf"
  : >"$root/etc/sysctl.conf"
  ln -s ../sysctl.conf "$root/etc/sysctl.d/99-sysctl.conf"
  : >"$root/usr/lib/sysctl.d/50-default.conf"
  : >"$root/run/sysctl.d/91-run.conf"
  out=$(FEDSEC_SYSROOT="$root" sysctl_files_after 90-local-sysctl.conf)
  # 50-default.conf es de vendor: se aplica ANTES que el 90-. 99-sysctl.conf es
  # un enlace a /etc/sysctl.conf: se audita una sola vez, como /etc/sysctl.conf.
  assert_eq "sysctl: solo se audita lo que se aplica despues del 90-" \
    "$root/run/sysctl.d/91-run.conf
$root/etc/sysctl.d/99-tuned.conf
$root/etc/sysctl.conf" "$out"
}

test_sysctl_overrides_name_the_fedora_file() {
  local root="$WORK/sys-ovr" out
  mkdir -p "$root/etc/sysctl.d"
  printf 'kernel.sysrq = 176\nnet.ipv4.tcp_syncookies = 1\n' >"$root/etc/sysctl.d/90-local-sysctl.conf"
  printf 'kernel.sysrq = 16\nnet.ipv4.tcp_syncookies = 1\n' >"$root/etc/sysctl.d/99-tuned.conf"
  out=$(FEDSEC_SYSROOT="$root" sysctl_audit_overrides "$root/etc/sysctl.d/90-local-sysctl.conf" \
    "$root/etc/sysctl.d/99-tuned.conf" "systemd-sysctl lo aplica despues")
  assert_contains "sysctl: avisa de la clave pisada y nombra el fichero" \
    "/etc/sysctl.d/99-tuned.conf fija kernel.sysrq = 16 y pisa el valor 176" "$out"
  assert_eq "sysctl: la misma clave con el mismo valor no avisa" 1 "$(grep -c 'WARN' <<<"$out" || true)"
}

test_sysctl_audit_has_no_rc_script() {
  local root="$WORK/sys-norc" out
  mkdir -p "$root/etc/sysctl.d" "$root/usr/lib/sysctl.d" "$root/etc"
  printf 'kernel.dmesg_restrict = 1\n' >"$root/etc/sysctl.d/90-local-sysctl.conf"
  # Fedora deja ptrace_scope = 0 en el fichero de vendor (se aplica antes)
  printf 'kernel.yama.ptrace_scope = 0\n' >"$root/usr/lib/sysctl.d/10-default-yama-scope.conf"
  out=$(FEDSEC_SYSROOT="$root" sysctl_audit "$root/etc/sysctl.d/90-local-sysctl.conf")
  assert_contains "sysctl: con --root se omiten los valores en marcha" "se omite con --root: /proc/sys" "$out"
  assert_eq "sysctl: el fichero de vendor no se audita como si nos pisara" 0 \
    "$(grep -c '10-default-yama-scope' <<<"$out" || true)"
  assert_eq "sysctl: ya no queda nada de rc.sysctl-ifaces" 0 "$(grep -ci 'rc\.sysctl-ifaces' <<<"$out" || true)"
  assert_eq "sysctl: la funcion del hook ya no existe" 1 \
    "$(declare -F sysctl_audit_ifaces_hook >/dev/null 2>&1 && echo 0 || echo 1)"
}

test_sysctl_ifaces_message_drops_rc() {
  local root="$WORK/sys-if" out
  mkdir -p "$root/proc/sys/net/ipv4/conf/eth0"
  printf 'net.ipv4.conf.all.accept_redirects = 0\n' >"$root/s.conf"
  printf '1\n' >"$root/proc/sys/net/ipv4/conf/eth0/accept_redirects"
  out=$(FEDSEC_PROC_SYS="$root/proc/sys" sysctl_audit_ifaces "$root/s.conf")
  assert_contains "sysctl: la interfaz ya arriba sigue siendo un fallo" "accept_redirects != 0 en: eth0=1" "$out"
  assert_eq "sysctl: el arreglo no menciona scripts de arranque" 0 "$(grep -ci 'rc\.sysctl' <<<"$out" || true)"
}
