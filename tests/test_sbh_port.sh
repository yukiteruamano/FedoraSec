# shellcheck shell=bash
# Tests del port de silverblue-privacy-hardening: retencion de journald,
# coredump, auditd.conf, sysctl extra, valores de PAM, cron.allow, passim,
# guest tools, ssh-off y generadores de los componentes opcionales.

test_sbh_journald_retention_3months() {
  local root="$WORK/lg-ret" out
  mkdir -p "$root/etc/systemd/journald.conf.d"
  printf 'Storage=persistent\n' >"$root/etc/systemd/journald.conf"
  printf 'MaxRetentionSec=3month\n' >"$root/etc/systemd/journald.conf.d/50-fedsec.conf"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_journald)
  assert_contains "journald: retencion de 3 meses => PASS" "MaxRetentionSec, 3 meses o menos" "$out"
  printf 'MaxRetentionSec=1year\n' >"$root/etc/systemd/journald.conf.d/50-fedsec.conf"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_journald)
  assert_contains "journald: retencion de 1 ano => WARN" "mas de los 3 meses de fedsec" "$out"
}

test_sbh_coredump_limits_and_procsize() {
  local root="$WORK/lg-core" out
  mkdir -p "$root/etc/systemd/coredump.conf.d" "$root/etc/security/limits.d"
  printf 'Storage=none\nProcessSizeMax=0\n' >"$root/etc/systemd/coredump.conf.d/50-fedsec.conf"
  printf '*    hard    core    0\n' >"$root/etc/security/limits.d/50-fedsec-coredump.conf"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_coredump)
  assert_contains "coredump: ProcessSizeMax=0 => PASS" "ProcessSizeMax=0" "$out"
  assert_contains "coredump: limits.d hard core 0 => PASS" "limite duro de core 0" "$out"
  rm "$root/etc/security/limits.d/50-fedsec-coredump.conf"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_coredump)
  assert_contains "coredump: sin limits.d => INFO con la orden" "50-fedsec-coredump.conf" "$out"
}

test_sbh_auditd_conf_values() {
  local root="$WORK/lg-auditd" out
  mkdir -p "$root/etc/audit" "$root/etc/systemd/system/multi-user.target.wants" "$root/usr/lib/systemd/system" "$root/usr/sbin"
  install -m 0755 /dev/null "$root/usr/sbin/auditd"
  printf 'max_log_file = 32\nnum_logs = 40\nmax_log_file_action = ROTATE\nspace_left_action = SYSLOG\n' >"$root/etc/audit/auditd.conf"
  : >"$root/usr/lib/systemd/system/auditd.service"
  ln -s /dev/null "$root/etc/systemd/system/multi-user.target.wants/auditd.service"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_auditd)
  assert_contains "auditd: ROTATE => PASS" "auditd rota los registros" "$out"
  assert_contains "auditd: 40x32 MiB => PASS" "auditd con 40 ficheros de 32 MiB" "$out"
  assert_contains "auditd: space_left_action SYSLOG => PASS" "space_left_action=SYSLOG" "$out"
  printf 'max_log_file = 8\nnum_logs = 5\nmax_log_file_action = HALT\nspace_left_action = email\n' >"$root/etc/audit/auditd.conf"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_auditd)
  assert_contains "auditd: HALT => WARN" "conviene ROTATE" "$out"
  assert_contains "auditd: 32 y 40 recomendados" "fedsec recomienda 32 y 40" "$out"
  assert_contains "auditd: space_left_action email => WARN" "conviene SYSLOG o SUSPEND" "$out"
}

test_sbh_sysctl_audit_privacy() {
  local root="$WORK/sys-priv" out
  mkdir -p "$root/proc/sys/kernel/yama" "$root/proc/sys/net/core" "$root/proc/sys/vm"
  printf '0\n' >"$root/proc/sys/kernel/io_uring_disabled"
  printf '176\n' >"$root/proc/sys/kernel/sysrq"
  printf '0\n' >"$root/proc/sys/kernel/yama/ptrace_scope"
  printf '0\n' >"$root/proc/sys/kernel/kexec_load_disabled"
  printf '0\n' >"$root/proc/sys/net/core/bpf_jit_harden"
  printf '8\n' >"$root/proc/sys/vm/mmap_rnd_bits"
  printf '8\n' >"$root/proc/sys/vm/mmap_rnd_compat_bits"
  printf '0\n' >"$root/proc/sys/kernel/warn_limit"
  printf '0\n' >"$root/proc/sys/kernel/oops_limit"
  out=$(FEDSEC_PROC_SYS="$root/proc/sys" sysctl_audit_privacy)
  assert_contains "sysctl extra: io_uring off no aplicado => WARN" "kernel.io_uring_disabled = 0" "$out"
  assert_contains "sysctl extra: ptrace_scope 0 => WARN recomienda 2" "kernel.yama.ptrace_scope = 0 (fedsec recomienda 2" "$out"
  assert_contains "sysctl extra: sysrq => INFO" "kernel.sysrq = 176" "$out"
  printf '2\n' >"$root/proc/sys/kernel/io_uring_disabled"
  printf '2\n' >"$root/proc/sys/kernel/yama/ptrace_scope"
  printf '1\n' >"$root/proc/sys/kernel/kexec_load_disabled"
  printf '2\n' >"$root/proc/sys/net/core/bpf_jit_harden"
  printf '32\n' >"$root/proc/sys/vm/mmap_rnd_bits"
  printf '16\n' >"$root/proc/sys/vm/mmap_rnd_compat_bits"
  printf '100\n' >"$root/proc/sys/kernel/warn_limit"
  printf '100\n' >"$root/proc/sys/kernel/oops_limit"
  out=$(FEDSEC_PROC_SYS="$root/proc/sys" sysctl_audit_privacy)
  assert_contains "sysctl extra: todo aplicado => PASS" "[PASS] endurecimiento extra de sysctl" "$out"
}

test_sbh_privesc_pam_values() {
  local root="$WORK/tp-pamval" out
  mkdir -p "$root/etc/pam.d" "$root/etc/security/pwquality.conf.d"
  printf 'auth required pam_faillock.so\npassword requisite pam_pwquality.so\n' >"$root/etc/pam.d/system-auth"
  printf 'deny = 5\nunlock_time = 900\n' >"$root/etc/security/faillock.conf"
  printf 'remember = 24\n' >"$root/etc/security/pwhistory.conf"
  printf 'minlen = 15\nminclass = 4\ndictcheck = 1\n' >"$root/etc/security/pwquality.conf.d/90-fedsec.conf"
  out=$(FEDSEC_SYSROOT="$root" privesc_audit_login)
  assert_contains "pam valores: faillock deny 5 => PASS" "[PASS] faillock deny=5" "$out"
  assert_contains "pam valores: unlock_time 900 => PASS" "[PASS] faillock unlock_time=900" "$out"
  assert_contains "pam valores: minlen 15 => PASS" "[PASS] pwquality minlen=15" "$out"
  assert_contains "pam valores: minclass 4 => PASS" "[PASS] pwquality minclass=4" "$out"
  assert_contains "pam valores: pwhistory 24 => PASS" "[PASS] pwhistory remember=24" "$out"
  printf 'deny = 10\nunlock_time = 60\n' >"$root/etc/security/faillock.conf"
  printf 'minlen = 8\nminclass = 1\ndictcheck = 0\n' >"$root/etc/security/pwquality.conf.d/90-fedsec.conf"
  printf 'remember = 5\n' >"$root/etc/security/pwhistory.conf"
  out=$(FEDSEC_SYSROOT="$root" privesc_audit_login)
  assert_contains "pam valores: deny 10 => WARN" "faillock deny=10" "$out"
  assert_contains "pam valores: pwquality minlen 8 => WARN" "pwquality minlen=8" "$out"
  assert_contains "pam valores: dictcheck=0 => WARN" "dictcheck=0" "$out"
}

test_sbh_privesc_cron_allow() {
  local root="$WORK/tp-cron" out
  mkdir -p "$root/etc/cron.d"
  chmod 755 "$root/etc/cron.d"
  out=$(FEDSEC_SYSROOT="$root" privesc_audit_cron)
  assert_contains "cron: sin cron.allow => INFO" "sin /etc/cron.allow" "$out"
  printf 'root\n' >"$root/etc/cron.allow"
  chmod 600 "$root/etc/cron.allow"
  out=$(FEDSEC_SYSROOT="$root" privesc_audit_cron)
  assert_contains "cron: cron.allow 600 => PASS" "[PASS] /etc/cron.allow instalado" "$out"
  chmod 644 "$root/etc/cron.allow"
  out=$(FEDSEC_SYSROOT="$root" privesc_audit_cron)
  assert_contains "cron: cron.allow 644 => WARN" "solo root debe leerlo" "$out"
}

test_sbh_generadores_pam_login() {
  local root="$WORK/tp-gen" out
  mkdir -p "$root/etc/pam.d" "$root/etc"
  printf 'PASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\nPASS_WARN_AGE\t7\n' >"$root/etc/login.defs"
  out=$(privesc_login_defs_edit_main "$root/etc/login.defs")
  assert_contains "pwage: escribe PASS_MAX_DAYS 365" "$(printf 'PASS_MAX_DAYS\t365')" "$out"
  assert_contains "pwage: comenta el valor anterior" "# [fedsec] pwage, antes:" "$out"
  printf '%s\n' "$out" >"$root/etc/login.defs.out"
  assert_eq "pwage: segunda pasada sin cambios" "$out" "$(privesc_login_defs_edit_main "$root/etc/login.defs.out")"
  printf '#%%PAM-1.0\nauth sufficient pam_rootok.so\nauth substack system-auth\n' >"$root/etc/pam.d/su"
  out=$(privesc_pam_su_edit_main "$root/etc/pam.d/su")
  assert_contains "su: anade pam_wheel" "pam_wheel.so use_uid" "$out"
  assert_eq "su: pam_wheel antes de system-auth" "4 5" \
    "$(awk '/pam_wheel[.]so use_uid/{w=NR} /substack system-auth/{s=NR} END{print w, s}' <<<"$out")"
  printf '%s\n' "$out" >"$root/etc/pam.d/su.out"
  assert_eq "su: segunda pasada sin cambios" "$out" "$(privesc_pam_su_edit_main "$root/etc/pam.d/su.out")"
}

test_sbh_services_passim_y_guesttools() {
  local root="$WORK/svc-guest" out
  assert_contains "servicios: passim en SERVICES_RISKY" "passim.service" "$(printf '%s\n' "${SERVICES_RISKY[@]}")"
  mkdir -p "$root/etc" "$root/sys/class/dmi/id" "$root/usr/bin"
  printf 'ThinkPad\n' >"$root/sys/class/dmi/id/product_name"
  install -m 0755 /dev/null "$root/usr/bin/spice-vdagent"
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_SYS="$root/sys" services_audit_guesttools)
  assert_contains "guesttools: en maquina fisica => WARN" "[WARN] agentes de invitado" "$out"
  assert_contains "guesttools: nombra el paquete" "spice-vdagent" "$out"
  printf 'VMware7,1\n' >"$root/sys/class/dmi/id/product_name"
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_SYS="$root/sys" services_audit_guesttools)
  assert_contains "guesttools: en VM => INFO y no avisa" "esta maquina es una VM" "$out"
  assert_eq "guesttools: en VM sin WARN" 0 "$(grep -c WARN <<<"$out" || true)"
}

test_sbh_ssh_off_masks() {
  local root="$WORK/ssh-mask" out
  mkdir -p "$root/etc/systemd/system"
  out=$(FEDSEC_SYSROOT="$root" ssh_audit_masks)
  assert_contains "ssh-off: sin mascaras => INFO" "fedsec install --apply ssh-off" "$out"
  ln -s /dev/null "$root/etc/systemd/system/sshd.service"
  ln -s /dev/null "$root/etc/systemd/system/sshd.socket"
  out=$(FEDSEC_SYSROOT="$root" ssh_audit_masks)
  assert_contains "ssh-off: unidades enmascaradas => PASS" "servidor SSH enmascarado: sshd.service sshd.socket" "$out"
}

test_sbh_new_components_defined() {
  local comp expected
  for comp in sysctl-privacy pam-hardening pwage su-restrict cron-allow ssh-off audit-immutable; do
    assert_contains "componentes: $comp en INSTALL_OPTIONAL" "$comp" "$(printf '%s\n' "${INSTALL_OPTIONAL[@]}")"
  done
  expected=$(install_targets cron-allow)
  assert_contains "cron-allow: instala cron.allow" "/etc/cron.allow 0600" "$expected"
  assert_contains "cron-allow: instala at.allow" "/etc/at.allow 0600" "$expected"
  expected=$(install_targets audit-immutable)
  assert_contains "audit-immutable: 99-finalize.rules" "/etc/audit/rules.d/99-finalize.rules 0640" "$expected"
  expected=$(install_targets sysctl-privacy)
  assert_contains "sysctl-privacy: 91-privacy-sysctl.conf" "/etc/sysctl.d/91-privacy-sysctl.conf 0644" "$expected"
}
