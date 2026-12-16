# shellcheck shell=bash
# Tests de lib/logging.sh en Fedora: journald como registro de verdad, rsyslog
# opcional, logrotate.timer, auditd por systemd, AIDE de los repos y la
# auditoria semanal como timer (no solo cron).

# usage: logging_fake_journald ROOT CLAVE VALOR -> /etc/systemd/journald.conf
logging_fake_journald() {
  local dir="$1/etc/systemd"
  mkdir -p "$dir"
  printf '%s=%s\n' "$2" "$3" >"$dir/journald.conf"
}

test_logging_journald_volatile_fails() {
  local root="$WORK/lg-vol" out
  logging_fake_journald "$root" Storage volatile
  printf 'SystemMaxUse=50M\n' >>"$root/etc/systemd/journald.conf"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_journald)
  assert_contains "journald: Storage=volatile => FAIL (no sobrevive al reinicio)" \
    "[FAIL] journald no guarda nada en disco (Storage=volatile)" "$out"
  assert_contains "journald: SystemMaxUse acotado => PASS" "[PASS] journald acotado a 50M" "$out"
}

test_logging_journald_persistent_passes() {
  local root="$WORK/lg-pers" out
  mkdir -p "$root/etc/systemd/journald.conf.d"
  printf 'Storage=persistent\n' >"$root/etc/systemd/journald.conf"
  printf 'SystemMaxUse=200M\n' >"$root/etc/systemd/journald.conf.d/50-fedsec.conf"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_journald)
  assert_contains "journald: Storage=persistent => PASS" \
    "[PASS] journald guarda los registros en disco (Storage=persistent)" "$out"
  assert_contains "journald: conf.d se lee igual que journald.conf" "[PASS] journald acotado a 200M" "$out"
}

test_logging_journald_auto_depends_on_the_directory() {
  local root="$WORK/lg-auto" out
  mkdir -p "$root/etc/systemd" "$root/etc"
  # auto es el valor de serie: escribe en /var/log/journal solo si existe
  out=$(FEDSEC_SYSROOT="$root" logging_audit_journald)
  assert_contains "journald: Storage=auto sin /var/log/journal => WARN" \
    "[WARN] journald con Storage=auto y sin /var/log/journal" "$out"
  mkdir -p "$root/var/log/journal"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_journald)
  assert_contains "journald: Storage=auto con /var/log/journal => PASS" \
    "[PASS] journald guarda en /var/log/journal" "$out"
}

test_logging_journald_last_file_wins() {
  local root="$WORK/lg-order" out
  logging_fake_journald "$root" Storage persistent
  mkdir -p "$root/etc/systemd/journald.conf.d"
  printf 'Storage=volatile\n' >"$root/etc/systemd/journald.conf.d/90-tarde.conf"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_journald)
  assert_contains "journald: gana el ultimo fichero (volatile en conf.d)" \
    "[FAIL] journald no guarda nada en disco (Storage=volatile)" "$out"
  assert_eq "journald: el persistent pisado no se anuncia" 0 "$(grep -c 'persistent' <<<"$out" || true)"
}

test_logging_without_rsyslog_is_not_a_failure() {
  local root="$WORK/lg-norsys" out
  mkdir -p "$root/etc"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_syslog)
  assert_contains "rsyslog: sin /etc/rsyslog.conf => INFO, no es un fallo" "[INFO] sin rsyslog" "$out"
  assert_contains "rsyslog: dice con que se mira el journal" "journalctl -u sshd -u sudo" "$out"
  assert_eq "rsyslog: sin rsyslog no hay FAIL" 0 "$(grep -c 'FAIL' <<<"$out" || true)"
  assert_eq "rsyslog: sin rsyslog no hay WARN" 0 "$(grep -c 'WARN' <<<"$out" || true)"
}

test_logging_rsyslog_optional_checks() {
  local root="$WORK/lg-rsys" out
  mkdir -p "$root/etc" "$root/etc/systemd/system/timers.target.wants"
  printf '*.info;authpriv.none -/var/log/messages\n' >"$root/etc/rsyslog.conf"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_syslog)
  assert_contains "rsyslog: sin authpriv => WARN" "[WARN] /etc/rsyslog.conf no guarda authpriv" "$out"
  assert_contains "rsyslog: instalado y sin habilitar => se pide enable" "systemctl enable --now rsyslog" "$out"
  printf 'auth,authpriv.* /var/log/secure\n' >>"$root/etc/rsyslog.conf"
  : >"$root/etc/systemd/system/rsyslog.service"
  ln -s ../rsyslog.service "$root/etc/systemd/system/timers.target.wants/rsyslog.service"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_syslog)
  assert_contains "rsyslog: authpriv => PASS" "[PASS] rsyslog guarda authpriv" "$out"
  assert_contains "rsyslog: enabled por systemd => PASS" "[PASS] rsyslog arranca con el sistema" "$out"
}

test_logging_logrotate_timer() {
  local root="$WORK/lg-rot" out
  mkdir -p "$root/etc/systemd/system"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_files)
  assert_contains "logrotate: ni timer ni cron => WARN" "[WARN] logrotate no se ejecuta" "$out"
  mkdir -p "$root/etc/cron.daily"
  install -m 0755 /dev/null "$root/etc/cron.daily/logrotate"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_files)
  assert_contains "logrotate: cron.daily de cronie => PASS" "[PASS] logrotate activo (cron.daily)" "$out"
  rm -r "$root/etc/cron.daily"
  : >"$root/etc/systemd/system/logrotate.timer"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_files)
  assert_contains "logrotate: logrotate.timer => PASS" "[PASS] logrotate activo (logrotate.timer de systemd)" "$out"
}

# usage: logging_fake_timer ROOT NOMBRE EXECSTART
logging_fake_timer() {
  local dir="$1/etc/systemd/system"
  mkdir -p "$dir"
  : >"$dir/$2.timer"
  printf '[Service]\nExecStart=%s\n' "$3" >"$dir/$2.service"
}

test_logging_fedsec_timer_is_scheduled() {
  local root="$WORK/lg-timer" out
  mkdir -p "$root/etc"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_schedule)
  assert_contains "timer: sin nada programado => INFO" "[INFO] fedsec audit no esta programado" "$out"
  assert_contains "timer: el INFO propone el timer de systemd" "fedsec-audit.timer" "$out"
  logging_fake_timer "$root" otro "/usr/local/bin/otra-cosa"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_schedule)
  assert_contains "timer: un timer ajeno no cuenta" "[INFO] fedsec audit no esta programado" "$out"
  logging_fake_timer "$root" fedsec-audit "/opt/fedsec/bin/fedsec audit --problems --save"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_schedule)
  assert_contains "timer: fedsec-audit.timer habilitado => PASS" \
    "[PASS] fedsec audit esta programado (timer de systemd)" "$out"
}

test_logging_cron_still_works() {
  local root="$WORK/lg-cron" out
  mkdir -p "$root/etc/cron.weekly"
  printf '#!/bin/sh\n/opt/fedsec/bin/fedsec audit\n' >"$root/etc/cron.weekly/fedsec"
  chmod 0644 "$root/etc/cron.weekly/fedsec"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_schedule)
  assert_contains "cron: script sin +x (run-parts lo salta) => INFO" "[INFO] fedsec audit no esta programado" "$out"
  chmod 0755 "$root/etc/cron.weekly/fedsec"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_schedule)
  assert_contains "cron: cron.weekly/fedsec => sigue valiendo como alternativa" \
    "[PASS] fedsec audit esta programado (cron)" "$out"
}

test_logging_aide_recommends_fedora_package() {
  local root="$WORK/lg-aide" out
  mkdir -p "$root/etc" "$root/usr/bin"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_integrity)
  assert_contains "AIDE: ausente => INFO con el paquete de Fedora" "dnf5 install aide" "$out"
  assert_eq "AIDE: ya no se habla de SlackBuilds" 0 "$(grep -c 'SlackBuilds' <<<"$out" || true)"
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_VARIANT=fedora-atomic logging_audit_integrity)
  assert_contains "AIDE: en la atomica va en el sistema, no en un toolbox" "rpm-ostree install aide" "$out"
  assert_eq "AIDE: no se recomienda un toolbox" 0 "$(grep -c 'toolbox run' <<<"$out" || true)"
  install -m 0755 /dev/null "$root/usr/bin/aide"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_integrity)
  assert_contains "AIDE: instalado sin base => WARN" "[WARN] AIDE instalado pero sin base de datos" "$out"
  mkdir -p "$root/var/lib/aide"
  : >"$root/var/lib/aide/aide.db.gz"
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_VARIANT=fedora-atomic logging_audit_integrity)
  assert_contains "AIDE: con base => PASS" "[PASS] AIDE instalado y con base de datos" "$out"
  assert_contains "AIDE: en la atomica la base se limita a /etc y /var" \
    "limita aide.conf a /etc, /usr/local, /opt y /var/lib/fedsec" "$out"
}

test_logging_auditd_uses_systemd() {
  local root="$WORK/lg-auditd" out
  mkdir -p "$root/etc/systemd/system/timers.target.wants" "$root/usr/sbin" "$root/etc/audit/rules.d"
  install -m 0755 /dev/null "$root/usr/sbin/auditd"
  printf -- '-D\n' >"$root/etc/audit/rules.d/50-fedsec.rules"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_auditd)
  assert_contains "auditd: service sin habilitar => WARN" "[WARN] auditd instalado pero no arranca" "$out"
  assert_contains "auditd: el arreglo es systemctl enable" "systemctl enable --now auditd" "$out"
  : >"$root/etc/systemd/system/auditd.service"
  ln -s ../auditd.service "$root/etc/systemd/system/timers.target.wants/auditd.service"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_auditd)
  assert_contains "auditd: habilitado => PASS" "[PASS] auditd arranca con el sistema (auditd.service)" "$out"
  assert_eq "auditd: nada de rc.auditd" 0 "$(grep -c 'rc.auditd' <<<"$out" || true)"
}

test_logging_no_slackware_leftovers() {
  local bad
  bad=$(grep -nE '/etc/rc\.d|rc\.syslog|rc\.rsyslogd|SlackBuilds|/var/log/syslog|/etc/syslog\.conf' \
    "$PROJECT/lib/logging.sh" | grep -v '^[0-9]*: *#' || true)
  assert_eq "logging: cero referencias a Slackware fuera de comentarios" "" "$bad"
  bad=$(grep -nE '/etc/rc\.d|rc\.syslog' "$PROJECT/configs/audit-rules" | grep -v '^[0-9]*: *#' || true)
  assert_eq "audit-rules: cero /etc/rc.d" "" "$bad"
  bad=$(grep -nE 'rc\.d|/var/log/syslog' "$PROJECT/configs/fedsec-cron" | grep -v '^[0-9]*: *#' || true)
  assert_eq "fedsec-cron: cero rc.d y cero /var/log/syslog" "" "$bad"
}

test_logging_audit_rules_are_fedora() {
  local rules="$PROJECT/configs/audit-rules"
  assert_contains "audit-rules: vigila las unidades de systemd" "-w /etc/systemd/system -p wa -k fedsec-arranque" "$(cat "$rules")"
  assert_contains "audit-rules: vigila las CA de confianza" "-w /etc/pki/ca-trust -p wa -k fedsec-cripto" "$(cat "$rules")"
  assert_contains "audit-rules: vigila las politicas criptograficas" "-w /etc/crypto-policies -p wa -k fedsec-cripto" "$(cat "$rules")"
  assert_contains "audit-rules: vigila SELinux" "-w /etc/selinux -p wa -k fedsec-selinux" "$(cat "$rules")"
  assert_contains "audit-rules: vigila lo de fedsec" "-w /var/lib/fedsec -p wa -k fedsec-propio" "$(cat "$rules")"
  assert_contains "audit-rules: el socket de Docker es /run/docker.sock" "-w /run/docker.sock -k fedsec-docker" "$(cat "$rules")"
  assert_eq "audit-rules: vacia antes de cargar" 1 "$(grep -cx -- '-D' "$rules" || true)"
  assert_eq "audit-rules: nada de Docker de Slackware" 0 "$(grep -cE 'rc\.docker|default/docker' "$rules" || true)"
}

test_logging_audit_rules_drop_missing_parents() {
  local root="$WORK/lg-gen" rules
  mkdir -p "$root/etc/selinux" "$root/etc/ssh"
  rules=$(FEDSEC_SYSROOT="$root" logging_audit_rules x "$PROJECT/configs")
  assert_contains "generador: /etc/selinux existe => se vigila" "-w /etc/selinux" "$rules"
  assert_contains "generador: /etc/ssh existe => se vigila su sshd_config.d" "-w /etc/ssh/sshd_config.d" "$rules"
  assert_eq "generador: /etc/pki no existe => se quita su vigilancia" 0 "$(grep -c '/etc/pki/ca-trust' <<<"$rules" || true)"
  assert_eq "generador: /root no existe => se quita la de /root/.ssh" 0 "$(grep -c '/root/.ssh' <<<"$rules" || true)"
  assert_contains "generador: el padre de /etc/crypto-policies es /etc, que si existe => se queda" \
    "-w /etc/crypto-policies" "$rules"
  assert_contains "generador: las de llamadas al sistema no se filtran" "-S execve -C uid!=euid -F euid=0" "$rules"
  assert_eq "generador: sin /usr/bin => se quita la de podman (-F path=)" 0 "$(grep -c 'path=/usr/bin/podman' <<<"$rules" || true)"
  assert_eq "generador: sin /etc/tuned => se quitan sus never" 0 "$(grep -c 'never,exit' <<<"$rules" || true)"
  assert_contains "generador: /etc/tuned cuelga de /etc => se vigila" "-w /etc/tuned -p wa -k fedsec-servicios" "$rules"
  mkdir -p "$root/usr/bin" "$root/etc/tuned"
  rules=$(FEDSEC_SYSROOT="$root" logging_audit_rules x "$PROJECT/configs")
  assert_contains "generador: con /usr/bin => podman como root" \
    "-a always,exit -F path=/usr/bin/podman -F perm=x -F euid=0 -k fedsec-podman" "$rules"
  assert_contains "generador: con /usr/bin => run0" "-F path=/usr/bin/run0 -F perm=x -k fedsec-root" "$rules"
  assert_eq "generador: con /etc/tuned => los never de su estado" 5 "$(grep -c 'never,exit -F path=/etc/tuned/' <<<"$rules" || true)"
  assert_eq "generador: los never van antes que la vigilancia de /etc/tuned" \
    "-w /etc/tuned -p wa -k fedsec-servicios" "$(grep -A1 'path=/etc/tuned/bootcmdline' <<<"$rules" | tail -n1)"
}

test_logging_audit_rules_podman_firewall_services() {
  local rules
  rules=$(cat "$PROJECT/configs/audit-rules")
  assert_contains "audit-rules: configuracion de podman y Quadlet" "-w /etc/containers -p wa -k fedsec-podman" "$rules"
  assert_contains "audit-rules: rangos rootless" "-w /etc/subuid -p wa -k fedsec-cuentas" "$rules"
  assert_contains "audit-rules: firewalld permanente" "-w /etc/firewalld -p wa -k fedsec-firewall" "$rules"
  assert_contains "audit-rules: quien usa firewall-cmd" "-F path=/usr/bin/firewall-cmd -F perm=x -F auid!=unset -k fedsec-firewall" "$rules"
  assert_contains "audit-rules: NetworkManager" "-w /etc/NetworkManager -p wa -k fedsec-red" "$rules"
  assert_contains "audit-rules: polkit" "-w /etc/polkit-1 -p wa -k fedsec-privilegios" "$rules"
  assert_contains "audit-rules: repos y remotos de ostree" "-w /etc/ostree -p wa -k fedsec-paquetes" "$rules"
  assert_contains "audit-rules: Plasma Login" "-w /etc/plasmalogin.conf -p wa -k fedsec-sesion" "$rules"
  assert_contains "audit-rules: las reglas de auditd" "-w /etc/audit -p wa -k fedsec-registro" "$rules"
  assert_contains "audit-rules: saltos de hora" "-S settimeofday,clock_settime -k fedsec-tiempo" "$rules"
  assert_eq "audit-rules: nada bajo /run salvo el socket de Docker" "-w /run/docker.sock -k fedsec-docker" \
    "$(grep -E '^-[wa].*[ =]/run/' "$PROJECT/configs/audit-rules")"
  assert_eq "audit-rules: toda regla que anota termina en una clave fedsec-" 0 \
    "$(grep -E '^-' "$PROJECT/configs/audit-rules" | grep -cvE '^-D$|^-b [0-9]+$|^-c$|^-a never,exit|-k fedsec-[a-z-]+$' || true)"
  assert_eq "audit-rules: ninguna regla en la lista task (anularia el resto)" 0 \
    "$(grep -cE "$LOGGING_TASK_NEVER_RE|^-[aA][[:space:]]+[a-z]+,task|^-[aA][[:space:]]+task," "$PROJECT/configs/audit-rules" || true)"
  assert_eq "audit-rules: ninguna regla duplicada" "" "$(grep -E '^-' "$PROJECT/configs/audit-rules" | sort | uniq -d)"
}

test_logging_audit_task_never() {
  local root="$WORK/lg-never" out
  mkdir -p "$root/usr/sbin" "$root/etc/audit/rules.d"
  install -m 0755 /dev/null "$root/usr/sbin/auditd"
  printf -- '-D\n' >"$root/etc/audit/rules.d/50-fedsec.rules"
  printf -- '-D\n-b 8192\n' >"$root/etc/audit/rules.d/audit.rules"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_auditd)
  assert_eq "auditd: sin task,never => nada que avisar" 0 "$(grep -c 'task,never' <<<"$out" || true)"
  assert_contains "auditd: sin task,never las reglas cuentan" "[PASS] reglas de fedsec para auditd instaladas" "$out"
  printf -- '-D\n-a task,never\n' >"$root/etc/audit/rules.d/audit.rules"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_auditd)
  assert_contains "auditd: -a task,never => FAIL" '[FAIL] las reglas de fedsec para auditd no anotan nada: audit.rules en /etc/audit/rules.d tiene "-a task,never"' "$out"
  assert_contains "auditd: tambien las vigilancias de ficheros" "vigilancias de ficheros (-w) incluidas" "$out"
  assert_contains "auditd: el de Fedora lo arregla fedsec" "fedsec install --apply auditd la comenta" "$out"
  assert_contains "auditd: hay que reiniciar" "augenrules --load y reinicia" "$out"
  assert_eq "auditd: con task,never las reglas no se dan por buenas" 0 "$(grep -c '\[PASS\] reglas de fedsec' <<<"$out" || true)"
  printf -- '-A never,task\n' >"$root/etc/audit/rules.d/audit.rules"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_auditd)
  assert_contains "auditd: -A never,task tambien" "[FAIL] las reglas de fedsec para auditd no anotan nada" "$out"
  printf -- '## -a never,task comentado\n' >"$root/etc/audit/rules.d/audit.rules"
  printf -- '-a task,never -F uid=0\n' >"$root/etc/audit/rules.d/10-propio.rules"
  printf -- '-a task,never\n' >"$root/etc/audit/rules.d/10-sin-cargar.txt"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_auditd)
  assert_contains "auditd: en otro fichero, se dice cual" "comenta esa linea en /etc/audit/rules.d/{10-propio.rules}" "$out"
  assert_eq "auditd: comentado o fuera de *.rules no cuenta" "10-propio.rules" "$(FEDSEC_SYSROOT="$root" logging_task_never_files)"
}

# Fedora 45 (audit 4.2.2) crea rules.d/audit.rules con su 10-no-audit.rules:
# "fedsec install auditd" comenta el task,never, y restore lo devuelve
test_logging_install_auditd_untask() {
  local root="$WORK/lg-untask" out fedora
  rm -rf "$root"
  mkdir -p "$root/usr/sbin" "$root/etc/audit/rules.d"
  install -m 0755 /dev/null "$root/usr/sbin/auditd"
  printf '%s\n' '## This set of rules is to negate the performance effects of the audit system' \
    '## by preventing syscall auditing to work.' '' '## First rule - delete all' '-D' '' \
    '## This suppresses syscall auditing for all tasks.' '-a task,never' >"$root/etc/audit/rules.d/audit.rules"
  chmod 0640 "$root/etc/audit/rules.d/audit.rules"
  fedora=$(cat "$root/etc/audit/rules.d/audit.rules")

  out=$("$FEDSEC" --root "$root" diff auditd 2>&1)
  assert_contains "install auditd: diff ensena la linea comentada" "+#-a task,never" "$out"
  "$FEDSEC" --root "$root" install --apply auditd >/dev/null 2>&1
  out=$(cat "$root/etc/audit/rules.d/audit.rules")
  assert_contains "install auditd: task,never comentado" $'antes:\n#-a task,never' "$out"
  assert_eq "install auditd: ninguna linea activa de task,never" "" "$(FEDSEC_SYSROOT="$root" logging_task_never_files)"
  assert_eq "install auditd: el resto de audit.rules igual" "$(grep -v 'task,never' <<<"$fedora")" \
    "$(grep -v -e 'task,never' -e '^# \[fedsec\]' <<<"$out")"
  assert_eq "install auditd: conserva el modo de audit.rules" 640 "$(stat -c %a "$root/etc/audit/rules.d/audit.rules")"
  assert_contains "install auditd: cola de 8192 eventos" $'\n-b 8192\n' "$(cat "$root/etc/audit/rules.d/50-fedsec.rules")"
  out=$(FEDSEC_SYSROOT="$root" logging_audit_auditd)
  assert_contains "install auditd: las reglas ya cuentan" "[PASS] reglas de fedsec para auditd instaladas" "$out"
  assert_eq "install auditd: sin FAIL" 0 "$(grep -c '\[FAIL\]' <<<"$out" || true)"

  out=$("$FEDSEC" --root "$root" install --apply auditd 2>&1)
  assert_contains "install auditd: otra vez no cambia nada" "Nada que cambiar" "$out"

  "$FEDSEC" --root "$root" restore auditd >/dev/null 2>&1
  assert_eq "restore auditd: audit.rules de Fedora como estaba" "$fedora" "$(cat "$root/etc/audit/rules.d/audit.rules")"
  assert_eq "restore auditd: sin las reglas de fedsec" 0 "$([[ -e $root/etc/audit/rules.d/50-fedsec.rules ]] && echo 1 || echo 0)"

  # Sin audit.rules (RHEL, o borrado): no se crea
  rm -f "$root/etc/audit/rules.d/audit.rules"
  "$FEDSEC" --root "$root" install --apply auditd >/dev/null 2>&1
  assert_eq "install auditd: sin audit.rules no se crea" 0 "$([[ -e $root/etc/audit/rules.d/audit.rules ]] && echo 1 || echo 0)"
}

test_logging_systemd_units_are_valid() {
  local dir="$WORK/lg-units" out rc=0
  local -a files=("$PROJECT/configs/fedsec-audit.service" "$PROJECT/configs/fedsec-audit.timer")
  command -v systemd-analyze >/dev/null 2>&1 || return 0
  mkdir -p "$dir"
  # /opt/fedsec/bin/fedsec no existe en el contenedor de pruebas: verify se
  # quejaria solo de eso, asi que se cambia por un binario que si esta
  sed 's|^ExecStart=/opt/fedsec/bin/fedsec|ExecStart=/bin/true|' \
    "$PROJECT/configs/fedsec-audit.service" >"$dir/fedsec-audit.service"
  cp "$PROJECT/configs/fedsec-audit.timer" "$dir/fedsec-audit.timer"
  out=$(systemd-analyze verify "$dir/fedsec-audit.timer" "$dir/fedsec-audit.service" 2>&1) || rc=$?
  assert_eq "systemd: el .timer y el .service son validos (systemd-analyze verify)" 0 "$rc"
  assert_eq "systemd: verify no se queja de nada" "" "$out"
  assert_eq "systemd: el timer es semanal" "weekly" "$(sed -n 's/^OnCalendar=//p' "${files[1]}")"
  assert_contains "systemd: el timer se recupera si el equipo estaba apagado" "Persistent=true" \
    "$(cat "${files[1]}")"
  assert_contains "systemd: el servicio escribe en /var/log/fedsec.log" \
    "StandardOutput=append:/var/log/fedsec.log" "$(cat "${files[0]}")"
  assert_contains "systemd: el servicio corre como root" "User=root" "$(cat "${files[0]}")"
  assert_contains "systemd: el informe no queda legible por todos" "UMask=0077" "$(cat "${files[0]}")"
}

# Fedora pasa los volcados a systemd-coredump: lo que manda es su Storage=
test_logging_systemd_coredump_storage() {
  local root="$WORK/coredump" out
  mkdir -p "$root/proc/sys/kernel" "$root/etc/systemd/coredump.conf.d" "$root/etc/security"
  printf '|/usr/lib/systemd/systemd-coredump %%P %%u %%g %%s %%t %%c %%h\n' >"$root/proc/sys/kernel/core_pattern"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_PROC_SYS="$root/proc/sys" FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 logging_audit_cores)
  assert_contains "coredump: de serie los guarda en disco => INFO" \
    "systemd-coredump guarda los volcados en /var/lib/systemd/coredump (Storage=external" "$out"
  printf '[Coredump]\nStorage=none\n' >"$root/etc/systemd/coredump.conf.d/50-local.conf"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_PROC_SYS="$root/proc/sys" FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 logging_audit_cores)
  assert_contains "coredump: Storage=none => PASS" "[PASS] systemd-coredump no guarda volcados" "$out"
}

# Los drop-ins de /usr/lib/systemd cuentan, por nombre de fichero, y uno de
# /etc con el mismo nombre tapa al de /usr/lib
test_logging_dropins_order() {
  local root="$WORK/lg-dropins"
  rm -rf "$root"
  mkdir -p "$root/etc/systemd/journald.conf.d" "$root/usr/lib/systemd/journald.conf.d"
  printf '[Journal]\nSystemMaxUse=4G\n' >"$root/etc/systemd/journald.conf"
  printf '[Journal]\nSystemMaxUse=1G\n' >"$root/etc/systemd/journald.conf.d/50-fedsec.conf"
  assert_eq "journald: el drop-in de /etc pisa a journald.conf" 1G "$(FEDSEC_SYSROOT=$root logging_journald_get SystemMaxUse)"
  printf '[Journal]\nSystemMaxUse=8G\n' >"$root/usr/lib/systemd/journald.conf.d/60-vendor.conf"
  assert_eq "journald: un drop-in de /usr/lib posterior por nombre gana" 8G "$(FEDSEC_SYSROOT=$root logging_journald_get SystemMaxUse)"
  printf '[Journal]\n' >"$root/etc/systemd/journald.conf.d/60-vendor.conf"
  assert_eq "journald: uno de /etc con el mismo nombre tapa al de /usr/lib" 1G "$(FEDSEC_SYSROOT=$root logging_journald_get SystemMaxUse)"
}

# "fedsec install journald coredump": drop-ins propios, auditados y reversibles
test_logging_install_journald_coredump() {
  local root="$WORK/lg-install" out
  rm -rf "$root"
  mkdir -p "$root/usr/lib/systemd/system" "$root/var/log/journal"
  : >"$root/usr/lib/systemd/system/systemd-journald.service"
  : >"$root/usr/lib/systemd/system/systemd-coredump.socket"
  out=$("$FEDSEC" --root "$root" install --apply journald coredump 2>&1)
  assert_eq "install journald: el drop-in es el de configs/" "$(cat "$PROJECT/configs/journald-fedsec.conf")" \
    "$(cat "$root/etc/systemd/journald.conf.d/50-fedsec.conf")"
  assert_eq "install coredump: el drop-in es el de configs/" "$(cat "$PROJECT/configs/coredump-fedsec.conf")" \
    "$(cat "$root/etc/systemd/coredump.conf.d/50-fedsec.conf")"
  out=$(FEDSEC_SYSROOT=$root logging_audit_journald)
  assert_contains "install journald: Storage=persistent" "[PASS] journald guarda los registros en disco (Storage=persistent)" "$out"
  assert_contains "install journald: acotado" "[PASS] journald acotado a 1G (SystemMaxUse)" "$out"
  assert_contains "install coredump: Storage=none" "[PASS] systemd-coredump no guarda volcados" "$(FEDSEC_SYSROOT=$root logging_audit_coredump)"
  "$FEDSEC" --root "$root" restore journald coredump >/dev/null 2>&1
  assert_eq "restore journald coredump: sin los drop-ins" 0 \
    "$([[ -e $root/etc/systemd/journald.conf.d/50-fedsec.conf || -e $root/etc/systemd/coredump.conf.d/50-fedsec.conf ]] && echo 1 || echo 0)"
  # sin systemd-coredump no hay nada que configurar
  rm -rf "$root"
  mkdir -p "$root/etc"
  out=$("$FEDSEC" --root "$root" install --apply coredump 2>&1)
  assert_contains "install coredump: sin systemd-coredump no se escribe" "systemd-coredump no esta instalado" "$out"
}

# Los valores de los drop-ins de configs/ los entiende systemd: unidades de
# tiempo y tamano validas (journald ignora en silencio una linea mal escrita)
test_logging_dropins_values_are_valid() {
  local bad
  bad=$(grep -hE '^[A-Za-z]+=' "$PROJECT/configs/journald-fedsec.conf" "$PROJECT/configs/coredump-fedsec.conf" |
    grep -vxE 'Storage=(persistent|none)|Compress=yes|(System|Runtime)Max(Use|FileSize)=[0-9]+[KMG]|MaxRetentionSec=[0-9]+(year|month|week|day)|ProcessSizeMax=0' || true)
  assert_eq "journald/coredump: solo claves y valores conocidos" "" "$bad"
  assert_contains "journald: el tope que dice la documentacion" "SystemMaxUse=1G" "$(cat "$PROJECT/configs/journald-fedsec.conf")"
}
