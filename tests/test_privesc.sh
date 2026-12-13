# shellcheck shell=bash
# Tests de lib/privesc.sh en Fedora: lo que root ejecuta ya no son scripts de
# arranque, sino unidades de systemd, tareas de cron y modulos PAM. Lo carga
# run.sh (o tests/test_*.sh con un runner propio).

# usage: tp_tree ROOT -> estructura minima de un Fedora, toda de este usuario y
# con permisos cerrados (FEDSEC_OWNER_UID=$(id -u) en las llamadas)
tp_tree() {
  local dir
  for dir in etc etc/systemd etc/systemd/system etc/cron.d etc/pam.d etc/sudoers.d \
    usr usr/local usr/local/bin home; do
    mkdir -p "$1/$dir"
    chmod 755 "$1/$dir"
  done
}

# usage: tp_root_runs ROOT -> auditoria de lo que root ejecuta en esa raiz
tp_root_runs() {
  FEDSEC_SYSROOT="$1" FEDSEC_OWNER_UID="$(id -u)" privesc_audit_root_runs
}

test_privesc_unit_exec_en_ruta_escribible() {
  local root="$WORK/tp-exec" out
  tp_tree "$root"
  mkdir -p "$root/home/ana/bin"
  chmod 700 "$root/home/ana"
  printf '#!/bin/sh\n' >"$root/home/ana/bin/backup.sh"
  chmod 777 "$root/home/ana/bin/backup.sh"
  printf '[Service]\nExecStart=/home/ana/bin/backup.sh --diario\n' >"$root/etc/systemd/system/backup.service"
  chmod 644 "$root/etc/systemd/system/backup.service"

  out=$(tp_root_runs "$root")
  assert_contains "privesc: ExecStart en ruta escribible => FAIL" "/home/ana/bin/backup.sh" "$out"
  assert_contains "privesc: lo dice como ejecucion de root" "unidades de systemd o tareas de cron que ejecutan rutas" "$out"

  chmod 755 "$root/home/ana/bin/backup.sh"
  out=$(tp_root_runs "$root")
  assert_contains "privesc: lo mismo con permisos de root => PASS" \
    "[PASS] systemd, cron y PAM: solo root cambia lo que root ejecuta" "$out"
}

test_privesc_unit_entorno_y_directorio() {
  local root="$WORK/tp-unit" out
  tp_tree "$root"
  mkdir -p "$root/etc/sysconfig" "$root/var/lib/app"
  chmod 755 "$root/etc/sysconfig"
  printf 'OPTS=-x\n' >"$root/etc/sysconfig/app"
  chmod 666 "$root/etc/sysconfig/app"
  chmod 775 "$root/var/lib/app"
  printf '%s\n' '[Service]' 'EnvironmentFile=-/etc/sysconfig/app' 'WorkingDirectory=/var/lib/app' \
    'ExecStart=/bin/true' >"$root/etc/systemd/system/app.service"
  chmod 644 "$root/etc/systemd/system/app.service"

  out=$(tp_root_runs "$root")
  assert_contains "privesc: EnvironmentFile escribible => FAIL" "/etc/sysconfig/app" "$out"
  assert_contains "privesc: WorkingDirectory escribible => WARN" \
    "[WARN] unidades de systemd que trabajan en un directorio" "$out"
  assert_contains "privesc: el directorio de trabajo se nombra" "/var/lib/app" "$out"
}

test_privesc_cron_escribible() {
  local root="$WORK/tp-cron" out
  tp_tree "$root"
  printf '*/5 * * * * root /bin/true\n' >"$root/etc/cron.d/tarea"
  chmod 666 "$root/etc/cron.d/tarea"
  out=$(tp_root_runs "$root")
  assert_contains "privesc: cron.d escribible => FAIL" "/etc/cron.d/tarea" "$out"

  chmod 644 "$root/etc/cron.d/tarea"
  out=$(tp_root_runs "$root")
  assert_contains "privesc: cron.d 644 => PASS" \
    "[PASS] systemd, cron y PAM: solo root cambia lo que root ejecuta" "$out"
}

test_privesc_cron_ejecuta_script_escribible() {
  local root="$WORK/tp-cronscript" out
  tp_tree "$root"
  mkdir -p "$root/opt/copias"
  chmod 755 "$root/opt" "$root/opt/copias"
  printf '#!/bin/sh\n' >"$root/opt/copias/run.sh"
  chmod 666 "$root/opt/copias/run.sh"
  printf '5 3 * * * root /opt/copias/run.sh >/dev/null 2>&1\n' >"$root/etc/cron.d/copias"
  chmod 644 "$root/etc/cron.d/copias"

  out=$(tp_root_runs "$root")
  assert_contains "privesc: la ruta que ejecuta cron se comprueba" "/opt/copias/run.sh" "$out"
}

test_privesc_pam_escribible() {
  local root="$WORK/tp-pam" out
  tp_tree "$root"
  printf 'auth include system-auth\n' >"$root/etc/pam.d/su"
  chmod 666 "$root/etc/pam.d/su"
  out=$(tp_root_runs "$root")
  assert_contains "privesc: modulo PAM escribible => FAIL" "/etc/pam.d/su" "$out"
}

test_privesc_sudoers_sin_use_pty() {
  local root="$WORK/tp-sudo" out
  mkdir -p "$root/etc/sudoers.d"
  chmod 755 "$root/etc/sudoers.d"
  printf 'root ALL=(ALL) ALL\n#includedir /etc/sudoers.d\n' >"$root/etc/sudoers"
  chmod 440 "$root/etc/sudoers"

  out=$(FEDSEC_SYSROOT="$root" FEDSEC_OWNER_UID="$(id -u)" privesc_audit_sudo)
  # use_pty viene de serie desde sudo 1.9.14: su ausencia no es un aviso
  assert_eq "privesc: sudoers sin use_pty no lo pide (de serie en sudo >= 1.9.14)" 0 \
    "$(grep -c 'falta en Defaults: use_pty' <<<"$out" || true)"
  assert_contains "privesc: sin NOPASSWD => PASS" "[PASS] sudo siempre pide contrasena" "$out"

  chmod 640 "$root/etc/sudoers"
  printf 'Defaults use_pty, logfile=/var/log/sudo.log, secure_path="/usr/sbin:/usr/bin"\n' >>"$root/etc/sudoers"
  chmod 440 "$root/etc/sudoers"
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_OWNER_UID="$(id -u)" privesc_audit_sudo)
  assert_contains "privesc: use_pty, registro y secure_path => PASS" \
    "[PASS] sudo con use_pty, registro y secure_path" "$out"
  assert_eq "privesc: con Defaults completos no queda WARN de sudo" 0 \
    "$(grep -c 'a sudo le falta' <<<"$out" || true)"
}

test_privesc_spool_cron_usuarios() {
  local root="$WORK/tp-spool" out
  tp_tree "$root"
  mkdir -p "$root/var/spool/cron"
  chmod 700 "$root/var/spool/cron"
  printf '1 1 * * * /bin/true\n' >"$root/var/spool/cron/ana"
  chmod 600 "$root/var/spool/cron/ana"
  out=$(tp_root_runs "$root")
  assert_contains "privesc: cron propio de un usuario => INFO" "usuarios con tareas de cron propias" "$out"
  assert_contains "privesc: y lo nombra" "ana" "$out"
}

test_privesc_sin_restos_de_slackware() {
  local bad
  bad=$(grep -nE '/etc/rc\.d|rc\.local|rc\.local_shutdown|SU_WHEEL_ONLY|system_login_defs_get|users de Slackware' \
    "$PROJECT/lib/privesc.sh" || true)
  assert_eq "privesc: sin rc.d, rc.local, SU_WHEEL_ONLY ni login.defs" "" "$bad"
}

# Fedora: system-auth y password-auth son enlaces ABSOLUTOS a /etc/authselect
test_privesc_pam_authselect_symlinks() {
  local root="$WORK/tp-pam" out
  mkdir -p "$root/etc/pam.d" "$root/etc/authselect"
  printf 'auth required pam_faillock.so preauth\npassword requisite pam_pwquality.so local_users_only\n' \
    >"$root/etc/authselect/system-auth"
  ln -s /etc/authselect/system-auth "$root/etc/pam.d/system-auth"
  out=$(FEDSEC_SYSROOT="$root" privesc_audit_login)
  assert_contains "privesc: faillock via enlace de authselect => PASS" "[PASS] bloqueo tras intentos fallidos" "$out"
  assert_contains "privesc: pwquality via enlace de authselect => PASS" "[PASS] se exige calidad" "$out"

  : >"$root/etc/authselect/system-auth"
  out=$(FEDSEC_SYSROOT="$root" privesc_audit_login)
  assert_contains "privesc: sin faillock, el consejo es authselect" "authselect enable-feature with-faillock" "$out"
}
