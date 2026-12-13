# shellcheck shell=bash
# Registro, integridad y volcados de memoria. Solo lectura.
# En Fedora el registro es systemd-journald; rsyslog es opcional y, si esta,
# ademas escribe los ficheros de texto de siempre (/var/log/secure...).
# Depende de system_check_mode (lib/system.sh), loose_paths (lib/common.sh),
# kconfig_load (lib/kconfig.sh) y platform_is_atomic/svc_exists/svc_enabled/
# svc_unit_file (lib/platform.sh).

# usage: logging_syslog_keeps_authpriv FICHERO -> 0 si alguna regla guarda
# authpriv: un selector con authpriv o "*" (authpriv.*, authpriv.notice,
# auth,authpriv.*, *.*) que un ".none" posterior de la misma regla no anule
# ("*.info;authpriv.none" lo excluye). Une las lineas que acaban en "\".
logging_syslog_keeps_authpriv() {
  awk '
    /^[[:space:]]*#/ { next }
    {
      line = $0
      if (rule != "") sub(/^[[:space:]]+/, "", line)
      rule = rule line
    }
    /\\$/ { sub(/\\$/, "", rule); next }
    {
      sel = rule; rule = ""
      sub(/^[[:space:]]+/, "", sel); sub(/[[:space:]].*/, "", sel)
      n = split(sel, parts, ";"); keeps = 0
      for (i = 1; i <= n; i++) {
        dot = index(parts[i], ".")
        if (!dot) continue
        fac = "," substr(parts[i], 1, dot - 1) ","
        prio = substr(parts[i], dot + 1)
        if (fac !~ /,(authpriv|\*),/ || prio ~ /^!/) continue
        keeps = (prio != "none")
      }
      if (keeps) found = 1
    }
    END { exit !found }' "$1"
}

# usage: logging_journald_confs -> ficheros de journald en orden de lectura
# (journald.conf y luego journald.conf.d/*.conf por orden alfabetico)
logging_journald_confs() {
  local dir
  dir=$(sysroot_path /etc/systemd)
  if [[ -r "$dir/journald.conf" ]]; then
    printf '%s\n' "$dir/journald.conf"
  fi
  { compgen -G "$dir/journald.conf.d/*.conf" || true; } | sort
}

# usage: logging_journald_get CLAVE -> valor efectivo en journald: el ultimo
# fichero que fija la clave gana. Vacio si nadie la fija (vale el de serie).
logging_journald_get() {
  local file value=''
  while IFS= read -r file; do
    grep -qE "^[[:space:]]*$1[[:space:]]*=" "$file" || continue
    value=$(shell_conf_get "$file" "$1")
  done < <(logging_journald_confs)
  printf '%s\n' "$value"
}

# usage: logging_audit_journald -> donde y cuanto guarda systemd-journald:
# Storage=auto solo escribe en /var/log/journal si ese directorio ya existe
logging_audit_journald() {
  local storage maxuse forward
  storage=$(logging_journald_get Storage)
  case "${storage:-auto}" in
    persistent)
      report_pass "journald guarda los registros en disco (Storage=persistent): sobreviven al reinicio"
      ;;
    volatile | none)
      report_fail "journald no guarda nada en disco (Storage=$storage): tras reiniciar no queda rastro de lo que paso ni de quien entro"
      ;;
    *)
      # auto (el valor de serie) escribe en /var/log/journal SOLO si el
      # directorio existe: con el, es persistente de hecho
      if [[ -d "$(sysroot_path /var/log/journal)" ]]; then
        report_pass "journald guarda en /var/log/journal (Storage=auto y el directorio existe; mejor Storage=persistent, que no depende de eso)"
      else
        report_warn "journald con Storage=auto y sin /var/log/journal: los registros se pierden al reiniciar (Storage=persistent en /etc/systemd/journald.conf.d/)"
      fi
      ;;
  esac
  maxuse=$(logging_journald_get SystemMaxUse)
  if [[ -n "$maxuse" ]]; then
    report_pass "journald acotado a $maxuse (SystemMaxUse)"
  else
    report_info "journald sin SystemMaxUse: vale el tope de serie de systemd (10% del sistema de ficheros, maximo 4G). Fijalo en /etc/systemd/journald.conf.d/ si quieres otro"
  fi
  # reenviar a syslog sin rsyslog no rompe nada: escribe en un socket vacio
  forward=$(logging_journald_get ForwardToSyslog)
  [[ "$forward" == yes ]] || return 0
  if svc_exists rsyslog.service; then
    report_pass "journald reenvia a rsyslog (ForwardToSyslog=yes)"
  else
    report_info "ForwardToSyslog=yes sin rsyslog instalado: journald escribe en un socket que nadie lee (sobra, pero no rompe nada)"
  fi
}

# usage: logging_audit_syslog -> rsyslog es OPCIONAL en Fedora: journald ya
# registra todo. Sin /etc/rsyslog.conf no es un fallo.
logging_audit_syslog() {
  local conf
  conf=$(sysroot_path /etc/rsyslog.conf)
  if [[ ! -r "$conf" ]]; then
    report_info "sin rsyslog: el registro es systemd-journald (journalctl -u sshd -u sudo; journalctl -p warning -b). No hace falta instalar nada"
    return 0
  fi
  if logging_syslog_keeps_authpriv "$conf"; then
    report_pass "rsyslog guarda authpriv (accesos, su, sudo) segun /etc/rsyslog.conf"
  else
    report_warn "/etc/rsyslog.conf no guarda authpriv: los accesos y los cambios de usuario no quedan en /var/log/secure"
  fi
  if svc_enabled rsyslog.service; then
    report_pass "rsyslog arranca con el sistema (rsyslog.service)"
  else
    report_warn "rsyslog instalado pero rsyslog.service no arranca con el sistema: systemctl enable --now rsyslog"
  fi
}

# usage: logging_audit_files -> quien rota los logs y permisos de los ficheros
# de texto. /var/log/secure y /var/log/messages solo existen con rsyslog: si no
# estan, system_check_mode no dice nada.
logging_audit_files() {
  if svc_enabled logrotate.timer; then
    report_pass "logrotate activo (logrotate.timer de systemd)"
  elif [[ -x "$(sysroot_path /etc/cron.daily/logrotate)" ]]; then
    report_pass "logrotate activo (cron.daily)"
  else
    report_warn "logrotate no se ejecuta (ni logrotate.timer ni /etc/cron.daily/logrotate): los logs crecen sin limite y pueden llenar /var"
  fi
  system_check_mode /var/log/secure 640
  system_check_mode /var/log/messages 640
}

# usage: logging_audit_integrity -> AIDE esta en los repos de Fedora. En la
# atomica /usr es de solo lectura (lo cambia un despliegue entero), asi que la
# base solo tiene sentido para /etc y /var.
logging_audit_integrity() {
  if [[ -x "$(sysroot_path /usr/bin/aide)" || -x "$(sysroot_path /usr/sbin/aide)" ]]; then
    if compgen -G "$(sysroot_path /var/lib/aide)/aide.db*" >/dev/null; then
      report_pass "AIDE instalado y con base de datos"
      if platform_is_atomic; then
        report_info "en la atomica limita aide.conf a /etc, /usr/local, /opt y /var/lib/fedsec: /usr no cambia nunca (es de solo lectura) y meterlo hace la base enorme"
      fi
    else
      report_warn "AIDE instalado pero sin base de datos: aide --init (y copia aide.db.new.gz sobre aide.db.gz)"
    fi
  elif platform_is_atomic; then
    report_info "sin vigilancia de integridad: nada avisa si alguien cambia un binario del sistema (AIDE tiene que ir en el sistema, no en un toolbox: un contenedor no vigila al anfitrion. En la atomica: rpm-ostree install aide, reinicia y aide --init, con la base limitada a /etc, /var/usrlocal, /var/opt y /var/lib/fedsec)"
  else
    report_info "sin vigilancia de integridad: nada avisa si alguien cambia un binario del sistema (AIDE esta en los repos de Fedora: dnf5 install aide && aide --init)"
  fi
}

# usage: logging_coredump_get CLAVE -> valor efectivo en coredump.conf y sus
# drop-ins (/usr/lib y /etc; el ultimo que la fija gana). Vacio: el de serie.
logging_coredump_get() {
  local file value=''
  while IFS= read -r file; do
    [[ -r "$file" ]] || continue
    grep -qE "^[[:space:]]*$1[[:space:]]*=" "$file" || continue
    value=$(shell_conf_get "$file" "$1")
  done < <(
    printf '%s\n' "$(sysroot_path /etc/systemd/coredump.conf)"
    { compgen -G "$(sysroot_path /usr/lib/systemd/coredump.conf.d)/*.conf" || true
      compgen -G "$(sysroot_path /etc/systemd/coredump.conf.d)/*.conf" || true; } |
      awk -F/ '{ print $NF "\t" $0 }' | sort | cut -f2-
  )
  printf '%s\n' "$value"
}

# usage: logging_audit_coredump -> con systemd-coredump (lo de serie en Fedora)
# los volcados van a /var/lib/systemd/coredump, solo legibles por root, y los
# de cualquier proceso, servicios incluidos: limits.conf no los corta
logging_audit_coredump() {
  local storage
  storage=$(logging_coredump_get Storage)
  if [[ "${storage,,}" == none ]]; then
    report_pass "systemd-coredump no guarda volcados de memoria (Storage=none): solo deja la traza en el journal"
  else
    report_info "systemd-coredump guarda los volcados en /var/lib/systemd/coredump (Storage=${storage:-external}, solo root los lee): la memoria de un proceso que falle, con sus secretos, queda en disco unos dias. Si no depuras: Storage=none en /etc/systemd/coredump.conf.d/"
  fi
}

# usage: logging_audit_cores -> un volcado de un proceso de root contiene sus
# secretos; core_pattern con "|" ejecuta un programa como root
logging_audit_cores() {
  local file pattern dir limits
  file=$FEDSEC_PROC_SYS/kernel/core_pattern
  if has_runtime && [[ -r "$file" ]]; then
    IFS= read -r pattern <"$file" || true
    if [[ "$pattern" == \|*systemd-coredump* ]]; then
      logging_audit_coredump
    elif [[ "$pattern" == \|* ]]; then
      report_info "los volcados de memoria se pasan a un programa que corre como root: ${pattern#|}"
    elif [[ "$pattern" == /* ]] && dir=$(dirname "$pattern") && [[ -n $(loose_paths "$(sysroot_path "$dir")") ]]; then
      report_warn "core_pattern escribe en $dir, que otros usuarios pueden modificar"
    fi
  fi
  limits=$(sysroot_path /etc/security/limits.conf)
  if grep -qsE '^[[:space:]]*\*[[:space:]]+hard[[:space:]]+core[[:space:]]+0' "$limits" "$(sysroot_path /etc/security/limits.d)"/*.conf; then
    report_pass "volcados de memoria desactivados en las sesiones de usuario (hard core 0). limits.conf no se aplica a root ni a los servicios que arranca systemd (pam_limits solo actua al abrir sesion); los volcados de programas setuid los corta fs.suid_dumpable = 0 (90-local-sysctl.conf)"
  else
    report_info "volcados de memoria sin limite: si no depuras con cores, '* hard core 0' en /etc/security/limits.conf"
  fi
}

# usage: logging_timer_runs_fedsec -> 0 si un timer de systemd habilitado
# dispara fedsec. Mira el .service del mismo nombre que el .timer
# shortcut: no sigue Unit= a otro servicio; fedsec-audit.service es el caso real
logging_timer_runs_fedsec() {
  local file unit service
  local -a timers=()
  mapfile -t timers < <({
    compgen -G "$(sysroot_path /etc/systemd/system)/*.timer" || true
    compgen -G "$(sysroot_path /usr/lib/systemd/system)/*.timer" || true
  } | sort -u)
  for file in "${timers[@]}"; do
    unit=${file##*/}
    svc_enabled "$unit" || continue
    service=$(svc_unit_file "${unit%.timer}.service") || true
    if [[ -n "$service" ]] && grep -qsE '^[[:space:]]*ExecStart=.*fedsec' "$service"; then
      return 0
    fi
  done
  return 1
}

# usage: logging_cron_runs_fedsec -> 0 si algo ejecuta fedsec: un timer de
# systemd, una linea activa de cron.d o de un crontab, o un script EJECUTABLE
# de /etc/cron.* (run-parts se salta los que no lo son)
logging_cron_runs_fedsec() {
  local dir file
  logging_timer_runs_fedsec && return 0
  for dir in /etc/cron.d /var/spool/cron/crontabs; do
    dir=$(sysroot_path "$dir")
    if [[ -r "$dir" ]] && grep -rqsE '^[^#]*fedsec' "$dir"; then return 0; fi
  done
  for dir in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
    for file in "$(sysroot_path "$dir")"/*; do
      if [[ -f "$file" && -x "$file" ]] && grep -qsE '^[^#]*fedsec' "$file"; then return 0; fi
    done
  done
  return 1
}

# usage: logging_audit_schedule -> una auditoria que nadie repite no detecta cambios
logging_audit_schedule() {
  if logging_timer_runs_fedsec; then
    report_pass "fedsec audit esta programado (timer de systemd)"
  elif logging_cron_runs_fedsec; then
    report_pass "fedsec audit esta programado (cron)"
    logging_audit_cron_mail
  else
    report_info "fedsec audit no esta programado: un cambio pasaria desapercibido (fedsec install --apply cron, o el fedsec-audit.timer de systemd)"
  fi
}

# usage: logging_pid_alive PIDFILE -> 0 si ese proceso sigue en marcha
logging_pid_alive() {
  local pid
  [[ -r "$1" ]] && read -r pid <"$1" && [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  [[ -d "$FEDSEC_PROC/$pid" ]]
}

# usage: logging_mail_problem -> por que un correo a root no se entregaria
# ahora (vacio si se entregaria). Lo mismo que mail_ready en configs/fedsec-cron.
logging_mail_problem() {
  if [[ ! -x "$(sysroot_path /usr/bin/mail)" && ! -x "$(sysroot_path /bin/mail)" ]]; then
    printf 'no esta el programa mail\n'
  elif [[ -x "$(sysroot_path /usr/sbin/postdrop)" ]]; then
    logging_pid_alive "$(sysroot_path /var/spool/postfix/pid/master.pid)" ||
      printf 'Postfix esta instalado pero parado: el correo se queda en su cola\n'
  fi
}

# usage: logging_audit_cron_mail -> si el cron semanal de fedsec puede avisar
# por correo; si no, donde quedan sus avisos
logging_audit_cron_mail() {
  local problem
  [[ -e "$(sysroot_path /etc/cron.weekly/fedsec)" ]] && has_runtime || return 0
  problem=$(logging_mail_problem)
  [[ -n "$problem" ]] || return 0
  report_info "el cron semanal de fedsec no puede enviar correo ($problem): sus avisos quedan en el journal (logger -t fedsec) y el informe en /var/log/fedsec.log. Para recibirlo, Postfix solo local: fedsec install --apply postfix"
}

# Reglas de auditd que instala "fedsec install auditd"
readonly LOGGING_AUDIT_RULES=/etc/audit/rules.d/50-fedsec.rules

# usage: logging_auditd_installed -> 0 si esta auditd (paquete audit de Fedora)
logging_auditd_installed() {
  [[ -x "$(sysroot_path /sbin/auditd)" || -x "$(sysroot_path /usr/sbin/auditd)" ]]
}

# usage: logging_kernel_without_compat -> 0 solo si la config del kernel
# auditado se encuentra y no tiene CONFIG_COMPAT (sin llamadas de 32 bits)
logging_kernel_without_compat() {
  kconfig_load && ! kconfig_is COMPAT y
}

# usage: logging_audit_rules DESTINO CONFIGS -> generador de lib/install.sh:
# configs/audit-rules sin las vigilancias (-w o -F path=/dir=) cuyo directorio
# padre no existe aqui (auditctl pararia en ellas), ni las reglas b32 si el
# kernel no admite llamadas de 32 bits. El socket de Docker se vigila donde
# este /var/run si no es un enlace a /run.
logging_audit_rules() {
  local configs=$2 line path parent compat=1
  logging_kernel_without_compat && compat=0
  while IFS= read -r line || [[ -n "$line" ]]; do
    if ((!compat)) && [[ "$line" == *arch=b32* ]]; then continue; fi
    path=
    if [[ "$line" =~ ^-w[[:space:]]+([^[:space:]]+) ]]; then
      path=${BASH_REMATCH[1]}
    elif [[ "$line" =~ ^-a[[:space:]].*-F[[:space:]]+(path|dir)=([^[:space:]]+) ]]; then
      path=${BASH_REMATCH[2]}
    fi
    if [[ -n "$path" ]]; then
      if [[ "$path" == /run/docker.sock && -d "$(sysroot_path /var/run)" && ! -L "$(sysroot_path /var/run)" ]]; then
        line=${line/\/run\/docker.sock//var/run/docker.sock}
        path=/var/run/docker.sock
      fi
      parent=$(dirname "$path")
      [[ -d "$(sysroot_path "$parent")" ]] || continue
    fi
    printf '%s\n' "$line"
  done <"$configs/audit-rules"
}

# usage: logging_audit_task_never -> el audit.rules de Fedora traia hasta
# audit 3 "-a task,never", que deja a todos los procesos sin contexto de
# auditoria: las reglas de llamadas al sistema (-S, -F path=) no anotan nada.
# Una instalacion actualizada desde entonces puede conservarlo en rules.d/.
logging_audit_task_never() {
  local f
  for f in "$(sysroot_path /etc/audit/rules.d)"/*.rules; do
    [[ -r "$f" ]] || continue
    if grep -qE '^[[:space:]]*-a[[:space:]]+(task,never|never,task)([[:space:]]|$)' "$f"; then
      report_warn "$(basename "$f") en /etc/audit/rules.d tiene \"-a task,never\": las reglas de llamadas al sistema (modulos, root, podman, hora) no anotan nada; quita esa linea y augenrules --load"
    fi
  done
}

# usage: logging_audit_auditd -> auditd en marcha con las reglas de fedsec:
# deja rastro de quien usa el socket de Docker, cambia cuentas o carga modulos.
# Las reglas viven en /etc/audit/rules.d y se cargan con augenrules, que es
# quien reescribe /etc/audit/audit.rules a partir de ellas.
logging_audit_auditd() {
  local rules loaded
  if ! logging_auditd_installed; then
    report_info "sin auditd: no queda rastro de quien usa el socket de Docker (root), cambia cuentas o carga modulos (paquete audit de Fedora; despues fedsec install --apply auditd)"
    return 0
  fi
  if svc_enabled auditd.service; then
    report_pass "auditd arranca con el sistema (auditd.service)"
  else
    report_warn "auditd instalado pero no arranca con el sistema (auditd.service): systemctl enable --now auditd"
  fi
  rules=$(sysroot_path "$LOGGING_AUDIT_RULES")
  if [[ ! -e "$rules" ]]; then
    report_warn "auditd sin las reglas de fedsec (Docker, podman, firewall, sudo, cuentas, ssh, modulos): fedsec install --apply auditd"
    return 0
  fi
  report_pass "reglas de fedsec para auditd instaladas ($LOGGING_AUDIT_RULES)"
  logging_audit_task_never
  if [[ -r "$(sysroot_path /etc/audit/audit.rules)" ]] && ! grep -q 'fedsec-' "$(sysroot_path /etc/audit/audit.rules)"; then
    report_warn "/etc/audit/audit.rules no incluye las reglas de rules.d/: augenrules --load"
  fi
  # auditctl y augenrules leen estos mismos ficheros: con --root o sin root no
  # se pregunta (dirian lo del anfitrion)
  is_live_system && is_root || return 0
  if command -v augenrules >/dev/null 2>&1; then
    if augenrules --check >/dev/null 2>&1; then
      report_pass "audit.rules al dia con /etc/audit/rules.d (augenrules --check)"
    else
      report_warn "audit.rules no coincide con /etc/audit/rules.d: augenrules --load"
    fi
  fi
  command -v auditctl >/dev/null 2>&1 || return 0
  loaded=$(auditctl -l 2>/dev/null | grep -c 'fedsec-' || true)
  if ((loaded)); then
    report_pass "$loaded reglas de fedsec cargadas en el kernel (auditctl -l)"
  else
    report_warn "las reglas de fedsec no estan cargadas en el kernel: augenrules --load"
  fi
}

logging_audit() {
  section "Registro, integridad y volcados"
  logging_audit_journald
  logging_audit_syslog
  logging_audit_files
  logging_audit_integrity
  logging_audit_auditd
  logging_audit_cores
  logging_audit_schedule
}
