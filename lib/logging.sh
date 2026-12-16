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

# Drop-ins de "fedsec install journald" y "fedsec install coredump"
# shellcheck disable=SC2034  # lo lee install_targets (lib/install.sh)
readonly LOGGING_JOURNALD_DROPIN=/etc/systemd/journald.conf.d/50-fedsec.conf
# shellcheck disable=SC2034  # lo lee install_targets (lib/install.sh)
readonly LOGGING_COREDUMP_DROPIN=/etc/systemd/coredump.conf.d/50-fedsec.conf

# usage: logging_journald_installed -> 0 si esta systemd-journald
logging_journald_installed() {
  svc_exists systemd-journald.service || [[ -x "$(sysroot_path /usr/lib/systemd/systemd-journald)" ]]
}

# usage: logging_coredump_installed -> 0 si esta systemd-coredump
logging_coredump_installed() {
  svc_exists systemd-coredump.socket || [[ -x "$(sysroot_path /usr/lib/systemd/systemd-coredump)" ]]
}

# usage: logging_dropins NOMBRE -> journald.conf (o coredump.conf...) y sus
# drop-ins en orden de lectura: el principal y despues los NOMBRE.d/*.conf de
# /usr/lib/systemd y /etc/systemd por nombre de fichero (uno de /etc tapa al
# de /usr/lib con el mismo nombre). El ultimo que fija una clave gana.
logging_dropins() {
  local main
  main=$(sysroot_path "/etc/systemd/$1")
  if [[ -r "$main" ]]; then printf '%s\n' "$main"; fi
  {
    compgen -G "$(sysroot_path "/usr/lib/systemd/$1.d")/*.conf" || true
    compgen -G "$(sysroot_path "/etc/systemd/$1.d")/*.conf" || true
  } | awk -F/ '{ name = $NF; path[name] = $0; if (!(name in seen)) { seen[name] = 1; order[++n] = name } }
      END { for (i = 1; i <= n; i++) print order[i] "\t" path[order[i]] }' | sort | cut -f2-
}

# usage: logging_journald_confs -> ficheros de journald en orden de lectura
logging_journald_confs() {
  logging_dropins journald.conf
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

# usage: logging_retention_seconds VALOR -> segundos aproximados de un lapso
# de systemd ("3month", "1year", "90d"...); vacio si no se entiende
logging_retention_seconds() {
  local value num unit
  value=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
  [[ "$value" =~ ^([0-9]+)[[:space:]]*([a-z]*)$ ]] || return 0
  num=${BASH_REMATCH[1]} unit=${BASH_REMATCH[2]}
  case "$unit" in
    '' | s | sec | secs | second | seconds) printf '%s\n' "$num" ;;
    m | min | mins | minute | minutes) printf '%s\n' $((num * 60)) ;;
    h | hr | hour | hours) printf '%s\n' $((num * 3600)) ;;
    d | day | days) printf '%s\n' $((num * 86400)) ;;
    w | week | weeks) printf '%s\n' $((num * 604800)) ;;
    month | months) printf '%s\n' $((num * 2629800)) ;;
    y | year | years) printf '%s\n' $((num * 31557600)) ;;
    *) return 0 ;;
  esac
}

# usage: logging_audit_retention -> journald no guarda por fecha mas de 3 meses
logging_audit_retention() {
  local value secs limit=$((3 * 2629800))
  value=$(logging_journald_get MaxRetentionSec)
  if [[ -z "$value" ]]; then
    report_info "journald sin MaxRetentionSec: por fecha no borra nada (manda el tope de tamano). fedsec install --apply journald lo deja en 3 meses"
    return 0
  fi
  secs=$(logging_retention_seconds "$value")
  if [[ -z "$secs" ]]; then
    report_info "journald con MaxRetentionSec=$value (no se interpreta; fedsec usa 3month)"
  elif ((secs <= limit)); then
    report_pass "journald guarda como mucho $value por fecha (MaxRetentionSec, 3 meses o menos)"
  else
    report_warn "journald guarda por fecha hasta $value (MaxRetentionSec): mas de los 3 meses de fedsec. Baja a MaxRetentionSec=3month en $LOGGING_JOURNALD_DROPIN"
  fi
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
    report_info "journald sin SystemMaxUse: vale el tope de serie de systemd (10% del sistema de ficheros, maximo 4G, en /var, que comparte con contenedores y despliegues). fedsec install --apply journald lo deja en 1G"
  fi
  logging_audit_retention
  if [[ "$(logging_journald_get Compress)" == no ]]; then
    report_info "journald guarda sin comprimir (Compress=no): ocupa varias veces mas. Quita esa linea (lo de serie es yes)"
  fi
  logging_journald_usage
  # reenviar a syslog sin rsyslog no rompe nada: escribe en un socket vacio
  forward=$(logging_journald_get ForwardToSyslog)
  [[ "$forward" == yes ]] || return 0
  if svc_exists rsyslog.service; then
    report_pass "journald reenvia a rsyslog (ForwardToSyslog=yes)"
  else
    report_info "ForwardToSyslog=yes sin rsyslog instalado: journald escribe en un socket que nadie lee (sobra, pero no rompe nada)"
  fi
}

# usage: logging_journald_usage -> cuanto ocupa ahora el journal (en vivo y
# como root: sin root solo se ven los ficheros propios)
logging_journald_usage() {
  local usage
  is_live_system && is_root && command -v journalctl >/dev/null 2>&1 || return 0
  usage=$(journalctl --disk-usage 2>/dev/null | grep -oE '[0-9.]+[KMGT]?B?' | tail -n1) || usage=''
  [[ -n "$usage" ]] || return 0
  report_info "el journal ocupa ahora $usage en disco (journalctl --disk-usage)"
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
  done < <(logging_dropins coredump.conf)
  printf '%s\n' "$value"
}

# usage: logging_audit_coredump -> con systemd-coredump (lo de serie en Fedora)
# los volcados van a /var/lib/systemd/coredump, solo legibles por root, y los
# de cualquier proceso, servicios incluidos: limits.conf no los corta
logging_audit_coredump() {
  local storage psm file limits_ok=0
  storage=$(logging_coredump_get Storage)
  psm=$(logging_coredump_get ProcessSizeMax)
  if [[ "${storage,,}" == none ]]; then
    report_pass "systemd-coredump no guarda volcados de memoria (Storage=none): solo deja la traza en el journal"
    if [[ "$psm" == 0 ]]; then
      report_pass "systemd-coredump no prepara volcado (ProcessSizeMax=0)"
    else
      report_info "coredump con ProcessSizeMax=${psm:-<sin fijar>}: con Storage=none ya no se guarda; fedsec install --apply coredump lo deja en 0"
    fi
  else
    report_info "systemd-coredump guarda los volcados en /var/lib/systemd/coredump (Storage=${storage:-external}; root y el dueno del proceso los leen): la memoria de un proceso que falle, con sus secretos, queda en disco unos dias. Si no depuras con cores: fedsec install --apply coredump (Storage=none; el fallo y su traza siguen en el journal)"
    if [[ "$psm" == 0 ]]; then report_pass "systemd-coredump con ProcessSizeMax=0"; fi
  fi
  for file in "$(sysroot_path /etc/security/limits.d)"/*.conf "$(sysroot_path /etc/security/limits.conf)"; do
    [[ -r "$file" ]] || continue
    if grep -qE '^[[:space:]]*\*[[:space:]]+hard[[:space:]]+core[[:space:]]+0([[:space:]]|$)' "$file"; then limits_ok=1; fi
  done
  if ((limits_ok)); then
    report_pass "limite duro de core 0 para los procesos de usuario (limits.d)"
  else
    report_info "sin limite 'hard core 0' en /etc/security/limits.d: fedsec install --apply coredump instala 50-fedsec-coredump.conf"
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
# Fedora (no RHEL) crea este fichero en cada instalacion nueva con el
# 10-no-audit.rules del paquete audit: "-D" y "-a task,never" (FESCo,
# rhbz#1117953; asi sigue en audit 4.2 y Fedora 45, tambien en las atomicas).
# Esa regla deja sin contexto de auditoria a todo proceso que nace despues de
# cargarla: no anota ninguna regla de llamadas al sistema y tampoco las
# vigilancias (-w), que el kernel evalua al salir de cada llamada. Solo quedan
# los eventos fijos: inicios de sesion, elevaciones de privilegio, SELinux,
# NETFILTER_CFG. "fedsec install auditd" comenta la linea en este fichero
# shellcheck disable=SC2034  # lo lee install_targets (lib/install.sh)
readonly LOGGING_AUDIT_FEDORA_RULES=/etc/audit/rules.d/audit.rules
# "-a task,never", "-a never,task" o con -A (al principio de la lista)
readonly LOGGING_TASK_NEVER_RE='^[[:space:]]*-[aA][[:space:]]+(task,never|never,task)([[:space:]]|$)'
readonly LOGGING_UNTASK_NOTE='sin auditoria de llamadas al sistema ninguna regla de fedsec anota nada (fedsec install auditd)'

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

# usage: logging_audit_untask DESTINO CONFIGS -> generador de lib/install.sh:
# DESTINO con cada "-a task,never" comentado (lo anterior queda a la vista).
# Sin esa linea el fichero no cambia
logging_audit_untask() {
  local line
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ "$line" =~ $LOGGING_TASK_NEVER_RE ]]; then
      printf '# [fedsec] %s, antes:\n#%s\n' "$LOGGING_UNTASK_NOTE" "$line"
    else
      printf '%s\n' "$line"
    fi
  done <"$1"
}

# usage: logging_task_never_files -> los ficheros de /etc/audit/rules.d (los
# que lee augenrules: *.rules) con un "-a task,never" sin comentar
logging_task_never_files() {
  local f
  for f in "$(sysroot_path /etc/audit/rules.d)"/*.rules; do
    [[ -r "$f" ]] || continue
    if grep -qE "$LOGGING_TASK_NEVER_RE" "$f"; then printf '%s\n' "${f##*/}"; fi
  done
}

# usage: logging_audit_task_never -> 0 (y FAIL) si algun fichero de rules.d
# tiene "-a task,never": las reglas de fedsec estan pero no anotan nada
logging_audit_task_never() {
  local files fix
  files=$(logging_task_never_files | tr '\n' ' ')
  files=${files% }
  [[ -n "$files" ]] || return 1
  if [[ "$files" == "${LOGGING_AUDIT_FEDORA_RULES##*/}" ]]; then
    fix="fedsec install --apply auditd la comenta"
  else
    fix="comenta esa linea en /etc/audit/rules.d/{${files// /,}}"
  fi
  report_fail "las reglas de fedsec para auditd no anotan nada: $files en /etc/audit/rules.d tiene \"-a task,never\" (lo de serie en Fedora), que deja sin auditoria a todo proceso nuevo, vigilancias de ficheros (-w) incluidas. Solo quedan inicios de sesion, sudo, SELinux y NETFILTER_CFG. $fix; despues augenrules --load y reinicia: lo que ya estaba en marcha (NetworkManager, firewalld, tu sesion) sigue sin auditar hasta entonces"
  return 0
}

# usage: logging_audit_auditd -> auditd en marcha con las reglas de fedsec:
# deja rastro de quien usa el socket de Docker, cambia cuentas o carga modulos.
# Las reglas viven en /etc/audit/rules.d y se cargan con augenrules, que es
# quien reescribe /etc/audit/audit.rules a partir de ellas.
# usage: logging_audit_auditd_conf -> rotacion y tamano de los registros de
# auditd en /etc/audit/auditd.conf (ROTATE y 40 x 32 MiB: como RHEL)
logging_audit_auditd_conf() {
  local conf action size logs space
  conf=$(sysroot_path /etc/audit/auditd.conf)
  if [[ ! -r "$conf" ]]; then
    report_skip "no se puede leer /etc/audit/auditd.conf (sin root o no existe)"
    return 0
  fi
  action=$(conf_value_get "$conf" max_log_file_action)
  size=$(conf_value_get "$conf" max_log_file)
  logs=$(conf_value_get "$conf" num_logs)
  space=$(conf_value_get "$conf" space_left_action)
  case "${action^^}" in
    ROTATE | '') report_pass "auditd rota los registros (max_log_file_action=${action:-ROTATE})" ;;
    *) report_warn "auditd con max_log_file_action=$action: conviene ROTATE (con HALT o KEEP_LOGS un disco lleno para el equipo o llena /var)" ;;
  esac
  if [[ "$size" == 32 && "$logs" == 40 ]]; then
    report_pass "auditd con 40 ficheros de 32 MiB (1280 MiB como maximo)"
  else
    report_warn "auditd con max_log_file=${size:-<por defecto>} y num_logs=${logs:-<por defecto>} (fedsec recomienda 32 y 40: 1280 MiB, como RHEL): ajustalo en /etc/audit/auditd.conf"
  fi
  case "${space,,}" in
    syslog | suspend) report_pass "auditd con space_left_action=$space" ;;
    *) report_warn "auditd con space_left_action=${space:-<por defecto>}: con el disco lleno conviene SYSLOG o SUSPEND" ;;
  esac
}

logging_audit_auditd() {
  local rules loaded listed
  if ! logging_auditd_installed; then
    report_info "sin auditd: no queda rastro de quien usa el socket de Docker (root), cambia cuentas o carga modulos (paquete audit de Fedora; despues fedsec install --apply auditd)"
    return 0
  fi
  if svc_enabled auditd.service; then
    report_pass "auditd arranca con el sistema (auditd.service)"
  else
    report_warn "auditd instalado pero no arranca con el sistema (auditd.service): systemctl enable --now auditd"
  fi
  logging_audit_auditd_conf
  rules=$(sysroot_path "$LOGGING_AUDIT_RULES")
  if [[ ! -e "$rules" ]]; then
    report_warn "auditd sin las reglas de fedsec (Docker, podman, firewall, sudo, cuentas, ssh, modulos): fedsec install --apply auditd"
    return 0
  fi
  if ! logging_audit_task_never; then
    report_pass "reglas de fedsec para auditd instaladas ($LOGGING_AUDIT_RULES)"
  fi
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
  listed=$(auditctl -l 2>/dev/null || true)
  loaded=$(grep -c 'fedsec-' <<<"$listed" || true)
  if grep -qE '^-a (never,task|task,never)' <<<"$listed"; then
    # Con la linea aun en rules.d ya ha salido el FAIL
    [[ -n "$(logging_task_never_files)" ]] ||
      report_warn "el kernel sigue con \"-a never,task\" (cargado antes de quitarlo de rules.d): augenrules --load y reinicia"
  elif ((loaded)); then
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
