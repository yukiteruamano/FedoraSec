# shellcheck shell=bash
# Reinicios pendientes tras actualizar (como needrestart, solo informativo):
#   - hay que reiniciar (needs-restarting: kernel, systemd o bibliotecas del
#     sistema cambiaron desde el arranque) o, en la atomica, queda un despliegue
#     de rpm-ostree sin estrenar
#   - el kernel en marcha no es el mas reciente instalado en /lib/modules
#   - procesos que siguen usando bibliotecas que el paquete ya ha sustituido en
#     disco (/proc/PID/maps con "(deleted)"): siguen con la version vieja,
#     arreglos de seguridad incluidos, hasta que se reinician
#   - unidades de systemd cambiadas en disco sin recargar (NeedDaemonReload)
# Lo primero y lo ultimo solo se preguntan al sistema en marcha (is_live_system).
# Sin root solo se ven tus procesos.

# usage: restart_audit_pending -> INFO si hay que reiniciar de verdad
restart_audit_pending() {
  local out rc=0
  is_live_system || return 0
  if platform_is_atomic; then
    out=$(platform_pending_update)
    if [[ -n "$out" ]]; then
      report_info "$out: reinicia para estrenarlo"
    fi
    return 0
  fi
  # needs-restarting lo trae dnf5-plugins; el de yum-utils necesita -r.
  # Sale 0 si no hace falta reiniciar, 1 si hace falta y 2 si no pudo mirarlo.
  if command -v needs-restarting >/dev/null 2>&1; then
    needs-restarting -r >/dev/null 2>&1 || rc=$?
    if ((rc == 1)); then
      report_info "hay que reiniciar: el kernel, systemd o bibliotecas del sistema han cambiado desde el arranque (needs-restarting -r)"
    fi
    return 0
  fi
  if command -v dnf5 >/dev/null 2>&1 && dnf5 -q needs-restarting --help >/dev/null 2>&1; then
    dnf5 -q needs-restarting >/dev/null 2>&1 || rc=$?
    if ((rc == 1)); then
      report_info "hay que reiniciar: el kernel, systemd o bibliotecas del sistema han cambiado desde el arranque (dnf5 needs-restarting)"
    fi
    return 0
  fi
  report_info "sin needs-restarting (paquete dnf5-plugins): no se puede comprobar si hay que reiniciar"
}

# usage: restart_audit_kernel -> INFO si hay un kernel instalado mas nuevo
restart_audit_kernel() {
  local running newest
  has_runtime && [[ -r "$FEDSEC_PROC/sys/kernel/osrelease" ]] || return 0
  read -r running <"$FEDSEC_PROC/sys/kernel/osrelease" || return 0
  [[ -d "$(sysroot_path /lib/modules)" ]] || return 0
  # find puede fallar (un directorio ilegible): con pipefail mataria el audit
  newest=$({ find "$(sysroot_path /lib/modules)" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' 2>/dev/null || true; } | sort -V | tail -n1)
  [[ -n "$newest" && "$newest" != "$running" ]] || return 0
  if [[ -d "$(sysroot_path "/lib/modules/$running")" ]]; then
    report_info "kernel en marcha $running; el mas reciente instalado es $newest: reinicia para usarlo"
  else
    report_info "kernel en marcha $running sin sus modulos en /lib/modules (el instalado es $newest): no podra cargar modulos nuevos (USB, sistemas de ficheros...) hasta reiniciar"
  fi
}

# usage: restart_deleted_libs -> "comm[pid]<TAB>bibliotecas" de los procesos que
# usan una biblioteca borrada o sustituida en disco
# Solo nombres de biblioteca (libfoo.so, libfoo.so.1.2): /etc/ld.so.cache tambien
# sale "(deleted)" porque ldconfig lo rehace (ldconfig.service en cada
# transaccion de dnf5)
restart_deleted_libs() {
  local maps pid comm libs
  local -a files=()
  for maps in "$FEDSEC_PROC"/[0-9]*/maps; do
    if [[ -r "$maps" ]]; then files+=("$maps"); fi
  done
  ((${#files[@]})) || return 0
  # Una sola pasada por todos los maps: "pid<TAB>bibliotecas"
  { awk '
    function flush() { if (out != "") print pid "\t" out }
    FNR == 1 { flush(); pid = FILENAME; sub(/\/maps$/, "", pid); sub(/.*\//, "", pid); out = ""; split("", seen) }
    $NF == "(deleted)" && $6 ~ /^\// && $6 ~ /\.so(\.[0-9]+)*$/ && $6 !~ /^\/(memfd:|dev\/)/ {
      n = split($6, p, "/")
      if (!seen[p[n]]++) out = out (out == "" ? "" : " ") p[n]
    }
    END { flush() }' "${files[@]}" 2>/dev/null || true; } |
    while IFS=$'\t' read -r pid libs; do
      comm=$(cat "$FEDSEC_PROC/$pid/comm" 2>/dev/null) || comm='?'
      printf '%s[%s]\t%s\n' "$comm" "$pid" "$libs"
    done
}

# usage: restart_audit_libs -> INFO con los procesos que conviene reiniciar
restart_audit_libs() {
  local found total note=''
  has_runtime || return 0
  found=$(restart_deleted_libs)
  [[ -n "$found" ]] || return 0
  total=$(wc -l <<<"$found")
  is_root || note=' (sin root, solo tus procesos)'
  report_info "$total procesos usan bibliotecas ya actualizadas en disco$note: siguen con la version vieja hasta que los reinicies (o reinicies el equipo); los primeros 30:"
  head -n 30 <<<"$found" | awk -F'\t' '{ printf "%s: %s\n", $1, $2 }' | indent_lines
}

# usage: restart_stale_units -> unidades que han cambiado en disco y systemd
# sigue ejecutando con la definicion vieja (NeedDaemonReload)
restart_stale_units() {
  local out
  local -a names=()
  is_live_system && command -v systemctl >/dev/null 2>&1 || return 0
  # un solo systemctl show para todas las unidades que se recargan
  out=$(systemctl show -p Id -p NeedDaemonReload -- '*.service' '*.timer' '*.socket' '*.path' 2>/dev/null) || return 0
  mapfile -t names < <(awk -F= '
    $1 == "Id" { id = $2 }
    $1 == "NeedDaemonReload" && $2 == "yes" { print id }' <<<"$out")
  ((${#names[@]})) || return 0
  report_info "${#names[@]} unidades cambiadas en disco sin recargar: systemctl daemon-reload (hasta entonces corre la definicion vieja)"
  printf '%s\n' "${names[@]}" | head -n 20 | indent_lines
}

restart_audit() {
  restart_audit_pending
  restart_audit_kernel
  restart_audit_libs
  restart_stale_units
}
