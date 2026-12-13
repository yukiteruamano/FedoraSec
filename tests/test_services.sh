# shellcheck shell=bash
# Tests de las unidades systemd de riesgo y de la sincronizacion horaria
# (lib/services.sh), sobre un arbol systemd y un /proc falsos. Lo carga run.sh.

# usage: fake_unit ROOT UNIDAD... -> unidad que trae un paquete y arranca con el
# sistema (enlace en multi-user.target.wants)
fake_unit() {
  local root=$1 unit
  shift
  mkdir -p "$root/usr/lib/systemd/system" "$root/etc/systemd/system/multi-user.target.wants"
  for unit in "$@"; do
    install -m 0644 /dev/null "$root/usr/lib/systemd/system/$unit"
    ln -sf "../../../usr/lib/systemd/system/$unit" "$root/etc/systemd/system/multi-user.target.wants/$unit"
  done
}

test_services_table_uses_units() {
  local entry unit bad=''
  for entry in "${SERVICES_RISKY[@]}"; do
    unit=${entry%%|*}
    case "$unit" in
      *.service | *.socket | *.target) ;;
      *) bad+="$unit " ;;
    esac
  done
  for entry in "${SERVICES_TIME[@]}"; do
    unit=$(cut -d'|' -f2 <<<"$entry")
    case "$unit" in
      *.service | *.socket | *.target) ;;
      *) bad+="$unit " ;;
    esac
  done
  assert_eq "servicios: cada fila de las tablas nombra una unidad systemd" "" "$bad"
  assert_eq "servicios: ninguna fila habla de scripts de arranque" "" \
    "$(printf '%s\n' "${SERVICES_RISKY[@]}" "${SERVICES_TIME[@]}" | grep -oE '(^|[| /])rc[./][a-z]+' || true)"
  assert_eq "servicios: sin ntp ni OpenNTPD en la tabla de la hora" "" \
    "$(printf '%s\n' "${SERVICES_TIME[@]}" | grep -vE '^(chrony|systemd-timesyncd)\|' || true)"
}

test_services_enabled_unit_warns() {
  local root="$WORK/svc-unit" out
  fake_unit "$root" telnet.socket
  out=$(FEDSEC_SYSROOT=$root services_audit_units '')
  assert_contains "servicios: telnet.socket habilitada => WARN con su motivo" \
    "[WARN] telnet.socket activa (arranca sesiones de telnet" "$out"
  assert_contains "servicios: dice como apagarla" "systemctl disable --now telnet.socket" "$out"
  assert_eq "servicios: avahidaemon con su unidad" "avahi-daemon.service" \
    "$(printf '%s\n' "${SERVICES_RISKY[@]}" | awk -F'|' '$1 ~ /^avahi/ { print $1; exit }')"

  rm -rf "$root"
  mkdir -p "$root"
  out=$(FEDSEC_SYSROOT=$root services_audit_units '')
  assert_eq "servicios: una unidad que no trae ningun paquete no se audita" "" "$out"
}


test_services_time_units() {
  local root="$WORK/svc-time" out
  fake_unit "$root" chronyd.service
  mkdir -p "$root/etc"
  printf 'pool 2.fedora.pool.ntp.org iburst nts\n' >"$root/etc/chrony.conf"
  out=$(FEDSEC_SYSROOT=$root services_audit_time)
  assert_contains "hora: chronyd habilitado => PASS" \
    "[PASS] la hora se sincroniza con chrony (chronyd.service arranca con el sistema)" "$out"
  assert_eq "hora: con chrony y NTS no hay avisos" 0 "$(grep -cE 'WARN|FAIL' <<<"$out" || true)"

  rm -rf "$root"
  fake_unit "$root" systemd-timesyncd.service
  out=$(FEDSEC_SYSROOT=$root services_audit_time)
  assert_contains "hora: systemd-timesyncd => INFO, suficiente" \
    "[INFO] la hora la sincroniza systemd-timesyncd (suficiente" "$out"

  rm -rf "$root"
  mkdir -p "$root"
  out=$(FEDSEC_SYSROOT=$root services_audit_time)
  assert_contains "hora: ninguna unidad => WARN con timedatectl" "timedatectl set-ntp true" "$out"
  assert_eq "hora: no recomienda ntp ni OpenNTPD" "" \
    "$(grep -oE 'OpenNTPD|/etc/ntp\.conf|ntpd' <<<"$out" || true)"

  fake_unit "$root" chronyd.service systemd-timesyncd.service
  out=$(FEDSEC_SYSROOT=$root services_audit_time)
  assert_contains "hora: dos daemons => WARN" "se pisan el reloj; deja solo uno" "$out"
}

# Unidad deshabilitada con el proceso vivo: sigue escuchando y hay que decirlo
test_services_disabled_but_running() {
  local root="$WORK/svc-off" out
  mkdir -p "$root/usr/lib/systemd/system" "$root/proc"
  : >"$root/usr/lib/systemd/system/rpcbind.socket"
  fake_process "$root" 812 rpcbind /sbin/rpcbind
  out=$(FEDSEC_SYSROOT=$root FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 services_audit_units '')
  assert_contains "servicios: deshabilitada con proceso vivo => WARN" \
    "deshabilitada pero el proceso sigue en marcha" "$out"
  assert_contains "servicios: y da el comando real" "systemctl disable --now" "$out"
}
