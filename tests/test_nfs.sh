# shellcheck shell=bash
# Tests del cliente NFS (lib/nfs.sh): los puertos se fijan en /etc/nfs.conf
# (secciones [statd] y [lockd]) y el cortafuegos es firewalld. Lo carga run.sh
# (fake_unit: test_services.sh).

# usage: fake_nfs ROOT [connf] -> rpcbind y rpc.statd instalados y el
# /etc/nfs.conf de nfs-utils, con los ejemplos comentados
fake_nfs() {
  local root=$1
  mkdir -p "$root/sbin" "$root/etc" "$root/usr/sbin"
  local bin
  for bin in "$root/sbin/rpcbind" "$root/sbin/rpc.statd" "$root/usr/sbin/rpcbind" "$root/usr/sbin/rpc.statd"; do
    install -m 0755 /dev/null "$bin"
  done
  if [[ "${2:-conf}" == conf ]]; then
    printf '%s\n' '[nfsd]' '# debug=0' '# threads=8' '# port=2049' '' \
      '[statd]' '# port=32766' '# outgoing-port=32765' '' \
      '[lockd]' '# port=32768' >"$root/etc/nfs.conf"
  fi
}

test_nfs_conf_ports() {
  local root="$WORK/nfs" out
  fake_nfs "$root"
  fake_unit "$root" rpcbind.socket rpc-statd.service
  out=$(FEDSEC_SYSROOT=$root nfs_audit)
  assert_contains "nfs: sin puertos fijos => INFO" \
    "[INFO] rpc.statd y lockd cogen un puerto al azar en cada arranque" "$out"

  FEDSEC_SYSROOT=$root nfs_edit_conf "$root/etc/nfs.conf" >"$WORK/nfs.conf"
  assert_eq "nfs: el fichero editado no pierde ninguna linea" "" \
    "$(awk 'NR == FNR { have[$0] = 1; next } !($0 in have) && !(("#" $0) in have) { print }' \
      "$WORK/nfs.conf" "$root/etc/nfs.conf")"
  cp "$WORK/nfs.conf" "$root/etc/nfs.conf"
  assert_eq "nfs: lockd con puerto fijo" 32768 "$(FEDSEC_SYSROOT=$root nfs_conf_get lockd port)"
  assert_eq "nfs: statd con puerto fijo" 32766 "$(FEDSEC_SYSROOT=$root nfs_conf_get statd port)"
  assert_eq "nfs: statd con puerto de salida" 32765 "$(FEDSEC_SYSROOT=$root nfs_conf_get statd outgoing-port)"
  assert_eq "nfs: la seccion [lockd] es la del ejemplo" "1" \
    "$(awk '/^\[lockd\]/ { s = 1 } s && /^port=32768$/ { n++ } END { print (n ? 1 : 0) }' "$root/etc/nfs.conf")"

  out=$(FEDSEC_SYSROOT=$root nfs_audit)
  assert_contains "nfs: puertos fijos => PASS" \
    "[PASS] puertos fijos en /etc/nfs.conf: rpc.statd 32766, lockd 32768" "$out"
  assert_contains "nfs: el aviso es de firewalld, no de ufw" "firewall-cmd --permanent --add-service=rpc-bind" "$out"
  assert_eq "nfs: no se menciona ufw" 0 "$(grep -c ufw <<<"$out" || true)"
}

test_nfs_absent_and_off() {
  local root="$WORK/nfs-off" out
  mkdir -p "$root"
  out=$(FEDSEC_SYSROOT=$root nfs_audit)
  assert_contains "nfs: sin rpcbind ni rpc.statd => SKIP" \
    "[SKIP] rpcbind y rpc.statd no estan instalados" "$out"

  fake_nfs "$root"
  out=$(FEDSEC_SYSROOT=$root nfs_audit)
  assert_contains "nfs: instalado pero sin unidades => PASS" \
    "[PASS] rpcbind y rpc.statd no arrancan con el sistema" "$out"
  assert_contains "nfs: el PASS dice como activarlo" "systemctl enable --now rpcbind.socket" "$out"
}

test_nfs_in_use_reason() {
  local root="$WORK/nfs-fstab"
  fake_nfs "$root"
  printf '%s\n' '#192.168.10.9:/x /mnt/x nfs defaults 0 0' >"$root/etc/fstab"
  assert_eq "nfs: sin montajes NFS no hay motivo" "" "$(FEDSEC_SYSROOT=$root nfs_in_use_reason)"
  printf '%s\n' '192.168.10.9:/datos /mnt/datos nfs noauto,vers=3 0 0' >"$root/etc/fstab"
  assert_contains "nfs: con un montaje NFS en fstab si" "lo usan los montajes NFS de /etc/fstab" \
    "$(FEDSEC_SYSROOT=$root nfs_in_use_reason)"
}

test_nfs_precheck_rejects_garbage() {
  local root="$WORK/nfs-bad" rc=0
  fake_nfs "$root"
  printf '%s\n' '[lockd]' 'port 32768' >"$root/etc/nfs.conf"
  (FEDSEC_SYSROOT=$root nfs_precheck -) >/dev/null 2>&1 || rc=$?
  assert_eq "nfs: un nfs.conf que no vale => no se instala" 1 "$rc"
}

# firewall-cmd rechaza --add-service y --add-port en la misma llamada ("argument
# --add-port: not allowed with argument --add-service"): cada orden lleva uno
test_nfs_firewall_hint_separate() {
  local root="$WORK/nfs-fw" out
  rm -rf "$root"
  mkdir -p "$root/etc"
  : >"$root/etc/fstab"
  out=$(FEDSEC_SYSROOT=$root nfs_firewall_hint)
  assert_eq "nfs: ninguna orden mezcla --add-service y --add-port" 0 \
    "$(grep -c -- '--add-service.*--add-port\|--add-port.*--add-service' <<<"$out" || true)"
  assert_contains "nfs: rpc-bind en su orden" "firewall-cmd --permanent --add-service=rpc-bind" "$out"
  assert_contains "nfs: los puertos en otra" \
    "firewall-cmd --permanent --add-port=32766/tcp --add-port=32766/udp --add-port=32768/tcp --add-port=32768/udp" "$out"
  assert_contains "nfs: termina recargando" "firewall-cmd --reload" "$out"
  assert_contains "nfs: sin servidor conocido lo dice" "no se sabe cual es tu servidor NFS" \
    "$(FEDSEC_SYSROOT=$root nfs_firewall_note)"

  # con el servidor en fstab: zona propia con el servidor como origen
  printf '192.168.10.2:/srv/nfs /var/home/ana/NFS nfs defaults,_netdev 0 0\n' >"$root/etc/fstab"
  out=$(FEDSEC_SYSROOT=$root nfs_firewall_hint)
  assert_contains "nfs: crea la zona" "firewall-cmd --permanent --new-zone=nfs-server" "$out"
  assert_contains "nfs: el servidor es el origen de la zona" \
    "firewall-cmd --permanent --zone=nfs-server --add-source=192.168.10.2" "$out"
  assert_contains "nfs: rpc-bind en la zona" "firewall-cmd --permanent --zone=nfs-server --add-service=rpc-bind" "$out"
  assert_contains "nfs: puertos en la zona" "firewall-cmd --permanent --zone=nfs-server --add-port=32766/tcp" "$out"
  assert_eq "nfs: con zona tampoco se mezclan" 0 \
    "$(grep -c -- '--add-service.*--add-port\|--add-port.*--add-service' <<<"$out" || true)"
  assert_contains "nfs: la nota nombra el servidor" "solo a tu servidor NFS (192.168.10.2)" \
    "$(FEDSEC_SYSROOT=$root nfs_firewall_note)"
}
