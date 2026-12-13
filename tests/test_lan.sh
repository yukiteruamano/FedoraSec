# shellcheck shell=bash
# Tests de NFS (lib/nfs.sh), Avahi (lib/avahi.sh), el editor INI
# (lib/editconf.sh), los reinicios pendientes (lib/needrestart.sh) y la lista
# de SUID con su paquete (lib/system.sh), sobre los ficheros de Slackware de
# tests/fixtures/slackware-lan. Lo carga run.sh (lost_lines: test_postfix.sh).

# usage: fake_nfs_client ROOT -> rpcbind, rpc.statd y un /etc/nfs.conf con los
# puertos sin fijar (el de serie de Fedora)
fake_nfs_client() {
  mkdir -p "$1/sbin" "$1/etc"
  install -m 0755 /dev/null "$1/sbin/rpcbind"
  install -m 0755 /dev/null "$1/sbin/rpc.statd"
  printf '[nfsd]\n# port=2049\n[lockd]\n# port=\n[statd]\n# port=\n' >"$1/etc/nfs.conf"
}
test_nfs_fixed_ports() {
  local root="$WORK/nfs" out
  fake_nfs_client "$root"
  out=$(FEDSEC_SYSROOT=$root nfs_audit)
  assert_contains "nfs: puertos al azar => INFO" \
    "[INFO] rpc.statd y lockd cogen un puerto al azar en cada arranque" "$out"
  assert_contains "nfs: sin puertos fijos => INFO con como fijarlos" "fedsec install --apply nfs los fija en /etc/nfs.conf" "$out"

  out=$("$FEDSEC" --root "$root" install 2>&1)
  assert_eq "nfs: no entra en el install de todo" 0 "$(grep -c '== nfs ==' <<<"$out" || true)"
  "$FEDSEC" --root "$root" install --apply nfs >/dev/null
  assert_contains "nfs: junto a su ejemplo, sin espacios" \
    $'# port=\n# [fedsec] puertos fijos para NFS (fedsec install nfs)\nport=32766' \
    "$(cat "$root/etc/nfs.conf")"
  assert_eq "nfs: statd y lockd fijados en nfs.conf" "32766 32768" \
    "$(FEDSEC_SYSROOT=$root nfs_conf_get statd port) $(FEDSEC_SYSROOT=$root nfs_conf_get lockd port)"
  out=$(FEDSEC_SYSROOT=$root nfs_audit)
  assert_contains "nfs: puertos fijos => PASS" "[PASS] puertos fijos en /etc/nfs.conf" "$out"
  assert_contains "nfs: reinstalar no cambia nada" "Nada que cambiar" \
    "$("$FEDSEC" --root "$root" install --apply nfs)"

  "$FEDSEC" --root "$root" restore nfs >/dev/null
  assert_eq "nfs: restore deja el nfs.conf original" "" \
    "$(diff <(printf '[nfsd]\n# port=2049\n[lockd]\n# port=\n[statd]\n# port=\n') "$root/etc/nfs.conf" || true)"
}