# shellcheck shell=bash
# Tests de NetworkManager (lib/netmgr.sh), del endurecimiento de dnsmasq
# (lib/dns.sh) y del componente "networkmanager". Lo carga run.sh.

# usage: fake_nm ROOT -> NetworkManager instalado, sin configuracion
fake_nm() {
  mkdir -p "$1/usr/sbin" "$1/etc/NetworkManager/conf.d" "$1/etc/NetworkManager/dispatcher.d"
  install -d -m 0700 "$1/etc/NetworkManager/system-connections"
  install -m 0755 /dev/null "$1/usr/sbin/NetworkManager"
}

# usage: nm_profile ROOT NOMBRE CONTENIDO -> perfil 0600 en system-connections
nm_profile() {
  printf '%s\n' "$3" >"$1/etc/NetworkManager/system-connections/$2.nmconnection"
  chmod 0600 "$1/etc/NetworkManager/system-connections/$2.nmconnection"
}

test_nm_profiles() {
  local root="$WORK/nmp" me out
  me=$(id -u)
  fake_nm "$root"
  nm_profile "$root" casa $'[connection]\nid=Casa\ntype=wifi\n[wifi-security]\nkey-mgmt=sae\npsk=SECRETO1'
  nm_profile "$root" cafe $'[connection]\nid=Cafe\ntype=wifi\n[wifi]\nssid=Cafe'
  nm_profile "$root" viejo $'[connection]\nid=Viejo\ntype=802-11-wireless\n[802-11-wireless-security]\nkey-mgmt=none\nwep-key0=SECRETO2'
  nm_profile "$root" uni $'[connection]\nid=eduroam\ntype=wifi\n[wifi-security]\nkey-mgmt=wpa-eap\n[802-1x]\neap=peap;\nidentity=yo\npassword=SECRETO3'
  nm_profile "$root" cable $'[connection]\nid=Cable\ntype=ethernet'
  out=$(FEDSEC_SYSROOT=$root FEDSEC_OWNER_UID=$me nm_audit_profiles)
  assert_contains "nm: WEP => FAIL" '[FAIL] Wi-Fi "Viejo" con WEP' "$out"
  assert_contains "nm: abierta automatica => WARN con el comando" "nmcli connection modify 'Cafe' connection.autoconnect no" "$out"
  assert_contains "nm: EAP sin CA => WARN" '[WARN] Wi-Fi empresarial "eduroam" sin validar el certificado' "$out"
  assert_eq "nm: WPA3 y cable no avisan" 0 "$(grep -cE 'Casa|Cable' <<<"$out" || true)"
  assert_eq "nm: las claves no salen nunca" 0 "$(grep -c SECRETO <<<"$out" || true)"

  nm_profile "$root" cafe $'[connection]\nid=Cafe\ntype=wifi\nautoconnect=false'
  rm "$root/etc/NetworkManager/system-connections/viejo.nmconnection"
  nm_profile "$root" uni $'[connection]\nid=eduroam\ntype=wifi\n[wifi-security]\nkey-mgmt=wpa-eap\n[802-1x]\neap=ttls;\nsystem-ca-certs=true'
  out=$(FEDSEC_SYSROOT=$root FEDSEC_OWNER_UID=$me nm_audit_profiles)
  assert_contains "nm: EAP con CAs publicas sin dominio => WARN" "802-1x.domain-suffix-match" "$out"
  assert_eq "nm: abierta sin autoconnect no avisa" 0 "$(grep -c Cafe <<<"$out" || true)"
  nm_profile "$root" uni $'[connection]\nid=eduroam\ntype=wifi\n[wifi-security]\nkey-mgmt=wpa-eap\n[802-1x]\neap=ttls;\nsystem-ca-certs=true\ndomain-suffix-match=uni.example'
  assert_contains "nm: perfiles correctos => PASS" "[PASS] perfiles de red guardados" \
    "$(FEDSEC_SYSROOT=$root FEDSEC_OWNER_UID=$me nm_audit_profiles)"
}

test_nm_permissions() {
  local root="$WORK/nmperm" me out
  me=$(id -u)
  fake_nm "$root"
  nm_profile "$root" casa $'[connection]\nid=Casa\ntype=ethernet'
  out=$(FEDSEC_SYSROOT=$root FEDSEC_OWNER_UID=$me nm_audit_config_owners; FEDSEC_SYSROOT=$root FEDSEC_OWNER_UID=$me nm_audit_connection_files)
  assert_eq "nm: todo de root => sin avisos" "" "$out"
  chmod 0644 "$root/etc/NetworkManager/system-connections/casa.nmconnection"
  install -m 0757 /dev/null "$root/etc/NetworkManager/dispatcher.d/10-vpn"
  printf '[main]\n' >"$root/etc/NetworkManager/conf.d/90-mio.conf"
  chmod 0666 "$root/etc/NetworkManager/conf.d/90-mio.conf"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_OWNER_UID=$me nm_audit_config_owners; FEDSEC_SYSROOT=$root FEDSEC_OWNER_UID=$me nm_audit_connection_files)
  assert_contains "nm: perfil legible por otros => FAIL" "/etc/NetworkManager/system-connections/casa.nmconnection" "$out"
  assert_contains "nm: dispatcher modificable => FAIL" "/etc/NetworkManager/dispatcher.d/10-vpn" "$out"
  assert_contains "nm: conf.d modificable => FAIL" "/etc/NetworkManager/conf.d/90-mio.conf" "$out"
}

test_nm_privacy_and_install() {
  local root="$WORK/nmpriv" out
  local -a env=()
  fake_nm "$root"
  mkdir -p "$root/sys/class/net/wlan0/wireless" "$root/proc/sys/net/ipv6/conf/all" "$root/proc/sys/net/ipv6/conf/default"
  echo 0 >"$root/proc/sys/net/ipv6/conf/all/disable_ipv6"
  echo 0 >"$root/proc/sys/net/ipv6/conf/default/use_tempaddr"
  env=(FEDSEC_SYSROOT="$root" FEDSEC_SYS="$root/sys" FEDSEC_PROC_SYS="$root/proc/sys" FEDSEC_RUNTIME_GIVEN=1)
  out=$(env "${env[@]}" bash -c "source '$PROJECT/lib/common.sh'; source '$PROJECT/lib/netmgr.sh'; nm_audit_privacy")
  assert_contains "nm: MAC real => WARN" "[WARN] Wi-Fi con la MAC real" "$out"
  assert_contains "nm: IPv6 sin temporales => WARN" "[WARN] IPv6 sin direcciones temporales" "$out"

  out=$("$FEDSEC" --root "$root" install 2>&1)
  assert_eq "networkmanager: no entra en el install de todo" 0 "$(grep -c '== networkmanager ==' <<<"$out" || true)"
  "$FEDSEC" --root "$root" install --apply networkmanager >/dev/null
  assert_eq "networkmanager: drop-in 0644" 644 "$(stat -c %a "$root/etc/NetworkManager/conf.d/50-fedsec-privacy.conf")"
  out=$(env "${env[@]}" bash -c "source '$PROJECT/lib/common.sh'; source '$PROJECT/lib/netmgr.sh'; nm_audit_privacy")
  assert_contains "nm: instalado => MAC PASS" "[PASS] Wi-Fi con una MAC distinta en cada red (wifi.cloned-mac-address=stable)" "$out"
  assert_contains "nm: instalado => IPv6 PASS" "[PASS] IPv6 con direcciones temporales" "$out"

  # Un conf.d de /usr/lib que se carga despues (por nombre) manda
  mkdir -p "$root/usr/lib/NetworkManager/conf.d"
  printf '[connection]\nwifi.cloned-mac-address=permanent\n' >"$root/usr/lib/NetworkManager/conf.d/90-vendor.conf"
  out=$(env "${env[@]}" bash -c "source '$PROJECT/lib/common.sh'; source '$PROJECT/lib/netmgr.sh'; nm_audit_privacy")
  assert_contains "nm: gana el ultimo conf.d por nombre" "[WARN] Wi-Fi con la MAC real" "$out"
  # ...salvo que /etc tenga uno con el mismo nombre
  printf '[main]\n' >"$root/etc/NetworkManager/conf.d/90-vendor.conf"
  out=$(env "${env[@]}" bash -c "source '$PROJECT/lib/common.sh'; source '$PROJECT/lib/netmgr.sh'; nm_audit_privacy")
  assert_contains "nm: /etc tapa al de /usr/lib con el mismo nombre" "[PASS] Wi-Fi con una MAC distinta" "$out"

  rm -r "$root/sys/class/net/wlan0"
  rm "$root/etc/NetworkManager/conf.d/50-fedsec-privacy.conf"
  echo 2 >"$root/proc/sys/net/ipv6/conf/default/use_tempaddr"
  out=$(env "${env[@]}" bash -c "source '$PROJECT/lib/common.sh'; source '$PROJECT/lib/netmgr.sh'; nm_audit_privacy")
  assert_eq "nm: sin Wi-Fi no se mira la MAC" 0 "$(grep -c MAC <<<"$out" || true)"
  assert_contains "nm: use_tempaddr=2 del kernel vale" "[PASS] IPv6 con direcciones temporales" "$out"

  "$FEDSEC" --root "$root" install --apply networkmanager >/dev/null
  "$FEDSEC" --root "$root" restore networkmanager >/dev/null
  assert_eq "networkmanager: restore lo quita" 0 "$([[ -e "$root/etc/NetworkManager/conf.d/50-fedsec-privacy.conf" ]] && echo 1 || echo 0)"
  assert_contains "nm: sin NetworkManager => omitida" "[SKIP] NetworkManager no esta instalado" "$(FEDSEC_SYSROOT="$WORK/nada" nm_audit)"
}


# usage: fake_lan ROOT -> la red del ejemplo: DNS en la LAN y dominio home.arpa
fake_lan() {
  mkdir -p "$1/etc"
  printf '# Generated by NetworkManager\nsearch home.arpa lain.home.arpa\nnameserver 192.168.10.2\nnameserver 192.168.10.1\n' >"$1/etc/resolv.conf"
  printf 'lain.home.arpa\n' >"$1/etc/hostname"
  printf 'darkstar.example.net\n' >"$1/etc/HOSTNAME"
}



test_nm_vpn_profiles() {
  local root="$WORK/nmvpn" me out
  me=$(id -u)
  fake_nm "$root"
  mkdir -p "$root/home/yo/.cert"
  install -m 0644 /dev/null "$root/home/yo/.cert/cliente.key"
  nm_profile "$root" wg $'[connection]\nid=wg-casa\ntype=wireguard\n[wireguard]\nprivate-key=SECRETO1\n[wireguard-peer.AbC+/=]\nendpoint=vpn.example:51820\nallowed-ips=0.0.0.0/0;\npreshared-key=SECRETO2'
  nm_profile "$root" ovpn $'[connection]\nid=oficina\ntype=vpn\n[vpn]\nservice-type=org.freedesktop.NetworkManager.openvpn\nconnection-type=password-tls\nremote=vpn.example:1194\ncipher=BF-CBC\ncomp-lzo=adaptive\ntls-version-min=1.0\nauth=MD5\nkey=/home/yo/.cert/cliente.key\n[vpn-secrets]\npassword=SECRETO3'
  nm_profile "$root" estatica $'[connection]\nid=vieja\ntype=vpn\n[vpn]\nservice-type=org.freedesktop.NetworkManager.openvpn\nconnection-type=static-key\nstatic-key=/home/yo/.cert/cliente.key'
  out=$(FEDSEC_SYSROOT=$root FEDSEC_OWNER_UID=$me nm_audit_profiles)
  assert_contains "vpn: inventario" "[INFO] VPN en NetworkManager: OpenVPN: vieja; OpenVPN: oficina; WireGuard: wg-casa" "$out"
  assert_contains "wireguard: IPv6 por fuera => WARN" 'WireGuard "wg-casa": todo el trafico IPv4 va por la VPN pero el IPv6' "$out"
  assert_contains "wireguard: sin DNS propio => WARN" 'WireGuard "wg-casa": todo el trafico va por la VPN pero los nombres' "$out"
  assert_contains "openvpn: sin remote-cert-tls => WARN" "+vpn.data remote-cert-tls=server" "$out"
  assert_contains "openvpn: BF-CBC => WARN" "cifrados rotos o ninguno (BF-CBC)" "$out"
  assert_contains "openvpn: auth MD5 => WARN" 'OpenVPN "oficina" con auth=MD5' "$out"
  assert_contains "openvpn: compresion => WARN" "VORACLE" "$out"
  assert_contains "openvpn: TLS 1.0 => WARN" "acepta TLS 1.0" "$out"
  assert_contains "openvpn: clave legible => WARN" "legibles por otros usuarios: /home/yo/.cert/cliente.key" "$out"
  assert_contains "openvpn: clave estatica => WARN" 'OpenVPN "vieja" con clave estatica' "$out"
  assert_eq "vpn: las claves no salen nunca" 0 "$(grep -c SECRETO <<<"$out" || true)"

  rm "$root/etc/NetworkManager/system-connections/estatica.nmconnection"
  chmod 0600 "$root/home/yo/.cert/cliente.key"
  nm_profile "$root" wg $'[connection]\nid=wg-casa\ntype=wireguard\n[wireguard-peer.AbC+/=]\nallowed-ips=0.0.0.0/0;::/0;\n[ipv4]\ndns=10.8.0.1;'
  nm_profile "$root" ovpn $'[connection]\nid=oficina\ntype=vpn\n[vpn]\nservice-type=org.freedesktop.NetworkManager.openvpn\nconnection-type=tls\nremote-cert-tls=server\ndata-ciphers=AES-256-GCM:CHACHA20-POLY1305\ncomp-lzo=no-by-default\ntls-crypt=/home/yo/.cert/tc.key\nkey=/home/yo/.cert/cliente.key'
  out=$(FEDSEC_SYSROOT=$root FEDSEC_OWNER_UID=$me nm_audit_profiles)
  assert_contains "vpn: bien configuradas => PASS" "[PASS] perfiles de red guardados" "$out"
}


