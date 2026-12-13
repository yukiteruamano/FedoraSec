# shellcheck shell=bash
# Tests de NetworkManager (lib/netmgr.sh): perfiles de red solo para root, modo
# dns= de Fedora (systemd-resolved) y MAC aleatoria / IPv6 temporales. Lo carga
# run.sh.

# usage: fake_nm ROOT -> NetworkManager instalado, sin perfiles ni configuracion
fake_nm() {
  local root=$1
  mkdir -p "$root/usr/sbin" "$root/etc/NetworkManager/system-connections"
  install -m 0755 /dev/null "$root/usr/sbin/NetworkManager"
}

# usage: fake_nm_profile ROOT NOMBRE MODO -> perfil de tipo keyfile con MODO
fake_nm_profile() {
  local file="$1/etc/NetworkManager/system-connections/$2.nmconnection"
  printf '%s\n' '[connection]' "id=$2" 'type=802-11-wireless' '' \
    '[wifi-security]' 'key-mgmt=wpa-psk' 'psk=una-clave-que-no-sale' >"$file"
  chmod "$3" "$file"
}

test_nm_profile_perms() {
  local root="$WORK/nm-perm" out
  fake_nm "$root"
  fake_nm_profile "$root" casa 0644
  out=$(FEDSEC_SYSROOT=$root FEDSEC_OWNER_UID="$(id -u)" nm_audit)
  assert_contains "nm: perfil 0644 => FAIL" \
    "perfiles de red legibles o modificables por otros" "$out"
  assert_contains "nm: dice como arreglarlo" "chown root:root y chmod 600" "$out"

  chmod 0600 "$root/etc/NetworkManager/system-connections/casa.nmconnection"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_OWNER_UID="$(id -u)" nm_audit)
  assert_eq "nm: perfil 0600 no es un aviso de permisos" 0 \
    "$(grep -c 'perfiles de red legibles o modificables' <<<"$out" || true)"
}



test_nm_privacy_keys() {
  local root="$WORK/nm-priv" out
  fake_nm "$root"
  mkdir -p "$root/etc/NetworkManager/conf.d"
  printf '%s\n' '[connection]' 'wifi.cloned-mac-address=stable' 'ipv6.ip6-privacy=2' \
    >"$root/etc/NetworkManager/conf.d/50-fedsec-privacy.conf"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_OWNER_UID="$(id -u)" nm_audit)
  assert_contains "nm: MAC aleatoria por red => PASS" \
    "[PASS] Wi-Fi con una MAC distinta en cada red (wifi.cloned-mac-address=stable)" "$out"
  assert_contains "nm: IPv6 temporales => PASS" \
    "[PASS] IPv6 con direcciones temporales de privacidad (RFC 4941)" "$out"
}

# Config de NetworkManager que otro usuario puede cambiar: la lee root
test_nm_conf_loose() {
  local root="$WORK/nm-loose" out
  mkdir -p "$root/usr/sbin" "$root/etc/NetworkManager/conf.d"
  : >"$root/usr/sbin/NetworkManager"
  chmod 0755 "$root/usr/sbin/NetworkManager"
  printf 'x\n' >"$root/etc/NetworkManager/conf.d/50-fedsec.conf"
  chmod 666 "$root/etc/NetworkManager/conf.d/50-fedsec.conf"
  # FEDSEC_OWNER_UID: los tests corren como usuario, no como root
  out=$(FEDSEC_SYSROOT=$root FEDSEC_OWNER_UID=$(id -u) nm_audit)
  assert_contains "nm: conf.d escribible por otros => FAIL" \
    "configuracion de NetworkManager modificable por alguien distinto de root" "$out"
  chmod 644 "$root/etc/NetworkManager/conf.d/50-fedsec.conf"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_OWNER_UID=$(id -u) nm_audit)
  assert_eq "nm: conf.d cerrada => sin ese FAIL" 0 \
    "$(grep -c 'modificable por alguien distinto de root' <<<"$out" || true)"
}

# dns=dnsmasq ya no existe en Fedora: el DNS lo lleva systemd-resolved
test_nm_dns_mode() {
  local root="$WORK/nm-dns" out
  mkdir -p "$root/usr/sbin" "$root/etc/NetworkManager"
  : >"$root/usr/sbin/NetworkManager"
  chmod 0755 "$root/usr/sbin/NetworkManager"
  printf '[main]\ndns=dnsmasq\n' >"$root/etc/NetworkManager/NetworkManager.conf"
  out=$(FEDSEC_SYSROOT=$root nm_audit)
  assert_contains "nm: dns=dnsmasq => WARN" "ese plugin ya no esta en Fedora" "$out"
  printf '[main]\ndns=systemd-resolved\n' >"$root/etc/NetworkManager/NetworkManager.conf"
  out=$(FEDSEC_SYSROOT=$root nm_audit)
  assert_eq "nm: dns=systemd-resolved => sin ese WARN" 0 \
    "$(grep -c 'plugin ya no esta en Fedora' <<<"$out" || true)"
}

# Fedora trae wifi.cloned-mac-address=stable-ssid en /usr/lib (seccion con nombre)
test_nm_privacy_fedora_default_stable_ssid() {
  local root="$WORK/nm-ssid" out
  fake_nm "$root"
  mkdir -p "$root/usr/lib/NetworkManager/conf.d"
  printf '%s\n' '[connection.22-wifi-mac-addr]' 'match-device=type:wifi' 'wifi.cloned-mac-address=stable-ssid' \
    >"$root/usr/lib/NetworkManager/conf.d/22-wifi-mac-addr.conf"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_OWNER_UID="$(id -u)" nm_audit)
  if grep -q 'Wi-Fi' <<<"$out"; then
    assert_contains "nm: stable-ssid de serie en Fedora => PASS" \
      "[PASS] Wi-Fi con una MAC distinta en cada red (wifi.cloned-mac-address=stable-ssid)" "$out"
  fi
  assert_eq "nm: stable-ssid no es la MAC real" 0 "$(grep -c 'MAC real del equipo' <<<"$out" || true)"
}
