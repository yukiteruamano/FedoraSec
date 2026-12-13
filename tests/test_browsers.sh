# shellcheck shell=bash
# Tests de navegadores en Fedora: perfiles de Chrome, Chromium y Brave (RPM y
# Flatpak, con los ids de Flathub) y el aviso de la politica criptografica del
# sistema frente al minimo de TLS que fije el policies.json de Firefox.

# El buscador de perfiles de tools/chromium-ciphers.sh tiene que ver los de
# Flatpak (~/.var/app/ID/config/...) con los ids reales de Flathub
test_browsers_flatpak_profiles() {
  local home="$WORK/br-home" tool="$PROJECT/tools/chromium-ciphers.sh" out
  command -v python3 >/dev/null 2>&1 || return 0
  mkdir -p "$home/.var/app/com.google.Chrome/config/google-chrome" \
    "$home/.var/app/org.chromium.Chromium/config/chromium" \
    "$home/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser"
  printf '{"ssl":{"cipher_suites":{"blacklist":["0xc013"]}}}\n' \
    >"$home/.var/app/com.google.Chrome/config/google-chrome/Local State"
  printf '{"ssl":{"cipher_suites":{"blacklist":["0xc013","0xc014","0x009c","0x009d","0x002f","0x0035"]}}}\n' \
    >"$home/.var/app/org.chromium.Chromium/config/chromium/Local State"
  printf '{"a":1}\n' >"$home/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser/Local State"
  out=$(HOME="$home" "$tool" --check) || true   # sale 1 si hay FALTA: es lo que se mide
  assert_contains "browsers: Chrome de Flatpak con lista a medias => FALTA" \
    "[FALTA] Chrome (Flatpak)" "$out"
  assert_contains "browsers: Chromium de Flatpak con todas => OK" \
    "[OK]    Chromium (Flatpak): suites debiles desactivadas" "$out"
  assert_contains "browsers: Brave de Flatpak sin lista => FALTA" \
    "[FALTA] Brave (Flatpak): acepta las suites debiles" "$out"
  assert_eq "browsers: los tres ids de Flathub estan en la herramienta" 3 \
    "$(grep -c 'var/app/\(com\.google\.Chrome\|org\.chromium\.Chromium\|com\.brave\.Browser\)/' "$tool")"
}

test_browsers_no_profiles() {
  local home="$WORK/br-vacio" out
  command -v python3 >/dev/null 2>&1 || return 0
  mkdir -p "$home"
  out=$(HOME="$home" "$PROJECT/tools/chromium-ciphers.sh" --check) || true   # sale 1 si hay FALTA
  assert_contains "browsers: sin perfiles lo dice (ni falla ni inventa)" \
    "No se ha encontrado ningun Chrome, Chromium ni Brave" "$out"
}

# Fedora aplica su politica criptografica a NSS: un minimo mas bajo no se obedece
test_browsers_crypto_policies_below() {
  local root="$WORK/br-crypto" nss out
  mkdir -p "$root/etc/crypto-policies/back-ends" "$root/etc/firefox/policies"
  nss="$root/etc/crypto-policies/back-ends/nss.config"
  printf 'config="disallow=ALL allow=AES:tls-version-min=tls1.3"\n' >"$nss"
  cp "$PROJECT/configs/firefox-policies.json" "$root/etc/firefox/policies/policies.json"
  out=$(FEDSEC_SYSROOT=$root browsers_audit_crypto_policies "$root/etc/firefox/policies/policies.json")
  assert_contains "browsers: tls.version.min=3 con politica tls1.3 => WARN" \
    "la politica criptografica de Fedora exige tls1.3 para NSS" "$out"
  assert_contains "browsers: el aviso dice que manda la politica" \
    "manda la politica (update-crypto-policies --show)" "$out"
  printf 'config="disallow=ALL allow=AES:tls-version-min=tls1.2"\n' >"$nss"
  out=$(FEDSEC_SYSROOT=$root browsers_audit_crypto_policies "$root/etc/firefox/policies/policies.json")
  assert_contains "browsers: tls.version.min=3 con politica tls1.2 => PASS" \
    "[PASS] security.tls.version.min=3 (tls1.2) no contradice la politica TLS de Fedora (tls1.2)" "$out"
  printf 'config="disallow=ALL allow=AES"\n' >"$nss"
  out=$(FEDSEC_SYSROOT=$root browsers_audit_crypto_policies "$root/etc/firefox/policies/policies.json")
  assert_contains "browsers: politica sin minimo de TLS => SKIP" \
    "no se puede leer la politica TLS del sistema" "$out"
  printf '{"policies":{"HttpsOnlyMode":"force_enabled"}}\n' >"$root/etc/firefox/policies/policies.json"
  out=$(FEDSEC_SYSROOT=$root browsers_audit_crypto_policies "$root/etc/firefox/policies/policies.json")
  assert_eq "browsers: un policies.json sin minimo de TLS no se compara" "" "$out"
}

test_browsers_policy_tls_min_reader() {
  assert_eq "browsers: lee el minimo del policies.json de fedsec" 3 \
    "$(browsers_policy_tls_min "$PROJECT/configs/firefox-policies.json")"
  assert_eq "browsers: los valores historicos no fijan minimo por preferencia" "" \
    "$(browsers_policy_tls_min "$PROJECT/configs/mozilla-policies.json")"
  assert_eq "browsers: numero a nombre" "tls1.2" "$(browsers_tls_min_name 3)"
  assert_eq "browsers: numero a nombre (tls1)" "tls1" "$(browsers_tls_min_name 0)"
}

# Un navegador de Flatpak con todo el disco o todos los dispositivos es FAIL;
# el resto de apps siguen en WARN (desktop_audit_flatpak), sin decirlo dos veces
test_browsers_flatpak_override_is_fail() {
  local root="$WORK/br-flatpak" app out
  mkdir -p "$root/etc" "$root/var/lib/flatpak/overrides"
  printf 'root:x:0:0::/root:/bin/bash\n' >"$root/etc/passwd"
  app="$root/var/lib/flatpak/app/com.google.Chrome/current/active"
  mkdir -p "$app"
  printf '[Application]\nname=com.google.Chrome\n\n[Context]\nfilesystems=host;\n' >"$app/metadata"
  app="$root/var/lib/flatpak/app/org.ejemplo.Editor/current/active"
  mkdir -p "$app"
  printf '[Application]\nname=org.ejemplo.Editor\n\n[Context]\ndevices=all;\n' >"$app/metadata"
  out=$(FEDSEC_SYSROOT=$root flatpak_audit_overrides)
  assert_contains "flatpak: navegador con filesystems=host => FAIL" \
    "[FAIL] el navegador com.google.Chrome de Flatpak (sistema) ve todo el disco" "$out"
  assert_eq "flatpak: una app que no es navegador no se marca ahi" 0 \
    "$(grep -c 'org.ejemplo.Editor' <<<"$out" || true)"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_flatpak)
  assert_contains "flatpak: la app normal sigue en WARN" \
    "[WARN] apps de Flatpak con todos los dispositivos (devices=all: webcam, USB, discos, teclado): org.ejemplo.Editor." "$out"
  assert_eq "flatpak: el navegador no se repite en el aviso generico" 0 \
    "$(grep -c 'com.google.Chrome' <<<"$out" || true)"
  printf '[Context]\nfilesystems=!host;xdg-download;\n' >"$root/var/lib/flatpak/overrides/com.google.Chrome"
  out=$(FEDSEC_SYSROOT=$root flatpak_audit_overrides)
  assert_eq "flatpak: un override que le quita host => sin FAIL" 0 \
    "$(grep -c '\[FAIL\]' <<<"$out" || true)"
  assert_contains "flatpak: navegador revisado y correcto => PASS" \
    "[PASS] navegadores de Flatpak (1) sin acceso a todo el disco" "$out"
}

# El aviso tiene que salir tambien en "fedsec audit browsers"
test_browsers_audit_includes_crypto_policies() {
  local root="$WORK/br-audit" out
  command -v python3 >/dev/null 2>&1 || return 0
  mkdir -p "$root/etc/crypto-policies/back-ends" "$root/etc/firefox/policies"
  printf 'root:x:0:0::/root:/bin/bash\n' >"$root/etc/passwd"
  printf 'name=Policy\nconfig="disallow=ALL allow=AES:tls-version-min=tls1.3"\n' \
    >"$root/etc/crypto-policies/back-ends/nss.config"
  cp "$PROJECT/configs/firefox-policies.json" "$root/etc/firefox/policies/policies.json"
  out=$(FEDSEC_SYSROOT=$root browsers_audit "$PROJECT/tools/chromium-ciphers.sh")
  assert_contains "browsers: la auditoria de navegadores incluye el aviso de crypto-policies" \
    "la politica criptografica de Fedora exige tls1.3" "$out"
}

# Chrome/Brave traen devices=all en su manifiesto (FIDO2, webcam): WARN con el
# compromiso explicado, no FAIL; y no se repite por el override de un usuario
test_browsers_flatpak_devices_all_warn() {
  local root="$WORK/br-dev" app out
  mkdir -p "$root/etc" "$root/home/ana/.local/share/flatpak/overrides"
  printf 'ana:x:1000:100::/home/ana:/bin/bash\n' >"$root/etc/passwd"
  app="$root/var/lib/flatpak/app/com.google.Chrome/current/active"
  mkdir -p "$app"
  printf '[Application]\nname=com.google.Chrome\n\n[Context]\ndevices=all;\n' >"$app/metadata"
  printf '[Context]\nsockets=wayland;\n' >"$root/home/ana/.local/share/flatpak/overrides/global"
  out=$(FEDSEC_SYSROOT=$root flatpak_audit_overrides)
  assert_contains "flatpak: navegador con devices=all => WARN" "[WARN] el navegador com.google.Chrome de Flatpak (sistema) tiene todos los dispositivos" "$out"
  assert_contains "flatpak: explica el compromiso" "llaves FIDO2" "$out"
  assert_eq "flatpak: devices=all en navegador no es FAIL" 0 "$(grep -c FAIL <<<"$out" || true)"
  assert_eq "flatpak: no se repite para ana" 0 "$(grep -c 'para ana' <<<"$out" || true)"
}
