# shellcheck shell=bash
# Tests de tools/mozilla-ciphers.sh y de la seccion "Firefox y Thunderbird
# (suites TLS, por usuario)": perfiles falsos en un HOME de prueba, del sistema
# y de Flatpak, con y sin la politica de fedsec. Lo carga run.sh.

readonly MC_TOOL="$PROJECT/tools/mozilla-ciphers.sh"

# usage: mc_profile DIR_PERFILES NOMBRE -> crea profiles.ini y un perfil con
# un prefs.js como el de verdad (cabecera y una preferencia ajena)
mc_profile() {
  mkdir -p "$1/$2"
  printf '[Install4F96D1932A9F858E]\nDefault=%s\nLocked=1\n\n[Profile0]\nName=default-release\nIsRelative=1\nPath=%s\nDefault=1\n\n[General]\nStartWithLastProfile=1\nVersion=2\n' \
    "$2" "$2" >"$1/profiles.ini"
  printf '// Mozilla User Preferences\n\nuser_pref("browser.startup.page", 3);\n' >"$1/$2/prefs.js"
}

test_mozilla_ciphers_thunderbird_flatpak() {
  local home="$WORK/mc-tb" dir out rc=0
  dir="$home/.var/app/org.mozilla.thunderbird/.thunderbird"
  mc_profile "$dir" abcd.default-release
  out=$(HOME=$home "$MC_TOOL" --check) || rc=$?
  assert_contains "mozilla-ciphers: Thunderbird de Flatpak detectado" \
    "[FALTA] Thunderbird (Flatpak), perfil abcd.default-release: acepta las suites debiles (de serie)" "$out"
  assert_eq "mozilla-ciphers: --check sale con 1 si falta" 1 "$rc"

  out=$(HOME=$home "$MC_TOOL" --no-hints)
  assert_contains "mozilla-ciphers: se aplica en user.js" "[HECHO] Thunderbird (Flatpak), perfil abcd.default-release: suites debiles desactivadas (user.js" "$out"
  assert_eq "mozilla-ciphers: las 11 preferencias a false" 11 \
    "$(grep -c '^user_pref("security\.ssl3\.[a-z0-9_.]*", false);$' "$dir/abcd.default-release/user.js")"
  assert_contains "mozilla-ciphers: tambien 3DES" 'user_pref("security.ssl3.deprecated.rsa_des_ede3_sha", false);' \
    "$(cat "$dir/abcd.default-release/user.js")"
  out=$(HOME=$home "$MC_TOOL" --check)
  assert_contains "mozilla-ciphers: despues, OK" "[OK]    Thunderbird (Flatpak), perfil abcd.default-release: suites debiles desactivadas (user.js)" "$out"
  out=$(HOME=$home "$MC_TOOL" --no-hints)
  assert_contains "mozilla-ciphers: dos veces, no repite" "ya estaba hecho" "$out"
  assert_eq "mozilla-ciphers: un solo bloque" 1 "$(grep -c '^// fedsec:' "$dir/abcd.default-release/user.js")"

  # la aplicacion las copia a prefs.js; --undo con el perfil abierto (Flatpak: se da por abierto)
  printf 'user_pref("security.ssl3.rsa_aes_128_sha", false);\n' >>"$dir/abcd.default-release/prefs.js"
  ln -s '127.0.0.1:+4242' "$dir/abcd.default-release/lock"
  rc=0
  out=$(HOME=$home "$MC_TOOL" --undo --no-hints) || rc=$?
  assert_contains "mozilla-ciphers: --undo con la aplicacion abierta no toca nada" "[ABIERTO]" "$out"
  assert_eq "mozilla-ciphers: --undo abierto sale con 1" 1 "$rc"
  rm "$dir/abcd.default-release/lock"
  out=$(HOME=$home "$MC_TOOL" --undo --no-hints)
  assert_contains "mozilla-ciphers: --undo cerrado" "[HECHO] Thunderbird (Flatpak), perfil abcd.default-release: vuelve a sus suites de serie" "$out"
  assert_eq "mozilla-ciphers: user.js solo tenia el bloque: se borra" 0 \
    "$([[ -e $dir/abcd.default-release/user.js ]] && echo 1 || echo 0)"
  assert_eq "mozilla-ciphers: prefs.js sin las suites y con lo demas" \
    $'// Mozilla User Preferences\n\nuser_pref("browser.startup.page", 3);' "$(cat "$dir/abcd.default-release/prefs.js")"
}

test_mozilla_ciphers_keeps_user_js() {
  local home="$WORK/mc-keep" dir out
  dir="$home/.mozilla/firefox"
  mc_profile "$dir" x1.default
  printf 'user_pref("privacy.resistFingerprinting", true);\n' >"$dir/x1.default/user.js"
  HOME=$home "$MC_TOOL" --no-hints >/dev/null
  assert_contains "mozilla-ciphers: conserva el user.js del usuario" 'user_pref("privacy.resistFingerprinting", true);' \
    "$(cat "$dir/x1.default/user.js")"
  assert_eq "mozilla-ciphers: copia previa de user.js" 'user_pref("privacy.resistFingerprinting", true);' \
    "$(cat "$dir/x1.default/user.js.antes-de-fedsec")"
  HOME=$home "$MC_TOOL" --undo --no-hints >/dev/null
  assert_eq "mozilla-ciphers: --undo deja el user.js del usuario" 'user_pref("privacy.resistFingerprinting", true);' \
    "$(cat "$dir/x1.default/user.js")"

  # algunas a false a mano: falta
  printf 'user_pref("security.ssl3.rsa_aes_128_sha", false);\n' >>"$dir/x1.default/user.js"
  out=$(HOME=$home "$MC_TOOL" --check) || true
  assert_contains "mozilla-ciphers: solo algunas => FALTA" "[FALTA] Firefox, perfil x1.default: solo tiene desactivadas algunas" "$out"
  # una que el usuario vuelve a activar despues del bloque gana (user.js: el ultimo)
  HOME=$home "$MC_TOOL" --no-hints >/dev/null
  printf 'user_pref("security.ssl3.rsa_aes_256_sha", true);\n' >>"$dir/x1.default/user.js"
  out=$(HOME=$home "$MC_TOOL" --check) || true
  assert_contains "mozilla-ciphers: una reactivada despues => FALTA" "solo tiene desactivadas algunas" "$out"
}

test_mozilla_ciphers_policy() {
  local home="$WORK/mc-pol" root="$WORK/mc-pol-root" out
  mc_profile "$home/.mozilla/firefox" s.default
  mc_profile "$home/.var/app/org.mozilla.firefox/.mozilla/firefox" f.default
  mc_profile "$home/.thunderbird" t.default
  mkdir -p "$root/etc/firefox/policies" "$root/etc/thunderbird/policies" \
    "$root/var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/x86_64/stable/policies"
  cp "$PROJECT/configs/firefox-policies.json" "$root/etc/firefox/policies/policies.json"
  cp "$PROJECT/configs/firefox-policies.json" "$root/var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/x86_64/stable/policies/policies.json"
  out=$(HOME=$home MOZILLA_CIPHERS_ROOT=$root "$MC_TOOL" --check) || true
  assert_contains "mozilla-ciphers: Firefox del sistema con la politica => OK" \
    "[OK]    Firefox, perfil s.default: suites debiles desactivadas por la politica del equipo (/etc/firefox/policies/policies.json)" "$out"
  assert_contains "mozilla-ciphers: Firefox de Flatpak con su extension => OK" \
    "[OK]    Firefox (Flatpak), perfil f.default: suites debiles desactivadas por la politica del equipo (/var/lib/flatpak/extension/org.mozilla.firefox.systemconfig" "$out"
  assert_contains "mozilla-ciphers: Thunderbird sin su politica => FALTA" "[FALTA] Thunderbird, perfil t.default" "$out"
  cp "$PROJECT/configs/mozilla-policies.json" "$root/etc/thunderbird/policies/policies.json"
  out=$(HOME=$home MOZILLA_CIPHERS_ROOT=$root "$MC_TOOL" --no-hints)
  assert_contains "mozilla-ciphers: Thunderbird con su politica => OK" "[OK]    Thunderbird, perfil t.default: suites debiles desactivadas por la politica" "$out"
  assert_eq "mozilla-ciphers: con politica no se escribe user.js" 0 \
    "$(find "$home" -name user.js | wc -l)"
  # una politica sin todas las suites no cuenta
  printf '{"policies":{"DisabledCiphers":{"TLS_RSA_WITH_AES_128_CBC_SHA":true}}}\n' >"$root/etc/firefox/policies/policies.json"
  out=$(HOME=$home MOZILLA_CIPHERS_ROOT=$root "$MC_TOOL" --check) || true
  assert_contains "mozilla-ciphers: politica incompleta => FALTA" "[FALTA] Firefox, perfil s.default" "$out"
}

test_mozilla_ciphers_profiles_ini() {
  local home="$WORK/mc-ini" root="$WORK/mc-ini-root" out
  # perfil con ruta absoluta (IsRelative=0) y Firefox en la ruta XDG
  mkdir -p "$home/.config/mozilla/firefox" "$root/datos/perfil-fuera"
  printf '[Profile0]\nName=fuera\nIsRelative=0\nPath=/datos/perfil-fuera\n' >"$home/.config/mozilla/firefox/profiles.ini"
  out=$(HOME=$home MOZILLA_CIPHERS_ROOT=$root "$MC_TOOL" --check) || true
  assert_contains "mozilla-ciphers: ruta XDG y perfil absoluto (dentro de la raiz)" "[FALTA] Firefox, perfil perfil-fuera" "$out"
  out=$(HOME="$WORK/mc-vacio" "$MC_TOOL" --check)
  assert_contains "mozilla-ciphers: sin perfiles lo dice" "No se ha encontrado ningun perfil de Firefox ni de Thunderbird" "$out"
}

test_mozilla_ciphers_audit_section() {
  local root="$WORK/mc-audit" out
  mkdir -p "$root/etc" "$root/home/ana"
  printf 'root:x:0:0::/root:/bin/bash\nana:x:1000:1000::/home/ana:/bin/bash\n' >"$root/etc/passwd"
  mc_profile "$root/home/ana/.var/app/org.mozilla.thunderbird/.thunderbird" p.default
  out=$(FEDSEC_SYSROOT=$root browsers_audit_mozilla "$MC_TOOL")
  assert_contains "browsers: seccion de Mozilla" "== Firefox y Thunderbird (suites TLS, por usuario) ==" "$out"
  assert_contains "browsers: Thunderbird de Flatpak de ana => WARN" \
    "[WARN] ana: Thunderbird (Flatpak), perfil p.default: acepta las suites debiles (de serie): fedsec browsers --apply" "$out"
  "$FEDSEC" --root "$root" browsers --apply >/dev/null 2>&1 || true
  out=$(FEDSEC_SYSROOT=$root browsers_audit_mozilla "$MC_TOOL")
  assert_contains "browsers --apply (con --root) => PASS" "[PASS] ana: Thunderbird (Flatpak), perfil p.default: suites debiles desactivadas (user.js)" "$out"
  # y con set -e de verdad, como en fedsec audit
  out=$(FEDSEC_SYSROOT=$root strict browsers_audit_mozilla "$MC_TOOL")
  assert_eq "strict: browsers_audit_mozilla no aborta" rc=0 "$(tail -n1 <<<"$out")"
  rm -rf "$root/home/ana/.var"
  out=$(FEDSEC_SYSROOT=$root browsers_audit_mozilla "$MC_TOOL")
  assert_contains "browsers: sin perfiles de Mozilla => INFO" "ningun Firefox ni Thunderbird con perfil creado" "$out"
}
