# shellcheck shell=bash
# Tests de Firefox y Thunderbird, del sistema y de Flatpak (lib/desktop.sh,
# lib/flatpakpol.sh y el componente mozilla de lib/install.sh). Usa
# fake_flatpak (test_extra_audits.sh). Lo carga run.sh.

# usage: mz_flatpak_ext ROOT_FLATPAK ID EXTENSION [VERSION] -> app de Flatpak
# que declara un punto de extension (como el systemconfig de Firefox)
mz_flatpak_ext() {
  local meta="$1/app/$2/x86_64/stable/active/metadata"
  fake_flatpak "$1" "$2" 'xdg-download;'
  {
    printf '\n[Extension %s]\ndirectory=etc/thunderbird\nno-autodownload=true\n' "$3"
    if [[ -n "${4:-}" ]]; then printf 'version=%s\n' "$4"; fi
  } >>"$meta"
}

test_mozilla_thunderbird_policy_file() {
  local flat
  flat=$(desktop_json_flat "$PROJECT/configs/mozilla-policies.json")
  assert_eq "thunderbird: la politica de fedsec no le falta nada" "" \
    "$(desktop_thunderbird_missing_policies "$PROJECT/configs/mozilla-policies.json")"
  assert_contains "thunderbird: extensiones solo de addons.thunderbird.net" \
    '"install_sources":["https://addons.thunderbird.net/*"]' "$flat"
  assert_eq "thunderbird: sin HttpsOnlyMode (Thunderbird no lo tiene)" 0 "$(grep -c HttpsOnlyMode <<<"$flat" || true)"
  assert_eq "thunderbird: la version anterior conserva el TLS" "" \
    "$(desktop_thunderbird_missing_policies "$PROJECT/configs/mozilla-policies-v1.json" | grep -o SSLVersionMin || true)"
}

test_mozilla_thunderbird_system() {
  local root="$WORK/mz-tb" out
  rm -rf "$root"
  mkdir -p "$root/usr/lib64/thunderbird" "$root/etc"
  install -m 0755 /dev/null "$root/usr/lib64/thunderbird/thunderbird"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_thunderbird)
  assert_contains "thunderbird: RPM sin politicas => WARN" \
    "[WARN] Thunderbird sin politicas (/etc/thunderbird/policies/policies.json)" "$out"

  # el RPM no crea /etc/thunderbird: install lo instala igual (por el binario)
  "$FEDSEC" --root "$root" install --apply mozilla >/dev/null
  assert_eq "thunderbird: install con el binario y sin /etc/thunderbird" "" \
    "$(cmp "$PROJECT/configs/mozilla-policies.json" "$root/etc/thunderbird/policies/policies.json" 2>&1)"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_thunderbird)
  assert_contains "thunderbird: con politicas => PASS" "[PASS] Thunderbird: TLS 1.2 como minimo" "$out"
  assert_eq "thunderbird: sin Firefox no se crea /etc/firefox" 0 "$([[ -e "$root/etc/firefox" ]] && echo 1 || echo 0)"

  # lo que dejaba la version anterior de fedsec se sustituye
  cp "$PROJECT/configs/mozilla-policies-v1.json" "$root/etc/thunderbird/policies/policies.json"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_thunderbird)
  assert_contains "thunderbird: la politica vieja => WARN con lo que falta" "DisableTelemetry=true" "$out"
  "$FEDSEC" --root "$root" install --apply mozilla >/dev/null
  assert_eq "thunderbird: la version anterior (v1) se sustituye" "" \
    "$(cmp "$PROJECT/configs/mozilla-policies.json" "$root/etc/thunderbird/policies/policies.json" 2>&1)"

  # una propia del usuario no se pisa
  printf '{ "policies": { "DisableTelemetry": true } }\n' >"$root/etc/thunderbird/policies/policies.json"
  "$FEDSEC" --root "$root" install --apply mozilla >/dev/null 2>&1
  assert_contains "thunderbird: una politica propia no se pisa" '"DisableTelemetry": true }' \
    "$(cat "$root/etc/thunderbird/policies/policies.json")"
}

test_mozilla_firefox_opt() {
  local root="$WORK/mz-opt" out
  rm -rf "$root"
  mkdir -p "$root/opt/firefox" "$root/etc"
  install -m 0755 /dev/null "$root/opt/firefox/firefox"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_firefox)
  assert_contains "firefox: el tarball de /opt cuenta" "[WARN] Firefox sin politicas" "$out"
  "$FEDSEC" --root "$root" install --apply mozilla >/dev/null
  assert_eq "firefox: /opt/firefox recibe las de /etc/firefox" "" \
    "$(cmp "$PROJECT/configs/firefox-policies.json" "$root/etc/firefox/policies/policies.json" 2>&1)"
}

test_mozilla_thunderbird_flatpak() {
  local root="$WORK/mz-tbfp" out ext
  rm -rf "$root"
  ext="$root/var/lib/flatpak/extension"
  mkdir -p "$root/etc"
  printf 'root:x:0:0::/root:/bin/bash\nana:x:1000:100::/home/ana:/bin/bash\n' >"$root/etc/passwd"
  # el de Flathub de hoy: sin extension systemconfig
  fake_flatpak "$root/home/ana/.local/share/flatpak" org.mozilla.Thunderbird 'xdg-download;'
  assert_eq "thunderbird flatpak: se detecta (de usuario)" org.mozilla.Thunderbird "$(FEDSEC_SYSROOT=$root flatpak_thunderbird_ids)"
  out=$(FEDSEC_SYSROOT=$root flatpak_audit_thunderbird)
  assert_contains "thunderbird flatpak: sin extension => INFO que lo explica" \
    "[INFO] Thunderbird de Flatpak (org.mozilla.Thunderbird, stable) no admite politicas del equipo" "$out"
  assert_contains "thunderbird flatpak: ofrece el del sistema" "dnf install thunderbird" "$out"
  out=$("$FEDSEC" --root "$root" install --apply mozilla 2>&1)
  assert_eq "thunderbird flatpak: sin extension no se escribe nada en extension/" 0 \
    "$(find "$ext" -name policies.json 2>/dev/null | wc -l)"
  assert_eq "thunderbird flatpak: sin el binario no se crea /etc/thunderbird" 0 \
    "$([[ -e "$root/etc/thunderbird" ]] && echo 1 || echo 0)"

  # si un dia declara su extension systemconfig, se usa como la de Firefox
  rm -rf "$root/home/ana/.local/share/flatpak/app/org.mozilla.Thunderbird"
  mz_flatpak_ext "$root/var/lib/flatpak" net.thunderbird.Thunderbird net.thunderbird.Thunderbird.systemconfig
  assert_eq "thunderbird flatpak: lee la extension de la metadata" "net.thunderbird.Thunderbird.systemconfig stable" \
    "$(FEDSEC_SYSROOT=$root flatpak_systemconfig_ext net.thunderbird.Thunderbird x86_64 stable)"
  out=$(FEDSEC_SYSROOT=$root flatpak_audit_thunderbird)
  assert_contains "thunderbird flatpak: con extension y sin politicas => WARN" \
    "[WARN] Thunderbird de Flatpak (net.thunderbird.Thunderbird, stable) sin politicas (/var/lib/flatpak/extension/net.thunderbird.Thunderbird.systemconfig/x86_64/stable/policies/policies.json)" "$out"
  "$FEDSEC" --root "$root" install --apply mozilla >/dev/null
  assert_eq "thunderbird flatpak: politicas en su extension" "" \
    "$(cmp "$PROJECT/configs/mozilla-policies.json" "$ext/net.thunderbird.Thunderbird.systemconfig/x86_64/stable/policies/policies.json" 2>&1)"
  out=$(FEDSEC_SYSROOT=$root flatpak_audit_thunderbird)
  assert_contains "thunderbird flatpak: con politicas => PASS" "[PASS] Thunderbird de Flatpak (net.thunderbird.Thunderbird, stable): TLS 1.2" "$out"

  # version= en la metadata manda sobre la rama
  rm -rf "$root/var/lib/flatpak/app/net.thunderbird.Thunderbird"
  mz_flatpak_ext "$root/var/lib/flatpak" net.thunderbird.Thunderbird net.thunderbird.Thunderbird.systemconfig 1
  assert_eq "thunderbird flatpak: version de la extension" "net.thunderbird.Thunderbird.systemconfig 1" \
    "$(FEDSEC_SYSROOT=$root flatpak_systemconfig_ext net.thunderbird.Thunderbird x86_64 stable)"
}

test_mozilla_thunderbird_flatpak_overrides() {
  local root="$WORK/mz-tbov" out
  rm -rf "$root"
  mkdir -p "$root/etc"
  printf 'root:x:0:0::/root:/bin/bash\n' >"$root/etc/passwd"
  fake_flatpak "$root/var/lib/flatpak" org.mozilla.Thunderbird 'home;xdg-download;'
  out=$(FEDSEC_SYSROOT=$root flatpak_audit_overrides)
  assert_contains "thunderbird flatpak: home => WARN como cliente de correo" \
    "[WARN] el cliente de correo org.mozilla.Thunderbird de Flatpak (sistema) ve todo tu directorio personal" "$out"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_flatpak)
  assert_eq "thunderbird flatpak: no se repite en la lista general" 0 "$(grep -c 'org.mozilla.Thunderbird' <<<"$out" || true)"
}

test_mozilla_presence() {
  local root="$WORK/mz-none" out
  rm -rf "$root"
  mkdir -p "$root/etc"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_mozilla_presence)
  assert_contains "mozilla: sin Firefox ni Thunderbird => INFO" "[INFO] sin Firefox ni Thunderbird instalados" "$out"
  printf 'root:x:0:0::/root:/bin/bash\n' >"$root/etc/passwd"
  fake_flatpak "$root/var/lib/flatpak" org.mozilla.Thunderbird 'xdg-download;'
  assert_eq "mozilla: con Thunderbird de Flatpak no se dice nada" "" "$(FEDSEC_SYSROOT=$root desktop_audit_mozilla_presence)"
}
