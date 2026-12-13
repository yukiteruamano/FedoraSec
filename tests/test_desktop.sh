# shellcheck shell=bash
# Tests del escritorio en Fedora: politicas de Firefox del RPM, navegadores del
# sistema (Chromium es un RPM de Fedora, Chrome y Brave no), bloqueo de pantalla
# de GNOME, reglas de polkit y validez de los JSON de configs/.

# Firefox del sistema = el RPM, que lee /etc/firefox/policies/policies.json
test_desktop_firefox_policies() {
  local root="$WORK/dsk-firefox" out
  mkdir -p "$root/usr/lib64/firefox" "$root/etc/firefox/policies"
  install -m 0755 /dev/null "$root/usr/lib64/firefox/firefox"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_firefox)
  assert_contains "desktop: Firefox del sistema sin politicas => WARN" "[WARN] Firefox sin politicas" "$out"
  cp "$PROJECT/configs/firefox-policies.json" "$root/etc/firefox/policies/policies.json"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_firefox)
  assert_contains "desktop: Firefox con las politicas de fedsec => PASS" \
    "[PASS] Firefox: HTTPS obligatorio" "$out"
  cp "$PROJECT/configs/firefox-policies-v2.json" "$root/etc/firefox/policies/policies.json"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_firefox)
  assert_contains "desktop: una version anterior => dice lo que le falta" \
    "le falta: NetworkPrediction=false DisableTelemetry=true" "$out"
}

# Sin binario no hay nada que auditar (la dependencia de lib/tls.sh ya no existe)

# En Fedora el paquete trae /usr/bin/chromium-browser y /etc/chromium/policies
test_desktop_chromium_fedora_binary() {
  local root="$WORK/dsk-chromium" out
  mkdir -p "$root/usr/bin" "$root/etc/chromium/policies/managed"
  install -m 0755 /dev/null "$root/usr/bin/chromium-browser"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_chromium)
  assert_contains "desktop: el Chromium de Fedora (chromium-browser) se detecta" \
    "[WARN] Chromium sin politicas de fedsec" "$out"
  cp "$PROJECT/configs/chromium-policies.json" "$root/etc/chromium/policies/managed/fedsec.json"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_chromium)
  assert_contains "desktop: Chromium con sus politicas => PASS" "[PASS] Chromium: HTTPS obligatorio" "$out"
}

# Fedora no trae Chrome ni Brave, y Chromium puede no estar: no se da por hecho
test_desktop_chromium_absent_is_not_assumed() {
  local root="$WORK/dsk-nochromium" out
  mkdir -p "$root/etc"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_chromium)
  assert_contains "desktop: sin navegadores del sistema se dice, no se supone" \
    "sin Chrome, Chromium ni Brave instalados como RPM" "$out"
  assert_eq "desktop: sin binario no se inventa un PASS" 0 "$(grep -c '\[PASS\]' <<<"$out" || true)"
}

# GNOME (el escritorio de Fedora Workstation): bloqueo de pantalla por inactividad
test_desktop_gnome_lockscreen() {
  local root="$WORK/dsk-gnome" out db
  mkdir -p "$root/usr/share/wayland-sessions" "$root/etc/dconf/db/local.d"
  : >"$root/usr/share/wayland-sessions/gnome.desktop"
  db="$root/etc/dconf/db/local.d/00-fedsec"
  printf '[org/gnome/desktop/screensaver]\nlock-enabled=false\n' >"$db"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_gnome)
  assert_contains "desktop: GNOME con lock-enabled=false => WARN" \
    "[WARN] GNOME con el bloqueo de pantalla desactivado" "$out"
  printf '[org/gnome/desktop/screensaver]\nlock-enabled=true\n\n[org/gnome/desktop/session]\nidle-delay=0\n' >"$db"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_gnome)
  assert_contains "desktop: idle-delay=0 => WARN" \
    "[WARN] GNOME no bloquea la pantalla por inactividad" "$out"
  assert_contains "desktop: y no se fija para los usuarios => INFO" \
    "el bloqueo de pantalla no esta fijado para todos los usuarios" "$out"
  printf '[org/gnome/desktop/screensaver]\nlock-enabled=true\n\n[org/gnome/desktop/session]\nidle-delay=300\n' >"$db"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_gnome)
  assert_contains "desktop: GNOME con bloqueo e inactividad => PASS" \
    "[PASS] GNOME bloquea la pantalla por inactividad (lock-enabled, idle-delay=300)" "$out"
  assert_eq "desktop: con gsettings o dconf, ningun FAIL por no fijarlo" 0 \
    "$(grep -c '\[FAIL\]' <<<"$out" || true)"
}

# KDE no es un fallo: su bloqueo lo audita lib/boot.sh con kscreenlockerrc
test_desktop_kde_is_not_a_failure() {
  local root="$WORK/dsk-kde" out
  mkdir -p "$root/usr/share/xsessions"
  : >"$root/usr/share/xsessions/plasma.desktop"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_gnome)
  assert_contains "desktop: KDE => INFO, no se audita aqui" "[INFO] escritorio KDE" "$out"
  assert_eq "desktop: KDE no marca WARN ni FAIL" 0 "$(grep -cE '\[(WARN|FAIL)\]' <<<"$out" || true)"
}

# GNOME Wayland: el compositor es gnome-shell, que en X11 lleva --x11 en su
# linea de comandos (su comm es el mismo en las dos)
test_desktop_gnome_session() {
  local root="$WORK/dsk-session" proc out
  mkdir -p "$root/etc"
  proc="$root/proc/700"
  mkdir -p "$proc"
  printf 'gnome-shell\n' >"$proc/comm"
  printf 'gnome-shell\0--wayland\0' >"$proc/cmdline"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 desktop_audit_session)
  assert_contains "desktop: GNOME Wayland => PASS" \
    "[PASS] sesion grafica GNOME Wayland (gnome-shell)" "$out"
  printf 'gnome-shell\0--x11\0' >"$proc/cmdline"
  printf 'Xorg\n' >"$proc/comm"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 desktop_audit_session)
  assert_contains "desktop: GNOME sobre X11 => INFO, no PASS" "[INFO] sesion grafica X11" "$out"
  assert_eq "desktop: X11 no se marca como Wayland" 0 "$(grep -c 'PASS.*Wayland' <<<"$out" || true)"
}

# Una regla .rules sin condiciones da root desde el escritorio sin contrasena
test_desktop_polkit_rules() {
  local root="$WORK/dsk-polkit" rule out
  mkdir -p "$root/etc/polkit-1/rules.d" "$root/etc"
  printf 'root:x:0:\n' >"$root/etc/group"
  rule="$root/etc/polkit-1/rules.d/10-todo.rules"
  printf 'polkit.addRule(function(action, subject) {\n    return polkit.Result.YES;\n});\n' >"$rule"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_OWNER_UID="$(id -u)" desktop_audit_polkit)
  assert_contains "polkit: regla sin condiciones => FAIL" \
    "[FAIL] regla de polkit que concede permiso sin condiciones" "$out"
  printf 'polkit.addRule(function(action, subject) {\n    if (subject.isInGroup("wheel")) {\n        return polkit.Result.AUTH_ADMIN_KEEP;\n    }\n});\n' >"$rule"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_OWNER_UID="$(id -u)" desktop_audit_polkit)
  assert_contains "polkit: regla con condicion => INFO" "[INFO] regla propia de polkit" "$out"
  assert_eq "polkit: regla con condicion no es FAIL" 0 "$(grep -c '\[FAIL\]' <<<"$out" || true)"
  chmod g+w "$rule"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_OWNER_UID="$(id -u)" desktop_audit_polkit)
  assert_contains "polkit: regla escribible por el grupo => FAIL" \
    "[FAIL] reglas de polkit que puede cambiar alguien que no es root" "$out"
  chmod g-w "$rule"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_OWNER_UID="$(id -u)" desktop_audit_polkit)
  assert_eq "polkit: regla de root y con condicion => sin FAIL" 0 \
    "$(grep -c '\[FAIL\]' <<<"$out" || true)"
}

# Fedora trae una regla que da root sin contrasena al grupo empower (run0)
test_desktop_polkit_empower_group() {
  local root="$WORK/dsk-empower" out
  mkdir -p "$root/etc/polkit-1/rules.d" "$root/usr/share/polkit-1/rules.d"
  : >"$root/usr/share/polkit-1/rules.d/empower.rules"
  printf 'root:x:0:\nempower:x:997:ana\n' >"$root/etc/group"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_OWNER_UID="$(id -u)" desktop_audit_polkit)
  assert_contains "polkit: miembro de empower => FAIL con el comando" \
    "el grupo empower tiene miembros (ana)" "$out"
  assert_contains "polkit: como quitar a alguien de empower" "gpasswd -d USUARIO empower" "$out"
  printf 'root:x:0:\nempower:x:997:\n' >"$root/etc/group"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_OWNER_UID="$(id -u)" desktop_audit_polkit)
  assert_eq "polkit: grupo empower vacio => sin FAIL" 0 "$(grep -c '\[FAIL\]' <<<"$out" || true)"
}

# Los cinco (mas los dos historicos que se conservan para migrar) son JSON valido
test_desktop_policies_json_valid() {
  local file result
  command -v python3 >/dev/null 2>&1 || return 0
  for file in "$PROJECT"/configs/firefox-policies.json "$PROJECT"/configs/mozilla-policies.json \
    "$PROJECT"/configs/chromium-policies.json "$PROJECT"/configs/brave-policies.json \
    "$PROJECT"/configs/firefox-policies-v1.json "$PROJECT"/configs/firefox-policies-v2.json \
    "$PROJECT"/configs/mozilla-policies-v1.json; do
    if python3 -c 'import json, sys; json.load(open(sys.argv[1], encoding="utf-8"))' "$file" 2>/dev/null; then
      result=ok
    else
      result=roto
    fi
    assert_eq "politicas: ${file##*/} es JSON valido" ok "$result"
  done
}

# Lo que los ficheros tienen que decir para Fedora
test_desktop_policies_content() {
  local flat
  flat=$(desktop_json_flat "$PROJECT/configs/firefox-policies.json")
  assert_contains "politicas: Firefox fija el minimo de TLS" \
    '"security.tls.version.min":{"Value":3' "$flat"
  assert_contains "politicas: Firefox con DoH apagado y bloqueado" \
    '"DNSOverHTTPS":{"Enabled":false,"Locked":true}' "$flat"
  assert_contains "politicas: extensiones solo de addons.mozilla.org" \
    '"install_sources":["https://addons.mozilla.org/*"]' "$flat"
  assert_eq "politicas: no se bloquean las cuentas de Firefox (rompe Sync)" 0 \
    "$(grep -c DisableFirefoxAccounts <<<"$flat" || true)"
  flat=$(desktop_json_flat "$PROJECT/configs/chromium-policies.json")
  assert_contains "politicas: Chromium sin DoH propio" '"DnsOverHttpsMode":"off"' "$flat"
  assert_contains "politicas: Chromium con HTTPS obligatorio" '"HttpsOnlyMode":"force_enabled"' "$flat"
  assert_eq "politicas: Chromium sin rutas de Slackware" 0 "$(grep -ci 'rc\.d' <<<"$flat" || true)"
  flat=$(desktop_json_flat "$PROJECT/configs/brave-policies.json")
  assert_eq "politicas: Brave sin rutas de Slackware" 0 "$(grep -ci 'rc\.d' <<<"$flat" || true)"
}

# Sin Firefox instalado no se inventa un aviso: se dice que no hay navegador
test_desktop_firefox_absent() {
  local root="$WORK/dsk-nofx" out
  mkdir -p "$root/etc"
  out=$(FEDSEC_SYSROOT=$root desktop_audit)
  assert_contains "escritorio: sin navegadores lo dice" \
    "sin Chrome, Chromium ni Brave instalados" "$out"
  assert_eq "escritorio: sin Firefox no hay FAIL de Firefox" 0 \
    "$(grep -c '\[FAIL\].*Firefox' <<<"$out" || true)"
  assert_contains "escritorio: sin sesion grafica no se inventa un escritorio" \
    "no se detecta el escritorio" "$out"
}
