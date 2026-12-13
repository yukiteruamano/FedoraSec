# shellcheck shell=bash
# shellcheck disable=SC2016  # los datos de prueba llevan $ literales
# Tests de las opciones del informe (--problems, --only, --save, accept) y de
# las auditorias y componentes de escritorio, DNS, Docker, sudo, auditd, cron,
# /boot, binarios sin paquete y ufw. Lo carga run.sh.

test_report_problems_and_accepted() {
  local out
  # shellcheck disable=SC2034  # las leen las funciones del informe
  out=$(
    REPORT_PROBLEMS_ONLY=1
    REPORT_ACCEPT_LIST=("rc.cups activo")
    section "Uno"
    report_pass "bien"
    report_info "dato"
    indent_lines <<<"detalle oculto"
    section "Dos"
    report_warn "rc.cups activo: chmod -x"
    report_warn "otro aviso"
    indent_lines <<<"detalle visible"
    report_detail 'linea %s' 2
    report_summary || true
  )
  assert_eq "--problems: seccion sin avisos no sale" 0 "$(grep -c '== Uno ==' <<<"$out" || true)"
  assert_eq "--problems: sin PASS, INFO ni sus detalles" 0 "$(grep -cE 'PASS\]|INFO|oculto' <<<"$out" || true)"
  assert_contains "--problems: seccion con avisos" "== Dos ==" "$out"
  assert_contains "--problems: WARN y su detalle" "$(printf '  [WARN] otro aviso\n         detalle visible\n         linea 2')" "$out"
  assert_eq "--problems: el aceptado no se muestra" 0 "$(grep -c 'rc.cups' <<<"$out" || true)"
  assert_contains "resumen: el aceptado no cuenta" "Resumen: 1 PASS, 1 WARN, 0 FAIL, 0 omitidas, 1 aceptados (no cuentan)" "$out"

  # shellcheck disable=SC2034  # la leen las funciones del informe
  out=$(
    REPORT_ACCEPT_LIST=("rc.cups activo")
    section "Uno"
    report_fail "rc.cups activo: chmod -x"
    report_summary && echo "sale con 0"
  )
  assert_contains "aceptado: se muestra como tal" "[ACEPTADO] rc.cups activo" "$out"
  assert_contains "aceptado: un FAIL aceptado no hace fallar el audit" "sale con 0" "$out"
}

test_audit_only_and_accept_cli() {
  local root="$WORK/only" out rc=0 me
  me=$(id -u)
  mkdir -p "$root/etc"
  printf 'nameserver 192.0.2.1\n' >"$root/etc/resolv.conf"
  out=$("$FEDSEC" --root "$root" audit --only dns time 2>&1) || true
  assert_contains "--only: la seccion pedida" "== DNS ==" "$out"
  assert_contains "--only: la otra seccion pedida" "== Sincronizacion horaria ==" "$out"
  assert_eq "--only: nada mas" 0 "$(grep -cE '== (OpenSSL|Docker|Escritorio)' <<<"$out" || true)"
  assert_eq "--only: en el orden del informe" "Sincronizacion DNS" "$(sed -n 's/^== \([A-Za-z]*\).*/\1/p' <<<"$out" | xargs)"
  out=$("$FEDSEC" --root "$root" audit --only nada 2>&1) || rc=$?
  assert_contains "--only: seccion desconocida" "seccion desconocida: nada" "$out"
  rc=0
  out=$("$FEDSEC" --root "$root" audit --only dns --save 2>&1) || rc=$?
  assert_eq "--save con --only: error" 1 "$rc"

  out=$(FEDSEC_OWNER_UID=$me "$FEDSEC" --root "$root" accept 'apunta a servidores externos' 2>&1)
  assert_contains "accept: anade" "aceptado: apunta a servidores" "$out"
  assert_contains "accept: fichero con cabecera" "# Avisos aceptados" "$(cat "$root/etc/fedsec/aceptados")"
  out=$(FEDSEC_OWNER_UID=$me "$FEDSEC" --root "$root" accept 'apunta a servidores externos' 2>&1)
  assert_contains "accept: no duplica" "ya estaba aceptado" "$out"
  assert_contains "accept --list" " 1. apunta a servidores externos" "$("$FEDSEC" --root "$root" accept --list)"
  out=$(FEDSEC_OWNER_UID=$me "$FEDSEC" --root "$root" audit --only dns 2>&1) || true
  assert_contains "audit: aviso aceptado" "[ACEPTADO] /etc/resolv.conf apunta a servidores externos" "$out"
  assert_contains "audit: dice cuantos hay" "1 avisos aceptados en /etc/fedsec/aceptados" "$out"
  out=$("$FEDSEC" --root "$root" audit --only dns 2>&1) || true
  assert_contains "audit: aceptados de un fichero que no es de root => se ignoran" "se ignoran los avisos aceptados" "$out"
  rc=0
  out=$(FEDSEC_OWNER_UID=$me "$FEDSEC" --root "$root" accept 'corto' 2>&1) || rc=$?
  assert_contains "accept: texto demasiado corto" "texto demasiado corto" "$out"
  FEDSEC_OWNER_UID=$me "$FEDSEC" --root "$root" accept --remove 'apunta a servidores externos' >/dev/null
  assert_contains "accept --remove" "ningun aviso aceptado" "$("$FEDSEC" --root "$root" accept --list)"
  rc=0
  out=$("$FEDSEC" --root "$root" accept --remove 'no estaba en la lista' 2>&1) || rc=$?
  assert_contains "accept --remove de algo que no esta" "no esta en la lista" "$out"
}

test_audit_save_and_compare() {
  local root="$WORK/save" out
  mkdir -p "$root/etc"
  printf 'nameserver 192.0.2.1\n' >"$root/etc/resolv.conf"
  "$FEDSEC" --root "$root" audit --save >/dev/null 2>&1 || true
  assert_eq "--save: guardado solo para root (0600)" 600 "$(stat -c %a "$root/var/lib/fedsec/audit/anterior")"
  out=$("$FEDSEC" --root "$root" audit --problems 2>&1) || true
  assert_contains "comparacion: sin cambios" "$(printf 'Cambios desde la auditoria guardada (%s):\n  ninguno' "$(sed -n '1s/^# //p' "$root/var/lib/fedsec/audit/anterior")")" "$out"
  printf 'nameserver 127.0.0.1\n' >"$root/etc/resolv.conf"
  out=$("$FEDSEC" --root "$root" audit --problems 2>&1) || true
  assert_contains "comparacion: aviso nuevo" "$(printf '  NUEVOS: 1\n    [WARN] DNS: /etc/resolv.conf apunta a servidores externos (127.0.0.1)')" "$out"
  assert_contains "comparacion: aviso que ya no aparece" "$(printf '  Ya no aparecen: 1\n    [WARN] DNS: /etc/resolv.conf apunta a servidores externos (192.0.2.1)')" "$out"
  out=$("$FEDSEC" --root "$root" audit --only dns 2>&1) || true
  assert_eq "comparacion: no con --only" 0 "$(grep -c 'Cambios desde' <<<"$out" || true)"
}

test_docker_registries() {
  local file="$WORK/daemon-reg.json" out
  printf '{\n  "ip": "127.0.0.1",\n  "insecure-registries": [\n    "localhost:5000",\n    "10.0.0.5:5000"\n  ],\n  "registry-mirrors": ["http://espejo.lan", "https://ok.example"],\n  "seccomp-profile": "unconfined"\n}\n' >"$file"
  out=$(docker_audit_daemon_json "$file")
  assert_contains "daemon.json: registro remoto sin TLS => WARN" '[WARN] "insecure-registries" con registros remotos (10.0.0.5:5000)' "$out"
  assert_contains "daemon.json: espejo por http => WARN" '"registry-mirrors" por http:// (http://espejo.lan)' "$out"
  assert_contains "daemon.json: seccomp desactivado => FAIL" '[FAIL] "seccomp-profile": "unconfined"' "$out"
  out=$(docker_audit_daemon_json "$PROJECT/configs/docker-daemon.json")
  assert_eq "daemon.json del proyecto: sin avisos de registros" 0 "$(grep -cE 'registr|seccomp' <<<"$out" || true)"
}

test_containers_extra_checks() {
  local out sys="$WORK/cgroup2-sys"
  # cgroup v2: --cgroupns host no es lo de serie
  mkdir -p "$sys/fs/cgroup"
  : >"$sys/fs/cgroup/cgroup.controllers"
  out=$(printf '%s\n' \
    '/disco|false|bridge||null|["no-new-privileges"]|1000|||host|host|host|host|/dev/sda /dev/kvm /dev/mem |0|<nil>' \
    '/limitado|false|bridge||null|["no-new-privileges:true"]|1000|||private||||/dev/kvm |536870912|100' \
    '/viejo|false|bridge||null|null|1000||' |
    FEDSEC_SYS="$sys" containers_check)
  assert_contains "contenedores: /dev/mem => FAIL" "[FAIL] disco tiene acceso a /dev/mem" "$out"
  assert_contains "contenedores: disco del equipo => WARN" "[WARN] disco tiene acceso directo al disco /dev/sda" "$out"
  assert_eq "contenedores: /dev/kvm no se marca" 0 "$(grep -c '/dev/kvm' <<<"$out" || true)"
  assert_contains "contenedores: --ipc host => WARN" "[WARN] disco usa --ipc host" "$out"
  assert_contains "contenedores: --uts host => WARN" "[WARN] disco usa --uts host" "$out"
  assert_contains "contenedores: --userns host => WARN" "[WARN] disco usa --userns host" "$out"
  assert_contains "contenedores: --cgroupns host => WARN" "[WARN] disco usa --cgroupns host" "$out"
  assert_contains "contenedores: sin limites => INFO solo de ese" "sin limite de memoria o de procesos: disco." "$out"
  assert_contains "contenedores: no-new-privileges contado" "[INFO] 1 de 3 contenedores sin no-new-privileges" "$out"
}

test_auditd_audit_and_install() {
  local root="$WORK/aud" out rules
  mkdir -p "$root/etc/rc.d" "$root/run" "$root/sbin"
  out=$(FEDSEC_SYSROOT=$root logging_audit_auditd)
  assert_contains "auditd ausente => INFO" "[INFO] sin auditd" "$out"
  install -m 0755 /dev/null "$root/sbin/auditd"
  out=$(FEDSEC_SYSROOT=$root logging_audit_auditd)
  assert_contains "auditd sin arrancar => WARN" "[WARN] auditd instalado pero no arranca" "$out"
  assert_contains "auditd sin reglas => WARN" "[WARN] auditd sin las reglas de fedsec" "$out"

  "$FEDSEC" --root "$root" install --apply auditd >/dev/null
  rules=$(cat "$root/etc/audit/rules.d/50-fedsec.rules")
  assert_contains "auditd: vigila el socket de Docker en /run" "-w /run/docker.sock -k fedsec-docker" "$rules"
  assert_eq "auditd: vacia las reglas antes de cargar (recargable)" 1 "$(grep -cx -- '-D' <<<"$rules" || true)"
  assert_contains "auditd: vigila las cuentas" "-w /etc/passwd -p wa -k fedsec-cuentas" "$rules"
  assert_contains "auditd: reglas de llamadas al sistema" "-S init_module,finit_module,delete_module" "$rules"
  assert_eq "auditd: sin vigilancias de directorios que no existen (/etc/ssh)" 0 "$(grep -c '/etc/ssh/' <<<"$rules" || true)"
  assert_eq "auditd: modo 0640" 640 "$(stat -c %a "$root/etc/audit/rules.d/50-fedsec.rules")"

  mkdir -p "$root/usr/lib/systemd/system" "$root/etc/systemd/system/multi-user.target.wants"
  : >"$root/usr/lib/systemd/system/auditd.service"
  ln -sfn /usr/lib/systemd/system/auditd.service \
    "$root/etc/systemd/system/multi-user.target.wants/auditd.service"
  printf -- '-D\n' >"$root/etc/audit/audit.rules"
  out=$(FEDSEC_SYSROOT=$root logging_audit_auditd)
  assert_contains "auditd: arranca => PASS" "[PASS] auditd arranca con el sistema" "$out"
  assert_contains "auditd: reglas => PASS" "[PASS] reglas de fedsec para auditd instaladas" "$out"
  assert_contains "auditd: audit.rules sin regenerar => WARN" "augenrules --load" "$out"

  mkdir -p "$root/var/run"
  assert_contains "auditd: /var/run de verdad (no enlace) => se vigila ahi" "-w /var/run/docker.sock" \
    "$(FEDSEC_SYSROOT=$root logging_audit_rules x "$PROJECT/configs")"
}

test_desktop_flatpak_and_session() {
  local root="$WORK/dsk" out app
  app="$root/var/lib/flatpak/app/org.ejemplo.Editor/current/active"
  mkdir -p "$app" "$root/var/lib/flatpak/overrides" "$root/etc" "$root/proc" \
    "$root/home/ana/.local/share/flatpak/app/com.ejemplo.Chat/current/active"
  printf 'ana:x:1000:100::/home/ana:/bin/bash\n' >"$root/etc/passwd"
  printf '[Application]\nname=org.ejemplo.Editor\n\n[Context]\nsockets=x11;wayland;\ndevices=dri;all;\nfilesystems=host;xdg-download;\n' >"$app/metadata"
  printf '[Context]\nfilesystems=!host;home:ro;\n' >"$root/var/lib/flatpak/overrides/org.ejemplo.Editor"
  printf '[Context]\nsockets=wayland;\nfilesystems=xdg-documents;\n' >"$root/home/ana/.local/share/flatpak/app/com.ejemplo.Chat/current/active/metadata"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_flatpak)
  assert_contains "flatpak: el override quita host pero da home => WARN home" \
    "[WARN] apps de Flatpak que ven todo tu directorio personal, claves SSH y tokens incluidos (filesystems=home): org.ejemplo.Editor." "$out"
  assert_contains "flatpak: comando para corregirlo" "flatpak override --system --nofilesystem=home APP" "$out"
  assert_eq "flatpak: host quitado por el override no se marca" 0 "$(grep -c 'todo el disco' <<<"$out" || true)"
  assert_contains "flatpak: todos los dispositivos => WARN" "(devices=all: webcam, USB, discos, teclado): org.ejemplo.Editor." "$out"
  assert_contains "flatpak: X11 => INFO" "acceso a X11 (en una sesion X11 ven el teclado y la pantalla de las demas): org.ejemplo.Editor" "$out"
  assert_eq "flatpak: la app de usuario sin permisos amplios no se marca" 0 "$(grep -c 'com.ejemplo.Chat' <<<"$out" || true)"

  fake_process "$root" 500 Xorg /usr/libexec/Xorg
  out=$(FEDSEC_SYSROOT=$root FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 desktop_audit_session)
  assert_contains "sesion X11 => INFO" "[INFO] sesion grafica X11" "$out"
  fake_process "$root" 501 kwin_wayland /usr/bin/kwin_wayland
  out=$(FEDSEC_SYSROOT=$root FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 desktop_audit_session)
  assert_contains "sesion Wayland => PASS" "[PASS] sesion grafica Wayland (kwin_wayland)" "$out"

  fake_process "$root" 600 ssh-agent /usr/bin/ssh-agent
  printf 'ssh-agent\0-s\0' >"$root/proc/600/cmdline"
  printf 'Name:\tssh-agent\nUid:\t1000\t1000\t1000\t1000\n' >"$root/proc/600/status"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 desktop_audit_agent)
  assert_contains "ssh-agent sin -t => INFO" "[INFO] ssh-agent sin caducidad de claves (de: ana)" "$out"
  printf 'ssh-agent\0-t\0003600\0' >"$root/proc/600/cmdline"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 desktop_audit_agent)
  assert_contains "ssh-agent con -t => PASS" "[PASS] ssh-agent con caducidad de claves" "$out"
}

test_browser_policies_install() {
  local root="$WORK/pol" out
  mkdir -p "$root/usr/lib64/firefox" "$root/opt/brave.com/brave" "$root/etc/firefox/policies"
  install -m 0755 /dev/null "$root/usr/lib64/firefox/firefox"
  install -m 0755 /dev/null "$root/opt/brave.com/brave/brave"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_firefox; FEDSEC_SYSROOT=$root desktop_audit_chromium)
  assert_contains "Firefox sin politicas => WARN" "[WARN] Firefox sin politicas" "$out"
  assert_contains "Brave sin politicas => WARN" "[WARN] Brave sin politicas de fedsec" "$out"
  assert_eq "Chromium no instalado: no se menciona" 0 "$(grep -c 'Chromium sin' <<<"$out" || true)"
  assert_eq "sin navegadores de Flatpak no se mencionan" 0 "$(grep -c "de Flatpak" <<<"$out" || true)"

  # policies.json de una version anterior de fedsec: se actualiza
  cp "$PROJECT/configs/mozilla-policies.json" "$root/etc/firefox/policies/policies.json"
  "$FEDSEC" --root "$root" install --apply mozilla chromium >/dev/null
  assert_eq "mozilla: el de la version anterior se sustituye" "" \
    "$(cmp "$PROJECT/configs/firefox-policies.json" "$root/etc/firefox/policies/policies.json" 2>&1)"
  assert_eq "chromium: politicas de Brave" "" \
    "$(cmp "$PROJECT/configs/chromium-policies.json" "$root/etc/brave/policies/managed/fedsec.json" 2>&1)"
  assert_eq "chromium: no se crean las de un navegador que no esta" 0 "$([[ -e "$root/etc/chromium" ]] && echo 1 || echo 0)"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_firefox; FEDSEC_SYSROOT=$root desktop_audit_chromium)
  assert_contains "Firefox con politicas => PASS" "[PASS] Firefox: HTTPS obligatorio" "$out"
  assert_contains "Brave con politicas => PASS" "[PASS] Brave: HTTPS obligatorio" "$out"
  assert_contains "politicas: Firefox sin DoH propio" '"DNSOverHTTPS": {' "$(cat "$root/etc/firefox/policies/policies.json")"
  assert_contains "politicas: Brave sin DoH propio" '"DnsOverHttpsMode": "off"' "$(cat "$root/etc/brave/policies/managed/fedsec.json")"
  assert_eq "chromium: las propias de Brave, aparte" "" \
    "$(cmp "$PROJECT/configs/brave-policies.json" "$root/etc/brave/policies/managed/fedsec-brave.json" 2>&1)"
  out=$(desktop_json_flat "$root/etc/brave/policies/managed/fedsec.json")
  assert_contains "politicas: errores de certificado solo en la LAN" '"SSLErrorOverrideAllowedForOrigins":["[*.]home.arpa"]' "$out"
  assert_contains "politicas: sin autorrelleno" '"AutofillSettings":[{"url_pattern":"*","blocked_types":["all"]}]' "$out"
  # Las de la version anterior (sin DoH): se actualizan, y la auditoria dice que falta
  cp "$PROJECT/configs/firefox-policies-v1.json" "$root/etc/firefox/policies/policies.json"
  printf '{"HttpsOnlyMode": "force_enabled"}\n' >"$root/etc/brave/policies/managed/fedsec.json"
  rm "$root/etc/brave/policies/managed/fedsec-brave.json"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_firefox; FEDSEC_SYSROOT=$root desktop_audit_chromium)
  assert_contains "Firefox sin DNSOverHTTPS => WARN" "le falta: DNSOverHTTPS.Enabled=false" "$out"
  assert_contains "Brave sin DnsOverHttpsMode => WARN" "[WARN] Brave: a sus politicas (/etc/brave/policies/managed) les falta: DnsOverHttpsMode=off" "$out"
  assert_contains "Brave: lo que falta, con valores sin comillas y los propios de Brave" \
    "les falta: DnsOverHttpsMode=off NetworkPredictionOptions=2 MetricsReportingEnabled=false GenAILocalFoundationalModelSettings=1 BraveAIChatEnabled=false BraveP3AEnabled=false (sin DnsOverHttpsMode" "$out"
  "$FEDSEC" --root "$root" install --apply mozilla chromium >/dev/null
  assert_eq "mozilla: el de la version anterior (v1) se sustituye" "" \
    "$(cmp "$PROJECT/configs/firefox-policies.json" "$root/etc/firefox/policies/policies.json" 2>&1)"
  # Las de la v2 (sin bloquear telemetria, trafico anticipado ni IA): se actualizan
  cp "$PROJECT/configs/firefox-policies-v2.json" "$root/etc/firefox/policies/policies.json"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_firefox)
  assert_contains "Firefox v2 => WARN con lo que le falta" \
    "le falta: NetworkPrediction=false DisableTelemetry=true DisableFirefoxStudies=true AIControls.Default=blocked" "$out"
  "$FEDSEC" --root "$root" install --apply mozilla >/dev/null
  assert_eq "mozilla: el de la version anterior (v2) se sustituye" "" \
    "$(cmp "$PROJECT/configs/firefox-policies.json" "$root/etc/firefox/policies/policies.json" 2>&1)"
  out=$(desktop_json_flat "$root/etc/firefox/policies/policies.json")
  assert_contains "politicas: DoH sigue apagado y bloqueado" '"DNSOverHTTPS":{"Enabled":false,"Locked":true}' "$out"
  assert_contains "politicas: toda la IA bloqueada" '"AIControls":{"Default":{"Value":"blocked","Locked":true}}' "$out"
  out=$(FEDSEC_SYSROOT=$root desktop_audit_firefox; FEDSEC_SYSROOT=$root desktop_audit_chromium)
  assert_eq "politicas al dia => sin WARN" 0 "$(grep -c WARN <<<"$out" || true)"

  printf '{"policies": {"SSLVersionMin": "tls1.2"}}\n' >"$root/etc/firefox/policies/policies.json"
  out=$("$FEDSEC" --root "$root" install --apply mozilla)
  assert_contains "mozilla: uno escrito a mano no se pisa" "ya existe y no se sobrescribe" "$out"
}

test_install_sudoers() {
  local root="$WORK/sdo" orig out
  mkdir -p "$root/etc/sudoers.d"
  printf 'root ALL=(ALL) ALL\n%%wheel ALL=(ALL) ALL\n' >"$root/etc/sudoers"
  chmod 0440 "$root/etc/sudoers"
  orig=$(cat "$root/etc/sudoers")
  "$FEDSEC" --root "$root" install --apply sudoers >/dev/null
  assert_eq "sudoers: drop-in 0440" 440 "$(stat -c %a "$root/etc/sudoers.d/50-fedsec")"
  assert_eq "sudoers: el original se conserva entero al principio" "$orig" "$(head -n 2 "$root/etc/sudoers")"
  assert_eq "sudoers: carga sudoers.d al final" "#includedir /etc/sudoers.d" "$(tail -n1 "$root/etc/sudoers")"
  assert_eq "sudoers: conserva el modo del original" 440 "$(stat -c %a "$root/etc/sudoers")"
  out=$("$FEDSEC" --root "$root" install --apply sudoers)
  assert_contains "sudoers: segunda vez no cambia nada" "Nada que cambiar" "$out"
  "$FEDSEC" --root "$root" restore sudoers >/dev/null
  assert_eq "sudoers: restore devuelve el original" "$orig" "$(cat "$root/etc/sudoers")"
  assert_eq "sudoers: restore quita el drop-in" 0 "$([[ -e "$root/etc/sudoers.d/50-fedsec" ]] && echo 1 || echo 0)"

  chmod 0640 "$root/etc/sudoers"
  printf '@includedir /etc/sudoers.d\n' >>"$root/etc/sudoers"
  chmod 0440 "$root/etc/sudoers"
  orig=$(cat "$root/etc/sudoers")
  "$FEDSEC" --root "$root" install --apply sudoers >/dev/null
  assert_eq "sudoers: con @includedir no se anade otro" "$orig" "$(cat "$root/etc/sudoers")"
}

test_install_cron() {
  local root="$WORK/crn" out
  mkdir -p "$root/etc/cron.weekly"
  out=$("$FEDSEC" --root "$root" install --apply cron)
  assert_contains "cron: sin fedsec en /opt no se instala" "fedsec no esta instalado en /opt/fedsec" "$out"
  mkdir -p "$root/opt/fedsec/bin"
  install -m 0755 /dev/null "$root/opt/fedsec/bin/fedsec"
  "$FEDSEC" --root "$root" install --apply cron >/dev/null
  assert_eq "cron: ejecutable" 755 "$(stat -c %a "$root/etc/cron.weekly/fedsec")"
  assert_contains "cron: el audit lo ve programado" "[PASS] fedsec audit esta programado" "$(FEDSEC_SYSROOT=$root logging_audit_schedule)"
  assert_eq "cron: script valido para sh" 0 "$(sh -n "$PROJECT/configs/fedsec-cron"; echo $?)"
  assert_contains "cron: guarda y compara" "audit --problems --save" "$(cat "$PROJECT/configs/fedsec-cron")"
}

# usage: run_cron ROOT RC -> ejecuta una copia de configs/fedsec-cron con sus
# rutas dentro de ROOT, un fedsec falso que sale con RC y mail/logger falsos
# que dejan constancia en ROOT/mail y ROOT/syslog
run_cron() {
  local root=$1 rc=$2 path
  mkdir -p "$root/opt/fedsec/bin" "$root/var/log" "$root/bin"
  printf '#!/bin/sh\necho "  [FAIL] algo"\nexit %s\n' "$rc" >"$root/opt/fedsec/bin/fedsec"
  printf '#!/bin/sh\necho "$*" >>"%s/mail"\ncat >>"%s/mail"\n' "$root" "$root" >"$root/bin/mail"
  printf '#!/bin/sh\necho "$*" >>"%s/syslog"\n' "$root" >"$root/bin/logger"
  chmod 0755 "$root/opt/fedsec/bin/fedsec" "$root/bin/mail" "$root/bin/logger"
  for path in /opt/fedsec /var/log /var/spool /var/run /usr/sbin /etc/mail; do
    printf 's|%s|%s%s|g\n' "$path" "$root" "$path"
  done >"$root/rutas.sed"
  sed -f "$root/rutas.sed" "$PROJECT/configs/fedsec-cron" >"$root/cron"
  PATH="$root/bin:$PATH" sh "$root/cron"
}

test_cron_mail_only_when_deliverable() {
  local root="$WORK/cronmail" dead
  mkdir -p "$root/usr/sbin" "$root/var/spool/postfix/pid" "$root/proc"
  install -m 0755 /dev/null "$root/usr/sbin/postdrop"
  dead=$(sh -c 'echo $$')
  printf '%10d\n' "$dead" >"$root/var/spool/postfix/pid/master.pid"
  run_cron "$root" 1
  assert_eq "cron: Postfix parado => no intenta el correo" 0 "$([[ -e "$root/mail" ]] && echo 1 || echo 0)"
  assert_contains "cron: Postfix parado => aviso en syslog" "necesita revision: revisa $root/var/log/fedsec.log (sin correo: no hay servidor de correo en marcha)" "$(cat "$root/syslog")"
  assert_contains "cron: el informe queda en el log" "[FAIL] algo" "$(cat "$root/var/log/fedsec.log")"

  printf '%10d\n' "$$" >"$root/var/spool/postfix/pid/master.pid"
  rm -f "$root/syslog"
  run_cron "$root" 1
  assert_contains "cron: Postfix en marcha => correo a root" "root" "$(head -n1 "$root/mail")"
  assert_contains "cron: y lo dice en syslog" "(correo enviado a root)" "$(cat "$root/syslog")"

  rm -f "$root/syslog" "$root/mail" "$root/usr/sbin/postdrop"
  run_cron "$root" 1
  assert_contains "cron: sin Postfix ni Sendmail (msmtp, dma) => correo" "root" "$(head -n1 "$root/mail")"

  rm -f "$root/syslog" "$root/mail"
  run_cron "$root" 0
  assert_eq "cron: sin novedades no avisa" "0 0" "$([[ -e "$root/mail" ]] && echo 1 || echo 0) $([[ -e "$root/syslog" ]] && echo 1 || echo 0)"
}

test_audit_cron_mail() {
  local root="$WORK/cronaud" out
  mkdir -p "$root/etc/cron.weekly" "$root/usr/bin" "$root/usr/sbin" "$root/var/spool/postfix/pid" "$root/proc/4242"
  printf '/opt/fedsec/bin/fedsec audit\n' >"$root/etc/cron.weekly/fedsec"
  chmod 755 "$root/etc/cron.weekly/fedsec"
  install -m 0755 /dev/null "$root/usr/bin/mail"
  install -m 0755 /dev/null "$root/usr/sbin/postdrop"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 logging_audit_schedule)
  assert_contains "audit: cron sin Postfix en marcha => INFO" "Postfix esta instalado pero parado" "$out"
  printf '      4242\n' >"$root/var/spool/postfix/pid/master.pid"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 logging_audit_schedule)
  assert_eq "audit: Postfix en marcha => sin INFO de correo" 0 "$(grep -c 'correo' <<<"$out" || true)"
}

test_boot_files_and_unpackaged() {
  local root="$WORK/bin" out
  mkdir -p "$root/boot" "$root/bin" "$root/usr/bin"
  install -m 0644 /dev/null "$root/boot/System.map-7.3.8"
  install -m 0600 /dev/null "$root/boot/vmlinuz-7.3.8"
  ln -s vmlinuz-7.3.8 "$root/boot/vmlinuz"
  out=$(FEDSEC_SYSROOT=$root system_audit_boot_files)
  assert_contains "/boot: System.map legible => INFO" "[INFO] kernel legible por cualquier usuario: /boot/System.map-7.3.8." "$out"
  chmod 600 "$root/boot/System.map-7.3.8"
  assert_contains "/boot: cerrado => PASS" "[PASS] System.map" "$(FEDSEC_SYSROOT=$root system_audit_boot_files)"
  # kernel-core tambien los deja en /usr/lib/modules, legibles: ya no es PASS
  mkdir -p "$root/usr/lib/modules/7.3.8"
  install -m 0644 /dev/null "$root/usr/lib/modules/7.3.8/System.map"
  out=$(FEDSEC_SYSROOT=$root system_audit_boot_files)
  assert_contains "/usr/lib/modules: System.map legible => INFO" "[INFO] System.map y config del kernel legibles por cualquier usuario en /usr/lib/modules" "$out"
  assert_eq "/usr/lib/modules legible => sin PASS falso" 0 "$(grep -c PASS <<<"$out" || true)"
  # La propiedad RPM no se puede simular en una raiz falsa (rpm pregunta al
  # anfitrion): la cubre tests/test_system.sh con rpm de verdad.
}


# usage: fake_flatpak DIR ID PERMISOS -> app ID instalada en DIR (x86_64, stable)
# con esos filesystems= en su metadata
fake_flatpak() {
  local app="$1/app/$2"
  mkdir -p "$app/x86_64/stable/active"
  printf '[Application]\nname=%s\n\n[Context]\nfilesystems=%s\n' "$2" "$3" >"$app/x86_64/stable/active/metadata"
  ln -s x86_64/stable "$app/current"
}

test_flatpak_browser_policies() {
  local root="$WORK/fpol" out ext
  ext="$root/var/lib/flatpak/extension"
  mkdir -p "$root/etc"
  printf 'root:x:0:0::/root:/bin/bash\nana:x:1000:100::/home/ana:/bin/bash\n' >"$root/etc/passwd"
  fake_flatpak "$root/var/lib/flatpak" org.mozilla.firefox 'xdg-download;'
  fake_flatpak "$root/var/lib/flatpak" org.chromium.Chromium 'xdg-download;'
  fake_flatpak "$root/var/lib/flatpak" com.google.Chrome 'host-etc;xdg-download;'
  fake_flatpak "$root/home/ana/.local/share/flatpak" com.brave.Browser 'host-etc;'
  mkdir -p "$root/home/ana/.local/share/flatpak/overrides"
  printf '[Context]\nfilesystems=!host-etc;\n' >"$root/home/ana/.local/share/flatpak/overrides/com.brave.Browser"

  out=$(FEDSEC_SYSROOT=$root flatpak_audit_firefox; FEDSEC_SYSROOT=$root flatpak_audit_chromium)
  assert_contains "flatpak: Firefox sin politicas => WARN con su ruta" \
    "[WARN] Firefox de Flatpak (stable) sin politicas: no lee /etc/firefox, sino /var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/x86_64/stable/policies/policies.json" "$out"
  assert_contains "flatpak: Chromium sin politicas => WARN" "[WARN] Chromium de Flatpak sin politicas" "$out"
  assert_contains "flatpak: Chrome lee las de /etc/opt/chrome" "[WARN] Chrome de Flatpak sin politicas de fedsec (HTTPS obligatorio, DNS del sistema, sin telemetria ni IA, sin extensiones instaladas fuera de la tienda; /etc/opt/chrome/policies/managed" "$out"

  "$FEDSEC" --root "$root" install --apply mozilla chromium >/dev/null
  assert_eq "flatpak: policies.json de Firefox en su extension" "" \
    "$(cmp "$PROJECT/configs/firefox-policies.json" "$ext/org.mozilla.firefox.systemconfig/x86_64/stable/policies/policies.json" 2>&1)"
  assert_eq "flatpak: politicas de Chromium en su extension (version 1)" "" \
    "$(cmp "$PROJECT/configs/chromium-policies.json" "$ext/org.chromium.Chromium.Extension.fedsec/x86_64/1/policies/managed/fedsec.json" 2>&1)"
  assert_eq "flatpak: Chrome de Flatpak => las de /etc/opt/chrome" "" \
    "$(cmp "$PROJECT/configs/chromium-policies.json" "$root/etc/opt/chrome/policies/managed/fedsec.json" 2>&1)"
  assert_eq "flatpak: Brave de Flatpak (de usuario) => las de /etc/brave" "" \
    "$(cmp "$PROJECT/configs/chromium-policies.json" "$root/etc/brave/policies/managed/fedsec.json" 2>&1)"
  assert_eq "flatpak: Brave de Flatpak => tambien las propias de Brave" "" \
    "$(cmp "$PROJECT/configs/brave-policies.json" "$root/etc/brave/policies/managed/fedsec-brave.json" 2>&1)"
  assert_eq "flatpak: las de Brave no van a Chrome ni a Chromium" 0 \
    "$(find "$root/etc/opt" "$ext" -name 'fedsec-brave.json' | wc -l)"
  assert_eq "flatpak: no se crean las de Chromium del sistema" 0 "$([[ -e "$root/etc/chromium" ]] && echo 1 || echo 0)"
  assert_eq "flatpak: no se crean las de Firefox del sistema" 0 "$([[ -e "$root/etc/firefox" ]] && echo 1 || echo 0)"

  out=$(FEDSEC_SYSROOT=$root flatpak_audit_firefox; FEDSEC_SYSROOT=$root flatpak_audit_chromium)
  assert_contains "flatpak: Firefox con politicas => PASS" "[PASS] Firefox de Flatpak (stable): HTTPS obligatorio" "$out"
  assert_contains "flatpak: Chromium con politicas => PASS" "[PASS] Chromium de Flatpak: HTTPS obligatorio" "$out"
  assert_contains "flatpak: Chrome con host-etc => PASS" "[PASS] Chrome de Flatpak: HTTPS obligatorio, DNS del sistema y sin telemetria ni IA por politica (/etc/opt/chrome/policies/managed" "$out"
  assert_contains "flatpak: Brave sin host-etc => WARN con el comando" \
    "Brave de Flatpak no ve /etc del equipo (le han quitado host-etc) y no lee las politicas de /etc/brave/policies/managed: flatpak override --filesystem=host-etc:ro com.brave.Browser" "$out"
  assert_contains "flatpak: reinstalar no cambia nada" "Nada que cambiar" "$("$FEDSEC" --root "$root" install --apply mozilla chromium)"
  cp "$PROJECT/configs/firefox-policies-v2.json" "$ext/org.mozilla.firefox.systemconfig/x86_64/stable/policies/policies.json"
  "$FEDSEC" --root "$root" install --apply mozilla >/dev/null
  assert_eq "flatpak: el policies.json de la v2 se sustituye" "" \
    "$(cmp "$PROJECT/configs/firefox-policies.json" "$ext/org.mozilla.firefox.systemconfig/x86_64/stable/policies/policies.json" 2>&1)"

  "$FEDSEC" --root "$root" restore chromium >/dev/null
  assert_eq "flatpak: restore quita las de la extension de Chromium" 0 \
    "$([[ -e "$ext/org.chromium.Chromium.Extension.fedsec/x86_64/1/policies/managed/fedsec.json" ]] && echo 1 || echo 0)"
}
