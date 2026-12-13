# shellcheck shell=bash
# Tests de Postfix solo local (lib/postfix.sh) sobre la configuracion por
# defecto de Slackware (tests/fixtures/postfix-slackware) y de los motivos de
# los servicios de riesgo. Lo carga run.sh.

# usage: fake_postfix ROOT -> Postfix instalado con la configuracion de Slackware
fake_postfix() {
  local fixtures="$PROJECT/tests/fixtures/postfix-slackware"
  mkdir -p "$1/usr/sbin" "$1/etc/postfix" "$1/usr/lib/systemd/system" \
    "$1/etc/systemd/system/multi-user.target.wants"
  install -m 0755 /dev/null "$1/usr/sbin/postfix"
  : >"$1/usr/lib/systemd/system/postfix.service"
  cp "$fixtures/main.cf" "$fixtures/master.cf" "$1/etc/postfix/"
  printf '%s\n' '# Basic system aliases -- these MUST be present.' 'MAILER-DAEMON:	postmaster' 'postmaster:	root' \
    'bin:		root' '# Person who should get root'"'"'s mail' '#root:		you' >"$1/etc/aliases"
  printf '%s\n' 'root:x:0:0::/root:/bin/bash' 'postfix:x:91:91::/dev/null:/bin/false' \
    'yukiteru:x:1000:100::/home/yukiteru:/bin/zsh' 'nobody:x:65534:98::/:/bin/false' >"$1/etc/passwd"
}

# usage: lost_lines ORIGINAL NUEVO -> lineas de ORIGINAL que no estan en NUEVO
# ni tal cual ni comentadas ("#" delante)
lost_lines() {
  awk 'NR == FNR { have[$0] = 1; next } !($0 in have) && !(("#" $0) in have) { print }' "$2" "$1"
}

test_postfix_local_only() {
  local root="$WORK/pfx" fixtures="$PROJECT/tests/fixtures/postfix-slackware" out
  fake_postfix "$root"
  out=$("$FEDSEC" --root "$root" install 2>&1)
  assert_eq "postfix: no entra en el install de todo" 0 "$(grep -c '== postfix ==' <<<"$out" || true)"
  "$FEDSEC" --root "$root" install --apply postfix >/dev/null

  assert_eq "postfix: main.cf no pierde ninguna linea" "" "$(lost_lines "$fixtures/main.cf" "$root/etc/postfix/main.cf")"
  assert_eq "postfix: master.cf no pierde ninguna linea" "" "$(lost_lines "$fixtures/master.cf" "$root/etc/postfix/master.cf")"
  assert_eq "postfix: valores de configs/postfix-local.cf" \
    "loopback-only|error:solo se entrega correo local en este equipo|\$default_database_type:/etc/aliases|ipv4" \
    "$(for p in inet_interfaces default_transport alias_maps inet_protocols; do postfix_get "$root/etc/postfix/main.cf" "$p"; done | paste -sd'|')"
  assert_contains "postfix: va junto a su ejemplo comentado" \
    $'#inet_interfaces = $myhostname, localhost\n# [fedsec] correo solo local (fedsec install postfix)\ninet_interfaces = loopback-only' \
    "$(cat "$root/etc/postfix/main.cf")"
  assert_eq "postfix: master.cf sin servicios inet" "" "$(FEDSEC_SYSROOT=$root postfix_inet_services)"
  assert_contains "postfix: smtp inet comentado, no borrado" "#smtp      inet  n" "$(cat "$root/etc/postfix/master.cf")"
  assert_contains "postfix: root recibe y reenvia a la persona" $'root:\t\\root, \\yukiteru' "$(cat "$root/etc/aliases")"
  assert_contains "postfix: la persona recibe y reenvia a root" $'yukiteru:\t\\yukiteru, \\root' "$(cat "$root/etc/aliases")"
  assert_eq "postfix: las cuentas de sistema no reciben nada" 0 "$(grep -cE '^(postfix|nobody):' "$root/etc/aliases" || true)"
  assert_contains "postfix: reinstalar no cambia nada" "Nada que cambiar" "$("$FEDSEC" --root "$root" install --apply postfix)"

  # Un valor cambiado a mano se comenta (no se borra) y vuelve el de fedsec
  sed -i 's/^inet_interfaces = loopback-only$/inet_interfaces = all/' "$root/etc/postfix/main.cf"
  "$FEDSEC" --root "$root" install --apply postfix >/dev/null
  assert_contains "postfix: el valor a mano queda comentado" \
    $'antes:\n#inet_interfaces = all\ninet_interfaces = loopback-only' "$(cat "$root/etc/postfix/main.cf")"

  "$FEDSEC" --root "$root" restore postfix >/dev/null
  assert_eq "postfix: restore devuelve main.cf" "" "$(cmp "$fixtures/main.cf" "$root/etc/postfix/main.cf" 2>&1)"
  assert_eq "postfix: restore devuelve master.cf" "" "$(cmp "$fixtures/master.cf" "$root/etc/postfix/master.cf" 2>&1)"
  assert_eq "postfix: restore devuelve /etc/aliases" 0 "$(grep -c '^root:' "$root/etc/aliases" || true)"

  mkdir -p "$WORK/sinpostfix"
  out=$("$FEDSEC" --root "$WORK/sinpostfix" install --apply postfix 2>&1) || true
  assert_contains "postfix: sin Postfix no se instala" "Postfix no esta instalado" "$out"
}

test_mail_audit() {
  local root="$WORK/pfxa" out
  fake_postfix "$root"
  out=$(FEDSEC_SYSROOT=$root mail_audit)
  assert_contains "mail: parado => INFO" "[INFO] Postfix instalado pero no arranca" "$out"
  ln -sfn /usr/lib/systemd/system/postfix.service \
    "$root/etc/systemd/system/multi-user.target.wants/postfix.service"
  out=$(FEDSEC_SYSROOT=$root mail_audit)
  assert_contains "mail: por defecto escucha en la red => WARN" "[WARN] Postfix escucha en la red (servicios: smtp; inet_interfaces=all)" "$out"
  assert_contains "servicios: rc.postfix escuchando en la red sigue avisando" "[WARN] postfix.service activa" \
    "$(FEDSEC_SYSROOT=$root services_audit_units '')"
  assert_contains "mail: puede enviar a Internet => INFO" "puede entregar correo directamente a Internet" "$out"
  assert_contains "mail: sin base de alias => WARN" "no esta la base de /etc/aliases: newaliases" "$out"

  "$FEDSEC" --root "$root" install --apply postfix >/dev/null
  touch -d '2000-01-01' "$root/etc/aliases"
  touch "$root/etc/aliases.db"
  out=$(FEDSEC_SYSROOT=$root mail_audit)
  assert_eq "mail: solo local => sin avisos" 0 "$(grep -cE 'WARN|FAIL|INFO' <<<"$out" || true)"
  assert_contains "mail: solo local => PASS" "[PASS] Postfix solo local" "$out"
  assert_eq "servicios: rc.postfix solo local no es un riesgo" 0 \
    "$(FEDSEC_SYSROOT=$root services_audit_units '' | grep -c 'rc.postfix' || true)"
  touch -d '2000-01-01' "$root/etc/aliases.db"
  touch "$root/etc/aliases"
  assert_contains "mail: alias cambiados sin newaliases => WARN" "ha cambiado despues de su base" "$(FEDSEC_SYSROOT=$root mail_audit)"
}

test_risky_services_say_why() {
  local root="$WORK/riesgo" out
  mkdir -p "$root/usr/lib/systemd/system" "$root/etc/systemd/system/multi-user.target.wants"
  : >"$root/usr/lib/systemd/system/wsdd.service"
  : >"$root/usr/lib/systemd/system/avahi-dnsconfd.service"
  ln -sfn /usr/lib/systemd/system/wsdd.service \
    "$root/etc/systemd/system/multi-user.target.wants/wsdd.service"
  ln -sfn /usr/lib/systemd/system/avahi-dnsconfd.service \
    "$root/etc/systemd/system/multi-user.target.wants/avahi-dnsconfd.service"
  out=$(FEDSEC_SYSROOT=$root services_audit_units '')
  assert_contains "servicios: wsdd con su motivo" "anuncia el equipo a redes Windows" "$out"
  assert_contains "servicios: avahi-dnsconfd con su motivo" \
    "cambia los DNS del equipo por los que anuncie cualquiera" "$out"
  assert_contains "servicios: con el comando" "systemctl disable --now wsdd.service" "$out"
}


