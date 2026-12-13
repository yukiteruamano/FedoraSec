# shellcheck shell=bash
# Tests de DNS en Fedora (lib/fedora/resolved.sh): systemd-resolved con un arbol
# falso y los caminos de resolvectl detras de is_live_system. Lo carga run.sh.

# usage: fake_resolved ROOT -> arbol con systemd-resolved habilitado, el stub y
# /etc/resolv.conf apuntando a el (como en Fedora)
fake_resolved() {
  mkdir -p "$1/etc/systemd/system/sysinit.target.wants" "$1/etc/systemd/resolved.conf.d" \
    "$1/run/systemd/resolve" "$1/usr/lib/systemd/system"
  # la unidad la trae el paquete; habilitada = el enlace de *.wants (svc_enabled
  # con --root lo busca ahi)
  : >"$1/usr/lib/systemd/system/systemd-resolved.service"
  : >"$1/etc/systemd/system/sysinit.target.wants/systemd-resolved.service"
  : >"$1/run/systemd/resolve/stub-resolv.conf"
  printf 'nameserver 127.0.0.53\noptions edns0 trust-ad\n' >"$1/etc/resolv.conf"
}

test_resolved_unit() {
  local root="$WORK/resolved-unit" out
  rm -rf "$root"
  fake_resolved "$root"
  out=$(FEDSEC_SYSROOT=$root resolved_audit_unit)
  assert_contains "resolved: instalado y habilitado => PASS" "[PASS] systemd-resolved instalado y habilitado" "$out"

  rm "$root/etc/systemd/system/sysinit.target.wants/systemd-resolved.service"
  out=$(FEDSEC_SYSROOT=$root resolved_audit_unit)
  assert_contains "resolved: sin habilitar => FAIL" "[FAIL] systemd-resolved no arranca con el sistema" "$out"
  assert_contains "resolved: dice como activarlo" "systemctl enable --now systemd-resolved" "$out"

  rm -rf "$root"
  mkdir -p "$root/etc"
  out=$(FEDSEC_SYSROOT=$root resolved_audit_unit)
  assert_contains "resolved: sin el servicio => FAIL" "[FAIL] systemd-resolved no esta instalado" "$out"
  assert_eq "resolved: sin el servicio, nada de PASS" 0 "$(grep -c PASS <<<"$out" || true)"
}

test_resolved_resolv_conf() {
  local root="$WORK/resolved-resolv" out
  rm -rf "$root"
  fake_resolved "$root"

  out=$(FEDSEC_SYSROOT=$root resolved_audit_resolv_conf)
  assert_contains "resolved: nameserver 127.0.0.53 => PASS" "[PASS] /etc/resolv.conf usa el stub" "$out"

  printf 'nameserver 8.8.8.8\nnameserver 8.8.4.4\n' >"$root/etc/resolv.conf"
  out=$(FEDSEC_SYSROOT=$root resolved_audit_resolv_conf)
  assert_contains "resolved: DNS externo => WARN" "[WARN] /etc/resolv.conf apunta a servidores externos (8.8.8.8 8.8.4.4)" "$out"
  assert_contains "resolved: explica que resolved no esta en el camino" "no esta en el camino" "$out"

  rm -f "$root/etc/resolv.conf"
  ln -s ../run/systemd/resolve/stub-resolv.conf "$root/etc/resolv.conf"
  out=$(FEDSEC_SYSROOT=$root resolved_audit_resolv_conf)
  assert_contains "resolved: enlace relativo al stub => PASS" "[PASS] /etc/resolv.conf usa el stub" "$out"

  rm -f "$root/etc/resolv.conf"
  out=$(FEDSEC_SYSROOT=$root resolved_audit_resolv_conf)
  assert_contains "resolved: sin resolv.conf => FAIL" "[FAIL] /etc/resolv.conf no existe" "$out"
}

test_resolved_settings() {
  local root="$WORK/resolved-settings" out dropin
  rm -rf "$root"
  fake_resolved "$root"
  dropin="$root/etc/systemd/resolved.conf.d"

  # sin configurar: los valores de systemd (DNSSEC=no, LLMNR=resolve)
  out=$(FEDSEC_SYSROOT=$root resolved_audit_settings)
  assert_contains "resolved: DNSSEC=no por defecto (el de Fedora) => WARN" "[WARN] DNSSEC=no" "$out"
  assert_contains "resolved: aviso honesto de DNS rebinding" "systemd-resolved no tiene el stop-dns-rebind de dnsmasq" "$out"
  assert_contains "resolved: DNSSEC no protege del rebinding" "DNSSEC no lo evita" "$out"
  assert_contains "resolved: LLMNR=resolve por defecto => WARN" "[WARN] LLMNR=resolve" "$out"
  assert_contains "resolved: DNSOverTLS=no por defecto => WARN" "[WARN] DNSOverTLS=no" "$out"
  assert_contains "resolved: cache activa por defecto => PASS" "[PASS] Cache=yes" "$out"

  # el drop-in del proyecto
  cp "$PROJECT/configs/resolved-fedsec.conf" "$dropin/90-fedsec.conf"
  out=$(FEDSEC_SYSROOT=$root resolved_audit_settings)
  assert_contains "resolved: 90-fedsec.conf, DNSSEC => PASS" "[PASS] DNSSEC=yes" "$out"
  assert_contains "resolved: 90-fedsec.conf, DNSOverTLS" "[PASS] DNSOverTLS=opportunistic" "$out"
  assert_contains "resolved: 90-fedsec.conf, LLMNR y mDNS => PASS" "[PASS] LLMNR=no y MulticastDNS=no" "$out"
  assert_eq "resolved: con DNSSEC=yes sigue el aviso de rebinding (DNSSEC no lo evita)" 1 "$(grep -c stop-dns-rebind <<<"$out" || true)"

  # allow-downgrade y multidifusion encendida
  printf '[Resolve]\nDNSSEC=allow-downgrade\nLLMNR=yes\n' >"$dropin/90-fedsec.conf"
  out=$(FEDSEC_SYSROOT=$root resolved_audit_settings)
  assert_contains "resolved: allow-downgrade => WARN" "[WARN] DNSSEC=allow-downgrade" "$out"
  assert_contains "resolved: LLMNR=yes => WARN" "[WARN] LLMNR=yes" "$out"
  assert_eq "resolved: allow-downgrade si lleva el aviso de rebinding" 1 "$(grep -c stop-dns-rebind <<<"$out" || true)"

  # gana el ultimo: resolved.conf primero, drop-ins despues
  printf '[Resolve]\nDNSSEC=yes\n' >"$root/etc/systemd/resolved.conf"
  printf '[Resolve]\nDNSSEC=false\n' >"$dropin/95-despues.conf"
  assert_eq "resolved: el ultimo drop-in pisa a resolved.conf" "false" "$(FEDSEC_SYSROOT=$root resolved_conf_get DNSSEC)"
  assert_eq "resolved: false cuenta como no" "no" "$(FEDSEC_SYSROOT=$root resolved_conf_value DNSSEC no)"
  assert_eq "resolved: booleano de systemd normalizado" "no" "$(resolved_bool false)"
}

test_resolved_port() {
  local root="$WORK/resolved-port" out
  rm -rf "$root"
  mkdir -p "$root/etc/systemd/system" "$root/etc/NetworkManager/conf.d"

  out=$(FEDSEC_SYSROOT=$root resolved_audit_port)
  assert_eq "resolved: sin dnsmasq ni NetworkManager no dice nada" "" "$out"

  : >"$root/etc/systemd/system/dnsmasq.service"
  out=$(FEDSEC_SYSROOT=$root resolved_audit_port)
  assert_contains "resolved: dnsmasq habilitado => WARN" "[WARN] dnsmasq.service arranca con el sistema" "$out"
  assert_contains "resolved: dice como desactivarlo" "systemctl disable --now dnsmasq" "$out"

  rm "$root/etc/systemd/system/dnsmasq.service"
  printf '[main]\ndns=dnsmasq\n' >"$root/etc/NetworkManager/conf.d/50-mio.conf"
  out=$(FEDSEC_SYSROOT=$root resolved_audit_port)
  assert_contains "resolved: NetworkManager con dns=dnsmasq => WARN" "NetworkManager con dns=dnsmasq" "$out"
}

test_resolved_containers() {
  local root="$WORK/resolved-docker" out
  rm -rf "$root"
  mkdir -p "$root/etc/docker"

  out=$(FEDSEC_SYSROOT=$root resolved_audit_containers)
  assert_eq "resolved: sin daemon.json no opina" "" "$out"

  printf '{\n  "dns": ["127.0.0.53"]\n}\n' >"$root/etc/docker/daemon.json"
  out=$(FEDSEC_SYSROOT=$root resolved_audit_containers)
  assert_contains "resolved: daemon.json con el stub => FAIL" "[FAIL] /etc/docker/daemon.json fija como DNS" "$out"
  assert_contains "resolved: dice que dockerd lo detecta solo" "/run/systemd/resolve/resolv.conf" "$out"

  printf '{\n  "log-driver": "json-file"\n}\n' >"$root/etc/docker/daemon.json"
  out=$(FEDSEC_SYSROOT=$root resolved_audit_containers)
  assert_contains "resolved: daemon.json sin dns => PASS" "[PASS] los contenedores no apuntan al stub" "$out"
}

test_resolved_status_parse() {
  local fixture out
  # salida real de resolvectl status: los protocolos vienen partidos en dos lineas
  fixture=$'Global\n       Protocols: LLMNR=resolve -mDNS -DNSOverTLS DNSSEC=no/unsupported\nresolv.conf mode: stub\n\nLink 2 (enp1s0)\n    Current Scopes: DNS LLMNR/IPv4 LLMNR/IPv6\n         Protocols: +DefaultRoute +DNSOverTLS\n                    DNSSEC=yes\nCurrent DNS Server: 192.168.10.2\n       DNS Servers: 192.168.10.2 192.168.10.1\n        DNS Domain: home.arpa\n\nLink 3 (wlp2s0)\n    Current Scopes: none\n         Protocols: -DefaultRoute -DNSOverTLS DNSSEC=no/unsupported\n'
  out=$(resolved_status_parse <<<"$fixture")
  assert_eq "resolved: un enlace con DNS, protocolos juntos y sin comentarios" \
    $'enp1s0\t192.168.10.2 192.168.10.1\t+DefaultRoute +DNSOverTLS DNSSEC=yes' "$out"

  out=$(resolved_status_parse <<<$'Global\n       Protocols: -DNSOverTLS DNSSEC=no/unsupported\nresolv.conf mode: stub\n')
  assert_eq "resolved: sin enlaces con DNS no se inventa nada" "" "$out"
}

test_resolved_live_skipped_with_root() {
  local root="$WORK/resolved-live" out
  mkdir -p "$root/etc"
  out=$(FEDSEC_SYSROOT=$root resolved_audit_live)
  assert_contains "resolved: con --root no se llama a resolvectl" "[SKIP] systemd-resolved en marcha" "$out"
  assert_eq "resolved: con --root no hay consultas ni veredicto" 0 \
    "$(grep -cE 'resuelve|no responde' <<<"$out" || true)"
}

test_resolved_audit_full_with_dropin() {
  local root="$WORK/resolved-full" out
  rm -rf "$root"
  fake_resolved "$root"
  cp "$PROJECT/configs/resolved-fedsec.conf" "$root/etc/systemd/resolved.conf.d/90-fedsec.conf"
  out=$(FEDSEC_SYSROOT=$root resolved_audit)
  assert_contains "resolved: la seccion es DNS" "== DNS ==" "$out"
  assert_eq "resolved: con el drop-in del proyecto no hay FAIL" 0 "$(grep -c '\[FAIL\]' <<<"$out" || true)"
  assert_contains "resolved: DNSSEC y multidifusion PASS" "[PASS] LLMNR=no y MulticastDNS=no" "$out"
  assert_contains "resolved: el stub de 127.0.0.53 PASS" "[PASS] /etc/resolv.conf usa el stub" "$out"
  assert_contains "resolved: resolved en marcha se omite con --root" "[SKIP]" "$out"

  # y sin el drop-in, sin resolved habilitado y con daemon.json mal: FAIL
  rm -f "$root/etc/systemd/resolved.conf.d/90-fedsec.conf"
  rm "$root/etc/systemd/system/sysinit.target.wants/systemd-resolved.service"
  mkdir -p "$root/etc/docker"
  printf '{"dns": ["127.0.0.53"]}\n' >"$root/etc/docker/daemon.json"
  out=$(FEDSEC_SYSROOT=$root resolved_audit)
  assert_contains "resolved: sin habilitar => FAIL en el informe" "[FAIL] systemd-resolved no arranca con el sistema" "$out"
  assert_contains "resolved: daemon.json con el stub => FAIL en el informe" "[FAIL] /etc/docker/daemon.json fija como DNS" "$out"
  assert_contains "resolved: sin DNSSEC => WARN en el informe" "[WARN] DNSSEC=no" "$out"
}

test_resolved_dropin_is_well_formed() {
  local conf="$PROJECT/configs/resolved-fedsec.conf" bad
  assert_eq "resolved-fedsec.conf: una sola seccion [Resolve]" "1" \
    "$(grep -cE '^\[[^]]+\]$' "$conf" || true)"
  assert_eq "resolved-fedsec.conf: la seccion es [Resolve]" "[Resolve]" \
    "$(grep -E '^\[[^]]+\]$' "$conf")"
  # solo claves que existen en resolved.conf(5) (/usr/lib/systemd/resolved.conf)
  bad=$(grep -vE '^[[:space:]]*(#|$|\[)' "$conf" | awk -F= '
    BEGIN { ok = " DNSSEC DNSOverTLS Cache DNSStubListener LLMNR MulticastDNS " }
    NF != 2 || !index(ok, " " $1 " ") { print }')
  assert_eq "resolved-fedsec.conf: solo claves de resolved.conf(5)" "" "$bad"
  assert_eq "resolved-fedsec.conf: DNSSEC=yes" "1" "$(grep -cx 'DNSSEC=yes' "$conf" || true)"
  assert_eq "resolved-fedsec.conf: DNSOverTLS=opportunistic" "1" "$(grep -cx 'DNSOverTLS=opportunistic' "$conf" || true)"
  assert_eq "resolved-fedsec.conf: Cache=yes" "1" "$(grep -cx 'Cache=yes' "$conf" || true)"
  assert_eq "resolved-fedsec.conf: DNSStubListener=yes" "1" "$(grep -cx 'DNSStubListener=yes' "$conf" || true)"
  assert_eq "resolved-fedsec.conf: LLMNR=no" "1" "$(grep -cx 'LLMNR=no' "$conf" || true)"
  assert_eq "resolved-fedsec.conf: MulticastDNS=no" "1" "$(grep -cx 'MulticastDNS=no' "$conf" || true)"
}

test_resolved_apply_writes_dropin() {
  local root="$WORK/resolved-apply" out dest
  rm -rf "$root"
  fake_resolved "$root"
  dest="$root/etc/systemd/resolved.conf.d/90-fedsec.conf"

  out=$(FEDSEC_SYSROOT=$root resolved_apply "$PROJECT/configs" 2>&1)
  assert_eq "resolved apply: el drop-in es el de configs/" \
    "$(cat "$PROJECT/configs/resolved-fedsec.conf")" "$(cat "$dest")"
  assert_eq "resolved apply: queda 0644" "644" "$(stat -c '%a' "$dest")"
  assert_contains "resolved apply: dice que reinicio" "systemd-resolved reiniciado" "$out"

  # un drop-in anterior se sustituye, no se mezcla
  printf '[Resolve]\nDNSSEC=no\n' >"$dest"
  out=$(FEDSEC_SYSROOT=$root resolved_apply "$PROJECT/configs" 2>&1)
  assert_eq "resolved apply: sustituye el anterior" 1 "$(grep -c '^DNSSEC=yes$' "$dest" || true)"
  assert_eq "resolved apply: no deja dos veces la clave" 0 "$(grep -c '^DNSSEC=no$' "$dest" || true)"
  assert_eq "resolved apply: sin restos .fedsec" "" "$(find "$root/etc/systemd/resolved.conf.d" -name '*.fedsec.*' -print)"
}
