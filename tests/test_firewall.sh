# shellcheck shell=bash
# Tests del cortafuegos de Fedora (lib/fedora/firewall.sh): firewalld con un
# arbol falso (unidades y XML de las zonas), los restos de ufw y el agujero de
# Docker en la cadena DOCKER-USER (con un iptables falso en el PATH). Lo carga
# run.sh.

# usage: fake_firewalld ROOT [ZONA_POR_DEFECTO] -> tree con firewalld
# instalado y habilitado (svc_enabled lo ve en el enlace de *.wants)
fake_firewalld() {
  mkdir -p "$1/usr/lib/systemd/system" "$1/etc/systemd/system/multi-user.target.wants" \
    "$1/usr/lib/firewalld/zones" "$1/etc/firewalld"
  : >"$1/usr/lib/systemd/system/firewalld.service"
  : >"$1/etc/systemd/system/multi-user.target.wants/firewalld.service"
  printf 'DefaultZone=%s\n' "${2:-public}" >"$1/etc/firewalld/firewalld.conf"
}

# usage: fake_zone ROOT NOMBRE [TARGET] [SERVICIOS] [PUERTOS]
# SERVICIOS: "ssh mdns"; PUERTOS: "1025-65535/tcp 8080/tcp"
fake_zone() {
  local root=$1 name=$2 target=${3:-} services=${4:-} ports=${5:-} item
  {
    if [[ -n "$target" ]]; then
      printf '<zone target="%s">\n' "$target"
    else
      printf '<zone>\n'
    fi
    for item in $services; do printf '  <service name="%s"/>\n' "$item"; done
    for item in $ports; do printf '  <port protocol="%s" port="%s"/>\n' "${item##*/}" "${item%/*}"; done
    printf '  <forward/>\n</zone>\n'
  } >"$root/usr/lib/firewalld/zones/$name.xml"
}

# usage: fake_iptables DIR SALIDA [ESTADO] -> iptables falso que imprime SALIDA
# (o falla con ESTADO) al preguntarle por DOCKER-USER
fake_iptables() {
  mkdir -p "$1"
  {
    printf '#!/bin/sh\n'
    if [[ -n "${3:-}" ]]; then
      printf 'printf "%%s\\n" "%s" >&2\nexit %s\n' "${3%%|*}" "${3##*|}"
    else
      printf 'printf "%%s\\n" %s\n' "'$2'"
    fi
  } >"$1/iptables"
  chmod +x "$1/iptables"
}

test_firewall_ausente() {
  local root="$WORK/fw-ausente" out
  rm -rf "$root"
  mkdir -p "$root/etc"
  out=$(FEDSEC_SYSROOT=$root firewall_audit)
  assert_contains "firewall: sin firewalld => FAIL" "[FAIL] firewalld no esta instalado" "$out"
  assert_contains "firewall: dice como instalarlo" "dnf install firewalld" "$out"
  assert_contains "firewall: sin zonas que mirar => SKIP" "[SKIP] zona por defecto public" "$out"
}

test_firewall_servicio() {
  local root="$WORK/fw-svc" out
  rm -rf "$root"
  fake_firewalld "$root"
  fake_zone "$root" public '' 'ssh dhcpv6-client'

  out=$(FEDSEC_SYSROOT=$root firewall_audit_service)
  assert_contains "firewall: habilitado => PASS" "[PASS] firewalld arranca con el sistema" "$out"
  assert_contains "firewall: con --root no hay daemon => SKIP" "[SKIP] firewalld en marcha" "$out"

  rm "$root/etc/systemd/system/multi-user.target.wants/firewalld.service"
  out=$(FEDSEC_SYSROOT=$root firewall_audit_service)
  assert_contains "firewall: sin habilitar => FAIL" "[FAIL] firewalld no arranca con el sistema" "$out"
  assert_contains "firewall: dice como activarlo" "systemctl enable --now firewalld" "$out"
}

test_firewall_zona() {
  local root="$WORK/fw-zona" out
  rm -rf "$root"
  fake_firewalld "$root" public
  fake_zone "$root" public '' 'ssh'

  out=$(FEDSEC_SYSROOT=$root firewall_audit_zone)
  assert_contains "firewall: public solo con ssh => PASS" "[PASS] zona por defecto public solo abre lo que el puesto usa (ssh)" "$out"
  assert_contains "firewall: sin puertos => PASS" "[PASS] zona por defecto public no abre puertos sueltos" "$out"
  assert_eq "firewall: public con solo ssh no da FAIL" 0 "$(grep -c FAIL <<<"$out" || true)"

  fake_zone "$root" public '' 'ssh dhcpv6-client'
  assert_contains "firewall: dhcpv6-client esta permitido" "[PASS] zona por defecto public solo abre lo que el puesto usa (ssh dhcpv6-client)" \
    "$(FEDSEC_SYSROOT=$root firewall_audit_zone)"

  # la zona trusted acepta todo
  rm "$root/usr/lib/firewalld/zones/public.xml"
  fake_zone "$root" trusted ACCEPT
  printf 'DefaultZone=trusted\n' >"$root/etc/firewalld/firewalld.conf"
  out=$(FEDSEC_SYSROOT=$root firewall_audit_zone)
  assert_contains "firewall: zona trusted => FAIL" "[FAIL] zona por defecto trusted" "$out"
  assert_contains "firewall: trusted propone volver a public" "firewall-cmd --set-default-zone=public" "$out"

  # un servicio que el puesto no necesita
  printf 'DefaultZone=public\n' >"$root/etc/firewalld/firewalld.conf"
  fake_zone "$root" public '' 'ssh cockpit'
  out=$(FEDSEC_SYSROOT=$root firewall_audit_zone)
  assert_contains "firewall: servicio de mas => FAIL" "abre servicios que un puesto no necesita: cockpit" "$out"
  assert_contains "firewall: dice como quitarlo" "--permanent --zone=public --remove-service=SERVICIO" "$out"

  # mdns solo vale con avahi
  fake_zone "$root" public '' 'ssh mdns'
  out=$(FEDSEC_SYSROOT=$root firewall_audit_zone)
  assert_contains "firewall: mdns sin avahi => FAIL" "no necesita: mdns" "$out"
  mkdir -p "$root/usr/lib/systemd/system" "$root/etc/systemd/system/multi-user.target.wants"
  : >"$root/usr/lib/systemd/system/avahi-daemon.service"
  : >"$root/etc/systemd/system/multi-user.target.wants/avahi-daemon.service"
  out=$(FEDSEC_SYSROOT=$root firewall_audit_zone)
  assert_contains "firewall: mdns con avahi => PASS" "(ssh mdns)" "$out"

  # puertos enteros abiertos
  fake_zone "$root" public '' 'ssh' '1025-65535/tcp 1025-65535/udp'
  out=$(FEDSEC_SYSROOT=$root firewall_audit_zone)
  assert_contains "firewall: puertos enteros => FAIL" "abre puertos enteros a cualquier red" "$out"
  assert_contains "firewall: lista los puertos" "1025-65535/tcp 1025-65535/udp" "$out"

  # firewall-cmd escribe el protocolo antes que el puerto, pero un XML a mano
  # puede llevar los atributos al reves
  printf '<zone>\n  <service name="ssh"/>\n  <port port="8080" protocol="tcp"/>\n</zone>\n' \
    >"$root/usr/lib/firewalld/zones/public.xml"
  out=$(FEDSEC_SYSROOT=$root firewall_audit_zone)
  assert_contains "firewall: puerto con los atributos al reves" "public abre puertos enteros a cualquier red que llegue (8080/tcp)" "$out"

  # target que acepta todo sin llamarse trusted
  fake_zone "$root" public ACCEPT 'ssh'
  out=$(FEDSEC_SYSROOT=$root firewall_audit_zone)
  assert_contains "firewall: target ACCEPT => WARN" "[WARN] zona por defecto public con target ACCEPT" "$out"

  # target DROP explicito tambien vale
  fake_zone "$root" public DROP 'ssh'
  out=$(FEDSEC_SYSROOT=$root firewall_audit_zone)
  assert_contains "firewall: target DROP => PASS" "[PASS] zona por defecto public con target DROP" "$out"
}

test_firewall_ufw() {
  local root="$WORK/fw-ufw" out
  rm -rf "$root"
  fake_firewalld "$root"
  fake_zone "$root" public '' 'ssh'
  assert_eq "firewall: sin ufw no hay aviso" "" "$(FEDSEC_SYSROOT=$root firewall_audit_ufw)"

  mkdir -p "$root/etc/ufw"
  printf 'ENABLED=yes\n' >"$root/etc/ufw/ufw.conf"
  out=$(FEDSEC_SYSROOT=$root firewall_audit_ufw)
  assert_contains "firewall: ufw instalado => WARN" "[WARN] hay restos de ufw" "$out"
  assert_contains "firewall: explica quien gana las cadenas" "borra las reglas del otro" "$out"
  assert_contains "firewall: manda quitar ufw" "dnf remove ufw" "$out"
  assert_contains "firewall: dice que firewalld es el dueno" "firewalld como unico dueno" "$out"
}

test_firewall_ajustes() {
  local root="$WORK/fw-ajustes" out
  rm -rf "$root"
  fake_firewalld "$root"
  fake_zone "$root" public '' 'ssh'
  assert_eq "firewall: sin DropZone ni panic no hay nada que decir" "" \
    "$(FEDSEC_SYSROOT=$root firewall_audit_settings)"

  printf 'DefaultZone=public\nDropZone=trusted\n' >"$root/etc/firewalld/firewalld.conf"
  out=$(FEDSEC_SYSROOT=$root firewall_audit_settings)
  assert_contains "firewall: DropZone=trusted => FAIL" "[FAIL] DropZone=trusted" "$out"
  assert_contains "firewall: dice como arreglarlo" "Ponlo en drop" "$out"

  printf 'DefaultZone=public\nDropZone=drop\n' >"$root/etc/firewalld/firewalld.conf"
  out=$(FEDSEC_SYSROOT=$root firewall_audit_settings)
  assert_contains "firewall: DropZone=drop => PASS" "[PASS] DropZone=drop" "$out"
}

test_firewall_docker() {
  local root="$WORK/fw-docker" out stubs="$WORK/fw-bin"
  rm -rf "$root" "$stubs"
  fake_firewalld "$root"
  fake_zone "$root" public '' 'ssh'
  out=$(FEDSEC_SYSROOT=$root firewall_audit_docker)
  assert_contains "firewall: sin docker => SKIP" "[SKIP] sin Docker" "$out"

  mkdir -p "$root/etc/docker"
  cp "$PROJECT/configs/docker-daemon.json" "$root/etc/docker/daemon.json"

  # cadena por defecto: solo el RETURN de serie
  fake_iptables "$stubs" '-N DOCKER-USER|-A DOCKER-USER -j RETURN'
  out=$(PATH="$stubs:$PATH" FEDSEC_SYSROOT=$root firewall_audit_docker)
  assert_contains "firewall: DOCKER-USER vacia => aviso de los -p" \
    'cada "docker run -p 8080:80" abre ese puerto a cualquier red' "$out"
  assert_contains "firewall: el aviso dice por que la zona no lo ve" "antes que firewalld" "$out"
  assert_contains "firewall: propone publicar solo en local" "-p 127.0.0.1:8080:80" "$out"
  assert_contains "firewall: recomienda podman raiz-menos" "podman raiz-menos" "$out"

  # con una regla que filtra, el aviso desaparece
  fake_iptables "$stubs" '-N DOCKER-USER|-A DOCKER-USER -j DROP'
  out=$(PATH="$stubs:$PATH" FEDSEC_SYSROOT=$root firewall_audit_docker)
  assert_contains "firewall: DOCKER-USER con DROP => PASS" "[PASS] la cadena DOCKER-USER filtra" "$out"
  assert_eq "firewall: con DROP no sale el aviso de los -p" 0 "$(grep -c 'docker run -p 8080:80' <<<"$out" || true)"

  # sin permiso de leerla
  fake_iptables "$stubs" '' 'Permission denied|1'
  out=$(PATH="$stubs:$PATH" FEDSEC_SYSROOT=$root firewall_audit_docker)
  assert_contains "firewall: DOCKER-USER ilegible => SKIP" "[SKIP] no se puede leer la cadena DOCKER-USER" "$out"

  # docker parado: la cadena no existe
  fake_iptables "$stubs" '' 'No chain/target/match by that name|1'
  out=$(PATH="$stubs:$PATH" FEDSEC_SYSROOT=$root firewall_audit_docker)
  assert_contains "firewall: sin cadena DOCKER-USER => aviso" "aqui: ausente" "$out"
}

# --- fedsec install firewall -------------------------------------------------

# usage: fake_firewalld_fedora ROOT -> firewalld como lo deja Fedora KDE:
# FedoraWorkstation por defecto, el firewalld.conf de 2.3 (documenta
# StrictForwardPorts) y la trusted de serie
fake_firewalld_fedora() {
  fake_firewalld "$1" FedoraWorkstation
  printf '%s\n' '# firewalld config file' '' '# default zone' 'DefaultZone=FedoraWorkstation' '' \
    '# StrictForwardPorts' '# If set to yes, the generated destination NAT (DNAT) rules will NOT accept' \
    "# traffic that was DNAT'd by other entities, e.g. docker." 'StrictForwardPorts=no' \
    >"$1/etc/firewalld/firewalld.conf"
  fake_zone "$1" FedoraWorkstation '' 'dhcpv6-client ssh samba-client' '1025-65535/udp 1025-65535/tcp'
  printf '<?xml version="1.0" encoding="utf-8"?>\n<zone target="ACCEPT">\n  <short>Trusted</short>\n  <forward/>\n</zone>\n' \
    >"$1/usr/lib/firewalld/zones/trusted.xml"
}

test_firewall_install_root() {
  local root="$WORK/fw-install" out conf
  rm -rf "$root"
  fake_firewalld_fedora "$root"
  cp "$root/etc/firewalld/firewalld.conf" "$WORK/fw-install.conf.orig"

  out=$("$FEDSEC" --root "$root" diff firewall 2>&1)
  assert_contains "install firewall: diff muestra la zona nueva" "/etc/firewalld/zones/fedsec.xml (nuevo)" "$out"
  assert_eq "install firewall: diff no escribe" 0 "$([[ -e $root/etc/firewalld/zones/fedsec.xml ]] && echo 1 || echo 0)"

  "$FEDSEC" --root "$root" install --apply firewall >/dev/null 2>&1
  assert_eq "install firewall: la zona fedsec es la de configs/" "$(cat "$PROJECT/configs/firewalld-fedsec.xml")" \
    "$(cat "$root/etc/firewalld/zones/fedsec.xml")"
  out=$(cat "$root/etc/firewalld/zones/trusted.xml")
  assert_contains "install firewall: lo en trusted" '<interface name="lo"/>' "$out"
  assert_contains "install firewall: trusted sigue aceptando todo" 'target="ACCEPT"' "$out"
  assert_contains "install firewall: trusted conserva lo de serie" '<forward/>' "$out"
  conf=$(cat "$root/etc/firewalld/firewalld.conf")
  assert_contains "install firewall: DefaultZone=fedsec" $'\nDefaultZone=fedsec' "$conf"
  assert_contains "install firewall: la zona de antes queda comentada" '#DefaultZone=FedoraWorkstation' "$conf"
  assert_contains "install firewall: sin Docker, StrictForwardPorts=yes" $'\nStrictForwardPorts=yes' "$conf"
  assert_contains "install firewall: StrictForwardPorts de antes, comentado" '#StrictForwardPorts=no' "$conf"
  assert_eq "install firewall: el resto de firewalld.conf sigue igual" "" \
    "$(diff "$WORK/fw-install.conf.orig" "$root/etc/firewalld/firewalld.conf" | grep -E '^[<]' | grep -vE '^< (DefaultZone|StrictForwardPorts)=' || true)"

  out=$(FEDSEC_SYSROOT=$root firewall_audit_zone)
  assert_contains "install firewall: la auditoria ve la zona fedsec en DROP" "[PASS] zona por defecto fedsec con target DROP" "$out"
  assert_contains "install firewall: dhcpv6-client permitido" "[PASS] zona por defecto fedsec solo abre lo que el puesto usa (dhcpv6-client)" "$out"
  assert_contains "install firewall: IPv6 sigue funcionando" "descarta el ICMP salvo el que IPv6 necesita" "$out"
  assert_contains "install firewall: sin forward" "[PASS] zona por defecto fedsec sin forward ni masquerade" "$out"
  assert_eq "install firewall: sin FAIL ni WARN en la zona" 0 "$(grep -cE '\[(FAIL|WARN)\]' <<<"$out" || true)"
  assert_eq "install firewall: ya no recomienda instalarlo" 0 "$(grep -c 'fedsec install --apply firewall' <<<"$out" || true)"
  assert_contains "install firewall: lo en trusted => PASS" "[PASS] lo en la zona trusted" "$(FEDSEC_SYSROOT=$root firewall_audit_loopback)"
  assert_contains "install firewall: StrictForwardPorts => PASS" "[PASS] StrictForwardPorts=yes" "$(FEDSEC_SYSROOT=$root firewall_audit_settings)"

  out=$("$FEDSEC" --root "$root" install --apply firewall 2>&1)
  assert_contains "install firewall: otra vez no cambia nada" "Nada que cambiar" "$out"

  "$FEDSEC" --root "$root" restore firewall >/dev/null 2>&1
  assert_eq "restore firewall: sin la zona fedsec" 0 "$([[ -e $root/etc/firewalld/zones/fedsec.xml ]] && echo 1 || echo 0)"
  assert_eq "restore firewall: sin la trusted de /etc" 0 "$([[ -e $root/etc/firewalld/zones/trusted.xml ]] && echo 1 || echo 0)"
  assert_eq "restore firewall: firewalld.conf como estaba" "$(cat "$WORK/fw-install.conf.orig")" "$(cat "$root/etc/firewalld/firewalld.conf")"
}

test_firewall_install_keeps_user_zone() {
  local root="$WORK/fw-keep" out
  rm -rf "$root"
  fake_firewalld_fedora "$root"
  mkdir -p "$root/etc/firewalld/zones"
  # la zona ya cambiada con firewall-cmd (KDE Connect abierto): no se pisa
  sed 's|<service name="dhcpv6-client"/>|<service name="dhcpv6-client"/>\n  <service name="kdeconnect"/>|' \
    "$PROJECT/configs/firewalld-fedsec.xml" >"$root/etc/firewalld/zones/fedsec.xml"
  out=$("$FEDSEC" --root "$root" install --apply firewall 2>&1)
  assert_contains "install firewall: zona cambiada a mano => no se sobrescribe" "ya existe y no se sobrescribe" "$out"
  assert_contains "install firewall: conserva lo abierto a mano" kdeconnect "$(cat "$root/etc/firewalld/zones/fedsec.xml")"
  assert_contains "install firewall: el resto se aplica igual" $'\nDefaultZone=fedsec' "$(cat "$root/etc/firewalld/firewalld.conf")"
}

test_firewall_conf_settings_docker() {
  local root="$WORK/fw-docker-conf"
  rm -rf "$root"
  fake_firewalld_fedora "$root"
  assert_eq "firewall.conf: sin Docker, zona y StrictForwardPorts" $'DefaultZone\tfedsec\nStrictForwardPorts\tyes' \
    "$(FEDSEC_SYSROOT=$root firewall_conf_settings "$root/etc/firewalld/firewalld.conf")"
  mkdir -p "$root/etc/docker"
  printf '{}\n' >"$root/etc/docker/daemon.json"
  assert_eq "firewall.conf: con Docker no se toca StrictForwardPorts (sus -p dejarian de ir)" $'DefaultZone\tfedsec' \
    "$(FEDSEC_SYSROOT=$root firewall_conf_settings "$root/etc/firewalld/firewalld.conf")"
  printf 'DefaultZone=public\n' >"$root/etc/firewalld/firewalld.conf"
  rm -rf "$root/etc/docker"
  assert_eq "firewall.conf: un firewalld anterior a 2.3 no recibe StrictForwardPorts" $'DefaultZone\tfedsec' \
    "$(FEDSEC_SYSROOT=$root firewall_conf_settings "$root/etc/firewalld/firewalld.conf")"
}

test_firewall_zone_record_fedsec() {
  local root="$WORK/fw-rec"
  rm -rf "$root"
  mkdir -p "$root/etc/firewalld/zones"
  cp "$PROJECT/configs/firewalld-fedsec.xml" "$root/etc/firewalld/zones/fedsec.xml"
  assert_eq "firewall: registro de la zona fedsec desde el XML" \
    "fedsec|DROP|dhcpv6-client|||yes|neighbour-solicitation neighbour-advertisement router-advertisement mld-listener-query packet-too-big|no|no" \
    "$(FEDSEC_SYSROOT=$root firewall_zone_record fedsec)"
}

test_firewall_nd_allowed() {
  local nd='neighbour-solicitation neighbour-advertisement router-advertisement' got=''
  firewall_nd_allowed DROP no '' || got+=a
  firewall_nd_allowed DROP yes "$nd" && got+=b
  firewall_nd_allowed DROP yes 'neighbour-solicitation' || got+=c
  firewall_nd_allowed '' no '' && got+=d
  firewall_nd_allowed default no 'echo-request' && got+=e
  firewall_nd_allowed '' no 'router-advertisement' || got+=f
  firewall_nd_allowed '%%REJECT%%' no '' || got+=g
  firewall_nd_allowed ACCEPT no '' && got+=h
  assert_eq "firewall: que zonas dejan pasar el descubrimiento de vecinos IPv6" abcdefgh "$got"
}

test_firewall_drop_zone_breaks_ipv6() {
  local root="$WORK/fw-drop" out
  rm -rf "$root"
  fake_firewalld "$root" drop
  printf '<?xml version="1.0" encoding="utf-8"?>\n<zone target="DROP">\n  <short>Drop</short>\n  <forward/>\n</zone>\n' \
    >"$root/usr/lib/firewalld/zones/drop.xml"
  out=$(FEDSEC_SYSROOT=$root firewall_audit_zone)
  assert_contains "firewall: la zona drop de serie deja IPv6 sin vecinos => WARN" "[WARN] zona por defecto drop (target DROP): descarta el ICMPv6" "$out"
  assert_contains "firewall: da la orden para dejarlos pasar" "--add-icmp-block-inversion" "$out"
  assert_contains "firewall: y la de cada tipo" "--add-icmp-block=router-advertisement" "$out"
  assert_contains "firewall: forward en la zona => INFO" "[INFO] zona por defecto drop con forward" "$out"
}

test_firewall_trusted_zone_generator() {
  local dir="$WORK/fw-trusted" out
  rm -rf "$dir"
  mkdir -p "$dir"
  out=$(FEDSEC_SYSROOT="$dir/nada" firewall_trusted_zone "$dir/no-existe" "$PROJECT/configs")
  assert_contains "trusted: sin ninguna, una equivalente con lo" '<interface name="lo"/>' "$out"
  assert_contains "trusted: sin ninguna, acepta todo" 'target="ACCEPT"' "$out"
  printf '<zone target="ACCEPT"><short>T</short></zone>\n' >"$dir/una-linea.xml"
  assert_eq "trusted: en una sola linea, lo va dentro" '<zone target="ACCEPT"><short>T</short><interface name="lo"/></zone>' \
    "$(firewall_trusted_zone "$dir/una-linea.xml" "$PROJECT/configs")"
  printf '<zone target="ACCEPT">\n  <interface name="lo"/>\n  <source address="10.0.0.0/8"/>\n</zone>\n' >"$dir/con-lo.xml"
  assert_eq "trusted: si ya tiene lo, no cambia nada" "$(cat "$dir/con-lo.xml")" "$(firewall_trusted_zone "$dir/con-lo.xml" "$PROJECT/configs")"
}

test_firewall_needs_open() {
  local root="$WORK/fw-needs" out
  rm -rf "$root"
  fake_firewalld "$root" fedsec
  out=$(FEDSEC_SYSROOT=$root firewall_audit_needs fedsec DROP 'dhcpv6-client' '')
  assert_eq "firewall: sin avahi, KDE Connect ni sshd no hay nada que decir" "" "$out"
  fake_unit "$root" avahi-daemon.service sshd.service
  mkdir -p "$root/usr/libexec"
  printf '#!/bin/sh\n' >"$root/usr/libexec/kdeconnectd"
  chmod 0755 "$root/usr/libexec/kdeconnectd"
  out=$(FEDSEC_SYSROOT=$root firewall_audit_needs fedsec DROP 'dhcpv6-client' '')
  assert_contains "firewall: avahi sin mdns => INFO" "--zone=fedsec --add-service=mdns" "$out"
  assert_contains "firewall: KDE Connect cerrado => INFO" "--zone=fedsec --add-service=kdeconnect" "$out"
  assert_contains "firewall: sshd cerrado => INFO" "--zone=fedsec --add-service=ssh" "$out"
  assert_eq "firewall: lo cerrado no es un fallo" 0 "$(grep -cE '\[(FAIL|WARN)\]' <<<"$out" || true)"
  out=$(FEDSEC_SYSROOT=$root firewall_audit_needs fedsec DROP 'dhcpv6-client mdns kdeconnect ssh' '')
  assert_eq "firewall: con todo abierto no dice nada" "" "$out"
}

test_firewall_settings_rpfilter() {
  local root="$WORK/fw-rpf" out
  rm -rf "$root"
  fake_firewalld "$root"
  printf 'DefaultZone=public\nIPv6_rpfilter=no\n# StrictForwardPorts\nStrictForwardPorts=no\n' >"$root/etc/firewalld/firewalld.conf"
  out=$(FEDSEC_SYSROOT=$root firewall_audit_settings)
  assert_contains "firewall: IPv6_rpfilter=no => WARN" "[WARN] IPv6_rpfilter=no" "$out"
  assert_contains "firewall: StrictForwardPorts=no sin Docker => INFO" "fedsec install --apply firewall lo pone en yes" "$out"
}

test_firewall_precheck_ssh() {
  local fakeproc="$WORK/fw-pids" out rc
  rm -rf "$fakeproc"
  # dentro de SSH por el entorno: no se aplica la zona sin --force
  rc=0
  out=$(SSH_CONNECTION='10.0.0.2 50000 10.0.0.1 22' FEDSEC_SYSROOT='' INSTALL_FORCE=0 firewall_precheck "$PROJECT/configs" 2>&1) || rc=$?
  assert_eq "firewall: por SSH sin --force no se aplica" 1 "$rc"
  assert_contains "firewall: explica que no podrias volver a entrar" "si se corta no podras volver a entrar" "$out"
  rc=0
  (SSH_CONNECTION='10.0.0.2 50000 10.0.0.1 22' FEDSEC_SYSROOT='' INSTALL_FORCE=1 firewall_precheck "$PROJECT/configs") >/dev/null 2>&1 || rc=$?
  assert_eq "firewall: por SSH con --force si" 0 "$rc"
  # sin el entorno (lo limpia el paso a root): por los procesos padre
  mkdir -p "$fakeproc/$$" "$fakeproc/700"
  printf 'bash\n' >"$fakeproc/$$/comm"
  printf 'Name:\tbash\nPPid:\t700\n' >"$fakeproc/$$/status"
  printf 'sshd-session\n' >"$fakeproc/700/comm"
  printf 'Name:\tsshd-session\nPPid:\t1\n' >"$fakeproc/700/status"
  rc=0
  (SSH_CONNECTION='' SSH_CLIENT='' FEDSEC_PROC=$fakeproc firewall_over_ssh) || rc=$?
  assert_eq "firewall: un sshd entre los padres cuenta como SSH" 0 "$rc"
  printf 'konsole\n' >"$fakeproc/700/comm"
  rc=0
  (SSH_CONNECTION='' SSH_CLIENT='' FEDSEC_PROC=$fakeproc firewall_over_ssh) || rc=$?
  assert_eq "firewall: desde la consola no es SSH" 1 "$rc"
}

# usage: fake_nm_firewall DIR LOG -> nmcli y firewall-cmd falsos: perfiles lo
# (sin zona), "Wi-Fi casa" (zona home) y "Cable" (sin zona); firewalld en
# marcha con lo en la zona por defecto. Las ordenes que cambian algo van a LOG
fake_nm_firewall() {
  mkdir -p "$1"
  printf '%s\n' '#!/bin/sh' 'case "$*" in' \
    '  "-t -f RUNNING general") echo running ;;' \
    "  \"-t -f UUID,TYPE connection show\") printf 'u-lo:loopback\\nu-wifi:802-11-wireless\\nu-eth:802-3-ethernet\\n' ;;" \
    '  "-g connection.zone connection show u-wifi") echo home ;;' \
    '  "-g connection.zone connection show "*) echo ;;' \
    '  "-g connection.id connection show u-wifi") echo "Wi-Fi casa" ;;' \
    '  "-g connection.id connection show u-lo") echo lo ;;' \
    '  "-g connection.id connection show u-eth") echo Cable ;;' \
    "  \"connection modify \"*) echo \"nmcli \$*\" >>'$2' ;;" \
    'esac' 'exit 0' >"$1/nmcli"
  printf '%s\n' '#!/bin/sh' 'case "$*" in' \
    '  --state) echo running ;;' \
    "  --reload) echo \"firewall-cmd \$*\" >>'$2'; echo success ;;" \
    '  --get-default-zone) echo fedsec ;;' \
    '  --get-zone-of-interface=lo) echo fedsec ;;' \
    "  \"--zone=trusted --change-interface=lo\") echo \"firewall-cmd \$*\" >>'$2'; echo success ;;" \
    "  --get-active-zones) printf 'fedsec (default)\\n  interfaces: enp1s0 wlp2s0\\ntrusted\\n  interfaces: lo\\n' ;;" \
    'esac' 'exit 0' >"$1/firewall-cmd"
  chmod +x "$1/nmcli" "$1/firewall-cmd"
}

test_firewall_apply_live() {
  local stubs="$WORK/fw-live-bin" log="$WORK/fw-live.log" out
  rm -rf "$stubs" "$log"
  fake_nm_firewall "$stubs" "$log"
  out=$(PATH="$stubs:$PATH" FEDSEC_SYSROOT='' firewall_preview)
  assert_contains "firewall: la simulacion dice que perfil cambiaria" '"Wi-Fi casa" (802-11-wireless): zona home -> <por defecto>' "$out"
  assert_eq "firewall: la simulacion no cambia nada" 0 "$([[ -e $log ]] && echo 1 || echo 0)"

  out=$(PATH="$stubs:$PATH" FEDSEC_SYSROOT='' firewall_apply 1 2>&1)
  assert_contains "firewall: recarga firewalld" "firewall-cmd --reload" "$(cat "$log")"
  assert_contains "firewall: el perfil de lo, a trusted" "nmcli connection modify u-lo connection.zone trusted" "$(cat "$log")"
  assert_contains "firewall: el perfil con zona propia, a la de por defecto" "nmcli connection modify u-wifi connection.zone " "$(cat "$log")"
  assert_eq "firewall: el perfil sin zona propia no se toca" 0 "$(grep -c u-eth "$log" || true)"
  assert_contains "firewall: da la orden que lo deshace" "Deshacer: nmcli connection modify u-wifi connection.zone 'home'" "$out"
  assert_contains "firewall: lo en trusted tambien en marcha" "lo -> trusted (fedsec hasta ahora)" "$out"
  assert_contains "firewall: ensena las zonas en uso" "interfaces: enp1s0 wlp2s0" "$out"
}
