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
