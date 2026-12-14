# shellcheck shell=bash
# Tests de lo que una instalacion de serie de Fedora Workstation/KDE (y
# Silverblue/Kinoite) deja en marcha: servicios que vuelven por su socket o su
# path (avahi-daemon, cups), cupsd solo en localhost, ModemManager y bluetooth
# sin hardware, la zona FedoraWorkstation de firewalld (1025-65535 abiertos) y
# ufw instalado a mano. Usa fake_unit (test_services.sh), fake_firewalld y
# fake_zone (test_firewall.sh), y fake_socket y fake_process (run.sh). Lo carga
# run.sh.

# usage: fd_unit_file ROOT UNIDAD... -> unidad instalada pero sin habilitar
fd_unit_file() {
  local root=$1 unit
  shift
  mkdir -p "$root/usr/lib/systemd/system"
  for unit in "$@"; do install -m 0644 /dev/null "$root/usr/lib/systemd/system/$unit"; done
}

test_fd_svc_family() {
  local root="$WORK/fd-family"
  rm -rf "$root"
  fd_unit_file "$root" avahi-daemon.service avahi-daemon.socket cups.service cups.socket cups.path \
    rpcbind.socket rpcbind.service telnet.socket
  assert_eq "systemd: avahi con su socket, el socket primero" \
    "systemctl disable --now avahi-daemon.socket avahi-daemon.service" \
    "$(FEDSEC_SYSROOT=$root svc_disable_hint avahi-daemon.service)"
  assert_eq "systemd: cups con socket y path" "systemctl disable --now cups.socket cups.path cups.service" \
    "$(FEDSEC_SYSROOT=$root svc_disable_hint cups.service)"
  assert_eq "systemd: un socket arrastra su servicio" "systemctl disable --now rpcbind.socket rpcbind.service" \
    "$(FEDSEC_SYSROOT=$root svc_disable_hint rpcbind.socket)"
  assert_eq "systemd: sin companeros, la unidad sola" "systemctl disable --now telnet.socket" \
    "$(FEDSEC_SYSROOT=$root svc_disable_hint telnet.socket)"

  # solo el socket habilitado: el servicio vuelve en cuanto alguien lo abre
  fake_unit "$root" avahi-daemon.socket
  if FEDSEC_SYSROOT=$root svc_enabled avahi-daemon.service; then
    assert_eq "systemd: el .service solo no esta habilitado" 1 0
  else
    assert_eq "systemd: el .service solo no esta habilitado" 0 0
  fi
  if FEDSEC_SYSROOT=$root svc_enabled_any avahi-daemon.service; then
    assert_eq "systemd: con el socket habilitado cuenta como habilitado" 0 0
  else
    assert_eq "systemd: con el socket habilitado cuenta como habilitado" 0 1
  fi
}

test_fd_avahi_socket_only() {
  local root="$WORK/fd-avahi" out
  rm -rf "$root"
  fd_unit_file "$root" avahi-daemon.service
  fake_unit "$root" avahi-daemon.socket
  out=$(FEDSEC_SYSROOT=$root services_audit_units '')
  assert_contains "avahi: habilitado por su socket => WARN" "[WARN] avahi-daemon.service activa" "$out"
  assert_contains "avahi: la orden apaga tambien el socket" \
    "systemctl disable --now avahi-daemon.socket avahi-daemon.service" "$out"
  assert_contains "avahi: ofrece limitarlo en vez de apagarlo" "fedsec install --apply avahi" "$out"
  out=$(FEDSEC_SYSROOT=$root avahi_audit)
  assert_eq "avahi: con el socket habilitado no dice que no arranca" 0 \
    "$(grep -c 'no arranca con el sistema' <<<"$out" || true)"
}

test_fd_cups() {
  local root="$WORK/fd-cups" out conf
  rm -rf "$root"
  conf="$root/etc/cups/cupsd.conf"
  assert_eq "cups: sin cups no se dice nada" "" "$(FEDSEC_SYSROOT=$root services_audit_cups '')"

  fake_unit "$root" cups.socket cups.path cups.service
  mkdir -p "$root/etc/cups"
  printf '# Port 631\nListen localhost:631\nListen /run/cups/cups.sock\nBrowsing On\n' >"$conf"
  out=$(FEDSEC_SYSROOT=$root services_audit_cups '')
  assert_contains "cups: lo de serie de Fedora => PASS" "[PASS] cupsd solo escucha en localhost" "$out"

  printf 'Listen [::1]:631\nListen 127.0.0.1:631\n' >"$conf"
  out=$(FEDSEC_SYSROOT=$root services_audit_cups '')
  assert_contains "cups: 127.0.0.1 y [::1] son locales" "[PASS] cupsd solo escucha en localhost" "$out"

  printf 'Port 631\nListen /run/cups/cups.sock\n' >"$conf"
  out=$(FEDSEC_SYSROOT=$root services_audit_cups '')
  assert_contains "cups: Port 631 => WARN" "[WARN] cupsd escucha en la red (Port 631 en /etc/cups/cupsd.conf)" "$out"
  assert_contains "cups: dice como volver a localhost" "cupsctl --no-share-printers --no-remote-admin --no-remote-any" "$out"

  printf 'Listen 0.0.0.0:631\n' >"$conf"
  out=$(FEDSEC_SYSROOT=$root services_audit_cups '')
  assert_contains "cups: Listen en todas => WARN" "(Listen 0.0.0.0:631 en /etc/cups/cupsd.conf)" "$out"

  # sin cupsd.conf legible (0640 root:lp): manda lo que escucha
  rm -f "$conf"
  out=$(FEDSEC_SYSROOT=$root services_audit_cups $'tcp\t0.0.0.0:631\tred\troot\t\t\t')
  assert_contains "cups: 631 abierto a la red => WARN" "[WARN] cupsd escucha en la red (a la escucha en 0.0.0.0:631)" "$out"
  out=$(FEDSEC_SYSROOT=$root services_audit_cups $'tcp\t127.0.0.1:631\tlocal\troot\t\t\t')
  assert_contains "cups: 631 solo en local => PASS" "[PASS] nada escucha ahora en el puerto 631 desde la red" "$out"
  out=$(FEDSEC_SYSROOT=$root services_audit_cups '')
  assert_contains "cups: sin config ni puertos => SKIP" "[SKIP] sin root no se lee /etc/cups/cupsd.conf" "$out"

  fake_unit "$root" cups-lpd.socket
  out=$(FEDSEC_SYSROOT=$root services_audit_units '')
  assert_contains "cups-lpd: socket habilitado => WARN" "[WARN] cups-lpd.socket activa (recibe trabajos de impresion por LPD" "$out"
}

test_fd_hardware() {
  local root="$WORK/fd-hw" sys="$WORK/fd-hw-sys" out
  rm -rf "$root" "$sys"
  mkdir -p "$sys/class/tty/ttyS0" "$sys/class/bluetooth/hci0"
  fake_unit "$root" ModemManager.service bluetooth.service
  out=$(FEDSEC_SYSROOT=$root FEDSEC_SYS=$sys FEDSEC_RUNTIME_GIVEN=1 services_audit_hardware)
  assert_contains "modem: sin modem (solo ttyS) => INFO" \
    "[INFO] ModemManager.service arranca con el sistema y no hay ningun modem movil" "$out"
  assert_contains "modem: dice como apagarlo" "systemctl disable --now ModemManager.service" "$out"
  assert_eq "bluetooth: con adaptador no se dice nada" 0 "$(grep -c bluetooth <<<"$out" || true)"

  mkdir -p "$sys/class/wwan/wwan0"
  rm -rf "$sys/class/bluetooth"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_SYS=$sys FEDSEC_RUNTIME_GIVEN=1 services_audit_hardware)
  assert_eq "modem: con modem WWAN no se dice nada" 0 "$(grep -c ModemManager <<<"$out" || true)"
  assert_contains "bluetooth: sin adaptador => INFO" \
    "[INFO] bluetooth.service arranca con el sistema y no hay ningun adaptador Bluetooth" "$out"

  rm -rf "$sys/class/wwan"
  mkdir -p "$sys/class/tty/ttyUSB0"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_SYS=$sys FEDSEC_RUNTIME_GIVEN=1 services_audit_hardware)
  assert_eq "modem: un ttyUSB puede ser un modem: no se dice nada" 0 "$(grep -c ModemManager <<<"$out" || true)"

  assert_eq "hardware: con --root y sin /sys no se dice nada" "" "$(FEDSEC_SYSROOT=$root services_audit_hardware)"
}

test_fd_firewall_ports_cover() {
  local spec='1025-65535/udp 1025-65535/tcp 8080/tcp' got=''
  firewall_ports_cover 5353 udp "$spec" && got+=a
  firewall_ports_cover 1025 tcp "$spec" && got+=b
  firewall_ports_cover 80 tcp '1025-65535/tcp 8080/tcp' || got+=c
  firewall_ports_cover 8080 tcp '8080/tcp' && got+=d
  firewall_ports_cover 8080 udp '8080/tcp' || got+=e
  firewall_ports_cover 1024 tcp "$spec" || got+=f
  assert_eq "firewall: rangos y puertos sueltos por protocolo" abcdef "$got"
}

test_fd_firewall_workstation() {
  local root="$WORK/fd-fw" out
  rm -rf "$root"
  fake_firewalld "$root" FedoraWorkstation
  fake_zone "$root" FedoraWorkstation '' 'dhcpv6-client ssh samba-client' '1025-65535/udp 1025-65535/tcp'
  out=$(FEDSEC_SYSROOT=$root firewall_audit_zone)
  assert_contains "firewall: FedoraWorkstation => FAIL que dice que es la de serie" \
    "[FAIL] zona por defecto FedoraWorkstation, la de serie de Fedora Workstation, KDE, Silverblue y Kinoite" "$out"
  assert_contains "firewall: FedoraWorkstation, solo filtra los bajos" "solo filtra los puertos 1-1024" "$out"
  assert_contains "firewall: FedoraWorkstation, pasar a public" "firewall-cmd --set-default-zone=public" "$out"
  assert_eq "firewall: sin kernel en marcha no lista lo expuesto" 0 "$(grep -c 'por esos puertos' <<<"$out" || true)"
  assert_contains "firewall: samba-client sin cliente SMB => FAIL" "no necesita: samba-client" "$out"

  # Kinoite trae libsmbclient (kio-extras): samba-client tiene uso
  mkdir -p "$root/usr/lib64"
  : >"$root/usr/lib64/libsmbclient.so.0"
  out=$(FEDSEC_SYSROOT=$root firewall_audit_zone)
  assert_contains "firewall: samba-client con cliente SMB => PASS" \
    "[PASS] zona por defecto FedoraWorkstation solo abre lo que el puesto usa (dhcpv6-client ssh samba-client)" "$out"

  # lo que ya se alcanza por esos puertos: LLMNR (5355/udp) y KDE Connect
  # (1716/tcp) si; sshd (22) no entra en el rango y 8080 solo es local
  mkdir -p "$root/proc/net"
  printf 'root:x:0:0::/root:/bin/bash\n' >"$root/etc/passwd"
  fake_socket "$root/proc/net/udp" 00000000:14EB 07 0 700      # 0.0.0.0:5355
  fake_socket "$root/proc/net/tcp" 00000000:06B4 0A 0 701      # 0.0.0.0:1716
  fake_socket "$root/proc/net/tcp" 00000000:0016 0A 0 702      # 0.0.0.0:22
  fake_socket "$root/proc/net/tcp" 0100007F:1F90 0A 0 703      # 127.0.0.1:8080
  fake_process "$root" 610 systemd-resolve /usr/lib/systemd/systemd-resolved 700
  fake_process "$root" 2100 kdeconnectd /usr/bin/kdeconnectd 701
  fake_process "$root" 700 sshd /usr/sbin/sshd 702
  fake_process "$root" 3000 node /usr/bin/node 703
  out=$(FEDSEC_SYSROOT=$root FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 firewall_audit_zone)
  assert_contains "firewall: lista lo expuesto" "por esos puertos se llega ahora desde la red a:" "$out"
  assert_contains "firewall: LLMNR expuesto" "udp 0.0.0.0:5355 systemd-resolve" "$out"
  assert_contains "firewall: KDE Connect expuesto" "tcp 0.0.0.0:1716 kdeconnectd" "$out"
  assert_eq "firewall: el 22 no entra en el rango" 0 "$(grep -c '0.0.0.0:22 ' <<<"$out" || true)"
  assert_eq "firewall: lo local no esta expuesto" 0 "$(grep -c ':8080' <<<"$out" || true)"

  # public: sin rangos no hay nada que listar
  fake_firewalld "$root" public
  fake_zone "$root" public '' 'ssh mdns dhcpv6-client'
  out=$(FEDSEC_SYSROOT=$root FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 firewall_audit_zone)
  assert_contains "firewall: public no abre puertos sueltos" "[PASS] zona por defecto public no abre puertos sueltos" "$out"
  assert_eq "firewall: public no lista nada expuesto" 0 "$(grep -c 'por esos puertos' <<<"$out" || true)"
}

test_fd_firewall_active_zones() {
  local stubs="$WORK/fd-fw-bin" out
  rm -rf "$stubs"
  mkdir -p "$stubs"
  # firewall-cmd falso: wlp2s0 se quedo en FedoraWorkstation (connection.zone
  # de NetworkManager) aunque la zona por defecto ya es public
  cat >"$stubs/firewall-cmd" <<'EOF'
#!/bin/sh
case "$1" in
  --get-default-zone) echo public ;;
  --get-active-zones) printf 'FedoraWorkstation\n  interfaces: wlp2s0\npublic (default)\n  interfaces: enp1s0\n' ;;
  --list-all-zones)
    printf 'FedoraWorkstation (active)\n  target: default\n  services: dhcpv6-client ssh samba-client\n  ports: 1025-65535/udp 1025-65535/tcp\n  interfaces: wlp2s0\n\n'
    printf 'public (default, active)\n  target: default\n  services: ssh mdns dhcpv6-client\n  ports: \n  interfaces: enp1s0\n' ;;
esac
EOF
  # nmcli falso: wlp2s0 es del perfil "Wi-Fi casa"
  printf '#!/bin/sh\n[ "$5" = wlp2s0 ] && echo "Wi-Fi casa"\nexit 0\n' >"$stubs/nmcli"
  chmod +x "$stubs/firewall-cmd" "$stubs/nmcli"
  out=$(PATH="$stubs:$PATH" FEDSEC_SYSROOT='' firewall_audit_active)
  assert_contains "firewall: zona activa con rangos => WARN" \
    "[WARN] wlp2s0 esta en la zona FedoraWorkstation (abre 1025-65535/udp 1025-65535/tcp; servicios: dhcpv6-client ssh samba-client) y no en la de por defecto (public)" "$out"
  assert_contains "firewall: dice como devolver el perfil a la zona por defecto" \
    'nmcli connection modify "Wi-Fi casa" connection.zone ""' "$out"
  assert_eq "firewall: la interfaz de la zona por defecto no se avisa" 0 "$(grep -c 'enp1s0 esta' <<<"$out" || true)"
}

test_fd_firewall_ufw_off() {
  local root="$WORK/fd-ufw" out
  rm -rf "$root"
  fake_firewalld "$root"
  mkdir -p "$root/etc/ufw"
  printf 'ENABLED=no\n' >"$root/etc/ufw/ufw.conf"
  out=$(FEDSEC_SYSROOT=$root firewall_audit_ufw)
  assert_contains "ufw: instalado y apagado => INFO" "[INFO] ufw esta instalado pero apagado" "$out"
  assert_contains "ufw: dice como quitarlo" "dnf remove ufw" "$out"

  fake_unit "$root" ufw.service
  out=$(FEDSEC_SYSROOT=$root firewall_audit_ufw)
  assert_contains "ufw: ufw.service habilitado => WARN" "[WARN] hay restos de ufw" "$out"

  rm -rf "$root/etc/ufw"
  out=$(FEDSEC_SYSROOT=$root firewall_audit_ufw)
  assert_contains "ufw: la unidad sin ufw.conf tambien cuenta" "[WARN] hay restos de ufw" "$out"
}
