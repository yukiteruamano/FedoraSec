# shellcheck shell=bash
# Cliente NFSv3 ("fedsec install nfs" y su auditoria). Para montar NFSv3 hacen
# falta rpcbind (puerto 111) y rpc.statd, y el kernel abre lockd. El servidor
# los usa para avisar: de un bloqueo que se libera (lockd) y de que se ha
# reiniciado (statd). statd y lockd cogen un puerto al azar en cada arranque,
# asi que el cortafuegos no puede abrirlos solo al servidor; con puertos fijos
# si: una regla para el servidor y el resto de la red no llega.
# En Fedora los puertos se fijan en /etc/nfs.conf (secciones [nfsd], [statd] y
# [lockd], clave "port="); lockd como modulo ya lo trae el paquete nfs-utils
# (/etc/modprobe.d/lockd.conf), asi que no se toca. El cortafuegos es firewalld:
# aqui solo se prepara el texto de lo que hay que abrir, sin llamar a nada (el
# cortafuegos lo lleva su propio modulo).
# Depende de conf_edit_ini (lib/editconf.sh), fstab_entries y fstab_nfs_mounts
# (lib/fstab.sh) y svc_enabled/svc_hint (lib/platform.sh).

readonly NFS_CONF=/etc/nfs.conf
readonly NFS_STATD_UNIT=rpc-statd.service
readonly NFS_CLIENT_TARGET=nfs-client.target
readonly NFS_NOTE='puertos fijos para NFS (fedsec install nfs)'
# Los del ejemplo comentado de /etc/nfs.conf
readonly NFS_STATD_PORT=32766
readonly NFS_STATD_OUT_PORT=32765
readonly NFS_LOCKD_PORT=32768

# usage: nfs_client_installed -> 0 si estan rpcbind y rpc.statd
# (nfsv3-client-utils en Fedora; /sbin es un enlace a /usr/sbin)
nfs_client_installed() {
  [[ -x "$(sysroot_path /sbin/rpcbind)" && -x "$(sysroot_path /sbin/rpc.statd)" ]]
}

# usage: nfs_conf_get SECCION CLAVE -> valor (la ultima definicion activa) de
# CLAVE en esa seccion de /etc/nfs.conf; vacio si no esta
nfs_conf_get() {
  local file
  file=$(sysroot_path "$NFS_CONF")
  [[ -r "$file" ]] || return 0
  awk -v sec="$1" -v key="$2" '
    /^[ \t]*[#;]/ { next }
    /^[ \t]*\[/ { s = $0; gsub(/[][ \t]/, "", s); next }
    s == sec {
      line = $0
      sub(/^[ \t]+/, "", line)
      if (index(line, key) != 1) next
      rest = substr(line, length(key) + 1)
      if (rest !~ /^[ \t]*=/) next
      sub(/^[ \t]*=[ \t]*/, "", rest)
      sub(/[ \t]+$/, "", rest)
      v = rest
    }
    END { print v }' "$file"
}

# usage: nfs_settings -> "seccion<TAB>clave<TAB>valor" para conf_edit_ini
nfs_settings() {
  printf '%s\t%s\t%s\n' statd port "$NFS_STATD_PORT" \
    statd outgoing-port "$NFS_STATD_OUT_PORT" \
    lockd port "$NFS_LOCKD_PORT"
}

# usage: nfs_edit_conf DESTINO [CONFIGS] -> /etc/nfs.conf con los puertos fijos
# (el resto del fichero queda como estaba)
nfs_edit_conf() {
  nfs_settings | conf_edit_ini "$1" "$NFS_NOTE"
}

# usage: nfs_enabled_units -> unidades del cliente NFS que arrancan con el sistema
nfs_enabled_units() {
  local unit
  for unit in rpcbind.socket "$NFS_STATD_UNIT" "$NFS_CLIENT_TARGET"; do
    if svc_enabled "$unit"; then printf '%s\n' "$unit"; fi
  done
}

# usage: nfs_precheck CONFIGS -> el /etc/nfs.conf que quedaria sigue valiendo:
# lo lee nfsconf (o, sin el, se comprueba que cada linea es seccion o clave=valor)
nfs_precheck() {
  local file cand bad
  file=$(sysroot_path "$NFS_CONF")
  [[ -r "$file" ]] || return 0
  cand=$(mktemp)
  tmp_register "$cand"
  nfs_edit_conf "$file" >"$cand"
  if is_live_system && command -v nfsconf >/dev/null 2>&1; then
    nfsconf -f "$cand" -g lockd port >/dev/null 2>&1 ||
      die "nfsconf rechaza el $NFS_CONF que quedaria: no se instala nada"
    return 0
  fi
  bad=$(awk '/^[ \t]*([#;].*|$|\[[^]]+\][ \t]*)$/ { next }
    !/^[ \t]*[A-Za-z0-9_.-]+[ \t]*=/ { print }' "$cand")
  [[ -z "$bad" ]] || die "el $NFS_CONF que quedaria tiene lineas que no son clave = valor ($bad): no se instala nada"
}

# usage: nfs_servers -> IP de los servidores NFS: los montados ahora (addr= de
# /proc/mounts) y los de /etc/fstab (resueltos, en el sistema en marcha)
nfs_servers() {
  local host ip
  {
    if has_runtime && [[ -r "$FEDSEC_PROC/mounts" ]]; then
      awk '$3 == "nfs" || $3 == "nfs4" { if (match($4, /(^|,)addr=[^,]+/)) { a = substr($4, RSTART, RLENGTH); sub(/.*addr=/, "", a); print a } }' \
        "$FEDSEC_PROC/mounts"
    fi
    while read -r host _; do
      host=${host%%:*}
      if [[ "$host" =~ ^[0-9.]+$ || "$host" == *:* ]]; then
        printf '%s\n' "$host"
      elif is_live_system && ip=$(getent hosts "$host" 2>/dev/null); then
        printf '%s\n' "${ip%% *}"
      fi
    done < <(fstab_entries | awk '$3 == "nfs" || $3 == "nfs4" { print $1 }')
  } | awk 'NF && !seen[$0]++'
}

# Zona de firewalld para los avisos del servidor NFS (nombre de 17 caracteres
# como mucho: firewalld lo usa en las cadenas de nftables)
readonly NFS_FIREWALL_ZONE=nfs-server

# usage: nfs_firewall_hint -> las ordenes de firewalld que dejan llegar los
# avisos del servidor NFS (rpcbind, statd y lockd con los puertos fijos), una
# por linea. Solo texto: fedsec no toca el cortafuegos.
# firewall-cmd no admite --add-service y --add-port en la misma llamada (van en
# un grupo excluyente de argparse: "argument --add-port: not allowed with
# argument --add-service"), asi que van en ordenes separadas. Si se conoce el
# servidor, los puertos se abren solo a el: una zona propia con el servidor
# como origen (lo que llega de un origen va a su zona, no a la de la interfaz)
nfs_firewall_hint() {
  local servers server sources='' ports zone=''
  servers=$(nfs_servers)
  ports=$(printf -- ' --add-port=%s/tcp --add-port=%s/udp' "$NFS_STATD_PORT" "$NFS_STATD_PORT" "$NFS_LOCKD_PORT" "$NFS_LOCKD_PORT")
  if [[ -n "$servers" ]]; then
    zone=" --zone=$NFS_FIREWALL_ZONE"
    while read -r server; do sources+=" --add-source=$server"; done <<<"$servers"
    printf 'firewall-cmd --permanent --new-zone=%s   (si ya existe, este paso da error y se sigue)\n' "$NFS_FIREWALL_ZONE"
    printf 'firewall-cmd --permanent%s%s\n' "$zone" "$sources"
  fi
  printf 'firewall-cmd --permanent%s --add-service=rpc-bind\n' "$zone"
  printf 'firewall-cmd --permanent%s%s\n' "$zone" "$ports"
  printf 'firewall-cmd --reload\n'
}

# usage: nfs_firewall_note -> que hace nfs_firewall_hint (una linea)
nfs_firewall_note() {
  local servers
  servers=$(nfs_servers | paste -sd' ' -)
  if [[ -n "$servers" ]]; then
    printf 'abre esos puertos solo a tu servidor NFS (%s), en una zona propia (%s): lo que llegue de el ira a esa zona y no a la de tu interfaz' "$servers" "$NFS_FIREWALL_ZONE"
  else
    printf 'no se sabe cual es tu servidor NFS (no hay montajes NFS en /etc/fstab ni montados): estas ordenes abren los puertos en la zona por defecto, a cualquiera; con el servidor montado, fedsec audit --only nfs da las de una zona solo para el'
  fi
}

# usage: nfs_in_use_reason -> por que hace falta rpcbind ("" si no se sabe): los
# montajes NFS de /etc/fstab o los que estan montados ahora
nfs_in_use_reason() {
  local mounts
  mounts=$(fstab_nfs_mounts | paste -sd' ')
  if [[ -n "$mounts" ]]; then
    printf 'lo usan los montajes NFS de /etc/fstab (%s)\n' "$mounts"
    return 0
  fi
  if has_runtime && [[ -r "$FEDSEC_PROC/mounts" ]] && grep -qE ' nfs4? ' "$FEDSEC_PROC/mounts"; then
    printf 'lo usa un montaje NFS que esta montado ahora\n'
  fi
}

# usage: nfs_audit_ports -> statd y lockd con puerto fijo (y el que usa lockd ahora)
nfs_audit_ports() {
  local statd lockd now line
  statd=$(nfs_conf_get statd port)
  lockd=$(nfs_conf_get lockd port)
  if [[ -z "$statd" || -z "$lockd" ]]; then
    report_info "rpc.statd y lockd cogen un puerto al azar en cada arranque: el cortafuegos no puede abrirlos solo a tu servidor NFS. fedsec install --apply nfs los fija en $NFS_CONF (statd $NFS_STATD_PORT, lockd $NFS_LOCKD_PORT)"
    return 0
  fi
  report_pass "puertos fijos en $NFS_CONF: rpc.statd $statd, lockd $lockd"
  report_info "para que el servidor pueda avisar de bloqueos y reinicios, $(nfs_firewall_note):"
  while IFS= read -r line; do report_detail '  %s' "$line"; done < <(nfs_firewall_hint)
  if has_runtime && [[ -r "$FEDSEC_PROC_SYS/fs/nfs/nlm_tcpport" ]]; then
    read -r now <"$FEDSEC_PROC_SYS/fs/nfs/nlm_tcpport" || now=''
    if [[ -n "$now" && "$now" != 0 && "$now" != "$lockd" ]]; then
      report_info "lockd usa ahora el puerto $now, no $lockd: se aplica con los NFS desmontados y systemctl restart $NFS_STATD_UNIT (o al reiniciar)"
    fi
  fi
}

nfs_audit() {
  local units
  section "NFS (cliente)"
  if ! nfs_client_installed; then
    report_skip "rpcbind y rpc.statd no estan instalados (nfsv3-client-utils)"
    return 0
  fi
  units=$(nfs_enabled_units | paste -sd' ' -)
  if [[ -z "$units" ]]; then
    report_pass "rpcbind y rpc.statd no arrancan con el sistema: el equipo no habla NFS ($(svc_hint rpcbind.socket) si algun dia montas NFSv3)"
    return 0
  fi
  report_info "cliente NFSv3 en marcha ($units): solo hace falta para montar NFSv3"
  nfs_audit_ports
}
