# shellcheck shell=bash
# Instalacion de configs: validacion previa de todo antes de escribir, copia de
# seguridad de cada fichero cambiado (lib/backup.sh) y vuelta atras automatica
# del componente cuya validacion final falla.
#
# Dos tipos de destino:
#   fichero  se copia configs/<fuente> (drop-ins y ficheros propios)
#   edicion  "@funcion DESTINO CONFIGS": imprime el ORIGINAL con el minimo cambio
#            (una linea Include/.include); todo lo
#            demas se conserva

readonly INSTALL_COMPONENTS=(sysctl mozilla chromium modprobe ssh ssh-client
  sudoers docker podman journald coredump auditd cron)
# Solo si se nombran: cambian como resuelve nombres el equipo (dns) o con que
# MAC y direcciones IPv6 sale a la red (networkmanager), o a quien llega el
# correo del sistema (postfix), los puertos de NFS (nfs) o en que interfaces
# responde mDNS (avahi), ni el cortafuegos (firewall: deja la entrada en DROP,
# asi que lo que escuchaba en la red deja de recibir conexiones de fuera).
# cmdline y crypto tampoco van por defecto: no escriben
# ficheros, asi que ni la copia de seguridad ni "todo o nada" los cubren.
# cmdline cambia los parametros de arranque (grubby/rpm-ostree; con cierto
# hardware, iommu.strict o intel_iommu pueden impedir arrancar) y crypto la
# politica del sistema (update-crypto-policies, con --crypto-policy).
# podman-prune borra imagenes (las que no usa ningun contenedor): solo si se pide.
readonly INSTALL_OPTIONAL=(dns networkmanager postfix nfs avahi firewall podman-prune cmdline crypto
  sysctl-privacy pam-hardening pwage su-restrict cron-allow ssh-off audit-immutable)
# Politica que aplica "install --apply --crypto-policy POLITICA crypto". Vacia:
# crypto solo explica (nunca se cambia la politica sin nombrarla)
INSTALL_CRYPTO_POLICY=
# Lo que ejecuta el cron semanal (configs/fedsec-cron): la copia de ./install.sh
readonly INSTALL_TIMER_FEDSEC=/opt/fedsec/bin/fedsec
# 1 con "install --force": instala ssh aunque nadie tenga claves autorizadas,
# y firewall aunque se este dentro de una sesion SSH
# shellcheck disable=SC2034  # lo leen ssh_lockout_guard (lib/ssh.sh) y firewall_precheck
INSTALL_FORCE=0
# 1 si install_entry ha escrito algo del componente en curso
INSTALL_CHANGED=0
# Componentes que no validaron en el ultimo install_components
INSTALL_FAILED=()

# usage: install_was_ours FLAG DESTINO CONFIGS -> 0 si DESTINO es identico a
# alguno de los ficheros de "keep=A,B..." (lo que instalaban versiones
# anteriores de fedsec): entonces se puede sustituir
install_was_ours() {
  local old
  local -a olds=()
  [[ "$1" == keep=* ]] || return 1
  IFS=, read -ra olds <<<"${1#keep=}"
  for old in "${olds[@]}"; do
    if cmp -s "$3/$old" "$2"; then return 0; fi
  done
  return 1
}

# usage: install_targets COMPONENT -> lineas "<fuente> <destino> <modo> [flag]"
#   modo "-"      conserva modo y propietario del original (ediciones)
#   flag keep     si el destino existe y difiere no se pisa: se muestra el diff
#   flag keep=ANT[,ANT2...] lo mismo, salvo que el destino sea identico a uno de configs/ANT
#                 (lo que instalaba una version anterior de fedsec): se pisa
#   flag existing la edicion solo se hace si el original existe
# El orden importa: el drop-in antes que la linea que lo carga.
install_targets() {
  case "$1" in
    sysctl) printf '%s %s %s\n' 90-local-sysctl.conf /etc/sysctl.d/90-local-sysctl.conf 0644 ;;
    # Sin ficheros: aplican en caliente y su estado no se restaura desde configs/
    cmdline | crypto) return 0 ;;
    mozilla)
      # keep=: lo que dejaba una version anterior de fedsec se sustituye (una
      # muy antigua ponia el de Thunderbird tambien en Firefox)
      printf '%s %s %s %s\n' firefox-policies.json /etc/firefox/policies/policies.json 0644 keep=mozilla-policies.json,mozilla-policies-v1.json,firefox-policies-v1.json,firefox-policies-v2.json \
        mozilla-policies.json /etc/thunderbird/policies/policies.json 0644 keep=mozilla-policies-v1.json
      flatpak_policy_targets mozilla
      ;;
    chromium)
      printf '%s %s %s\n' chromium-policies.json /etc/chromium/policies/managed/fedsec.json 0644 \
        chromium-policies.json /etc/opt/chrome/policies/managed/fedsec.json 0644 \
        chromium-policies.json /etc/brave/policies/managed/fedsec.json 0644 \
        brave-policies.json /etc/brave/policies/managed/fedsec-brave.json 0644
      flatpak_policy_targets chromium
      ;;
    sudoers)
      printf '%s %s %s\n' sudoers-hardening /etc/sudoers.d/50-fedsec 0440
      printf '%s %s %s %s\n' @privesc_sudoers_edit_main /etc/sudoers - existing
      ;;
    # Y el "-a task,never" de Fedora, comentado: con el no anota ninguna regla
    auditd)
      printf '%s %s %s\n' @logging_audit_rules "$LOGGING_AUDIT_RULES" 0640
      printf '%s %s %s %s\n' @logging_audit_untask "$LOGGING_AUDIT_FEDORA_RULES" - existing
      ;;
    # Timer de systemd (nativo, no depende de cronie) + la alternativa con cron
    cron)
      printf '%s %s %s\n' fedsec-audit.service /etc/systemd/system/fedsec-audit.service 0644 \
        fedsec-audit.timer /etc/systemd/system/fedsec-audit.timer 0644
      printf '%s %s %s\n' fedsec-cron /etc/cron.weekly/fedsec 0755
      ;;
    dns) printf '%s %s %s\n' resolved-fedsec.conf "$RESOLVED_DROPIN" 0644 ;;
    postfix)
      printf '%s %s %s %s\n' @postfix_edit_main "$POSTFIX_MAIN" - existing \
        @postfix_edit_master "$POSTFIX_MASTER" - existing \
        @postfix_edit_aliases "$POSTFIX_ALIASES" - existing
      ;;
    networkmanager) printf '%s %s %s\n' nm-privacy.conf /etc/NetworkManager/conf.d/50-fedsec-privacy.conf 0644 ;;
    # Fedora ya trae /etc/modprobe.d/lockd.conf y el perfil de firewalld es solo
    # un mensaje: lo unico que se edita es /etc/nfs.conf
    nfs) printf '%s %s %s %s\n' @nfs_edit_conf "$NFS_CONF" - existing ;;
    avahi) printf '%s %s %s %s\n' @avahi_edit_conf "$AVAHI_CONF" - existing ;;
    modprobe) printf '%s %s %s\n' modprobe-hardening.conf /etc/modprobe.d/hardening.conf 0644 ;;
    # Fedora ya trae "Include /etc/ssh/sshd_config.d/*.conf" en sshd_config: solo
    # se deja el drop-in (lib/ssh.sh avisa si el Include no estuviera)
    ssh) printf '%s %s %s\n' sshd-hardening.conf "$SSH_DROPIN" 0600 ;;
    ssh-client)
      printf '%s %s %s\n' ssh-client-hardening.conf /etc/ssh/ssh_config.d/50-hardening.conf 0644
      printf '%s %s %s %s\n' @ssh_client_edit_main /etc/ssh/ssh_config - existing
      ;;
    docker) printf '%s %s %s %s\n' docker-daemon.json /etc/docker/daemon.json 0644 keep ;;
    # tope de los logs en fichero (los del journal ya los acota journald)
    podman) printf '%s %s %s\n' podman-fedsec.conf "$PODMAN_FEDSEC_CONF" 0644 ;;
    journald) printf '%s %s %s\n' journald-fedsec.conf "$LOGGING_JOURNALD_DROPIN" 0644 ;;
    coredump) printf '%s %s %s\n' coredump-fedsec.conf "$LOGGING_COREDUMP_DROPIN" 0644 ;;
    # La zona antes que la linea que la hace la de por defecto. fedsec.xml con
    # keep: si se cambia con firewall-cmd (firewalld la reescribe), no se pisa
    firewall)
      printf '%s %s %s %s\n' firewalld-fedsec.xml "$FIREWALL_FEDSEC_XML" 0644 keep \
        @firewall_trusted_zone "$FIREWALL_TRUSTED_XML" 0644 '' \
        @firewall_edit_conf "$FIREWALL_CONF" - existing
      ;;
    # la misma unidad para root (system) y para cada usuario (user)
    podman-prune)
      printf '%s %s %s\n' "$PODMAN_PRUNE.service" "$PODMAN_SYSTEM_UNITS/$PODMAN_PRUNE.service" 0644 \
        "$PODMAN_PRUNE.timer" "$PODMAN_SYSTEM_UNITS/$PODMAN_PRUNE.timer" 0644 \
        "$PODMAN_PRUNE.service" "$PODMAN_USER_UNITS/$PODMAN_PRUNE.service" 0644 \
        "$PODMAN_PRUNE.timer" "$PODMAN_USER_UNITS/$PODMAN_PRUNE.timer" 0644
      ;;
    # --- portados de silverblue-privacy-hardening (todos opt-in) ---
    sysctl-privacy) printf '%s %s %s\n' 91-privacy-sysctl.conf /etc/sysctl.d/91-privacy-sysctl.conf 0644 ;;
    pam-hardening)
      printf '%s %s %s\n' pwquality-fedsec.conf /etc/security/pwquality.conf.d/90-fedsec.conf 0644
      printf '%s %s %s %s\n' @privesc_faillock_edit_main /etc/security/faillock.conf - existing \
        @privesc_pwhistory_edit_main /etc/security/pwhistory.conf - existing
      ;;
    pwage) printf '%s %s %s %s\n' @privesc_login_defs_edit_main /etc/login.defs - existing ;;
    su-restrict) printf '%s %s %s %s\n' @privesc_pam_su_edit_main /etc/pam.d/su - existing ;;
    cron-allow)
      printf '%s %s %s\n' cron-allow /etc/cron.allow 0600 \
        at-allow /etc/at.allow 0600
      ;;
    ssh-off)
      printf '%s %s %s %s\n' @mask /etc/systemd/system/sshd.service - mask \
        @mask /etc/systemd/system/sshd.socket - mask \
        @mask /etc/systemd/system/sshd-unix-local.socket - mask \
        @mask /etc/systemd/system/sshd-vsock.socket - mask
      ;;
    audit-immutable) printf '%s %s %s\n' audit-finalize.rules /etc/audit/rules.d/99-finalize.rules 0640 ;;
    *) return 1 ;;
  esac
}

# usage: install_target_missing COMPONENT DEST -> motivo (y 0) si DEST no debe
# instalarse porque el programa al que configura no esta en el sistema
install_target_missing() {
  local app
  case "$1" in
    cmdline)
      if platform_is_atomic; then
        command -v rpm-ostree >/dev/null 2>&1 || printf 'rpm-ostree no esta instalado\n'
      else
        command -v grubby >/dev/null 2>&1 || printf 'grubby no esta instalado (no se pueden cambiar los parametros del kernel)\n'
      fi
      ;;
    crypto) crypto_policy_installed || printf 'crypto-policies no esta instalado\n' ;;
    mozilla)
      [[ "$2" != "$FLATPAK_EXT_DIR"/* ]] || return 0 # los de Flatpak: solo se listan si estan
      app=${2#/etc/}
      app=${app%%/*}
      # el binario (RPM, repo de Mozilla o /opt) o, si no, su directorio de /etc
      case "$app" in
        firefox) desktop_firefox_installed && return 0 ;;
        thunderbird) desktop_thunderbird_installed && return 0 ;;
      esac
      [[ -e $(sysroot_path "/etc/$app") ]] || printf '%s no esta instalado\n' "$app"
      ;;
    ssh) [[ -e $(sysroot_path /etc/ssh/sshd_config) ]] || printf 'no existe /etc/ssh/sshd_config (sshd no instalado)\n' ;;
    ssh-client) [[ -e $(sysroot_path /etc/ssh/ssh_config) ]] || printf 'no existe /etc/ssh/ssh_config (OpenSSH no instalado)\n' ;;
    docker) docker_detected || printf 'Docker no esta instalado\n' ;;
    podman | podman-prune) podman_installed || printf 'podman no esta instalado\n' ;;
    chromium) desktop_chromium_missing "$2" ;;
    sudoers) [[ -e $(sysroot_path /etc/sudoers) ]] || printf 'sudo no esta instalado (sin /etc/sudoers)\n' ;;
    auditd) logging_auditd_installed || printf 'auditd no esta instalado (dnf5 install audit)\n' ;;
    cron)
      # Las unidades de systemd se instalan siempre; el script de cron solo si
      # hay cronie y fedsec esta instalado en el prefijo
      if [[ "$2" == /etc/cron.weekly/* ]]; then
        if [[ ! -d $(sysroot_path /etc/cron.weekly) ]]; then
          printf 'no existe /etc/cron.weekly (cronie no instalado): usa fedsec-audit.timer\n'
        elif [[ ! -x $(sysroot_path "$INSTALL_TIMER_FEDSEC") ]]; then
          printf 'fedsec no esta instalado en %s (./install.sh): el cron no tendria que ejecutar\n' "${INSTALL_TIMER_FEDSEC%/bin/*}"
        fi
      fi
      ;;
    dns) command -v resolvectl >/dev/null 2>&1 || printf 'systemd-resolved no esta instalado (systemctl enable --now systemd-resolved)\n' ;;
    networkmanager) nm_installed || printf 'NetworkManager no esta instalado\n' ;;
    postfix) postfix_installed || printf 'Postfix no esta instalado\n' ;;
    nfs) nfs_client_installed || printf 'nfs-utils no esta instalado\n' ;;
    avahi) avahi_installed || printf 'avahi-daemon no esta instalado\n' ;;
    firewall) firewall_installed || printf 'firewalld no esta instalado (dnf install firewalld)\n' ;;
    journald) logging_journald_installed || printf 'systemd-journald no esta (sin systemd)\n' ;;
    coredump) logging_coredump_installed || printf 'systemd-coredump no esta instalado: los volcados no se guardan con el\n' ;;
    audit-immutable) logging_auditd_installed || printf 'auditd no esta instalado (dnf5 install audit)\n' ;;
  esac | grep .
}

# usage: install_validate_components NAME... -> falla con nombres desconocidos
install_validate_components() {
  local name
  for name in "$@"; do
    install_targets "$name" >/dev/null || die "componente desconocido: $name (validos: ${INSTALL_COMPONENTS[*]} ${INSTALL_OPTIONAL[*]})"
  done
}

# usage: install_require_sources CONFIGS COMPONENT... -> muere si falta en
# configs/ algun fichero que se va a instalar (copia incompleta de fedsec)
install_require_sources() {
  local configs=$1 component src
  shift
  for component in "$@"; do
    while read -r src _; do
      [[ "$src" == @* || -r "$configs/$src" ]] ||
        die "falta $configs/$src (componente $component): la copia de fedsec esta incompleta; no se instala nada"
    done < <(install_targets "$component")
  done
  [[ " $* " != *" auditd "* || -r "$configs/audit-rules" ]] ||
    die "falta $configs/audit-rules: la copia de fedsec esta incompleta; no se instala nada"
  [[ " $* " != *" dns "* || -r "$configs/resolved-fedsec.conf" ]] ||
    die "falta $configs/resolved-fedsec.conf: la copia de fedsec esta incompleta; no se instala nada"
  [[ " $* " != *" postfix "* || -r "$configs/postfix-local.cf" ]] ||
    die "falta $configs/postfix-local.cf: la copia de fedsec esta incompleta; no se instala nada"
  [[ " $* " != *" mozilla "* || -r "$configs/mozilla-policies.json" ]] ||
    die "falta $configs/mozilla-policies.json: la copia de fedsec esta incompleta; no se instala nada"
}

# usage: install_component_paths COMPONENT... -> rutas reales (sin SYSROOT) que
# instala cada componente; las usa "restore COMPONENTE" y la vuelta atras
install_component_paths() {
  local component dest
  for component in "$@"; do
    while read -r _ dest _; do
      dest=$(sysroot_path "$dest")
      if [[ -L "$dest" ]] && is_live_system; then dest=$(readlink -f -- "$dest"); fi
      printf '%s\n' "${dest#"$FEDSEC_SYSROOT"}"
    done < <(install_targets "$component")
  done
}

# usage: install_precheck CONFIGS COMPONENT -> valida con las herramientas
# reales. Se llama para todos los componentes ANTES de escribir nada.
install_precheck() {
  local configs=$1 component=$2 dest
  while read -r _ dest _; do
    dest=$(sysroot_path "$dest")
    [[ ! -e "$dest" || -r "$dest" ]] ||
      die "no se puede leer ${dest#"$FEDSEC_SYSROOT"} (sin permiso): no se instala nada"
  done < <(install_targets "$component")
  if ! is_live_system; then
    while read -r _ dest _; do
      [[ ! -L $(sysroot_path "$dest") ]] ||
        die "$dest es un enlace simbolico dentro de --root (apuntaria al anfitrion): no se instala nada"
    done < <(install_targets "$component")
  fi
  case "$component" in
    ssh) ssh_precheck "$configs/sshd-hardening.conf" ;;
    ssh-client) ssh_client_precheck "$configs/ssh-client-hardening.conf" ;;
    sudoers) privesc_sudoers_precheck "$configs/sudoers-hardening" ;;

    postfix) postfix_precheck "$configs" ;;
    nfs) nfs_precheck "$configs" ;;
    firewall) firewall_precheck "$configs" ;;
    pam-hardening)
      grep -qE '^minlen[[:space:]]*=[[:space:]]*15$' "$configs/pwquality-fedsec.conf" ||
        die "pwquality-fedsec.conf no fija minlen = 15: no se instala nada"
      ;;
    su-restrict) privesc_pam_su_precheck "$(sysroot_path /etc/pam.d/su)" ;;
    pwage) privesc_login_defs_precheck "$(sysroot_path /etc/login.defs)" ;;
    docker)
      if is_live_system && command -v dockerd >/dev/null 2>&1; then
        dockerd --validate --config-file "$configs/docker-daemon.json" >/dev/null ||
          die "docker-daemon.json no valida (dockerd --validate): no se instala nada"
      fi
      ;;
  esac
}

# usage: install_verify COMPONENT -> 1 (con el motivo en pantalla) si lo que
# hay instalado de COMPONENT no valida con su programa. No cambia nada: lo usan
# install (si falla, deshace el componente), rollback y restore.
install_verify() {
  local reason rc=0
  is_live_system || return 0
  case "$1" in
    crypto)
      command -v openssl >/dev/null 2>&1 || return 0
      if ! openssl ciphers -s >/dev/null 2>&1; then
        log_error "OpenSSL no carga la politica TLS: update-crypto-policies --set DEFAULT (o revisa /etc/crypto-policies/local.d)"
        return 1
      fi
      ;;
    cmdline) return 0 ;;
    ssh)
      command -v sshd >/dev/null 2>&1 && [[ -e /etc/ssh/sshd_config ]] || return 0
      reason=$(ssh_sshd_test /etc/ssh/sshd_config) || rc=$?
      # 2 = sin claves de host: sshd no ha arrancado nunca y no se puede validar
      if ((rc == 1)); then
        log_error "sshd no acepta la configuracion actual ($reason): NO reinicies sshd hasta corregirlo"
        return 1
      fi
      ;;
    ssh-client)
      command -v ssh >/dev/null 2>&1 && [[ -e /etc/ssh/ssh_config ]] || return 0
      if ! ssh -G -F /etc/ssh/ssh_config localhost >/dev/null; then
        log_error "ssh no acepta /etc/ssh/ssh_config (ssh -G -F /etc/ssh/ssh_config localhost)"
        return 1
      fi
      ;;
    dns | networkmanager)
      command -v NetworkManager >/dev/null 2>&1 || return 0
      if ! reason=$(NetworkManager --print-config 2>&1 >/dev/null); then
        log_error "NetworkManager no acepta su configuracion (NetworkManager --print-config: $(tr '\n' ' ' <<<"$reason")): no lo reinicies hasta corregirlo"
        return 1
      fi
      ;;
    postfix)
      command -v postfix >/dev/null 2>&1 && [[ -e "$POSTFIX_MAIN" ]] || return 0
      if ! reason=$(postfix check 2>&1); then
        log_error "postfix check no acepta la configuracion ($(tr '\n' ' ' <<<"$reason")): no arranques ni recargues Postfix hasta corregirlo"
        return 1
      fi
      ;;
    firewall)
      command -v firewall-cmd >/dev/null 2>&1 && [[ -e "$FIREWALL_CONF" ]] || return 0
      if ! reason=$(timeout 120 firewall-cmd --check-config 2>&1); then
        log_error "firewalld no acepta su configuracion permanente (firewall-cmd --check-config: $(tr '\n' ' ' <<<"$reason")): no lo recargues ni lo reinicies hasta corregirlo"
        return 1
      fi
      ;;
    sudoers)
      command -v visudo >/dev/null 2>&1 && [[ -e /etc/sudoers ]] || return 0
      if ! reason=$(visudo -c 2>&1); then
        log_error "visudo -c no acepta /etc/sudoers con sus drop-in ($(tr '\n' ' ' <<<"$reason")): no cierres la sesion de root hasta corregirlo"
        return 1
      fi
      ;;
  esac
}

# usage: install_verify_all -> valida todos los componentes; lista los que fallan
# y devuelve 1. Para despues de un rollback o un restore.
install_verify_all() {
  local component
  local -a bad=()
  for component in "${INSTALL_COMPONENTS[@]}" "${INSTALL_OPTIONAL[@]}"; do
    install_verify "$component" || bad+=("$component")
  done
  ((${#bad[@]} == 0)) && return 0
  log_error "la configuracion que ha quedado no valida: ${bad[*]}"
  return 1
}

# usage: install_apply CONFIGS COMPONENT CHANGED(0|1) -> lo que se puede aplicar
# en caliente, y como aplicar el resto. Las instrucciones solo si algo cambio.
install_apply() {
  local configs=$1 component=$2 changed=$3
  is_live_system || return 0
  case "$component" in
    sysctl)
      # Tambien sin cambios en los ficheros: el kernel puede tener otros valores
      sysctl_apply_live "$configs/90-local-sysctl.conf"
      return 0
      ;;
    sysctl-privacy) sysctl_apply_live "$configs/91-privacy-sysctl.conf"; return 0 ;;
    ssh-off) ssh_off_apply "$changed"; return 0 ;;
    cmdline) cmdline_apply; return 0 ;;
    # Tambien sin cambios en los ficheros: un perfil de red puede haber vuelto
    # a fijar su zona
    firewall) firewall_apply "$changed"; return 0 ;;
    crypto)
      if [[ -n "$INSTALL_CRYPTO_POLICY" ]]; then
        crypto_apply --apply "$INSTALL_CRYPTO_POLICY"
      else
        crypto_apply
      fi
      return 0
      ;;
  esac
  ((changed)) || return 0
  case "$component" in
    mozilla) log_info "  aplica al reiniciar Firefox/Thunderbird; compruebalo en about:policies" ;;
    chromium) log_info "  aplica al reiniciar el navegador; compruebalo en chrome://policy (brave://policy en Brave)" ;;
    sudoers) log_info "  validado con visudo -c; aplica a los sudo que se ejecuten a partir de ahora (registro en /var/log/sudo.log)" ;;
    auditd)
      log_info "  aplica con: systemctl enable --now auditd && augenrules --load; comprueba con auditctl -l; consulta con ausearch -i -k fedsec-docker"
      if ((changed)) && grep -qsF "$LOGGING_UNTASK_NOTE" "$LOGGING_AUDIT_FEDORA_RULES"; then
        log_info "  el \"-a task,never\" de Fedora queda comentado en $LOGGING_AUDIT_FEDORA_RULES: despues de augenrules --load, reinicia. Los procesos que ya estaban en marcha (NetworkManager, firewalld, tu sesion) siguen sin auditar hasta entonces. Coste: cada llamada al sistema pasa por el filtro de auditd (por eso Fedora lo trae apagado)"
      fi
      ;;
    cron) log_info "  cada semana: informe en /var/log/fedsec.log; si hay FAIL o avisos nuevos, aviso en el journal (logger -t fedsec) y correo a root si hay MTA. Pruebalo ya con: systemctl start fedsec-audit.service (o /etc/cron.weekly/fedsec con cronie)" ;;
    dns) log_info "  el drop-in ya esta instalado: systemctl restart systemd-resolved. Comprueba con resolvectl status que cada enlace tiene DNSSEC y DoT. /etc/resolv.conf debe seguir siendo el enlace a ../run/systemd/resolve/stub-resolv.conf (nameserver 127.0.0.53)" ;;
    postfix) postfix_apply ;;
    nfs)
      log_info "  aplica con los NFS desmontados: systemctl restart rpc-statd (o al reiniciar). Para que el servidor pueda avisar de bloqueos y reinicios, $(nfs_firewall_note):"
      nfs_firewall_hint | sed 's/^/      /'
      ;;
    avahi) log_info "  aplica con systemctl restart avahi-daemon. Revisa allow-interfaces en $AVAHI_CONF: si cambias de tarjeta de red (o de nombre de interfaz), ponla ahi" ;;
    networkmanager) log_info "  aplica al reconectar cada red (nmcli connection up RED) o con systemctl restart NetworkManager. La MAC Wi-Fi cambia: rehaz las reservas DHCP o filtros por MAC del router" ;;
    pam-hardening) log_info "  valores de PAM escritos; si el perfil de authselect no carga los modulos (fedsec audit --only privesc), ejecuta authselect enable-feature with-faillock y los de calidad/historial que liste 'authselect list-features'" ;;
    pwage) log_info "  aplica a las cuentas nuevas. Para las existentes, una por una: chage -M 365 -m 1 -W 14 USUARIO" ;;
    su-restrict) log_info "  su queda solo para el grupo wheel; comprueba 'su -' desde otra cuenta sin cerrar tu shell root" ;;
    cron-allow) log_info "  /etc/cron.allow y /etc/at.allow solo dejan root; anade tu usuario en una linea si necesitas crontab o at" ;;
    audit-immutable) log_info "  reglas de audit bloqueadas (-e 2) hasta reiniciar: para cambiarlas, fedsec restore audit-immutable, augenrules --load y reinicia" ;;
    ssh) log_info "  sshd validado; aplica con: systemctl reload sshd (con otra sesion abierta)" ;;
    ssh-client) log_info "  cliente ssh validado; aplica a las conexiones nuevas (tu ~/.ssh/config sigue mandando)" ;;
    docker) log_info "  aplica con: systemctl restart docker (para los contenedores). Los ya creados conservan su -p: recrealos (docker compose up -d --force-recreate). Recuerda que un -p publicado se salta firewalld" ;;
    modprobe) log_info "  los bloqueos aplican a cargas futuras; lsmod para ver lo ya cargado" ;;
    journald) log_info "  aplica con: systemctl restart systemd-journald (o al reiniciar). Si ya ocupa mas del tope, se recorta al rotar: journalctl --rotate. Cuanto ocupa: journalctl --disk-usage" ;;
    coredump) log_info "  aplica a los fallos siguientes, sin reiniciar nada: quedan en el journal con su traza (coredumpctl list), sin el volcado. Para depurar con cores: fedsec restore coredump mientras lo necesites" ;;
    podman) log_info "  aplica a los contenedores que se creen a partir de ahora (los que ya existen conservan su tope: recrealos). Solo cuenta para los logs en fichero (k8s-file); los del journal, lo de serie en Fedora, los acota journald (SystemMaxUse)" ;;
    podman-prune)
      log_info "  instalado, pero fedsec no lo activa. Para activarlo:"
      podman_prune_enable_hint | sed 's/^/    /' | while IFS= read -r line; do log_info "$line"; done
      log_info "  cada semana borra las imagenes sin etiqueta y las que no usa ningun contenedor con mas de 30 dias; no toca contenedores (tampoco los toolbox parados) ni volumenes. Pruebalo: systemctl start $PODMAN_PRUNE.service; journalctl -u $PODMAN_PRUNE"
      ;;
  esac
}

# usage: install_preview COMPONENT -> en la simulacion, lo que --apply cambiaria
# fuera de los ficheros (en vivo)
install_preview() {
  is_live_system || return 0
  case "$1" in
    firewall) firewall_preview ;;
  esac
}

# usage: install_revert_component COMPONENT -> deshace lo que este install
# cambio en COMPONENT (entradas de BACKUP_DIR), en orden inverso
install_revert_component() {
  local path state entry
  local -a entries=() dirs=()
  mapfile -t entries < <(install_component_paths "$1")
  for ((entry = ${#entries[@]} - 1; entry >= 0; entry--)); do
    while read -r state path; do
      if [[ "$state" == NEWDIR ]]; then
        if [[ "${entries[entry]}" == "$path"/* ]]; then dirs+=("$path"); fi
      elif [[ "$path" == "${entries[entry]}" ]]; then
        backup_put_back "$BACKUP_DIR" "$state" "$path"
      fi
    done <"$BACKUP_DIR/MANIFEST"
  done
  if ((${#dirs[@]})); then printf '%s\n' "${dirs[@]}" | sort -u | backup_remove_dirs; fi
}

# usage: install_show_diff SRC DEST
install_show_diff() {
  local src=$1 dest=$2
  if [[ ! -e "$dest" ]]; then
    log_info "  + $dest (nuevo)"
  elif cmp -s "$src" "$dest"; then
    log_info "  = $dest (sin cambios)"
  else
    log_info "  ~ $dest"
    diff -u --label "$dest" --label "$dest (con fedsec)" "$dest" "$src" | sed 's/^/      /' || true
  fi
}

# usage: install_write SRC DEST MODE -> escribe SRC en DEST de forma atomica
# (temporal en el mismo directorio + mv): un corte a medias no deja un fichero
# truncado. MODE "-": conserva modo y propietario del original.
install_write() {
  local src=$1 dest=$2 mode=$3 tmp
  mkdir -p -- "$(dirname "$dest")"
  tmp=$(mktemp "$dest.fedsec.XXXXXX")
  tmp_register "$tmp"
  cat -- "$src" >"$tmp"
  if [[ "$mode" == - && -e "$dest" ]]; then
    chmod --reference="$dest" -- "$tmp"
    chown --reference="$dest" -- "$tmp" 2>/dev/null || true
  else
    chmod "${mode/#-/0644}" -- "$tmp"
  fi
  mv -f -- "$tmp" "$dest"
}

# usage: install_entry_mask DEST APPLY -> enmascara una unidad de systemd creando
# el enlace a /dev/null (solo si no habia nada en DEST; asi rollback la borra)
install_entry_mask() {
  local dest apply=$2
  dest=$(sysroot_path "$1")
  if [[ -L "$dest" && "$(readlink -- "$dest")" == /dev/null ]]; then
    log_info "  = $dest (ya enmascarado)"
    return 0
  fi
  if [[ -e "$dest" || -L "$dest" ]]; then
    log_info "  ? $dest ya existe y no es un mask de fedsec: no se toca"
    return 0
  fi
  if ! ((apply)); then
    log_info "  + $dest (enmascarado: enlace a /dev/null)"
    return 0
  fi
  backup_save "$dest"
  mkdir -p -- "$(dirname "$dest")" || { log_error "no se pudo crear $(dirname "$dest")"; return 0; }
  ln -s /dev/null -- "$dest" || { log_error "no se pudo enmascarar $dest"; return 0; }
  INSTALL_CHANGED=1
  log_info "  -> $dest (enmascarado)"
}

# usage: install_entry CONFIGS APPLY COMPONENT SRC DEST MODE FLAG -> un destino
install_entry() {
  local configs=$1 apply=$2 component=$3 src=$4 dest=$5 mode=$6 flag=$7 cand reason
  if [[ "$flag" == mask ]]; then
    install_entry_mask "$dest" "$apply"
    return 0
  fi
  if reason=$(install_target_missing "$component" "$dest"); then
    log_info "  . $dest: $reason, no se instala"
    return 0
  fi
  dest=$(sysroot_path "$dest")
  # Enlace simbolico: en vivo se escribe en su destino (Debian:
  # /usr/lib/ssl/openssl.cnf -> /etc/ssl/openssl.cnf) para no convertirlo en
  # fichero. Con --root un enlace absoluto apuntaria al anfitrion: se rechaza.
  if [[ -L "$dest" ]]; then
    is_live_system || die "${dest#"$FEDSEC_SYSROOT"} es un enlace simbolico dentro de --root (apuntaria al anfitrion): no se toca"
    dest=$(readlink -f -- "$dest")
  fi
  # Sin root no se leen /etc/sudoers (0440) ni el drop-in de sshd (0600): no
  # se puede comparar. Con --apply no llega aqui (install_precheck).
  if [[ -e "$dest" && ! -r "$dest" ]]; then
    log_info "  ? $dest: sin permiso de lectura, no se puede comparar (ejecutalo como root)"
    return 0
  fi
  if [[ "$src" == @* ]]; then
    if [[ "$flag" == existing && ! -e "$dest" ]]; then
      log_info "  . $dest no existe: no se crea (solo se edita el original)"
      return 0
    fi
    cand=$(mktemp)
    tmp_register "$cand"
    "${src#@}" "$dest" "$configs" >"$cand"
  else
    cand="$configs/$src"
  fi

  if [[ "$flag" == keep* && -e "$dest" ]] && ! cmp -s "$cand" "$dest" &&
    ! install_was_ours "$flag" "$dest" "$configs"; then
    install_show_diff "$cand" "$dest"
    log_info "    ya existe y no se sobrescribe: fusiona a mano los cambios de configs/$src"
  elif ! ((apply)); then
    install_show_diff "$cand" "$dest"
  elif [[ -e "$dest" ]] && cmp -s "$cand" "$dest"; then
    log_info "  = $dest (sin cambios)"
  else
    backup_save "$dest"
    install_write "$cand" "$dest" "$mode"
    # Fedora: un fichero escrito desde un temporal puede quedarse con el
    # contexto default_t. Entonces systemd no lee el drop-in, cronie no ejecuta
    # el script y sshd no carga su config, todo en silencio. Se devuelve cada
    # ruta a su etiqueta por defecto (no hace nada sin SELinux).
    relabel "$dest"
    INSTALL_CHANGED=1
    log_info "  -> $dest"
  fi
  if [[ "$src" == @* ]]; then rm -f -- "$cand"; fi
}

# usage: install_components CONFIGS_DIR APPLY(0|1) COMPONENT...
# Deja en INSTALL_FAILED los componentes que no validaron. NO devuelve su
# resultado como codigo de salida a proposito: quien la llamara con "|| ..." o
# en un "if" desactivaria "set -e" dentro de ella y de todo lo que llama, y un
# fallo de escritura pasaria por exito. Hay que llamarla sola y mirar
# INSTALL_FAILED despues.
install_components() {
  local configs=$1 apply=$2 component src dest mode flag id
  INSTALL_FAILED=()
  shift 2
  (($#)) || set -- "${INSTALL_COMPONENTS[@]}"
  install_validate_components "$@"
  install_require_sources "$configs" "$@"

  if ((apply)); then
    require_root_for_live
    for component in "$@"; do
      install_precheck "$configs" "$component"
    done
    backup_create install
    log_info "Copia de seguridad de lo que cambie: ${BACKUP_DIR##*/}"
  else
    log_info "Modo simulacion: no se escribe nada (anade --apply para instalar)."
  fi

  for component in "$@"; do
    section "$component"
    INSTALL_CHANGED=0
    if [[ -z "$(install_targets "$component")" ]]; then
      log_info "  sin ficheros: se aplica en caliente (--apply $component); el estado no se restaura con restore"
    fi
    while read -r src dest mode flag; do
      install_entry "$configs" "$apply" "$component" "$src" "$dest" "$mode" "$flag"
    done < <(install_targets "$component")
    if ! ((apply)); then
      install_preview "$component"
      continue
    fi
    if ! install_verify "$component"; then
      if ((INSTALL_CHANGED)); then
        log_error "$component: la validacion final falla; se deshacen sus cambios"
        install_revert_component "$component"
      else
        log_error "$component: no valida, y no es por este install (no ha cambiado nada): corrigelo a mano"
      fi
      INSTALL_FAILED+=("$component")
      continue
    fi
    install_apply "$configs" "$component" "$INSTALL_CHANGED"
  done

  ((apply)) || return 0
  id=${BACKUP_DIR##*/}
  if backup_finish; then
    printf '\nCopia de seguridad: %s  (deshacer: fedsec rollback %s; todo: fedsec restore)\n' "$id" "$id"
  else
    printf '\nNada que cambiar.\n'
  fi
  if ((${#INSTALL_FAILED[@]})); then
    log_error "no validan: ${INSTALL_FAILED[*]} (lo que cambio este install en ellos se ha deshecho)"
  fi
}
