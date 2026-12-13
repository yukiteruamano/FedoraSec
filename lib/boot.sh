# shellcheck shell=bash
# Arranque y acceso fisico: vulnerabilidades de CPU, cifrado de disco y swap, gestor
# de arranque (GRUB2 + Boot Loader Spec, tambien en la variante de imagen),
# Secure Boot, USB y bloqueo de pantalla. Solo lectura.
#
# En Fedora el kernel y el shim van firmados por la distribucion: el gestor de
# arranque es GRUB2 en /boot/grub2 y las entradas viven en /boot/loader/entries
# (Boot Loader Spec), con loader.conf eligiendo la de por defecto. En la
# variante de imagen las entradas son ostree-*.conf y las genera ostree.

boot_audit_cpu() {
  local dir file line ok=0 microcode
  local -a partial=()
  has_runtime || return 0
  dir=$FEDSEC_SYS/devices/system/cpu/vulnerabilities
  if [[ -d "$dir" ]]; then
    for file in "$dir"/*; do
      [[ -r "$file" ]] || continue
      IFS= read -r line <"$file" || true
      if [[ "$line" == Vulnerable* ]]; then
        report_warn "CPU: ${file##*/}: $line (actualiza el microcodigo y revisa 'mitigations=' en el arranque)"
      elif [[ "${line,,}" == *vulnerable* ]]; then
        # "Mitigation: ...; SMT vulnerable": mitigada solo en parte
        partial+=("${file##*/} ($line)")
      else
        ok=$((ok + 1))
      fi
    done
    if ((ok)); then report_pass "$ok vulnerabilidades de CPU mitigadas o que no afectan"; fi
    if ((${#partial[@]})); then
      line=$(printf '%s; ' "${partial[@]}")
      report_warn "CPU: mitigacion parcial, una parte sigue abierta (con 'SMT vulnerable', otro hilo del mismo nucleo puede explotarla: nosmt la cierra): ${line%; }"
    fi
  fi
  microcode=$(awk -F': *' '/^microcode/ { print $2; exit }' "$FEDSEC_PROC/cpuinfo" 2>/dev/null || true)
  if [[ -n "$microcode" ]]; then
    report_info "microcodigo de CPU cargado: $microcode (mantenlo al dia: paquetes intel-microcode / amd-microcode)"
  fi
}

# usage: boot_audit_disk -> / y /home (si es otro montaje) sobre dm-crypt. Que
# haya otro volumen cifrado (swap, un USB) no protege los datos del equipo.
boot_audit_disk() {
  local want mnt src root_src='' name
  local -a safe=() plain=()
  has_runtime || return 0
  for want in / /home; do
    mnt=$(boot_disk_path "$want")
    src=$(boot_mount_source "$mnt")
    if [[ -z "$src" ]]; then
      report_skip "no se sabe de que dispositivo se monta $mnt ($FEDSEC_PROC/mounts)"
      return 0
    fi
    # /home dentro de la raiz ya se juzga con ella
    if [[ "$want" == / ]]; then
      root_src=$src
    elif [[ "$src" == "$root_src" ]]; then
      continue
    fi
    name=$(boot_block_name "$src")
    if boot_block_encrypted "$name"; then
      safe+=("$mnt")
    else
      plain+=("$mnt ($src)")
    fi
  done
  if ((${#plain[@]})); then
    report_warn "no se detecta cifrado de disco (LUKS) en: ${plain[*]}: quien se lleve el equipo o arranque desde un USB lee todo, incluidas tus claves y los volumenes de Docker"
  else
    report_pass "cifrado de disco en uso (dm-crypt/LUKS) en: ${safe[*]}"
  fi
}

# usage: boot_disk_path RUTA -> donde estan de verdad los datos de RUTA. En las
# variantes atomicas "/" es un composefs (overlay de solo lectura, sin
# dispositivo): el disco es el de /sysroot. Y /home es un enlace a var/home,
# que es su propio montaje.
boot_disk_path() {
  local path=$1 target
  if [[ "$path" == / ]]; then
    case "$(boot_mount_source /)" in
      /dev/*) ;;
      *) [[ "$(boot_mount_source /sysroot)" != /dev/* ]] || path=/sysroot ;;
    esac
  elif [[ -L "$(sysroot_path "$path")" ]]; then
    target=$(readlink -- "$(sysroot_path "$path")")
    [[ "$target" == /* ]] || target="$(dirname -- "$path")/$target"
    path=${target//\/\//\/}
  fi
  printf '%s\n' "$path"
}

# usage: boot_block_name DISPOSITIVO -> su nombre en /sys/class/block
# (/dev/sda2 -> sda2, /dev/mapper/cryptswap -> dm-N)
boot_block_name() {
  local dev=$1 file
  if [[ "$dev" != /dev/mapper/* ]]; then
    printf '%s\n' "${dev##*/}"
    return 0
  fi
  for file in "$FEDSEC_SYS"/class/block/dm-*/dm/name; do
    if [[ -r "$file" && "$(<"$file")" == "${dev#/dev/mapper/}" ]]; then
      file=${file%/dm/name}
      printf '%s\n' "${file##*/}"
      return 0
    fi
  done
}

# usage: boot_block_encrypted NOMBRE -> 0 si es dm-crypt o esta encima de uno
# (LVM sobre LUKS: el volumen logico tiene al dm-crypt en slaves/)
boot_block_encrypted() {
  local dir=$FEDSEC_SYS/class/block/$1 slave
  [[ -n "$1" && -d "$dir" ]] || return 1
  if [[ -r "$dir/dm/uuid" && "$(<"$dir/dm/uuid")" == CRYPT-* ]]; then return 0; fi
  for slave in "$dir"/slaves/*; do
    [[ -e "$slave" ]] || continue
    boot_block_encrypted "${slave##*/}" && return 0
  done
  return 1
}

# usage: boot_mount_source RUTA -> dispositivo del montaje que contiene RUTA
boot_mount_source() {
  awk -v p="$1" '
    { m = $2; gsub(/\\040/, " ", m) }
    (m == "/" || p == m || index(p, m "/") == 1) && length(m) > best { best = length(m); dev = $1 }
    END { print dev }' "$FEDSEC_PROC/mounts" 2>/dev/null || true
}

# usage: boot_audit_swap -> solo INFO (decision: la swap no se cifra). Lo que el
# kernel saca de la RAM, y la imagen de hibernacion, quedan en la swap.
boot_audit_swap() {
  local file=$FEDSEC_PROC/swaps dev type src
  local -a plain=() safe=()
  has_runtime && [[ -r "$file" ]] || return 0
  while read -r dev type _; do
    [[ "$dev" != Filename ]] || continue
    dev=${dev//\\040/ }
    src=$dev
    if [[ "$type" == file ]]; then src=$(boot_mount_source "$dev"); fi
    src=$(boot_block_name "$src")
    if [[ "$src" == zram* ]] || boot_block_encrypted "$src"; then
      safe+=("$dev")
    else
      plain+=("$dev")
    fi
  done <"$file"
  if ((${#plain[@]})); then
    report_info "swap sin cifrar: ${plain[*]}. Lo que el kernel saca de la RAM (claves, tokens) y la imagen de hibernacion quedan en claro en el disco; zram o swap sobre LUKS lo evitarian"
  fi
  if ((${#safe[@]})); then
    report_info "swap cifrada o en RAM (zram): ${safe[*]}"
  fi
}

# usage: boot_audit_loader -> sin contrasena, "init=/bin/sh" en el arranque da root
boot_audit_loader() {
  local grub user
  grub=$(sysroot_path /boot/grub2/grub.cfg)
  user=$(sysroot_path /boot/grub2/user.cfg)
  boot_audit_bls
  if [[ -d "${grub%/*}" && ! -x "${grub%/*}" ]]; then
    # /boot/grub2 es 0700: sin root ni se sabe si grub.cfg existe
    report_skip "sin root no se lee /boot/grub2 (contrasena del arranque)"
    return 0
  fi
  if [[ ! -e "$grub" ]]; then
    if platform_is_atomic; then
      report_info "sin /boot/grub2/grub.cfg: en la variante de imagen lo genera ostree/bootupd. La contrasena del arranque se pone igual con 'grub2-setpassword'"
    else
      report_info "sin /boot/grub2/grub.cfg: no se reconoce el gestor de arranque (en Fedora lo pone el paquete grub2-efi-x64 o grub2-pc)"
    fi
    return 0
  fi
  if [[ -r "$user" ]] && grep -qE '^[[:space:]]*GRUB2_PASSWORD=' "$user"; then
    report_pass "arranque con contrasena (grub2-setpassword, /boot/grub2/user.cfg)"
  elif [[ ! -r "$grub" ]]; then
    report_skip "sin root no se lee /boot/grub2/grub.cfg"
  elif grep -qE '^[[:space:]]*password_pbkdf2[[:space:]]+[^[:space:]]+[[:space:]]+grub\.pbkdf2\.' "$grub"; then
    # el grub.cfg de Fedora siempre trae 'set superusers="root"' dentro del if
    # que carga user.cfg: solo cuenta un hash escrito en el propio grub.cfg
    report_pass "arranque con contrasena (password_pbkdf2 en grub.cfg)"
  else
    report_warn "GRUB2 sin contrasena: cualquiera edita la entrada y arranca con init=/bin/sh (grub2-setpassword; con Secure Boot y lockdown, la contrasena del firmware es la que de verdad cierra la puerta)"
  fi
}

# usage: boot_audit_bls -> entradas del Boot Loader Spec y despliegues ostree
boot_audit_bls() {
  local dir loader count default
  dir=$(sysroot_path /boot/loader/entries)
  if [[ -d "$dir" ]]; then
    count=$(compgen -G "$dir/*.conf" | wc -l || true)
    report_info "$count entradas de arranque en /boot/loader/entries (Boot Loader Spec), kernel en /boot"
    loader=$(sysroot_path /boot/loader/loader.conf)
    if [[ -r "$loader" ]]; then
      default=$(awk '$1 == "default" { print $2; exit }' "$loader")
      report_info "entrada por defecto: ${default:-la primera por orden de fichero}"
    fi
  elif platform_is_atomic; then
    report_info "sin /boot/loader/entries: el despliegue de ostree aun no ha escrito el suyo"
  fi
  if platform_is_atomic; then boot_audit_ostree; fi
}

# usage: boot_audit_ostree -> que despliegues hay y cual esta en marcha
# (la antiguedad y los pendientes los da platform_pending_update)
boot_audit_ostree() {
  local status
  if ! is_live_system || ! command -v ostree >/dev/null 2>&1; then
    report_skip "sin 'ostree admin status' (solo en la variante de imagen en marcha)"
    return 0
  fi
  status=$(ostree admin status 2>/dev/null) || status=''
  if [[ -z "$status" ]]; then
    report_info "ostree no informa de despliegues (el detalle, con 'rpm-ostree status')"
    return 0
  fi
  report_info "despliegues de ostree (el * esta en marcha):"
  ostree_deployments <<<"$status" | indent_lines
}

# usage: ostree_deployments < salida de "ostree admin status" -> una linea por
# despliegue: "* 45.20261211.0 2e24cf8c4492 (staged)". La cabecera de cada uno
# es "[* ] OSNAME CHECKSUM.SERIAL [(staged|pending|rollback)]" y su version va
# en la linea "Version:" que la sigue.
ostree_deployments() {
  awk '
    function flush() { if (head != "") print head (ver != "" ? " " ver : "") id tag; head = "" }
    /^[* ] [^ ]+ [0-9a-f]{64}[.][0-9]+/ {
      flush()
      head = substr($0, 1, 1)
      n = (head == "*") ? 3 : 2
      id = " " substr($n, 1, 12)
      tag = ($(n + 1) != "") ? " " $(n + 1) : ""
      ver = ""
      next
    }
    head != "" && $1 == "Version:" { ver = $2 }
    END { flush() }
  '
}

boot_audit_secure_boot() {
  local file value
  has_runtime && [[ -d "$FEDSEC_SYS/firmware/efi" ]] || return 0
  file=$(compgen -G "$FEDSEC_SYS/firmware/efi/efivars/SecureBoot-*" | head -n1) || true
  value=''
  if [[ -n "$file" && -r "$file" ]]; then
    value=$(od -An -tu1 -j4 -N1 "$file" 2>/dev/null | tr -d ' ')
  elif is_live_system && command -v mokutil >/dev/null 2>&1; then
    case "$(mokutil --sb-state 2>/dev/null)" in
      *enabled*) value=1 ;;
      *disabled*) value=0 ;;
    esac
  fi
  if [[ -z "$value" ]] && is_live_system && command -v bootctl >/dev/null 2>&1; then
    case "$(bootctl status 2>/dev/null | sed -n 's/.*Secure Boot: *\([a-z]*\).*/\1/p' | head -n1)" in
      enabled*) value=1 ;;
      disabled*) value=0 ;;
    esac
  fi
  case "$value" in
    1) report_pass "Secure Boot activo" ;;
    0)
      report_warn "Secure Boot desactivado: en Fedora el kernel y el shim van firmados, asi que no hay motivo para apagarlo. Con el activo (y lockdown=integrity) ni root puede cargar un kernel parcheado ni leer /dev/mem; con el apagado, quien llegue al equipo puede arrancar un cargador o un kernel modificado (bootkit) sin que nada lo detecte. Editar la linea de GRUB (init=/bin/sh) no lo impide Secure Boot sino la contrasena de GRUB. Activalo en el firmware (mokutil --sb-state lo confirma)"
      ;;
    *) report_skip "no se puede leer el estado de Secure Boot (ni efivars, ni mokutil, ni bootctl)" ;;
  esac
}

# usage: boot_audit_physical -> USB y sesion desatendida (el grupo docker da
# root a quien tenga tu sesion abierta)
boot_audit_physical() {
  local passwd name uid home rc
  local -a unlocked=()
  if svc_exists usbguard.service || [[ -x "$(sysroot_path /usr/sbin/usbguard-daemon)" ]]; then
    if ! svc_exists usbguard.service; then
      report_info "USBGuard instalado sin unidad de systemd: no protege nada (reinstala el paquete usbguard)"
    elif svc_active usbguard.service; then
      report_pass "USBGuard activo (usbguard.service)"
    elif svc_enabled usbguard.service; then
      report_info "USBGuard habilitado pero parado ahora: systemctl start usbguard"
    else
      report_info "USBGuard instalado pero usbguard.service no arranca con el sistema: systemctl enable --now usbguard"
    fi
  else
    report_info "sin USBGuard: cualquier dispositivo USB que se conecte se acepta (teclados falsos, almacenamiento)"
  fi
  passwd=$(sysroot_path /etc/passwd)
  [[ -r "$passwd" ]] || return 0
  while IFS=: read -r name _ uid _ _ home _; do
    [[ "$uid" =~ ^[0-9]+$ ]] || continue
    ((uid >= 1000 && uid != 65534)) || continue
    rc=$(sysroot_path "$home/.config/kscreenlockerrc")
    if [[ -r "$rc" ]] && grep -qiE '^[[:space:]]*Autolock[[:space:]]*=[[:space:]]*false' "$rc"; then unlocked+=("$name"); fi
  done <"$passwd"
  if ((${#unlocked[@]})); then
    report_warn "bloqueo automatico de pantalla desactivado en KDE para: ${unlocked[*]}"
  fi
}

# usage: boot_audit_kernel_state -> protecciones del kernel que solo se ven en
# marcha: lockdown, firma de modulos obligatoria y modulos externos cargados
boot_audit_kernel_state() {
  local file value tainted
  has_runtime || return 0
  file=$FEDSEC_SYS/kernel/security/lockdown
  if [[ -r "$file" ]]; then
    value=$(<"$file")
    value=${value#*[}
    value=${value%%]*}
    if [[ "$value" == none ]]; then
      report_info "lockdown del kernel desactivado: root puede modificar el kernel en marcha (/dev/mem, kexec, modulos sin firmar). Opcional: lockdown=integrity en el arranque"
    else
      report_pass "lockdown del kernel: $value"
    fi
  fi
  file=$FEDSEC_SYS/module/module/parameters/sig_enforce
  if [[ -r "$file" ]]; then
    if [[ "$(<"$file")" == Y ]]; then
      report_pass "solo se cargan modulos firmados (sig_enforce)"
    else
      report_info "el kernel acepta modulos sin firmar (CONFIG_MODULE_SIG_FORCE o module.sig_enforce=1 lo impiden)"
    fi
  fi
  file=$FEDSEC_PROC_SYS/kernel/tainted
  [[ -r "$file" ]] || return 0
  tainted=$(<"$file")
  [[ "$tainted" =~ ^[0-9]+$ ]] || return 0
  # bits de /proc/sys/kernel/tainted: 0 propietario, 12 fuera del arbol, 13 sin firmar
  if ((tainted & (1 << 13))); then
    report_warn "hay modulos del kernel SIN FIRMAR cargados (tainted=$tainted): comprueba cuales con 'dmesg | grep -i taint'"
  elif ((tainted & ((1 << 0) | (1 << 12)))); then
    report_info "hay modulos externos o propietarios cargados (tainted=$tainted): nvidia, VirtualBox, ZFS... corren con todos los privilegios del kernel"
  else
    report_pass "sin modulos externos ni sin firmar cargados"
  fi
}

boot_audit() {
  section "Arranque, disco y acceso fisico"
  boot_audit_cpu
  boot_audit_kernel_state
  boot_audit_disk
  boot_audit_swap
  boot_audit_loader
  boot_audit_secure_boot
  boot_audit_physical
}
