# shellcheck shell=bash
# Comprobaciones de sistema que no son sysctl: montajes, cuentas y permisos.
# Depende de fstab_entries y fstab_missing_opts (lib/fstab.sh) y de pkg_owner
# (lib/platform.sh). (Linea de arranque en lib/kernel_cmdline.sh, SSH en
# lib/ssh.sh, servicios y puertos en lib/services.sh, firewall en
# lib/fedora/firewall.sh, actualizaciones en lib/fedora/dnf.sh). Todas de solo
# lectura.
#
# Titulo de la seccion del analisis profundo: lib/state.sh lo usa para no
# comparar el analisis profundo entre auditorias con y sin --deep
readonly SYSTEM_DEEP_SECTION='Analisis profundo del sistema de ficheros (/ -xdev)'

# usage: system_cmdline_last CMDLINE NOMBRE -> "=valor" de la ultima aparicion
# de NOMBRE ("=" si va sin valor); vacio si no esta. En la linea de arranque
# gana la ultima.
system_cmdline_last() {
  local word found=''
  local -a words=()
  read -r -a words <<<"$1"
  for word in "${words[@]}"; do
    if [[ "$word" == "$2" ]]; then
      found='='
    elif [[ "$word" == "$2="* ]]; then
      found="=${word#*=}"
    fi
  done
  printf '%s\n' "$found"
}

# usage: system_cmdline_bool VALOR -> on, off o vacio, como lo lee el kernel
# (kstrtobool: 1/y/on, 0/n/off). Con opciones separadas por comas
# (intel_iommu=on,sm_on) gana la ultima que sea booleana.
system_cmdline_bool() {
  local item state=''
  local -a items=()
  IFS=, read -r -a items <<<"$1"
  for item in "${items[@]}"; do
    case "${item,,}" in
      1 | y* | on) state=on ;;
      0 | n* | off) state=off ;;
    esac
  done
  printf '%s\n' "$state"
}

# usage: system_cmdline_has CMDLINE "nombre[=valor]" -> 0 si esta en vigor
# (=1 y =on aceptan cualquier forma de "verdadero" del kernel)
system_cmdline_has() {
  local name=${2%%=*} want=${2#*=} value
  value=$(system_cmdline_last "$1" "$name")
  [[ -n "$value" ]] || return 1
  [[ "$2" == *=* ]] || return 0
  value=${value#=}
  case "$want" in
    1 | on) [[ "$(system_cmdline_bool "$value")" == on ]] ;;
    *) [[ "$value" == "$want" ]] ;;
  esac
}

# usage: system_check_cmdline_param CMDLINE "param|OPCION=valor"
system_check_cmdline_param() {
  local cmdline=$1 param=${2%%|*} default=${2#*|} reason
  if system_cmdline_has "$cmdline" "$param"; then
    report_pass "$param"
  elif [[ -n "$default" ]] && kconfig_is "${default%%=*}" "${default#*=}"; then
    report_pass "$param (de serie en el kernel: CONFIG_$default)"
  elif [[ -n "$default" ]] && reason=$(kconfig_equivalent "${default%%=*}"); then
    report_pass "$param (cubierto por $reason)"
  else
    report_warn "falta $param en la linea de arranque del kernel"
  fi
}

# usage: system_audit_cmdline -> la auditoria vive en lib/kernel_cmdline.sh
# (cmdline_audit); se conserva el nombre porque es el que usa la herramienta
# para pedirla y el que ya estaba documentado
system_audit_cmdline() {
  cmdline_audit
}

# usage: system_mount_opts MOUNTPOINT -> opciones o vacio si no es un montaje
system_mount_opts() {
  local mnt opts found=''
  [[ -r "$FEDSEC_PROC/mounts" ]] || return 0
  while read -r _ mnt _ opts _; do
    if [[ "$mnt" == "$1" ]]; then
      found=$opts
    fi
  done <"$FEDSEC_PROC/mounts"
  printf '%s\n' "$found"
}

# usage: system_wanted_mount_opts MOUNTPOINT -> opciones exigidas
# Puesto de desarrollo: sin noexec en /tmp ni /var/tmp, porque rompe go test,
# go run, node-gyp, extensiones de IDE, AppImage y SlackBuilds. nodev+nosuid
# ya evitan los abusos clasicos.
system_wanted_mount_opts() {
  case "$1" in
    /dev/shm) printf 'nodev nosuid noexec\n' ;;
    *) printf 'nodev nosuid\n' ;;
  esac
}

# usage: system_mount_hint MOUNTPOINT "nodev nosuid..." -> que hacer para que un
# montaje tenga esas opciones: si /etc/fstab ya las lleva, solo falta volver a
# montar (el fichero se edito y aun no se ha aplicado)
# Vale igual en la variante de imagen: systemd monta /etc/fstab en las dos (en
# Kinoite/Silverblue /var y /home salen de ahi). MOUNTPOINT es el nombre de la
# linea de fstab; REAL, donde queda montado si es otro (/home -> /var/home).
system_mount_hint() {
  local opts real=${3:-$1} line
  line=$(fstab_entries | awk -v m="$1" '$2 == m { l = $0 } END { print l }')
  opts=$(awk '{ print $4 }' <<<"$line")
  if [[ -n "$opts" && -z $(fstab_missing_opts "$opts" "$2") ]]; then
    printf "/etc/fstab ya las tiene, pero el montaje actual no: aplica con 'mount -o remount %s' o reinicia\n" "$real"
  elif [[ -n "$line" ]]; then
    printf "anade %s a las opciones de su linea de /etc/fstab y aplica con 'mount -o remount %s'\n" "${2// /,}" "$real"
  elif [[ "$1" == /dev/shm ]]; then
    printf "anade a /etc/fstab 'tmpfs /dev/shm tmpfs %s 0 0' y aplica con 'mount -o remount /dev/shm'\n" "${2// /,}"
  else
    printf 'anade una linea para %s en /etc/fstab con %s\n' "$1" "${2// /,}"
  fi
}

system_audit_mounts() {
  local mnt opts opt missing wanted
  local -a wanted_list
  section "Opciones de montaje"
  if ! has_runtime; then
    report_skip "se omite con --root: /proc/mounts es el del anfitrion"
    return 0
  fi
  for mnt in /tmp /var/tmp /dev/shm; do
    wanted=$(system_wanted_mount_opts "$mnt")
    read -r -a wanted_list <<<"$wanted"
    opts=$(system_mount_opts "$mnt")
    if [[ -z "$opts" ]]; then
      if [[ "$mnt" == /var/tmp ]]; then
        # /var/tmp debe sobrevivir al reinicio y podman/buildah dejan ahi capas
        # de varios GB: en tmpfs agotaria la RAM. Solo un montaje propio
        # (subvolumen o particion) con nodev,nosuid.
        report_info "/var/tmp no es un montaje propio: hereda las opciones de /var. No lo pases a tmpfs (debe sobrevivir al reinicio y podman deja ahi capas grandes); si quieres ${wanted// /,}, dale un subvolumen o particion propia"
      else
        report_warn "$mnt no es un montaje propio (usa tmpfs con ${wanted// /,})"
      fi
      continue
    fi
    missing=()
    for opt in "${wanted_list[@]}"; do
      [[ ",$opts," == *",$opt,"* ]] || missing+=("$opt")
    done
    if ((${#missing[@]})); then
      report_warn "$mnt sin ${missing[*]}: $(system_mount_hint "$mnt" "$wanted")"
    else
      report_pass "$mnt montado con ${wanted// /,}"
    fi
  done
  system_audit_mounts_extra
  if platform_is_atomic; then system_audit_mounts_atomic; fi
}

# usage: system_mount_type MOUNTPOINT -> tipo de sistema de ficheros (vacio si
# no es un montaje)
system_mount_type() {
  local mnt type found=''
  [[ -r "$FEDSEC_PROC/mounts" ]] || return 0
  while read -r _ mnt type _; do
    if [[ "$mnt" == "$1" ]]; then found=$type; fi
  done <"$FEDSEC_PROC/mounts"
  printf '%s\n' "$found"
}

# usage: system_audit_mounts_atomic -> en la variante de imagen la raiz es un
# despliegue de ostree: / consiste en enlaces a /usr (que va en solo lectura) y
# /etc es un overlay sobre el despliegue. Sin saberlo, cualquier comprobacion
# de escritura o de opciones de montaje da un falso positivo.
system_audit_mounts_atomic() {
  local opts type
  opts=$(system_mount_opts /usr)
  type=$(system_mount_type /usr)
  if [[ -z "$type" ]]; then
    report_info "/usr no es un montaje propio: despliegue ostree sin /usr separado"
  elif [[ ",$opts," == *,ro,* ]]; then
    report_pass "/usr en solo lectura (despliegue ostree): lo instalado no cambia hasta desplegar"
  else
    report_info "/usr escribible (rpm-ostree usroverlay): los cambios se pierden al reiniciar"
  fi
  if [[ "$(system_mount_type /etc)" == overlay ]]; then
    report_info "/etc es un overlay sobre el despliegue: los cambios sobreviven a las actualizaciones, los de /usr no"
  fi
  if [[ -n "$(system_mount_type /sysroot)" ]]; then
    report_info "/sysroot: la raiz fisica con los despliegues de ostree; / es el despliegue en marcha"
  fi
}

# usage: system_audit_mounts_extra -> /home sin dispositivos ni SUID, y /proc
# sin los procesos de otros usuarios
system_audit_mounts_extra() {
  local opts home=/home label=/home link
  # en la variante de imagen /home es un enlace a var/home y el montaje (la
  # linea /home de fstab incluida) queda en /var/home
  link=$(readlink -- "$(sysroot_path /home)" 2>/dev/null) || link=''
  if [[ -n "$link" ]]; then
    home=/${link#/}
    label="/home ($home)"
  fi
  opts=$(system_mount_opts "$home")
  if [[ -z "$opts" ]]; then
    report_info "$label no es un montaje propio: no se le puede poner nodev,nosuid"
  elif [[ ",$opts," == *,nodev,* && ",$opts," == *,nosuid,* ]]; then
    report_pass "$label montado con nodev,nosuid"
  else
    report_warn "$label sin nodev,nosuid (un binario SUID en tu home no debe poder dar root): $(system_mount_hint /home "nodev nosuid" "$home")"
  fi
  opts=$(system_mount_opts /proc)
  if [[ ",$opts," == *,hidepid=2,* || ",$opts," == *,hidepid=invisible,* ]]; then
    report_pass "/proc con hidepid: cada usuario ve solo sus procesos"
  else
    report_info "/proc sin hidepid: cualquier usuario ve los procesos y argumentos de los demas. Con systemd no se pone en fstab (rompe polkit, logind y el escritorio): se aisla por servicio con ProtectProc=invisible en sus unidades"
  fi
}

# usage: system_login_defs_get KEY
system_login_defs_get() {
  awk -v k="$1" '$1 == k { v = $2 } END { print v }' "$(sysroot_path /etc/login.defs)"
}

system_audit_accounts() {
  local defs value
  section "Cuentas y contrasenas"
  defs=$(sysroot_path /etc/login.defs)
  if [[ -r "$defs" ]]; then
    value=$(system_login_defs_get ENCRYPT_METHOD)
    case "${value^^}" in
      YESCRYPT | SHA512) report_pass "ENCRYPT_METHOD $value" ;;
      *) report_fail "ENCRYPT_METHOD ${value:-<sin definir>} (usa YESCRYPT o SHA512)" ;;
    esac
    value=$(system_login_defs_get UMASK)
    # Octal de 3 o 4 cifras (027, 0027): vale si quita al menos lo que quita 027
    if [[ "$value" =~ ^0?[0-7]{3}$ ]] && (((8#$value & 8#027) == 8#027)); then
      report_pass "UMASK $value"
    else
      report_warn "UMASK ${value:-<sin definir>} (recomendado 027)"
    fi
    value=$(system_login_defs_get PASS_MAX_DAYS)
    if [[ "$value" =~ ^[0-9]+$ ]] && ((value <= 365)); then
      report_pass "PASS_MAX_DAYS $value"
    else
      report_info "PASS_MAX_DAYS ${value:-<sin definir>} (NIST 800-63B no exige caducidad; decide tu politica)"
    fi
    value=$(system_login_defs_get PASS_MIN_DAYS)
    if [[ "$value" =~ ^[0-9]+$ ]] && ((value >= 1)); then
      report_pass "PASS_MIN_DAYS $value"
    else
      report_info "PASS_MIN_DAYS ${value:-<sin definir>} (el origen usa 1; con 0 se puede cambiar la contrasena el mismo dia)"
    fi
    value=$(system_login_defs_get PASS_WARN_AGE)
    if [[ "$value" =~ ^[0-9]+$ ]] && ((value >= 14)); then
      report_pass "PASS_WARN_AGE $value"
    else
      report_info "PASS_WARN_AGE ${value:-<sin definir>} (el origen avisa con 14 dias)"
    fi
  fi

  local passwd
  passwd=$(sysroot_path /etc/passwd)
  if [[ -r "$passwd" ]]; then
    value=$(awk -F: '$3 == 0 && $1 != "root" { printf "%s ", $1 }' "$passwd")
    if [[ -n "$value" ]]; then
      report_fail "cuentas con UID 0 ademas de root: $value"
    else
      report_pass "solo root tiene UID 0"
    fi
  fi
}

# usage: system_check_mode PATH MAX_OCTAL -> falla si tiene bits por encima
system_check_mode() {
  local path=$1 max=$2 mode
  path=$(sysroot_path "$path")
  [[ -e "$path" ]] || return 0
  # -L: el modo de lo que apunta un enlace (el del propio enlace es siempre 777)
  mode=$(stat -L -c '%a' "$path")
  if (((8#$mode & ~8#$max) == 0)); then
    report_pass "$1 modo $mode"
  else
    report_fail "$1 modo $mode (maximo $max): chmod $max $1"
  fi
}

# usage: system_audit_home_dotfiles -> ficheros ocultos del home legibles por
# otros (el origen los deja en 0740 o mas estricto)
system_audit_home_dotfiles() {
  local passwd name uid home file
  local -a bad=()
  passwd=$(sysroot_path /etc/passwd)
  [[ -r "$passwd" ]] || return 0
  while IFS=: read -r name _ uid _ _ home _; do
    [[ "$uid" =~ ^[0-9]+$ ]] || continue
    ((uid >= 1000 && uid != 65534)) || continue
    home=$(sysroot_path "$home")
    [[ -d "$home" && ! -L "$home" ]] || continue
    while IFS= read -r file; do
      [[ -n "$file" ]] || continue
      bad+=("${file#"$FEDSEC_SYSROOT"}")
    done < <(find "$home" -maxdepth 1 -type f -name '.*' -perm /037 2>/dev/null | sort | head -20)
  done <"$passwd"
  if ((${#bad[@]})); then
    report_warn "ficheros ocultos legibles por otros usuarios en los homes (el origen los deja en 0740): ${bad[*]}"
  fi
}

system_audit_permissions() {
  section "Permisos de ficheros sensibles"
  system_check_mode /etc/shadow 640
  system_check_mode /etc/gshadow 640
  system_check_mode /etc/passwd 644
  system_check_mode /etc/group 644
  # Fedora deja /root en 550 (root:root) y Slackware usaba 710: valen los dos.
  # El maximo admite lectura/ejecucion del grupo, pero ni escritura para el
  # grupo ni nada para el resto.
  system_check_mode /root 750
  system_check_mode /etc/ssh/sshd_config 644
  # grub2-setpassword deja aqui el hash PBKDF2 de la contrasena del arranque
  system_check_mode /boot/grub2/user.cfg 600
  system_check_mode /etc/crontab 600
  system_check_mode /etc/audit/auditd.conf 640
  system_check_mode /boot/grub2/grub.cfg 600
  system_check_mode /boot/grub2/grubenv 600
  system_audit_home_dotfiles
  system_audit_boot_files
}

# usage: system_audit_boot_files -> el kernel, su config y System.map legibles
# por cualquiera: System.map da las direcciones de los simbolos del kernel (con
# KASLR solo falta filtrar la base) y la config dice que defensas no tiene.
# El paquete kernel-core deja System.map y config tambien en /usr/lib/modules,
# legibles por todos (en la variante de imagen, ademas, de solo lectura): si
# estan ahi, cerrar las copias de /boot no sirve y no se da un PASS.
system_audit_boot_files() {
  local found="" mods=""
  if [[ -d "$(sysroot_path /boot)" ]]; then
    found=$(find "$(sysroot_path /boot)" -maxdepth 3 -type f \( -name 'System.map*' -o -name 'vmlinuz*' -o -name 'config*' \) -perm -0004 2>/dev/null |
      sed "s|^$FEDSEC_SYSROOT||" | sort | paste -sd' ' -) || true
  fi
  mods=$(find "$(sysroot_path /usr/lib/modules)" -mindepth 2 -maxdepth 2 -type f \( -name System.map -o -name config \) -perm -0004 2>/dev/null |
    sed "s|^$FEDSEC_SYSROOT||" | sort | paste -sd' ' -) || true
  if [[ -n "$mods" ]]; then
    report_info "System.map y config del kernel legibles por cualquier usuario en /usr/lib/modules (asi los instala kernel-core$(platform_is_atomic && printf '; en la imagen son de solo lectura')): un chmod en /boot no lo cierra. Las direcciones reales las protegen KASLR y kernel.kptr_restrict = 2"
  elif [[ -n "$found" ]]; then
    report_info "kernel legible por cualquier usuario: $found. chmod 600 /boot/System.map* /boot/vmlinuz* /boot/config* (repitelo al actualizar el kernel)"
  elif [[ -d "$(sysroot_path /boot)" ]]; then
    report_pass "System.map, vmlinuz y config del kernel solo legibles por root"
  fi
  return 0
}

# usage: system_kernel_modules KREL -> "builtin|module <nombre>" con - pasado a _
system_kernel_modules() {
  local dir
  dir=$(sysroot_path "/lib/modules/$1")
  [[ -r "$dir/modules.dep" ]] || return 0
  awk '
    FNR == 1 { kind = (FILENAME ~ /modules\.builtin$/) ? "builtin" : "module" }
    {
      name = $1; sub(/:$/, "", name); sub(/.*\//, "", name)
      sub(/\.ko(\.[a-z]+)?$/, "", name); gsub(/-/, "_", name)
      print kind, name
    }' "$dir/modules.dep" "$dir/modules.builtin" 2>/dev/null
}

# usage: system_audit_blocklist CONF -> la lista solo sirve con modulos =m
system_audit_blocklist() {
  local conf=$1 krel kind name ok=0
  local -a builtin=() absent=()
  krel=$(kernel_release)
  if [[ -z "$krel" ]]; then
    report_info "sin /lib/modules en la raiz: no se contrasta la lista con el kernel"
    return 0
  fi
  declare -A kmods=()
  while read -r kind name; do
    kmods[$name]=$kind
  done < <(system_kernel_modules "$krel")
  if ((${#kmods[@]} == 0)); then
    report_info "sin /lib/modules/$krel/modules.dep: no se contrasta la lista con el kernel"
    return 0
  fi
  while read -r name; do
    name=${name//-/_}
    case "${kmods[$name]:-}" in
      module) ok=$((ok + 1)) ;;
      builtin) builtin+=("$name") ;;
      *) absent+=("$name") ;;
    esac
  done < <(awk '$1 == "install" && $3 == "/bin/false" { print $2 }' "$conf")
  report_pass "$ok modulos de la lista existen como modulo cargable en $krel"
  if ((${#builtin[@]})); then
    report_warn "compilados dentro del kernel, 'install' no los bloquea: ${builtin[*]}"
  fi
  if ((${#absent[@]})); then
    report_info "no existen en $krel (lineas inocuas): ${absent[*]}"
  fi
}

# usage: system_audit_modules REPO_CONF
system_audit_modules() {
  local conf
  section "Modulos del kernel"
  conf=$(sysroot_path /etc/modprobe.d/hardening.conf)
  if [[ -r "$conf" ]]; then
    report_pass "/etc/modprobe.d/hardening.conf instalado"
  else
    report_warn "sin lista de modulos bloqueados (fedsec install --apply modprobe)"
    conf=$1
  fi
  system_audit_blocklist "$conf"
  if has_runtime && [[ -r "$FEDSEC_PROC_SYS/kernel/modules_disabled" ]] &&
    [[ $(<"$FEDSEC_PROC_SYS/kernel/modules_disabled") == 1 ]]; then
    report_pass "carga de modulos bloqueada (kernel.modules_disabled=1)"
  fi
}

# usage: system_find FIND_EXPR... -> find sobre la raiz (-xdev) que no aborta:
# sin root hay directorios ilegibles (find sale con 1) y "| head" corta la
# tuberia (SIGPIPE); con "set -e -o pipefail" cualquiera de los dos mataba el audit.
system_find() {
  find "$(sysroot_path /)" -xdev "$@" 2>/dev/null || true
}

# usage: system_audit_deep -> busquedas lentas en todo el sistema de ficheros
system_audit_deep() {
  local found
  section "$SYSTEM_DEEP_SECTION"
  is_root || report_skip "sin root la busqueda es parcial: se saltan los directorios que no puedes leer"
  found=$(system_find -type d -perm -0002 ! -perm -1000 | head -n 20)
  if [[ -n "$found" ]]; then
    report_fail "directorios escribibles por todos sin sticky bit:"
    indent_lines <<<"$found"
  else
    report_pass "sin directorios escribibles por todos sin sticky bit"
  fi
  found=$(system_find -type f -perm -0002 | head -n 20)
  if [[ -n "$found" ]]; then
    report_warn "ficheros escribibles por todos (primeros 20):"
    indent_lines <<<"$found"
  fi
  found=$(system_find -type f \( -perm -4000 -o -perm -2000 \) | sort)
  if [[ -z "$found" ]]; then
    report_pass "sin binarios SUID/SGID"
    system_audit_capabilities
    system_audit_unpackaged
    return 0
  fi
  report_info "binarios SUID/SGID ($(wc -l <<<"$found")), con su paquete; revisa los que no necesites:"
  system_suid_list "$found" | indent_lines
  system_audit_capabilities
  system_audit_unpackaged
}

# usage: system_suid_list RUTAS -> "permisos usuario:grupo ruta (paquete)"
# de cada binario SUID/SGID (RUTAS con el prefijo de --root, una por linea).
# El paquete lo dice rpm (pkg_owner); con --root el de la raiz indicada no es
# una base de rpm valida, asi que ahi todo sale sin paquete.
system_suid_list() {
  local path pkg perms
  while IFS= read -r path; do
    [[ -n "$path" ]] || continue
    path=${path#"$FEDSEC_SYSROOT"}
    perms=$(stat -c '%A %U:%G' -- "$(sysroot_path "$path")" 2>/dev/null) || perms='?'
    pkg=$(pkg_owner "$path")
    case "$pkg" in
      -) pkg=' (de ningun paquete)' ;;
      '?') pkg='' ;;
      *) pkg=" ($pkg)" ;;
    esac
    printf '%s %s%s\n' "$perms" "$path" "$pkg"
  done <<<"$1"
}

# usage: system_audit_capabilities -> binarios con capacidades de fichero: dan
# parte de los privilegios de root sin ser SUID
system_audit_capabilities() {
  local found
  command -v getcap >/dev/null 2>&1 || return 0
  found=$(getcap -r "$(sysroot_path /)" 2>/dev/null | sort || true)
  if [[ -n "$found" ]]; then
    report_info "binarios con capacidades ($(wc -l <<<"$found")); cap_sys_admin, cap_dac_override o cap_setuid equivalen a root:"
    indent_lines <<<"$found"
  else
    report_pass "sin binarios con capacidades de fichero"
  fi
}

# usage: system_audit CONFIGS_DIR -> montajes, cuentas, permisos y modulos
# (la linea de arranque es la seccion cmdline, lib/kernel_cmdline.sh; SSH,
# servicios y el analisis profundo son secciones aparte de audit)
system_audit() {
  local configs=$1
  system_audit_mounts
  system_audit_accounts
  system_audit_permissions
  system_audit_modules "$configs/modprobe-hardening.conf"
}

# Directorios de programas del sistema que solo deberian tener ficheros de paquetes
readonly SYSTEM_PACKAGED_DIRS=(/usr/bin /usr/sbin)

# usage: system_audit_unpackaged -> programas del sistema que no son de ningun
# paquete RPM: instalados a mano (sin actualizaciones) o puestos por un intruso.
# Es lento (una consulta a rpm por fichero, con la cache de pkg_owner): solo se
# llama desde 'audit --deep'.
#
# shortcut: con --root el rpm -qf es el del anfitrion y no el de esa raiz, asi
# que todo lo que haya dentro sale como "sin paquete"; cuando haga falta
# auditar imagenes de verdad, usar rpm --root.
system_audit_unpackaged() {
  local dir file owner total=0
  local -a dirs=() unpackaged=()
  command -v rpm >/dev/null 2>&1 || return 0
  for dir in "${SYSTEM_PACKAGED_DIRS[@]}"; do
    # /bin es un enlace a usr/bin en Fedora: no se recorre dos veces
    if [[ -d "$(sysroot_path "$dir")" && ! -L "$(sysroot_path "$dir")" ]]; then dirs+=("$(sysroot_path "$dir")"); fi
  done
  ((${#dirs[@]})) || return 0
  for file in "${dirs[@]}"/*; do
    [[ -f "$file" && ! -L "$file" ]] || continue
    total=$((total + 1))
    file=${file#"$FEDSEC_SYSROOT"}
    owner=$(pkg_owner "$file")
    [[ "$owner" == - ]] || continue
    unpackaged+=("$file")
  done
  if ((${#unpackaged[@]} == 0)); then
    report_pass "todos los programas de ${SYSTEM_PACKAGED_DIRS[*]} son de algun paquete ($total)"
    return 0
  fi
  report_warn "${#unpackaged[@]} programas de ${SYSTEM_PACKAGED_DIRS[*]} que no son de ningun paquete (instalados a mano, sin actualizaciones, o puestos por un intruso); los primeros 30:"
  printf '%s\n' "${unpackaged[@]}" | head -n 30 | indent_lines || true
}
