# shellcheck shell=bash
# /etc/fstab: lo que se montara en el proximo arranque. "Opciones de montaje"
# (lib/system.sh) mira lo que hay montado ahora; esto, lo que queda escrito.
# Solo lectura. Depende de system_wanted_mount_opts (lib/system.sh).
#
# En Fedora lo normal es justo lo que aqui NO se marca: btrfs con
# compress=zstd:1 y noatime, el ESP (/boot/efi, vfat pero solo escribible por
# root) y, en la variante de imagen, / y /usr en solo lectura desde ostree con
# /etc como overlay: ahi un "ro" es el diseno, no un problema, y no se propone
# tocar esas lineas.

# Particion de arranque EFI: vfat, pero solo root escribe en ella
readonly FSTAB_ESP=/boot/efi

# usage: fstab_entries -> "dispositivo punto tipo opciones" de las lineas activas
fstab_entries() {
  local fstab
  fstab=$(sysroot_path /etc/fstab)
  [[ -r "$fstab" ]] || return 0
  awk '!/^[[:space:]]*(#|$)/ && NF >= 4 { print $1, $2, $3, $4 }' "$fstab"
}

# usage: fstab_nfs_mounts -> punto de montaje de cada linea NFS activa (nfs,
# nfs4; tambien las noauto, que se montan a mano con "mount PUNTO")
fstab_nfs_mounts() {
  fstab_entries | awk '$3 == "nfs" || $3 == "nfs4" { print $2 }'
}

# usage: fstab_opt_set OPCIONES OPCION -> 0 si OPCION (nodev, nosuid...) queda
# activa. Como mount(8): gana la ultima; "user" y "users" implican nodev, nosuid
# y noexec, pero un dev, suid o exec posterior lo deshace ("user,exec")
fstab_opt_set() {
  local word state=0
  local -a words=()
  IFS=, read -r -a words <<<"$1"
  for word in "${words[@]}"; do
    case "$word" in
      "$2") state=1 ;;
      "${2#no}") state=0 ;;
      user | users)
        case "$2" in nodev | nosuid | noexec) state=1 ;; esac
        ;;
    esac
  done
  ((state))
}

# usage: fstab_missing_opts OPCIONES "nodev nosuid..." -> las que faltan
fstab_missing_opts() {
  local opt
  local -a wanted=() missing=()
  read -r -a wanted <<<"$2"
  for opt in "${wanted[@]}"; do
    fstab_opt_set "$1" "$opt" || missing+=("$opt")
  done
  printf '%s\n' "${missing[*]}"
}

# usage: fstab_systemd_hint TIPO OPCIONES -> aviso si un montaje de red se hace
# a mano (noauto) y systemd no lo monta al primer acceso. En Fedora el arranque
# lo lleva systemd: x-systemd.automount es la forma de montar al pedirlo (y no
# bloquear el arranque esperando a un servidor que no responde).
fstab_systemd_hint() {
  case "$1" in
    nfs | nfs4 | cifs | smb3 | sshfs | fuse.sshfs) ;;
    *) return 0 ;;
  esac
  fstab_opt_set "$2" noauto || return 0
  [[ "$2" != *x-systemd.automount* ]] || return 0
  printf 'se monta a mano (noauto) pero no al primer acceso: con x-systemd.automount,noauto systemd lo monta cuando alguien entra\n'
}

fstab_audit() {
  local mnt fstype opts wanted missing hint
  [[ -r "$(sysroot_path /etc/fstab)" ]] || return 0
  section "/etc/fstab (proximo arranque)"
  while read -r _ mnt fstype opts; do
    # El ESP lo escribe solo root: pedirle nodev/nosuid es ruido en cualquier
    # Fedora recien instalado
    [[ "$mnt" != "$FSTAB_ESP" ]] || continue
    case "$mnt" in
      /tmp | /var/tmp | /dev/shm) wanted=$(system_wanted_mount_opts "$mnt") ;;
      /home) wanted="nodev nosuid" ;;
      *)
        # Lo que viene de otra maquina o de un dispositivo extraible no debe
        # poder traer binarios SUID ni ficheros de dispositivo
        case "$fstype" in
          nfs | nfs4 | cifs | smb3 | sshfs | fuse.sshfs | vfat | exfat | ntfs | ntfs3 | iso9660 | udf) wanted="nodev nosuid" ;;
          *) continue ;;
        esac
        ;;
    esac
    missing=$(fstab_missing_opts "$opts" "$wanted")
    if [[ -n "$missing" ]]; then
      report_warn "fstab: $mnt ($fstype) sin ${missing// /,}: anadelo a sus opciones"
    else
      report_pass "fstab: $mnt con ${wanted// /,}"
    fi
    hint=$(fstab_systemd_hint "$fstype" "$opts")
    if [[ -n "$hint" ]]; then report_info "fstab: $mnt ($fstype) $hint"; fi
  done < <(fstab_entries)
}
