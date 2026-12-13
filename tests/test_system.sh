# shellcheck shell=bash
# Tests de lib/system.sh en Fedora: SUID/SGID con rpm en vez de la base de
# pacotes de Slackware, montajes de la variante de imagen sin falsos positivos
# y la linea de arranque delegada en lib/kernel_cmdline.sh.

test_system_suid_list_uses_rpm() {
  local root="$WORK/sys-suid" out
  mkdir -p "$root/usr/bin"
  printf '#!/bin/sh\n' >"$root/usr/bin/un-suid"
  chmod 4755 "$root/usr/bin/un-suid"
  out=$(FEDSEC_SYSROOT="$root" system_suid_list "/usr/bin/un-suid")
  # con --root el rpm -qf es el del anfitrion: la ruta no es de ningun paquete
  assert_contains "SUID: la ruta sale con sus permisos" "rwsr-xr-x" "$out"
  assert_contains "SUID: sin paquete que la reclame lo dice" "de ningun paquete" "$out"
}

test_system_unpackaged_without_rpm_db() {
  local root="$WORK/sys-unpkg" out
  mkdir -p "$root/usr/bin"
  printf '#!/bin/sh\n' >"$root/usr/bin/a-mano"
  out=$(FEDSEC_SYSROOT="$root" system_audit_unpackaged)
  assert_contains "unpackaged: rpm no reconoce el binario del --root" "/usr/bin/a-mano" "$out"
  assert_contains "unpackaged: lo cuenta como sin paquete" "que no son de ningun paquete" "$out"
}

test_system_no_pkgtools_left() {
  local bad
  bad=$(grep -n 'pkgtools\|packages_db\|slackpkg' "$PROJECT/lib/system.sh" | grep -v '^[0-9]*: *#' || true)
  assert_eq "system: no queda nada de la base de paquetes de Slackware" "" "$bad"
}

# usage: system_fake_mounts PROC_DIR ATOMICA(0|1)
system_fake_mounts() {
  local dir=$1
  mkdir -p "$dir"
  if [[ "$2" == 1 ]]; then
    printf '%s\n' \
      '/dev/nvme0n1p3 / btrfs rw,relatime,seclabel,compress=zstd:1 0 0' \
      '/dev/nvme0n1p3 /usr btrfs ro,relatime,seclabel 0 0' \
      'overlay /etc overlay rw,relatime,seclabel,lowerdir=/etc,upperdir=/var/lib/overlay 0 0' \
      '/dev/nvme0n1p3 /sysroot btrfs rw,relatime,seclabel 0 0' \
      'tmpfs /tmp tmpfs rw,nosuid,nodev,seclabel 0 0' \
      'tmpfs /dev/shm tmpfs rw,nosuid,nodev,seclabel 0 0' >"$dir/mounts"
  else
    printf '%s\n' \
      '/dev/sda3 / ext4 rw,relatime 0 0' \
      '/dev/sda4 /home ext4 rw,relatime 0 0' \
      'tmpfs /tmp tmpfs rw,nosuid,nodev 0 0' \
      'tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0' >"$dir/mounts"
  fi
}

test_system_mounts_atomic_has_no_false_positives() {
  local root="$WORK/sys-atomic" out
  system_fake_mounts "$root/proc" 1
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 \
    FEDSEC_VARIANT=fedora-atomic system_audit_mounts)
  assert_contains "montajes atomicos: /usr en solo lectura => PASS" \
    "[PASS] /usr en solo lectura (despliegue ostree)" "$out"
  assert_contains "montajes atomicos: /etc es un overlay" "/etc es un overlay sobre el despliegue" "$out"
  assert_contains "montajes atomicos: /sysroot" "/sysroot: la raiz fisica con los despliegues de ostree" "$out"
  assert_eq "montajes atomicos: /tmp sin noexec (politica del proyecto) no avisa de nodev/nosuid" 0 \
    "$(grep -c '/tmp sin' <<<"$out" || true)"
}

test_system_mount_hint_says_fstab_when_traditional() {
  local root="$WORK/sys-hint" out
  mkdir -p "$root/etc"
  printf '/dev/sda4 /home ext4 defaults 1 2\n' >"$root/etc/fstab"
  system_fake_mounts "$root/proc" 0
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 system_audit_mounts)
  assert_contains "montajes: en Fedora normal el arreglo es /etc/fstab" "anade nodev,nosuid a las opciones de su linea de /etc/fstab" "$out"
  # en la atomica /etc/fstab tambien manda (Kinoite monta /var y /home desde ahi)
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 \
    FEDSEC_VARIANT=fedora-atomic system_mount_hint /home "nodev nosuid")
  assert_contains "montajes: en atomica el arreglo tambien es /etc/fstab" "su linea de /etc/fstab" "$out"
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 \
    system_mount_hint /dev/shm "nodev nosuid noexec")
  assert_contains "montajes: /dev/shm sin linea => la linea exacta" "'tmpfs /dev/shm tmpfs nodev,nosuid,noexec 0 0'" "$out"
}

test_system_grub_user_cfg_mode() {
  local root="$WORK/sys-grub" out
  mkdir -p "$root/boot/grub2"
  printf 'GRUB2_PASSWORD=x\n' >"$root/boot/grub2/user.cfg"
  chmod 644 "$root/boot/grub2/user.cfg"
  out=$(FEDSEC_SYSROOT="$root" system_check_mode /boot/grub2/user.cfg 600)
  assert_contains "permisos: el hash del arranque debe ser 600" "/boot/grub2/user.cfg modo 644 (maximo 600)" "$out"
  chmod 600 "$root/boot/grub2/user.cfg"
  out=$(FEDSEC_SYSROOT="$root" system_check_mode /boot/grub2/user.cfg 600)
  assert_contains "permisos: 600 => PASS" "[PASS] /boot/grub2/user.cfg modo 600" "$out"
}

test_system_root_home_accepts_fedora_550() {
  local root="$WORK/sys-root-mode" out
  mkdir -p "$root/root"
  chmod 550 "$root/root"
  out=$(FEDSEC_SYSROOT="$root" system_check_mode /root 750)
  assert_contains "permisos: /root 550 de Fedora => PASS" "[PASS] /root modo 550" "$out"
  chmod 755 "$root/root"
  out=$(FEDSEC_SYSROOT="$root" system_check_mode /root 750)
  assert_contains "permisos: /root 755 => FAIL" "/root modo 755 (maximo 750)" "$out"
}

test_system_cmdline_is_delegated() {
  local root="$WORK/sys-cmdline" out
  mkdir -p "$root/proc"
  printf 'ro\n' >"$root/proc/cmdline"
  # shellcheck disable=SC2034  # resetea el global de lib/kconfig.sh
  KCONFIG=()
  out=$(FEDSEC_PROC="$root/proc" system_audit_cmdline)
  assert_contains "system: la linea de arranque la audita el modulo cmdline" \
    "== Linea de arranque del kernel ==" "$out"
}
