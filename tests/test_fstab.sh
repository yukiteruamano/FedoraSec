# shellcheck shell=bash
# Tests de lib/fstab.sh en Fedora: btrfs con subvolumenes, el ESP y la variante
# de imagen (con / y /usr en solo lectura) no son problemas; las opciones que
# faltan en un montaje normal si. Lo carga run.sh.

test_fstab_despliegue_atomico_sin_avisos() {
  local root="$WORK/tf-atomic" out
  mkdir -p "$root/etc"
  printf '%s\n' \
    '/dev/nvme0n1p3 / btrfs ro,relatime,seclabel,compress=zstd:1 0 0' \
    '/dev/nvme0n1p3 /usr btrfs ro,relatime,seclabel,subvol=usr 0 0' \
    'overlay /etc overlay rw,relatime,seclabel 0 0' \
    '/dev/nvme0n1p4 /var btrfs rw,relatime,seclabel,subvol=var 0 0' \
    '/dev/nvme0n1p2 /boot ext4 defaults 1 2' \
    'UUID=1234-ABCD /boot/efi vfat umask=0077,shortname=winnt 0 2' \
    '/dev/nvme0n1p5 /home btrfs rw,relatime,seclabel,subvol=home,nodev,nosuid 0 0' >"$root/etc/fstab"

  out=$(FEDSEC_SYSROOT="$root" fstab_audit)
  assert_eq "fstab: el despliegue atomico no da WARN ni FAIL" 0 \
    "$(grep -cE 'WARN|FAIL' <<<"$out" || true)"
  assert_eq "fstab: / y /usr en ro no se comentan" 0 "$(grep -cE '^ +\[.*[^A-Za-z]/usr? ' <<<"$out" || true)"
  assert_eq "fstab: del ESP no se pide nada" 0 "$(grep -c '/boot/efi' <<<"$out" || true)"
  assert_contains "fstab: /home si se revisa" "[PASS] fstab: /home con nodev,nosuid" "$out"
}

test_fstab_opciones_que_faltan_en_particion_normal() {
  local root="$WORK/tf-normal" out
  mkdir -p "$root/etc"
  printf '%s\n' \
    '/dev/sdb1 /mnt/usb vfat noauto,user,suid,dev 0 0' \
    '/dev/sda3 /home btrfs rw,relatime,subvol=home 0 0' \
    'tmpfs /tmp tmpfs defaults 0 0' \
    'tmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0' >"$root/etc/fstab"

  out=$(FEDSEC_SYSROOT="$root" fstab_audit)
  assert_contains "fstab: extraible sin nodev,nosuid => WARN" \
    "[WARN] fstab: /mnt/usb (vfat) sin nodev,nosuid" "$out"
  assert_contains "fstab: /home sin nodev,nosuid => WARN" \
    "[WARN] fstab: /home (btrfs) sin nodev,nosuid" "$out"
  assert_contains "fstab: /tmp sin nodev,nosuid => WARN" \
    "[WARN] fstab: /tmp (tmpfs) sin nodev,nosuid" "$out"
  assert_contains "fstab: /dev/shm completo => PASS" \
    "[PASS] fstab: /dev/shm con nodev,nosuid,noexec" "$out"
}

test_fstab_montaje_de_red_es_bajo_demanda() {
  local root="$WORK/tf-red" out
  mkdir -p "$root/etc"
  printf '%s\n' 'servidor:/datos /mnt/datos nfs noauto,nodev,nosuid 0 0' >"$root/etc/fstab"
  out=$(FEDSEC_SYSROOT="$root" fstab_audit)
  assert_contains "fstab: noauto sin x-systemd.automount => INFO con la opcion" \
    "x-systemd.automount,noauto" "$out"

  printf '%s\n' 'servidor:/datos /mnt/datos nfs noauto,nodev,nosuid,x-systemd.automount 0 0' >"$root/etc/fstab"
  out=$(FEDSEC_SYSROOT="$root" fstab_audit)
  assert_eq "fstab: con x-systemd.automount ya no se avisa" 0 \
    "$(grep -c 'x-systemd.automount,noauto' <<<"$out" || true)"
  assert_contains "fstab: y el montaje de red pasa" "[PASS] fstab: /mnt/datos con nodev,nosuid" "$out"
}

test_fstab_sin_propuestas_de_slackware() {
  local root="$WORK/tf-propuestas" out
  mkdir -p "$root/etc"
  printf '%s\n' '/dev/sda3 / btrfs rw,relatime,compress=zstd:1 0 0' >"$root/etc/fstab"
  out=$(FEDSEC_SYSROOT="$root" fstab_audit)
  assert_eq "fstab: no se propone una linea propia para /tmp ni /dev/shm" 0 \
    "$(grep -c 'no tiene linea propia' <<<"$out" || true)"
  assert_eq "fstab: sin lineas que revisar no se avisa de nada" 0 \
    "$(grep -cE '\[(WARN|FAIL|INFO)\]' <<<"$out" || true)"
}
