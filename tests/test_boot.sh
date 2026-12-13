# shellcheck shell=bash
# Tests de lib/boot.sh en Fedora: GRUB2 + Boot Loader Spec, Secure Boot (que
# aqui SI importa: el kernel y el shim van firmados) y nada de lilo/elilo.

# usage: boot_fake_efivars SYS_DIR VALOR(0|1) -> SecureBoot-* de un /sys falso
boot_fake_efivars() {
  local dir="$1/firmware/efi/efivars" file
  mkdir -p "$dir"
  file="$dir/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
  # 4 bytes de atributos y el byte 4 es el valor de la variable
  if [[ "$2" == 1 ]]; then
    printf '\006\000\000\000\001\000' >"$file"
  else
    printf '\006\000\000\000\000\000' >"$file"
  fi
}

test_boot_secure_boot_off_is_warn() {
  local root="$WORK/bt-sb-off" out
  mkdir -p "$root/sys" "$root/proc"
  boot_fake_efivars "$root/sys" 0
  printf 'ro\n' >"$root/proc/cmdline"
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_SYS="$root/sys" FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 boot_audit_secure_boot)
  assert_contains "Secure Boot: apagado => WARN" "[WARN] Secure Boot desactivado" "$out"
  assert_contains "Secure Boot: explica que Fedora firma el kernel" "el kernel y el shim van firmados" "$out"
  assert_eq "Secure Boot: no dice que sea normal (era el texto de Slackware)" 0 "$(grep -c 'habitual' <<<"$out" || true)"
}

test_boot_secure_boot_on_is_pass() {
  local root="$WORK/bt-sb-on" out
  mkdir -p "$root/sys" "$root/proc"
  boot_fake_efivars "$root/sys" 1
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_SYS="$root/sys" FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 boot_audit_secure_boot)
  assert_contains "Secure Boot: activo => PASS" "[PASS] Secure Boot activo" "$out"
  assert_eq "Secure Boot: activo no da WARN" 0 "$(grep -c 'WARN' <<<"$out" || true)"
}

test_boot_secure_boot_without_efi_is_silent() {
  local root="$WORK/bt-sb-bios" out
  mkdir -p "$root/sys" "$root/proc"
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_SYS="$root/sys" FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 boot_audit_secure_boot)
  assert_eq "Secure Boot: sin UEFI no se dice nada" "" "$out"
}

test_boot_loader_grub2_password() {
  local root="$WORK/bt-grub" out
  mkdir -p "$root/boot/grub2"
  printf 'set default=0\n' >"$root/boot/grub2/grub.cfg"
  out=$(FEDSEC_SYSROOT="$root" boot_audit_loader)
  assert_contains "GRUB2: sin contrasena => WARN" "[WARN] GRUB2 sin contrasena" "$out"
  printf 'GRUB2_PASSWORD=grub.pbkdf2.sha512.10000.AAAA\n' >"$root/boot/grub2/user.cfg"
  out=$(FEDSEC_SYSROOT="$root" boot_audit_loader)
  assert_contains "GRUB2: grub2-setpassword => PASS" \
    "[PASS] arranque con contrasena (grub2-setpassword" "$out"
}

test_boot_loader_bls_entries() {
  local root="$WORK/bt-bls" out
  mkdir -p "$root/boot/loader/entries"
  printf 'default fedora\n' >"$root/boot/loader/loader.conf"
  printf 'title Fedora\ngrub_users root\nlinux /vmlinuz-7.3.8\n' >"$root/boot/loader/entries/aaaa-7.3.8.conf"
  printf 'title Fedora rescue\n' >"$root/boot/loader/entries/aaaa-0-rescue.conf"
  out=$(FEDSEC_SYSROOT="$root" boot_audit_loader)
  assert_contains "BLS: cuenta las entradas" "2 entradas de arranque en /boot/loader/entries" "$out"
  assert_contains "BLS: lee la entrada por defecto" "entrada por defecto: fedora" "$out"
}

test_boot_loader_atomic_without_grub_cfg() {
  local root="$WORK/bt-atomic" out
  mkdir -p "$root/boot"
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_VARIANT=fedora-atomic boot_audit_loader)
  assert_contains "BLS: en atomica explica quien genera el grub.cfg" "lo genera ostree/bootupd" "$out"
  assert_eq "BLS: en atomica no se avisa de un grub.cfg que no toca generar" 0 "$(grep -c 'WARN' <<<"$out" || true)"
}

test_boot_audit_has_no_lilo_elilo() {
  local root="$WORK/bt-legacy" out bad
  mkdir -p "$root/boot/grub2" "$root/etc"
  printf 'set default=0\n' >"$root/boot/grub2/grub.cfg"
  printf 'boot=/dev/sda\n' >"$root/etc/lilo.conf"
  out=$(FEDSEC_SYSROOT="$root" boot_audit_loader)
  assert_eq "boot: /etc/lilo.conf se ignora (no existe en Fedora)" 0 "$(grep -ci 'lilo\|elilo' <<<"$out" || true)"
  bad=$(grep -nE '/etc/rc\.d|lilo|elilo' "$PROJECT/lib/boot.sh" | grep -v '^[0-9]*: *#' || true)
  assert_eq "boot: el modulo no menciona rc.d, lilo ni elilo" "" "$bad"
}

test_boot_usbguard_uses_systemd() {
  local root="$WORK/bt-usb" out
  mkdir -p "$root/etc/systemd/system/multi-user.target.wants" "$root/usr/lib/systemd/system"
  : >"$root/usr/lib/systemd/system/usbguard.service"
  ln -s ../usbguard.service "$root/etc/systemd/system/multi-user.target.wants/usbguard.service"
  printf 'ana:x:1000:1000::/home/ana:/bin/bash\n' >"$root/etc/passwd"
  out=$(FEDSEC_SYSROOT="$root" boot_audit_physical)
  assert_contains "USBGuard: habilitado con systemd => INFO" "USBGuard" "$out"
  rm "$root/etc/systemd/system/multi-user.target.wants/usbguard.service"
  out=$(FEDSEC_SYSROOT="$root" boot_audit_physical)
  assert_contains "USBGuard: instalado y sin habilitar => se pide enable" "systemctl enable --now usbguard" "$out"
  rm "$root/usr/lib/systemd/system/usbguard.service"
  out=$(FEDSEC_SYSROOT="$root" boot_audit_physical)
  assert_contains "USBGuard: sin instalarlo => INFO" "sin USBGuard" "$out"
}
