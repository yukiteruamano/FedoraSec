# shellcheck shell=bash
# Tests de lib/kconfig.sh en Fedora: la config del kernel vive en
# /usr/lib/modules/<krel>/config (Fedora no compila CONFIG_IKCONFIG) y los
# fragmentos nuevos se auditan contra ella.

test_kconfig_find_prefers_modules_dir() {
  local root="$WORK/kc-modules" out
  mkdir -p "$root/usr/lib/modules/7.3.8-test" "$root/boot"
  # En Fedora /lib es un enlace a usr/lib: kernel_release() busca en /lib/modules
  ln -s usr/lib "$root/lib"
  printf 'CONFIG_SECURITY_YAMA=y\n' >"$root/usr/lib/modules/7.3.8-test/config"
  printf 'CONFIG_SECURITY_YAMA=n\n' >"$root/boot/config-7.3.8-test"
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_KREL=7.3.8-test kconfig_find)
  assert_eq "kconfig: usa /usr/lib/modules/<krel>/config antes que /boot/config-*" \
    "$root/usr/lib/modules/7.3.8-test/config" "$out"
  # Sin FEDSEC_KREL sale la version mas reciente de /lib/modules
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_KREL='' kconfig_find)
  assert_eq "kconfig: con --root toma la version de /lib/modules" \
    "$root/usr/lib/modules/7.3.8-test/config" "$out"
}

test_kconfig_find_proc_config_gz_wins() {
  local root="$WORK/kc-proc" out
  mkdir -p "$root/usr/lib/modules/7.3.8-test" "$root/proc"
  ln -s usr/lib "$root/lib"
  printf 'CONFIG_SECURITY_YAMA=y\n' >"$root/usr/lib/modules/7.3.8-test/config"
  printf 'CONFIG_X=y\n' | gzip >"$root/proc/config.gz"
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_KREL=7.3.8-test FEDSEC_PROC="$root/proc" FEDSEC_RUNTIME_GIVEN=1 kconfig_find)
  assert_eq "kconfig: /proc/config.gz gana si existe" "$root/proc/config.gz" "$out"
}

test_kconfig_find_empty_when_nothing() {
  local root="$WORK/kc-empty" out
  mkdir -p "$root/boot"
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_KREL=7.3.8-test kconfig_find)
  assert_eq "kconfig: sin config en la raiz no inventa una ruta" "" "$out"
  assert_contains "kconfig: y lo dice con la ruta de Fedora" "no se encuentra la config del kernel (/usr/lib/modules/" \
    "$(FEDSEC_SYSROOT="$root" FEDSEC_KREL=7.3.8-test kconfig_audit "$PROJECT/configs")"
}

test_kconfig_container_fragment_requires_docker() {
  local cfg="$WORK/kc-mini.config" out
  printf 'CONFIG_NAMESPACES=y\n' >"$cfg"
  kconfig_load "$cfg"
  out=$(kconfig_audit_fragment "$PROJECT/configs/fedora-kernel-container.config" enabled "contenedor")
  assert_contains "kconfig: sin overlayfs => FAIL" "[FAIL] CONFIG_OVERLAY_FS no esta activado" "$out"
  assert_contains "kconfig: sin veth => FAIL" "[FAIL] CONFIG_VETH no esta activado" "$out"
  assert_eq "kconfig: lo que si esta no da FAIL" 0 "$(grep -c 'CONFIG_NAMESPACES no esta' <<<"$out" || true)"
  # shellcheck disable=SC2034  # resetea el global de lib/kconfig.sh
  KCONFIG=()
}

test_kconfig_hardening_fragment_matches_itself() {
  local cfg="$WORK/kc-self.config" out
  # Una config que cumple el fragmento tal cual no puede dar ni un aviso:
  # asi se detecta una linea mal escrita o con un valor imposible
  {
    printf '%s\n' 'CONFIG_LSM="lockdown,yama,integrity,selinux,bpf,landlock,ipe"'
    kconfig_entries "$PROJECT/configs/fedora-kernel-hardening.config"
  } >"$cfg"
  kconfig_load "$cfg"
  out=$(kconfig_audit_fragment "$PROJECT/configs/fedora-kernel-hardening.config" exact "hardening")
  assert_eq "kconfig: el fragmento de hardening es coherente consigo mismo" 0 \
    "$(grep -cE '\[(WARN|FAIL)\]' <<<"$out" || true)"
  assert_contains "kconfig: y lo cuenta como PASS" "opciones correctas segun fedora-kernel-hardening.config" "$out"
  # shellcheck disable=SC2034  # resetea el global de lib/kconfig.sh
  KCONFIG=()
}

test_kconfig_fedora_lsm_missing_is_warn() {
  local cfg="$WORK/kc-noselinux.config" out
  printf '%s\n' 'CONFIG_SECURITY_YAMA=y' '# CONFIG_SECURITY_SELINUX is not set' >"$cfg"
  kconfig_load "$cfg"
  out=$(kconfig_audit_fedora_lsm)
  assert_contains "kconfig: sin SELinux avisa" "CONFIG_SECURITY_SELINUX" "$out"
  assert_contains "kconfig: sin SELinux explica por que importa" "los perfiles de podman" "$out"
  printf '%s\n' 'CONFIG_SECURITY_SELINUX=y' 'CONFIG_SECURITY_LANDLOCK=y' 'CONFIG_SECURITY_YAMA=y' \
    'CONFIG_SECURITY_LOCKDOWN_LSM=y' >"$cfg"
  kconfig_load "$cfg"
  out=$(kconfig_audit_fedora_lsm)
  assert_contains "kconfig: con los cuatro LSM de Fedora => PASS" "[PASS] LSM de Fedora compilados" "$out"
  # shellcheck disable=SC2034  # resetea el global de lib/kconfig.sh
  KCONFIG=()
}
