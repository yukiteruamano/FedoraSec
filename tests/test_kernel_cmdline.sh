# shellcheck shell=bash
# Tests de la linea de arranque (lib/kernel_cmdline.sh). No se ejecuta nada:
# el /proc es falso, la variante se fuerza con FEDSEC_VARIANT y la config del
# kernel se carga a mano.

# Los tests no preguntan nunca al rpm-ostree ni al grubby del equipo que los
# ejecuta: el proximo arranque sale de CMDLINE_TEST_NEXT. La funcion de verdad
# se guarda como cmdline_real_next_boot para probar que con --root no hace nada.
eval "$(declare -f kargs_next_boot | sed '1s/^kargs_next_boot/cmdline_real_next_boot/')"
kargs_next_boot() { printf '%s\n' "${CMDLINE_TEST_NEXT:-}"; }

# usage: cmdline_fake PROC_DIR CMDLINE [KCONFIG_FILE]
# Prepara un /proc falso con esa linea de arranque y, si se pide, carga la
# config indicada (sin cpuinfo no se pide intel_iommu: CPU AMD).
cmdline_fake() {
  local dir=$1 cmdline=$2 kconfig=${3:-}
  mkdir -p "$dir"
  printf '%s\n' "$cmdline" >"$dir/cmdline"
  # shellcheck disable=SC2034  # resetea el global de lib/kconfig.sh
  KCONFIG=()
  if [[ -n "$kconfig" ]]; then
    kconfig_load "$kconfig"
  fi
}

# usage: cmdline_fedora_kconfig FICHERO -> lo que trae de serie el kernel de
# Fedora 45 para los tres parametros que ya vienen activados
cmdline_fedora_kconfig() {
  printf '%s\n' 'CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y' 'CONFIG_RANDOMIZE_KSTACK_OFFSET_DEFAULT=y' \
    '# CONFIG_SLAB_MERGE_DEFAULT is not set' 'CONFIG_X86_VSYSCALL_EMULATION=y' \
    'CONFIG_DEBUG_FS_ALLOW_ALL=y' 'CONFIG_IOMMU_DEFAULT_DMA_LAZY=y' >"$1"
}

test_cmdline_pending_is_the_five_left() {
  local dir="$WORK/cmd-five" out
  cmdline_fedora_kconfig "$WORK/cmd-five.k"
  cmdline_fake "$dir/proc" "BOOT_IMAGE=/vmlinuz ro" "$WORK/cmd-five.k"
  out=$(FEDSEC_PROC="$dir/proc" cmdline_pending)
  assert_eq "cmdline: en Fedora 45 solo faltan los cinco con valor real" \
    "init_on_free=1
page_alloc.shuffle=1
vsyscall=none
debugfs=off
iommu.strict=1" "$out"
}

test_cmdline_audit_warns_the_five() {
  local dir="$WORK/cmd-audit" out
  cmdline_fedora_kconfig "$WORK/cmd-audit.k"
  cmdline_fake "$dir/proc" "ro" "$WORK/cmd-audit.k"
  out=$(FEDSEC_PROC="$dir/proc" cmdline_audit)
  assert_contains "cmdline: la seccion es la del modulo nuevo" "== Linea de arranque del kernel ==" "$out"
  assert_contains "cmdline: init_on_free apagado => WARN" "[WARN] falta init_on_free=1" "$out"
  assert_contains "cmdline: page_alloc.shuffle apagado => WARN" "[WARN] falta page_alloc.shuffle=1" "$out"
  assert_contains "cmdline: vsyscall apagado => WARN" "[WARN] falta vsyscall=none" "$out"
  assert_contains "cmdline: debugfs apagado => WARN" "[WARN] falta debugfs=off" "$out"
  assert_contains "cmdline: iommu.strict apagado => WARN" "[WARN] falta iommu.strict=1" "$out"
  # Lo que el kernel de Fedora ya hace de serie no se pide
  assert_contains "cmdline: init_on_alloc de serie => PASS" \
    "[PASS] init_on_alloc=1 (de serie en el kernel: CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y)" "$out"
  assert_contains "cmdline: slab_nomerge de serie => PASS" \
    "[PASS] slab_nomerge (de serie en el kernel: CONFIG_SLAB_MERGE_DEFAULT=n)" "$out"
  assert_contains "cmdline: randomize_kstack de serie => PASS" \
    "[PASS] randomize_kstack_offset=on (de serie en el kernel" "$out"
  assert_eq "cmdline: sin cpuinfo no se pide intel_iommu" 0 "$(grep -c intel_iommu <<<"$out" || true)"
  assert_eq "cmdline: ningun parametro de los tres de serie sale como WARN" 0 \
    "$(grep -cE 'falta (init_on_alloc|slab_nomerge|randomize_kstack_offset)' <<<"$out" || true)"
}

test_cmdline_audit_clean_when_all_present() {
  local dir="$WORK/cmd-ok" out
  cmdline_fedora_kconfig "$WORK/cmd-ok.k"
  cmdline_fake "$dir/proc" "ro init_on_free=1 page_alloc.shuffle=1 vsyscall=none debugfs=off iommu.strict=1" "$WORK/cmd-ok.k"
  out=$(FEDSEC_PROC="$dir/proc" cmdline_audit)
  assert_eq "cmdline: los cinco en la linea => sin WARN" 0 "$(grep -c '\[WARN\]' <<<"$out" || true)"
  assert_contains "cmdline: los cinco en la linea => PASS de iommu.strict" "[PASS] iommu.strict=1" "$out"
  assert_eq "cmdline: nada pendiente => sin INFO de como aplicarlo" 0 "$(grep -c 'install --apply cmdline' <<<"$out" || true)"
}

test_cmdline_atomic_says_reboot() {
  local dir="$WORK/cmd-atomic" out
  cmdline_fedora_kconfig "$WORK/cmd-atomic.k"
  cmdline_fake "$dir/proc" "ro" "$WORK/cmd-atomic.k"
  out=$(FEDSEC_PROC="$dir/proc" FEDSEC_VARIANT=fedora-atomic cmdline_audit)
  assert_contains "cmdline: en atomica lo aplica rpm-ostree" "con rpm-ostree kargs" "$out"
  assert_contains "cmdline: en atomica, la orden para elegir" \
    "rpm-ostree kargs --append-if-missing=init_on_free=1 --append-if-missing=page_alloc.shuffle=1" "$out"
  assert_contains "cmdline: en atomica, como quitarlos" "rpm-ostree kargs --delete-if-present=init_on_free=1" "$out"
  assert_contains "cmdline: hay que reiniciar" "aplican al reiniciar" "$out"
  assert_contains "cmdline: en atomica no se pierden al actualizar" "NO hay que volver a ponerlos tras cada actualizacion" "$out"
  assert_contains "cmdline: en atomica, cuando se pierden" "rpm-ostree rollback" "$out"
  out=$(FEDSEC_PROC="$dir/proc" FEDSEC_VARIANT=fedora cmdline_audit)
  assert_contains "cmdline: en Fedora normal lo aplica grubby" "con grubby" "$out"
  assert_contains "cmdline: en Fedora normal, la orden para elegir" \
    'grubby --update-kernel=ALL --args="init_on_free=1 page_alloc.shuffle=1' "$out"
  assert_contains "cmdline: en Fedora normal, los kernels nuevos" "/etc/kernel/cmdline" "$out"
  assert_eq "cmdline: en Fedora normal no se habla de rpm-ostree" 0 "$(grep -c 'rpm-ostree' <<<"$out" || true)"
}

test_cmdline_explains_each_param() {
  local dir="$WORK/cmd-help" out entry param missing=''
  cmdline_fedora_kconfig "$WORK/cmd-help.k"
  cmdline_fake "$dir/proc" "ro" "$WORK/cmd-help.k"
  out=$(FEDSEC_PROC="$dir/proc" cmdline_audit)
  assert_contains "cmdline: dice que hace init_on_free" "init_on_free=1: borra la memoria al liberarla" "$out"
  assert_contains "cmdline: avisa de lo que rompe debugfs=off" "debugfs=off: cierra debugfs" "$out"
  assert_eq "cmdline: solo explica los que faltan" 0 "$(grep -c 'init_on_alloc=1: ' <<<"$out" || true)"
  for entry in "${SYSTEM_CMDLINE_PARAMS[@]}" "$SYSTEM_CMDLINE_INTEL"; do
    param=${entry%%|*}
    [[ -n "${CMDLINE_HELP[$param]:-}" ]] || missing+=" $param"
  done
  assert_eq "cmdline: cada parametro tiene su descripcion" "" "$missing"
}

test_cmdline_waiting_for_reboot() {
  local dir="$WORK/cmd-wait" out
  cmdline_fedora_kconfig "$WORK/cmd-wait.k"
  cmdline_fake "$dir/proc" "ro" "$WORK/cmd-wait.k"
  out=$(CMDLINE_TEST_NEXT="ro init_on_free=1 vsyscall=none" FEDSEC_PROC="$dir/proc" cmdline_audit)
  assert_contains "cmdline: puesto para el proximo arranque => INFO" \
    "[INFO] puestos para el proximo arranque, falta reiniciar: init_on_free=1 vsyscall=none" "$out"
  assert_eq "cmdline: lo que espera al reinicio no es WARN" 0 "$(grep -cE 'falta (init_on_free|vsyscall)' <<<"$out" || true)"
  assert_contains "cmdline: lo demas sigue faltando" "falta(n) 3: page_alloc.shuffle=1 debugfs=off iommu.strict=1" "$out"
  assert_eq "cmdline: no se vuelve a pedir lo que ya esta puesto" "page_alloc.shuffle=1 debugfs=off iommu.strict=1" \
    "$(CMDLINE_TEST_NEXT="ro init_on_free=1 vsyscall=none" FEDSEC_PROC="$dir/proc" cmdline_pending | xargs)"
  assert_eq "cmdline: con --root no se pregunta por el proximo arranque" "" \
    "$(FEDSEC_SYSROOT="$WORK" cmdline_real_next_boot)"
}

test_cmdline_section_skipped_with_root() {
  local root="$WORK/cmd-root" out
  mkdir -p "$root/proc"
  out=$(FEDSEC_SYSROOT="$root" cmdline_audit)
  assert_contains "cmdline: con --root se omite" "se omite con --root: la linea de arranque" "$out"
}

test_cmdline_apply_never_touches_the_loader() {
  local dir="$WORK/cmd-apply" root="$WORK/cmd-apply-root" out rc=0
  mkdir -p "$root"
  cmdline_fedora_kconfig "$WORK/cmd-apply.k"
  cmdline_fake "$dir/proc" "ro" "$WORK/cmd-apply.k"
  # Con --root no se toca nada: kargs_apply muere antes de llamar a grubby o rpm-ostree
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_PROC="$dir/proc" cmdline_apply 2>&1) || rc=$?
  assert_eq "cmdline: aplicar sobre un --root se rechaza" 1 "$rc"
  assert_contains "cmdline: lo explica" "no se puede cambiar el arranque de un --root" "$out"

  # Sin nada pendiente tampoco se llama al gestor de arranque
  cmdline_fake "$dir/proc" "ro init_on_free=1 page_alloc.shuffle=1 vsyscall=none debugfs=off iommu.strict=1" "$WORK/cmd-apply.k"
  rc=0
  out=$(FEDSEC_SYSROOT="$root" FEDSEC_PROC="$dir/proc" cmdline_apply 2>&1) || rc=$?
  assert_eq "cmdline: sin nada pendiente no falla" 0 "$rc"
  assert_contains "cmdline: sin nada pendiente lo dice" "ya lleva todos los parametros" "$out"
}

test_cmdline_module_has_no_loader_commands() {
  local bad
  bad=$(grep -nE '^[[:space:]]*(rpm-ostree|grubby)([[:space:]]|$)' "$PROJECT/lib/kernel_cmdline.sh" || true)
  assert_eq "cmdline: el modulo no ejecuta rpm-ostree ni grubby (lo hace platform)" "" "$bad"
}

# grubby --args quiere los parametros separados por espacios: con comas el
# kernel recibe uno solo y el resto no se aplica
test_cmdline_grubby_args_with_spaces() {
  assert_eq "cmdline: kargs_join separa con espacios" \
    "init_on_free=1 vsyscall=none debugfs=off" "$(kargs_join init_on_free=1 vsyscall=none debugfs=off)"
  assert_eq "cmdline: kargs_join no depende del IFS de quien llama" "a=1 b" \
    "$(IFS=, kargs_join a=1 b)"
  assert_eq "cmdline: platform.sh no une los parametros con comas" "" \
    "$(grep -n 'IFS=,' "$PROJECT/lib/platform.sh" || true)"
}

# cmdline no tiene copia de seguridad: al aplicar se dice como deshacerlo
test_cmdline_undo_hint() {
  assert_eq "cmdline: deshacer en la tradicional" 'grubby --update-kernel=ALL --remove-args="vsyscall=none debugfs=off"' \
    "$(FEDSEC_VARIANT=fedora kargs_undo_hint vsyscall=none debugfs=off)"
  assert_eq "cmdline: deshacer en la atomica" 'rpm-ostree kargs --delete-if-present=vsyscall=none --delete-if-present=debugfs=off' \
    "$(FEDSEC_VARIANT=fedora-atomic kargs_undo_hint vsyscall=none debugfs=off)"
}
