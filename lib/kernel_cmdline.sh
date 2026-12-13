# shellcheck shell=bash
# Linea de arranque del kernel: el endurecimiento que no se puede poner por
# sysctl ni desde un fichero de configuracion. Aqui solo se decide QUE pedir;
# quien lo escribe es kargs_apply (lib/platform.sh): grubby en Fedora normal y
# rpm-ostree kargs en la variante de imagen. Este modulo no llama a ninguno de
# los dos directamente.

# Parametros de hardening (no configurables por sysctl). Tras "|", la opcion
# del kernel que ya deja el parametro activo de serie: si la config cargada
# (lib/kconfig.sh) la tiene, el parametro sobra y no se pide.
#
# En Fedora 45 el kernel ya trae init_on_alloc, randomize_kstack_offset y
# slab_nomerge (CONFIG_SLAB_MERGE_DEFAULT sin poner): de los ocho, sobran tres,
# que se quedan en la lista justamente para comprobarlo en cada release. Los
# cinco con valor real siguen apagados:
#   init_on_free=1     borra la memoria al liberarla (3-5 % de coste)
#   page_alloc.shuffle=1  aleatoriza el allocator de paginas
#   vsyscall=none      cierra la pagina fija de vsyscall (pivote de ROP)
#   debugfs=off        cierra debugfs, superficie de ataque que nadie usa
#   iommu.strict=1     DMA estricto (la valvula de las tablas de IOMMU)
readonly SYSTEM_CMDLINE_PARAMS=(
  "init_on_alloc=1|INIT_ON_ALLOC_DEFAULT_ON=y"
  "init_on_free=1|INIT_ON_FREE_DEFAULT_ON=y"
  "slab_nomerge|SLAB_MERGE_DEFAULT=n"
  "page_alloc.shuffle=1|"
  "randomize_kstack_offset=on|RANDOMIZE_KSTACK_OFFSET_DEFAULT=y"
  "vsyscall=none|LEGACY_VSYSCALL_NONE=y"
  "debugfs=off|DEBUG_FS_ALLOW_NONE=y"
  "iommu.strict=1|IOMMU_DEFAULT_DMA_STRICT=y"
)
# Solo en CPU Intel (en AMD la IOMMU se activa sola si el firmware la expone).
readonly SYSTEM_CMDLINE_INTEL="intel_iommu=on|INTEL_IOMMU_DEFAULT_ON=y"

# usage: system_cmdline_targets -> "parametro" de cada linea de la lista que
# hay que pedir en esta maquina (incluye intel_iommu solo en Intel)
system_cmdline_targets() {
  local entry
  for entry in "${SYSTEM_CMDLINE_PARAMS[@]}"; do
    printf '%s\n' "$entry"
  done
  if grep -qs GenuineIntel "$FEDSEC_PROC/cpuinfo"; then
    printf '%s\n' "$SYSTEM_CMDLINE_INTEL"
  fi
}

# usage: cmdline_pending -> parametros que ni estan en la linea de arranque ni
# los pone ya el kernel (KCONFIG cargado). Es lo que falta de verdad: pedir
# init_on_alloc en Fedora 45 solo ensuciaria el arranque.
cmdline_pending() {
  local entry param covered
  local cmdline
  cmdline=" $(kargs_raw) "
  while IFS= read -r entry; do
    param=${entry%%|*}
    covered=${entry#*|}
    system_cmdline_has "$cmdline" "$param" && continue
    if [[ -n "$covered" ]] && kconfig_is "${covered%%=*}" "${covered#*=}"; then continue; fi
    if [[ -n "$covered" ]] && kconfig_equivalent "${covered%%=*}" >/dev/null; then continue; fi
    printf '%s\n' "$param"
  done < <(system_cmdline_targets)
}

# usage: cmdline_audit -> PASS/WARN por parametro y resumen de lo que falta
cmdline_audit() {
  local entry cmdline
  local -a pending=()
  section "Linea de arranque del kernel"
  if ! has_runtime; then
    report_skip "se omite con --root: la linea de arranque solo existe en el sistema en marcha"
    return 0
  fi
  cmdline=" $(kargs_raw) "
  while IFS= read -r entry; do
    system_check_cmdline_param "$cmdline" "$entry"
  done < <(system_cmdline_targets)
  mapfile -t pending < <(cmdline_pending)
  ((${#pending[@]})) || return 0
  if platform_is_atomic; then
    report_info "falta(n) ${#pending[@]}: ${pending[*]}. 'fedsec install --apply cmdline' los anade con rpm-ostree kargs; en la variante de imagen no surten efecto hasta reiniciar"
  else
    report_info "falta(n) ${#pending[@]}: ${pending[*]}. 'fedsec install --apply cmdline' los anade con grubby a todas las entradas"
  fi
}

# usage: cmdline_apply -> anade a la linea de arranque los parametros que
# faltan (root y sistema en marcha: kargs_apply lo exige)
cmdline_apply() {
  local -a pending=()
  mapfile -t pending < <(cmdline_pending)
  if ((${#pending[@]} == 0)); then
    log_info "  linea de arranque: ya lleva todos los parametros de hardening"
    return 0
  fi
  log_info "  linea de arranque: faltan ${pending[*]}"
  # Sin fichero no hay copia de seguridad: se dice como deshacerlo
  log_info "  para deshacerlo: $(kargs_undo_hint "${pending[@]}")"
  kargs_apply "${pending[@]}"
  if platform_is_atomic; then
    log_info "  variante de imagen: el cambio entra en el proximo reinicio (rpm-ostree)"
  else
    log_info "  hecho: las entradas de GRUB2 ya lo llevan (comprueba con 'grubby --info=ALL')"
  fi
}
