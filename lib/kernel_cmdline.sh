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

# Que hace cada parametro y que cuesta, para que el usuario elija cuales pone
# (el informe lo dice de los que faltan)
declare -A CMDLINE_HELP=(
  [init_on_alloc=1]='rellena con ceros la memoria al reservarla: un fallo que lea memoria sin inicializar no ve datos de otro proceso. Coste: ~1 %'
  [init_on_free=1]='borra la memoria al liberarla: lo que deja un proceso (claves, contrasenas) no se queda en la RAM. Coste: 3-5 % en cargas con mucha memoria (compilar, VMs)'
  [slab_nomerge]='no junta caches del kernel de distinto tipo: un desbordamiento en una no pisa objetos de otra. Coste: algo mas de memoria'
  [page_alloc.shuffle=1]='reparte al azar las paginas libres: las direcciones fisicas son menos previsibles para un exploit. Coste: despreciable'
  [randomize_kstack_offset=on]='cambia al azar la posicion de la pila del kernel en cada llamada al sistema. Coste: despreciable'
  [vsyscall=none]='quita la pagina vsyscall, de direccion fija (un trampolin clasico de los exploits ROP). Solo la usan binarios de glibc anteriores a 2013'
  [debugfs=off]='cierra debugfs (/sys/kernel/debug), superficie de ataque del kernel. Lo usan perf, bpftrace y algunos depuradores: si los usas, no lo pongas'
  [iommu.strict=1]='la IOMMU invalida cada operacion de DMA al momento: un dispositivo (Thunderbolt, PCIe) no puede leer memoria ya liberada. Coste: algo de rendimiento con red o disco muy rapidos'
  [intel_iommu=on]='activa la IOMMU en Intel: protege de dispositivos con DMA malicioso (Thunderbolt, PCIe). En algun portatil o GPU antigua da problemas al arrancar: ten a mano el menu de GRUB'
)
readonly CMDLINE_HELP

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
  # lo que ya esta puesto para el proximo arranque tampoco falta: volver a
  # pedirlo duplicaria el parametro (grubby) o crearia otro despliegue
  cmdline=" $(kargs_raw) $(kargs_next_boot) "
  while IFS= read -r entry; do
    param=${entry%%|*}
    covered=${entry#*|}
    system_cmdline_has "$cmdline" "$param" && continue
    if [[ -n "$covered" ]] && kconfig_is "${covered%%=*}" "${covered#*=}"; then continue; fi
    if [[ -n "$covered" ]] && kconfig_equivalent "${covered%%=*}" >/dev/null; then continue; fi
    printf '%s\n' "$param"
  done < <(system_cmdline_targets)
}

# usage: cmdline_guide PARAMETRO... -> que hace cada uno y como ponerlos (o
# solo algunos) y quitarlos a mano, y cuanto duran en esta variante
cmdline_guide() {
  local param line tool=grubby
  platform_is_atomic && tool='rpm-ostree kargs'
  report_info "que hace cada uno de los que faltan (elige: no hace falta ponerlos todos):"
  for param in "$@"; do
    report_detail '%s: %s' "$param" "${CMDLINE_HELP[$param]:-sin descripcion}"
  done
  report_info "como ponerlos: 'fedsec install --apply cmdline' anade todos con $tool; para elegir, a mano (como root):"
  report_detail 'todos:        %s' "$(kargs_add_hint "$@")"
  report_detail 'solo algunos: %s' "$(kargs_add_hint "$1")   (con los que quieras, separados por espacios)"
  report_detail 'quitarlos:    %s' "$(kargs_undo_hint "$@")"
  report_detail 'aplican al reiniciar. Si no arranca: en el menu de GRUB pulsa e, borra el parametro de la linea linux y arranca con Ctrl-X; despues quitalo con la orden de arriba'
  report_info "cuanto duran:"
  while IFS= read -r line; do report_detail '%s' "$line"; done < <(kargs_persistence_note)
}

# usage: cmdline_audit -> PASS/WARN por parametro y resumen de lo que falta.
# Lo que ya esta puesto para el proximo arranque sale como INFO (falta
# reiniciar), no como WARN.
cmdline_audit() {
  local entry param cmdline next
  local -a pending=() waiting=()
  section "Linea de arranque del kernel"
  if ! has_runtime; then
    report_skip "se omite con --root: la linea de arranque solo existe en el sistema en marcha"
    return 0
  fi
  cmdline=" $(kargs_raw) "
  next=" $(kargs_next_boot) "
  while IFS= read -r entry; do
    param=${entry%%|*}
    if ! system_cmdline_has "$cmdline" "$param" && system_cmdline_has "$next" "$param"; then
      waiting+=("$param")
      continue
    fi
    system_check_cmdline_param "$cmdline" "$entry"
  done < <(system_cmdline_targets)
  if ((${#waiting[@]})); then
    report_info "puestos para el proximo arranque, falta reiniciar: ${waiting[*]}"
  fi
  mapfile -t pending < <(cmdline_pending)
  ((${#pending[@]})) || return 0
  report_info "falta(n) ${#pending[@]}: ${pending[*]}"
  cmdline_guide "${pending[@]}"
}

# usage: cmdline_apply -> anade a la linea de arranque los parametros que
# faltan (root y sistema en marcha: kargs_apply lo exige)
cmdline_apply() {
  local param line
  local -a pending=()
  mapfile -t pending < <(cmdline_pending)
  if ((${#pending[@]} == 0)); then
    log_info "  linea de arranque: ya lleva todos los parametros de hardening"
    return 0
  fi
  log_info "  linea de arranque: faltan ${pending[*]}"
  for param in "${pending[@]}"; do
    log_info "    $param: ${CMDLINE_HELP[$param]:-sin descripcion}"
  done
  # Sin fichero no hay copia de seguridad: se dice como deshacerlo
  log_info "  para deshacerlo: $(kargs_undo_hint "${pending[@]}")"
  log_info "  (para poner solo algunos, no uses fedsec: $(kargs_add_hint "${pending[0]}") ...)"
  kargs_apply "${pending[@]}"
  if platform_is_atomic; then
    log_info "  variante de imagen: el cambio entra en el proximo reinicio (rpm-ostree)"
  else
    log_info "  hecho: las entradas de GRUB2 ya lo llevan (comprueba con 'grubby --info=ALL'); entra al reiniciar"
  fi
  while IFS= read -r line; do log_info "  $line"; done < <(kargs_persistence_note)
}
