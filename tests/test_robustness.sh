# shellcheck shell=bash
# shellcheck disable=SC2329  # los "sshd() {...}" de los tests sustituyen al comando real
# Tests de robustez: operaciones cortadas a medias, copias danadas, simulacion
# de rollback, errores de uso, informe del audit y deteccion. Lo carga run.sh.

# usage: only_backup_id ROOT -> id de la copia mas reciente
last_backup_id() {
  find "$1/var/lib/fedsec/backups" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sort | tail -n1
}

test_interrupted_install_is_undone() {
  local root="$WORK/abort" out rc=0
  mkdir -p "$root/etc/sysctl.d"
  printf 'viejo\n' >"$root/etc/sysctl.d/90-local-sysctl.conf"
  # /etc/modprobe.d es un fichero: el segundo componente no se puede escribir
  : >"$root/etc/modprobe.d"
  out=$("$FEDSEC" --root "$root" install --apply sysctl modprobe 2>&1) || rc=$?
  assert_eq "corte a medias: sale con error" 1 "$((rc != 0))"
  assert_contains "corte a medias: avisa de que deshace" "operacion interrumpida: se deshace lo que ya habia cambiado" "$out"
  assert_contains "corte a medias: confirma el resultado" "deshecho: el sistema queda como estaba" "$out"
  assert_eq "corte a medias: el fichero ya cambiado vuelve a su contenido" viejo "$(<"$root/etc/sysctl.d/90-local-sysctl.conf")"
  assert_eq "corte a medias: sin temporales olvidados" "" "$(find "$root/etc" -name '*.fedsec.*')"
}

test_rollback_refuses_damaged_backup() {
  # modprobe SI guarda un original (el de ssh ahora es todo fichero nuevo)
  local root="$WORK/dmg" conf="$WORK/dmg/etc/modprobe.d/hardening.conf" id out rc=0
  mkdir -p "$root/etc/modprobe.d"
  printf 'original\n' >"$conf"
  "$FEDSEC" --root "$root" install --apply modprobe >/dev/null
  id=$(last_backup_id "$root")
  assert_eq "copia: guarda el SHA-256 de cada fichero" 1 \
    "$(grep -c ' /etc/modprobe.d/hardening.conf$' "$root/var/lib/fedsec/backups/$id/SHA256SUMS")"

  printf 'alterado\n' >>"$root/var/lib/fedsec/backups/$id/files/etc/modprobe.d/hardening.conf"
  out=$("$FEDSEC" --root "$root" rollback "$id" 2>&1) || rc=$?
  assert_eq "copia modificada: rollback falla" 1 "$rc"
  assert_contains "copia modificada: lo explica" "esta danado o lo han modificado" "$out"
  assert_eq "copia modificada: no se toca nada" 1 "$(grep -c '^install sctp' "$conf")"
  rc=0
  out=$("$FEDSEC" --root "$root" restore 2>&1) || rc=$?
  assert_eq "copia modificada: restore tambien se niega" 1 "$rc"

  rm "$root/var/lib/fedsec/backups/$id/files/etc/modprobe.d/hardening.conf"
  rc=0
  out=$("$FEDSEC" --root "$root" rollback "$id" 2>&1) || rc=$?
  assert_contains "copia sin el fichero: lo explica" \
    "falta el fichero guardado de /etc/modprobe.d/hardening.conf" "$out"
  assert_eq "copia sin el fichero: no deja copias vacias" 1 \
    "$(find "$root/var/lib/fedsec/backups" -mindepth 1 -maxdepth 1 -type d | wc -l)"
}

test_rollback_dry_run_and_list() {
  local root="$WORK/dry" conf="$WORK/dry/etc/ssh/sshd_config" first out before
  mkdir -p "$root/etc/ssh"
  cp "$SSHD_ORIG" "$conf"
  "$FEDSEC" --root "$root" install --apply ssh >/dev/null
  age_last_backup "$root" 20000101-000001
  first=20000101-000001
  before=$(sha256sum "$conf")

  out=$("$FEDSEC" --root "$root" rollback --dry-run "$first")
  assert_contains "rollback --dry-run: dice que se eliminaria" \
    "- /etc/ssh/sshd_config.d/50-fedsec.conf (se eliminaria: no existia)" "$out"
  assert_contains "rollback --dry-run: recuento" "1 fichero(s) cambiarian." "$out"
  assert_eq "rollback --dry-run: no cambia nada" "$before" "$(sha256sum "$conf")"
  assert_eq "rollback --dry-run: no crea copias" 1 "$(find "$root/var/lib/fedsec/backups" -mindepth 1 -maxdepth 1 -type d | wc -l)"

  out=$("$FEDSEC" --root "$root" list-backups)
  assert_contains "list-backups: fecha legible y tipo" "20000101-000001  2000-01-01 00:00:01  install" "$out"
  assert_contains "list-backups: marca lo que un rollback cambiaria" \
    "  ~ NEW /etc/ssh/sshd_config.d/50-fedsec.conf" "$out"

  # Una segunda copia que toca el mismo fichero
  printf '# cambio\n' >>"$root/etc/ssh/sshd_config.d/50-fedsec.conf"
  "$FEDSEC" --root "$root" install --apply ssh >/dev/null
  out=$("$FEDSEC" --root "$root" rollback --dry-run "$first")
  assert_contains "rollback: avisa de copias posteriores sobre los mismos ficheros" "Aviso: copias posteriores tocaron los mismos ficheros" "$out"

  "$FEDSEC" --root "$root" rollback "$first" >/dev/null
  out=$("$FEDSEC" --root "$root" list-backups)
  assert_contains "list-backups: tras deshacer, marca que ya esta asi" \
    "  = NEW /etc/ssh/sshd_config.d/50-fedsec.conf" "$out"
}

test_usage_errors_are_explained() {
  local out rc copy="$WORK/copia"
  rc=0
  out=$("$FEDSEC" --root "$WORK" audit --deep sobra 2>&1) || rc=$?
  assert_eq "audit con argumentos de mas: error" 1 "$rc"
  assert_contains "audit con argumentos de mas: lo dice" "opcion desconocida para audit: sobra" "$out"
  rc=0
  out=$("$FEDSEC" --root "$WORK" rollback 20000101-000001 20000101-000002 2>&1) || rc=$?
  assert_contains "rollback con dos ids: lo dice" "rollback admite un solo id" "$out"
  rc=0
  out=$("$FEDSEC" --root "$WORK" rollback 2>&1) || rc=$?
  assert_contains "rollback sin id: uso" "uso: fedsec rollback [--dry-run] <id>" "$out"
  rc=0
  out=$("$FEDSEC" --root "$WORK" list-backups x 2>&1) || rc=$?
  assert_eq "list-backups con argumentos: error" 1 "$rc"

  mkdir -p "$copy" "$copy-root"
  cp -r "$PROJECT/bin" "$PROJECT/lib" "$PROJECT/configs" "$copy/"
  rm "$copy/configs/sshd-hardening.conf"
  rc=0
  out=$("$copy/bin/fedsec" --root "$copy-root" audit 2>&1) || rc=$?
  assert_eq "copia incompleta: audit falla" 1 "$rc"
  assert_contains "copia incompleta: dice que fichero falta" "configs/sshd-hardening.conf: la copia de fedsec esta incompleta" "$out"
  assert_eq "copia incompleta: no es un 'fallo inesperado'" 0 "$(grep -c 'inesperado' <<<"$out" || true)"
  cp "$PROJECT/configs/sshd-hardening.conf" "$copy/configs/"
  rm "$copy/configs/90-local-sysctl.conf"
  rc=0
  out=$("$copy/bin/fedsec" --root "$copy-root" install --apply sysctl 2>&1) || rc=$?
  assert_contains "copia incompleta: install lo detecta antes de escribir" "falta" "$out"
  assert_eq "copia incompleta: install no escribe nada" 0 "$([[ -e "$copy-root/etc" ]] && echo 1 || echo 0)"
}

test_audit_summary_recap() {
  local out
  out=$(
    # shellcheck disable=SC2034  # contadores de lib/common.sh, a cero para este informe
    REPORT_PASS=0 REPORT_WARN=0 REPORT_FAIL=0 REPORT_SKIP=0
    section "Docker" >/dev/null
    report_fail "socket abierto" >/dev/null
    report_warn "aviso uno" >/dev/null
    report_warn "aviso dos" >/dev/null
    section "OpenSSH" >/dev/null
    report_skip "sin root" >/dev/null
    report_pass "bien" >/dev/null
    report_summary || true
  )
  assert_contains "resumen: totales con omitidas" "Resumen: 1 PASS, 2 WARN, 1 FAIL, 1 omitidas" "$out"
  assert_contains "resumen: avisa de informe parcial" "el informe es parcial" "$out"
  assert_contains "resumen: lista cada FAIL con su seccion" "1. [Docker] socket abierto" "$out"
  assert_contains "resumen: WARN por seccion" " 2  Docker" "$out"
  out=$("$FEDSEC" --root "$WORK" audit 2>&1) || true
  assert_contains "audit: cabecera con el modo" "(--root): solo ficheros" "$out"
  assert_contains "audit: lo omitido se cuenta" "[SKIP] se omite con --root" "$out"
}

test_sysctl_hook_and_live_check() {
  local root="$WORK/hook" out
  mkdir -p "$root/proc/sys/kernel"
  # En Fedora systemd-sysctl corre antes de que existan las interfaces: no hay
  # gancho que auditar (el script rc.sysctl-ifaces no existe)

  printf 'kernel.dmesg_restrict = 1\nkernel.kptr_restrict = 2\n-kernel.no_existe = 1\n' >"$root/s.conf"
  printf '1\n' >"$root/proc/sys/kernel/dmesg_restrict"
  printf '0\n' >"$root/proc/sys/kernel/kptr_restrict"
  out=$(FEDSEC_PROC_SYS="$root/proc/sys" sysctl_live_mismatches "$root/s.conf")
  assert_eq "sysctl aplicado: solo lista lo que no quedo como el fichero" "kernel.kptr_restrict = 0 (esperado 2)" "$out"
}

test_detection_fallbacks() {
  local root="$WORK/det"
  mkdir -p "$root/etc/systemd/system/multi-user.target.wants" "$root/usr/lib/systemd/system"
  : >"$root/usr/lib/systemd/system/sshd.service"
  assert_eq "svc: unidad existente" 0 "$(FEDSEC_SYSROOT=$root svc_exists sshd.service && echo 0 || echo 1)"
  assert_eq "svc: unidad ausente" 1 "$(FEDSEC_SYSROOT=$root svc_exists nope.service && echo 0 || echo 1)"
  assert_eq "svc: deshabilitada sin enlace" 1 "$(FEDSEC_SYSROOT=$root svc_enabled sshd.service && echo 0 || echo 1)"
  ln -s /usr/lib/systemd/system/sshd.service "$root/etc/systemd/system/multi-user.target.wants/sshd.service"
  assert_eq "svc: habilitada por enlace en .wants" 0 "$(FEDSEC_SYSROOT=$root svc_enabled sshd.service && echo 0 || echo 1)"
  ln -sfn /dev/null "$root/etc/systemd/system/enmascarada.service"
  assert_eq "svc: enmascarada no cuenta como habilitada" 1 "$(FEDSEC_SYSROOT=$root svc_enabled enmascarada.service && echo 0 || echo 1)"
  assert_eq "variante: fedora por defecto" fedora "$(FEDSEC_SYSROOT=$root platform_variant)"
  assert_eq "variante: atomica forzada" fedora-atomic "$(FEDSEC_VARIANT=fedora-atomic platform_variant)"
}
test_signal_during_install_is_undone() {
  local copy="$WORK/sig-copy" root="$WORK/sig-root" pid out="$WORK/sig.out" rc=0 tries=0
  mkdir -p "$copy" "$root/etc/sysctl.d"
  printf 'viejo\n' >"$root/etc/sysctl.d/90-local-sysctl.conf"
  cp -r "$PROJECT/bin" "$PROJECT/lib" "$PROJECT/configs" "$copy/"
  # El segundo componente se queda leyendo de una tuberia: install a medias
  rm "$copy/configs/modprobe-hardening.conf"
  mkfifo "$copy/configs/modprobe-hardening.conf"
  "$copy/bin/fedsec" --root "$root" install --apply sysctl modprobe >"$out" 2>&1 &
  pid=$!
  until grep -q '== modprobe ==' "$out" 2>/dev/null || ((++tries > 20)); do
    sleep 0.5
  done
  # bash atiende la senal cuando acaba el proceso en primer plano (el cat bloqueado)
  kill -TERM "$pid"
  pkill -TERM -P "$pid" 2>/dev/null || true
  wait "$pid" || rc=$?
  assert_eq "senal: sale con el codigo de SIGTERM" 143 "$rc"
  assert_contains "senal: lo dice" "interrumpido (TERM)" "$(<"$out")"
  assert_contains "senal: deshace lo ya aplicado" "deshecho: el sistema queda como estaba" "$(<"$out")"
  assert_eq "senal: el fichero vuelve a su contenido" viejo "$(<"$root/etc/sysctl.d/90-local-sysctl.conf")"
  assert_eq "senal: sin temporales olvidados" "" "$(find "$root/etc" -name '*.fedsec.*')"
}

test_sshd_validation_cases() {
  local root="$WORK/sshdt" out rc cand
  mkdir -p "$root/etc/ssh/sshd_config.d"
  cp "$SSHD_ORIG" "$root/etc/ssh/sshd_config"
  printf 'Banner /etc/issue\n' >"$root/etc/ssh/sshd_config.d/10-otro.conf"
  printf 'viejo\n' >"$root/etc/ssh/sshd_config.d/50-hardening.conf"

  # Lo que se valida es el sshd_config real + el drop-in del proyecto
  cand="$WORK/sshdt-cand/sshd_config"
  mkdir -p "$WORK/sshdt-cand"
  FEDSEC_SYSROOT=$root ssh_candidate_config "$PROJECT/configs/sshd-hardening.conf" "$WORK/sshdt-cand"
  assert_contains "candidato: conserva el original (Port 2222)" "Port 2222" "$(<"$cand")"
  assert_eq "candidato: el Include apunta a la copia de prueba, antes de Port" 1 \
    "$(awk -v d="$(dirname "$cand")" '$1 == "Include" && index($2, d) == 1 { i = NR } /^Port 2222/ { p = NR } END { print (i && i < p) ? 1 : 0 }' "$cand")"
  assert_eq "candidato: lleva el drop-in del proyecto, no el instalado" "" \
    "$(cmp "$PROJECT/configs/sshd-hardening.conf" "$(dirname "$cand")/50-fedsec.conf" 2>&1)"
  assert_eq "candidato: y los demas drop-in que ya habia" "Banner /etc/issue" "$(<"$(dirname "$cand")/10-otro.conf")"
  tmp_register "$WORK/sshdt-cand"
  tmp_cleanup
  assert_eq "temporales: un directorio registrado tambien se borra" 0 "$([[ -e "$cand" ]] && echo 1 || echo 0)"

  rc=0
  out=$(sshd() { echo 'sshd: no hostkeys available -- exiting.' >&2; return 1; }
    FEDSEC_SYSROOT=$root ssh_sshd_test "$root/etc/ssh/sshd_config") || rc=$?
  assert_eq "sshd sin claves de host: no se puede validar (2), no es un rechazo" "2:" "$rc:$out"

  : >"$root/etc/ssh/ssh_host_ecdsa_key"
  rc=0
  out=$(sshd() { echo 'sshd: no hostkeys available -- exiting.' >&2; return 1; }
    FEDSEC_SYSROOT=$root ssh_sshd_test "$root/etc/ssh/sshd_config") || rc=$?
  assert_eq "claves que la config no permite: rechazo" 1 "$rc"
  assert_contains "claves que la config no permite: dice cuales y como arreglarlo" \
    "(/etc/ssh/ssh_host_ecdsa_key) usan algoritmos que la configuracion no permite" "$out"

  rc=0
  out=$(sshd() { echo '/x/sshd_config line 3: Bad configuration option: Foo' >&2; return 255; }
    FEDSEC_SYSROOT=$root ssh_sshd_test "$root/etc/ssh/sshd_config") || rc=$?
  assert_eq "opcion desconocida: rechazo con el mensaje de sshd" "1:/x/sshd_config line 3: Bad configuration option: Foo " "$rc:$out"

  rc=0
  out=$(sshd() { return 0; }
    FEDSEC_SYSROOT=$root ssh_sshd_test "$root/etc/ssh/sshd_config") || rc=$?
  assert_eq "sshd acepta: 0" "0:" "$rc:$out"

  printf 'HostKey /etc/ssh/propia_key\n' >>"$root/etc/ssh/sshd_config"
  assert_eq "claves de host: las HostKey del config mandan sobre las de serie" "" \
    "$(FEDSEC_SYSROOT=$root ssh_host_key_files "$root/etc/ssh/sshd_config")"
}

test_real_audit_fixes() {
  local root="$WORK/realfix" out
  mkdir -p "$root/etc/ssl/openssl.cnf.d" "$root/etc/rc.d" "$root/proc/sys/net/ipv6/conf/lo" \
    "$root/proc/sys/net/ipv6/conf/eth0" "$root/proc/sys/net/ipv6/conf/all"
  # /home: fstab ya corregido, pero aun montado sin las opciones
  printf '%s\n' '/dev/sda3 /home ext4 rw,relatime 0 0' 'tmpfs /tmp tmpfs rw,nosuid,nodev 0 0' >"$root/mounts"
  printf '/dev/sda3 /home ext4 defaults,nodev,nosuid 1 2\n' >"$root/etc/fstab"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_PROC="$root" FEDSEC_RUNTIME_GIVEN=1 system_audit_mounts)
  assert_contains "montajes: fstab ya lo tiene => pide remontar, no editar" "/etc/fstab ya las tiene, pero el montaje actual no: aplica con 'mount -o remount /home'" "$out"
  printf '/dev/sda3 /home ext4 defaults 1 2\n' >"$root/etc/fstab"
  out=$(FEDSEC_SYSROOT=$root FEDSEC_PROC="$root" FEDSEC_RUNTIME_GIVEN=1 system_audit_mounts)
  assert_contains "montajes: fstab sin ellas => pide editarlo" "/home sin nodev,nosuid (un binario SUID en tu home no debe poder dar root): anade nodev,nosuid a las opciones de su linea de /etc/fstab" "$out"

  # accept_ra en lo no cuenta; en una interfaz real si
  printf 'net.ipv6.conf.all.accept_ra = 0\n' >"$root/s.conf"
  printf '1\n' >"$root/proc/sys/net/ipv6/conf/lo/accept_ra"
  printf '0\n' >"$root/proc/sys/net/ipv6/conf/eth0/accept_ra"
  out=$(FEDSEC_PROC_SYS="$root/proc/sys" sysctl_audit_ifaces "$root/s.conf")
  assert_contains "sysctl: accept_ra=1 en lo no es un fallo" "[PASS] net.ipv6.conf.<iface>.accept_ra = 0 en todas las interfaces" "$out"
  printf '1\n' >"$root/proc/sys/net/ipv6/conf/eth0/accept_ra"
  out=$(FEDSEC_PROC_SYS="$root/proc/sys" sysctl_audit_ifaces "$root/s.conf")
  assert_contains "sysctl: en una interfaz real si, con la orden completa" "en: eth0=1. 'all' y 'default' no cambian las interfaces que ya existen: fedsec install --apply sysctl" "$out"

  assert_eq "audit: ninguna indicacion de 'install' sin --apply" "" \
    "$(grep -hn 'fedsec install [a-z]' "$PROJECT"/lib/*.sh | grep 'report_' | grep -v -- '--apply' || true)"
}
