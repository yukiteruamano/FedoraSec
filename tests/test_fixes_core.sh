# shellcheck shell=bash
# Tests de las correcciones de la revision del 2026-12-11, grupo nucleo (install.sh, state.sh).
# Lo carga run.sh. Funciones: test_fx_core_*

test_fx_core_diff_unreadable_dest() {
  local root="$WORK/fx-core-diff" out rc=0
  mkdir -p "$root/etc/ssh/sshd_config.d"
  printf 'root ALL=(ALL) ALL\n' >"$root/etc/sudoers"
  cp "$PROJECT/configs/sshd-hardening.conf" "$root/etc/ssh/sshd_config.d/50-fedsec.conf"
  printf 'Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n' >"$root/etc/ssh/sshd_config"
  chmod 000 "$root/etc/sudoers" "$root/etc/ssh/sshd_config.d/50-fedsec.conf"
  out=$("$FEDSEC" --root "$root" diff sudoers ssh 2>&1) || rc=$?
  assert_eq "diff: un fichero sin permiso de lectura no aborta" 0 "$rc"
  assert_contains "diff: sudoers sin permiso se dice" "/etc/sudoers: sin permiso de lectura, no se puede comparar" "$out"
  assert_contains "diff: drop-in sin permiso se dice" "50-fedsec.conf: sin permiso de lectura" "$out"
  assert_eq "diff: sin permiso no se da por cambiado" 0 "$(grep -c '^  ~ .*50-hardening.conf' <<<"$out" || true)"
  rc=0
  out=$("$FEDSEC" --root "$root" install --apply sudoers 2>&1) || rc=$?
  assert_eq "install --apply: sin permiso de lectura no instala" 1 "$rc"
  assert_contains "install --apply: dice por que" "no se puede leer /etc/sudoers (sin permiso): no se instala nada" "$out"
  assert_eq "install --apply: no crea el drop-in" "" "$(find "$root/etc/sudoers.d" -type f 2>/dev/null)"
  chmod 600 "$root/etc/sudoers" "$root/etc/ssh/sshd_config.d/50-fedsec.conf"
}

test_fx_core_accept_edge_texts() {
  local root="$WORK/fx-core-accept" me out rc=0
  me=$(id -u)
  mkdir -p "$root/etc"
  FEDSEC_OWNER_UID=$me "$FEDSEC" --root "$root" accept 'ruta C:\temp\nada' >/dev/null
  FEDSEC_OWNER_UID=$me "$FEDSEC" --root "$root" accept --remove 'ruta C:\temp\nada' >/dev/null
  assert_contains "accept --remove: texto con barras invertidas" "ningun aviso aceptado" "$("$FEDSEC" --root "$root" accept --list)"
  out=$(FEDSEC_OWNER_UID=$me "$FEDSEC" --root "$root" accept '# empieza por almohadilla' 2>&1) || rc=$?
  assert_eq "accept: texto que empieza por # => error" 1 "$rc"
  assert_contains "accept: dice por que" "no puede empezar por #" "$out"
}

test_fx_core_compare_deep_mismatch() {
  local root="$WORK/fx-core-deep" file out
  file="$root/var/lib/fedsec/audit/anterior"
  mkdir -p "$root/etc" "$(dirname "$file")"
  printf 'nameserver 192.0.2.1\n' >"$root/etc/resolv.conf"
  # Una auditoria guardada con --deep, con un aviso del analisis profundo
  "$FEDSEC" --root "$root" audit --save >/dev/null 2>&1 || true
  {
    sed -n 1p "$file"
    printf '# deep\n'
    { sed 1d "$file"; printf 'FAIL\t%s\tdirectorios escribibles por todos sin sticky bit:\n' "$SYSTEM_DEEP_SECTION"; } | LC_ALL=C sort
  } >"$file.new"
  mv "$file.new" "$file"
  out=$("$FEDSEC" --root "$root" audit 2>&1) || true
  assert_contains "comparacion: avisa de que no compara el analisis profundo" "sin el analisis profundo: solo una de las dos usa --deep" "$out"
  assert_eq "comparacion: lo profundo no sale como corregido" 0 "$(grep -c 'sin sticky bit' <<<"$out" || true)"
  assert_contains "comparacion: el resto sigue igual" "  ninguno" "$out"
  "$FEDSEC" --root "$root" audit --deep --save >/dev/null 2>&1 || true
  assert_eq "--deep --save: queda marcada" 1 "$(grep -cxF '# deep' "$file")"
}

# Un fichero devuelto desde la copia trae la etiqueta de /var/lib/fedsec: hay
# que reetiquetarlo con la de su ruta (como hace install)
test_backup_put_back_relabels() {
  local root="$WORK/putback" backup="$WORK/putback-bk" out
  mkdir -p "$root/etc/ssh/sshd_config.d" "$backup/files/etc/ssh/sshd_config.d"
  printf 'viejo\n' >"$backup/files/etc/ssh/sshd_config.d/50-fedsec.conf"
  out=$(
    relabel() { printf 'RELABEL %s\n' "$*"; }
    FEDSEC_SYSROOT=$root backup_put_back "$backup" SAVED /etc/ssh/sshd_config.d/50-fedsec.conf
  )
  assert_eq "backup: restaura el contenido" viejo "$(<"$root/etc/ssh/sshd_config.d/50-fedsec.conf")"
  assert_contains "backup: reetiqueta lo restaurado" \
    "RELABEL $root/etc/ssh/sshd_config.d/50-fedsec.conf" "$out"
}

# cmdline y crypto no escriben ficheros (sin copia ni "todo o nada"): solo si
# se nombran. crypto aplica solo la politica que se nombra con --crypto-policy
test_install_cmdline_crypto_opt_in() {
  local root="$WORK/optin" out rc=0
  mkdir -p "$root/etc"
  assert_eq "install: cmdline no va por defecto" 0 \
    "$(printf '%s\n' "${INSTALL_COMPONENTS[@]}" | grep -cxE 'cmdline|crypto' || true)"
  assert_eq "install: cmdline y crypto se pueden nombrar" 2 \
    "$(printf '%s\n' "${INSTALL_OPTIONAL[@]}" | grep -cxE 'cmdline|crypto' || true)"
  out=$("$FEDSEC" --root "$root" install 2>&1) || true
  assert_eq "install sin componentes: no sale la seccion cmdline" 0 "$(grep -c '== cmdline\|cmdline ==' <<<"$out" || true)"
  out=$("$FEDSEC" --root "$root" install --crypto-policy FUTURE sysctl 2>&1) || rc=$?
  assert_eq "install: --crypto-policy sin crypto se rechaza" 1 "$rc"
  assert_contains "install: --crypto-policy lo explica" "solo sirve con el componente crypto" "$out"
  rc=0
  out=$("$FEDSEC" --root "$root" install --crypto-policy 2>&1) || rc=$?
  assert_eq "install: --crypto-policy sin valor se rechaza" 1 "$rc"
  assert_eq "crypto: ya no recomienda FEDORA32 (no existe)" 0 \
    "$(grep -c FEDORA32 "$PROJECT/lib/fedora/cryptopolicy.sh" || true)"
}
