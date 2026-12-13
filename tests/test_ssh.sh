# shellcheck shell=bash
# Tests de OpenSSH (lib/ssh.sh): el drop-in 50-fedsec.conf basta si el
# sshd_config carga sshd_config.d/, los algoritmos no se repiten porque los fija
# crypto-policies, y el guardian de bloqueo no deja instalar sin claves. Lo carga
# run.sh.

# usage: fake_sshd ROOT [include|noinclude] -> sshd_config (el de Fedora trae el
# Include al principio) y el drop-in del proyecto ya instalado
fake_sshd() {
  local root=$1
  mkdir -p "$root/etc/ssh/sshd_config.d" "$root/etc"
  {
    if [[ "${2:-include}" == include ]]; then
      printf 'Include /etc/ssh/sshd_config.d/*.conf\n\n'
    fi
    printf '# opciones del paquete\nPort 22\nPermitRootLogin yes\nPasswordAuthentication yes\nMaxAuthTries 6\n'
  } >"$root/etc/ssh/sshd_config"
  install -m 0600 "$PROJECT/configs/sshd-hardening.conf" "$root/etc/ssh/sshd_config.d/50-fedsec.conf"
}

test_ssh_include_first() {
  local root="$WORK/sshi" rc=0
  fake_sshd "$root"
  FEDSEC_SYSROOT=$root ssh_include_first "$root/etc/ssh/sshd_config" || rc=$?
  assert_eq "ssh: el Include de serie de Fedora basta (no se edita el original)" 0 "$rc"

  fake_sshd "$root" noinclude
  rc=0
  FEDSEC_SYSROOT=$root ssh_include_first "$root/etc/ssh/sshd_config" || rc=$?
  assert_eq "ssh: sin Include no se da por bueno" 1 "$rc"
}

test_ssh_audit_dropin() {
  local root="$WORK/ssha" out
  fake_sshd "$root"
  out=$(FEDSEC_SYSROOT=$root ssh_audit "$PROJECT/configs/sshd-hardening.conf")
  assert_contains "ssh: sshd_config con el Include => PASS" \
    "[PASS] sshd_config carga sshd_config.d/ antes de sus opciones" "$out"
  assert_eq "ssh: drop-in igual al proyecto => sin avisos" 0 \
    "$(grep -cE 'WARN.*(drop-in|difiere)' <<<"$out" || true)"

  # los algoritmos los fija crypto-policies: repetirlos en el drop-in es un aviso
  printf 'Ciphers aes128-ctr\n' >>"$root/etc/ssh/sshd_config.d/50-fedsec.conf"
  out=$(FEDSEC_SYSROOT=$root ssh_audit "$PROJECT/configs/sshd-hardening.conf")
  assert_contains "ssh: el drop-in no debe repetir Ciphers" "fija Ciphers/MACs/KexAlgorithms" "$out"
  assert_contains "ssh: dice quien los pone" "crypto-policies" "$out"
  # HostKeyAlgorithms tambien: el drop-in viejo lo traia y anulaba la politica
  printf 'HostKeyAlgorithms -ssh-rsa\n' >>"$root/etc/ssh/sshd_config.d/50-fedsec.conf"
  out=$(FEDSEC_SYSROOT=$root ssh_audit "$PROJECT/configs/sshd-hardening.conf")
  assert_contains "ssh: el drop-in no debe fijar HostKeyAlgorithms" \
    "$(wc -l <"$root/etc/ssh/sshd_config.d/50-fedsec.conf")):" "$out"

  fake_sshd "$root" noinclude
  out=$(FEDSEC_SYSROOT=$root ssh_audit "$PROJECT/configs/sshd-hardening.conf")
  assert_contains "ssh: sin Include => aviso con la linea que falta" \
    "sshd_config no carga sshd_config.d/ al principio" "$out"
  assert_contains "ssh: el aviso dice que poner" "Include /etc/ssh/sshd_config.d/*.conf" "$out"

  rm -rf "$root/etc/ssh/sshd_config.d/50-fedsec.conf"
  out=$(FEDSEC_SYSROOT=$root ssh_audit "$PROJECT/configs/sshd-hardening.conf")
  assert_contains "ssh: sin drop-in => aviso" "sin drop-in de hardening" "$out"
}

test_ssh_dropin_has_no_crypto() {
  local conf="$PROJECT/configs/sshd-hardening.conf"
  assert_eq "ssh: el drop-in no fija Ciphers, MACs, KexAlgorithms ni HostKeyAlgorithms" "" \
    "$(grep -iE '^[[:space:]]*(ciphers|macs|kexalgorithms|hostkeyalgorithms)[[:space:]=]' "$conf" || true)"
  # ssh y sshd usan el primer valor: una lista en el drop-in (que se lee antes
  # que 50-redhat.conf) sustituiria a crypto-policies
  assert_eq "ssh: el drop-in del cliente no fija algoritmos (manda crypto-policies)" "" \
    "$(grep -iE '^[[:space:]]*(ciphers|macs|kexalgorithms|hostkeyalgorithms)[[:space:]=]' "$PROJECT/configs/ssh-client-hardening.conf" || true)"
  assert_eq "ssh: el drop-in no menciona scripts de arranque" 0 "$(grep -c 'rc\.d' "$conf" || true)"
}

test_ssh_lockout_guard() {
  local root="$WORK/sshg" out rc=0
  fake_sshd "$root"
  printf 'root:x:0:0::/root:/bin/bash\nana:x:1000:1000::/home/ana:/bin/bash\n' >"$root/etc/passwd"
  fake_unit "$root" sshd.service

  out=$( (export FEDSEC_SYSROOT=$root INSTALL_FORCE=0; ssh_lockout_guard) 2>&1) || rc=$?
  assert_eq "ssh: sshd activo y nadie con claves => no se instala" 1 "$rc"
  assert_contains "ssh: el guardian explica por que" \
    "ningun usuario (sin contar root) tiene claves autorizadas" "$out"
  assert_contains "ssh: el guardian dice como apagar sshd" "systemctl disable --now sshd.service" "$out"

  rc=0
  (export FEDSEC_SYSROOT=$root INSTALL_FORCE=1; ssh_lockout_guard) >/dev/null 2>&1 || rc=$?
  assert_eq "ssh: con --force si se instala" 0 "$rc"

  mkdir -p "$root/home/ana/.ssh"
  printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIclave-de-prueba ana@equipo\n' >"$root/home/ana/.ssh/authorized_keys"
  rc=0
  (export FEDSEC_SYSROOT=$root INSTALL_FORCE=0; ssh_lockout_guard) >/dev/null 2>&1 || rc=$?
  assert_eq "ssh: con una clave autorizada se instala" 0 "$rc"
}

# sshd parado y sin habilitar (lo normal en un escritorio): lo que falta es
# una nota para cuando se active, no once WARN
test_ssh_audit_sshd_sin_usar() {
  local root="$WORK/ssh-idle" out
  fake_sshd "$root"
  rm -f "$root/etc/ssh/sshd_config.d/50-fedsec.conf"
  out=$(FEDSEC_SYSROOT=$root ssh_audit "$PROJECT/configs/sshd-hardening.conf")
  assert_contains "ssh: sshd sin usar => lo dice" "sshd no arranca con el sistema" "$out"
  assert_eq "ssh: sshd sin usar => sin WARN" 0 "$(grep -c WARN <<<"$out" || true)"
  assert_contains "ssh: sshd sin usar => una nota con lo que falta" \
    "si activas sshd, antes fija: permitrootlogin no" "$out"

  mkdir -p "$root/etc/systemd/system/multi-user.target.wants"
  ln -s /usr/lib/systemd/system/sshd.service "$root/etc/systemd/system/multi-user.target.wants/sshd.service"
  out=$(FEDSEC_SYSROOT=$root ssh_audit "$PROJECT/configs/sshd-hardening.conf")
  assert_contains "ssh: sshd habilitado => WARN por opcion" "[WARN] permitrootlogin = yes (recomendado no)" "$out"
  assert_contains "ssh: sshd habilitado sin drop-in => WARN" "[WARN] sin drop-in de hardening" "$out"
}
