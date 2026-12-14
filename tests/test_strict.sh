# shellcheck shell=bash
# Fallos que solo se ven con "set -e" de verdad. fedsec corre con
# set -Eeuo pipefail y llama a las auditorias directamente; los tests las
# llaman dentro de $(...), donde bash NO hereda set -e (salvo inherit_errexit).
# Un "x=$(grep ... | cut)" sin coincidencias aborta fedsec ("fallo inesperado")
# y en los tests pasa sin ruido. Aqui se ejecuta igual que en fedsec.
# Lo carga run.sh. Funciones: test_strict_*

# usage: out=$(strict FUNCION ARG...) -> su salida y, en la ultima linea,
# "rc=N". Se llama siempre dentro de $(...) y nunca con "|| rc=$?": en un
# contexto con || (o if, o &&) bash ignora set -e en todo lo que ejecuta, y el
# fallo no se veria.
strict() {
  (
    set -Eeuo pipefail
    shopt -s inherit_errexit
    "$@"
  )
  printf 'rc=%s\n' "$?"
}

# El caso real (Kinoite 45): el drop-in de sshd que instala fedsec no fija
# Ciphers/MACs y grep no encuentra nada
test_strict_ssh_dropin_sin_cifrados() {
  local root="$WORK/st-ssh" out
  mkdir -p "$root/etc/ssh/sshd_config.d"
  printf 'Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n' >"$root/etc/ssh/sshd_config"
  cp "$PROJECT/configs/sshd-hardening.conf" "$root/etc/ssh/sshd_config.d/50-fedsec.conf"
  out=$(strict ssh_audit_crypto "$root/etc/ssh/sshd_config.d/50-fedsec.conf")
  assert_eq "strict: ssh_audit_crypto sin Ciphers en el drop-in no aborta" "rc=0" "$out"
  out=$("$FEDSEC" --root "$root" audit --only ssh 2>&1) || true
  assert_eq "strict: fedsec audit --only ssh no da fallo inesperado" 0 "$(grep -c 'fallo inesperado' <<<"$out" || true)"
}

# Zonas sin servicios, puertos ni interfaces (block, drop, trusted)
test_strict_firewall_zona_vacia() {
  local root="$WORK/st-fw" out
  mkdir -p "$root/usr/lib/firewalld/zones"
  printf '<?xml version="1.0" encoding="utf-8"?>\n<zone target="%%%%REJECT%%%%">\n  <short>Block</short>\n</zone>\n' \
    >"$root/usr/lib/firewalld/zones/block.xml"
  out=$(FEDSEC_SYSROOT=$root strict firewall_zone_record block)
  assert_eq "strict: zona sin servicios ni interfaces no aborta" $'block|%%REJECT%%||||no||no|no\nrc=0' "$out"
}

# Reglas .pkla de polkit sin AllowAny=yes
test_strict_polkit_pkla_sin_allowany() {
  local root="$WORK/st-pk" out
  mkdir -p "$root/etc/polkit-1/localauthority/50-local.d"
  printf '[x]\nIdentity=unix-user:ana\nAction=org.example.*\nResultActive=auth_admin\n' \
    >"$root/etc/polkit-1/localauthority/50-local.d/x.pkla"
  out=$(FEDSEC_SYSROOT=$root strict desktop_audit_polkit)
  assert_eq "strict: .pkla sin AllowAny=yes no aborta" rc=0 "$(tail -n1 <<<"$out")"
}
