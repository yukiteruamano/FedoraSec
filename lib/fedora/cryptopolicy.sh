# shellcheck shell=bash
# Politica criptografica del sistema (crypto-policies). Sustituye a los
# modulos openssl.sh y tls.sh del port de Slackware, que instalaban un
# openssl.cnf propio: en Fedora eso no hace nada.
#
# Por que es un no-op: /etc/ssl/openssl.cnf es un enlace a
# /etc/pki/tls/openssl.cnf, que ya define
#   [ ssl_module ]  system_default = crypto_policy
#   [ crypto_policy ] .include = /etc/crypto-policies/back-ends/opensslcnf.config
# La seccion efectiva es [crypto_policy], no [system_default_sect]: un drop-in
# en /etc/ssl/openssl.cnf.d/ nunca se lee. Y el fichero que si se lee lo
# reescribe update-crypto-policies en cada cambio de politica.
#
# Por que NO hay drop-in en /etc/crypto-policies/local.d (decision, no olvido):
#   - local.d solo aplica a ficheros con nombre <back-end>-*.config; el
#     "00-fedsec-opensslcnf.txt" no lo lee nadie.
#   - Aun con el nombre correcto, update-crypto-policies ANEXA el contenido al
#     final de back-ends/opensslcnf.config, que termina en [evp_properties]:
#     cualquier clave de politica quedaria en una seccion que no es la que
#     OpenSSL usa para TLS.
#   - No queda nada que expresar: el back-end de DEFAULT ya fija
#     TLS.MinProtocol=TLSv1.2, TLS.MaxProtocol=TLSv1.3, SECLEVEL=2, sin
#     RC4/3DES/DES/MD5, SignatureAlgorithms modernas, ML-KEM en Groups y
#     rh-allow-sha1-signatures=no.
# Lo que se audita es la politica EFECTIVA, y lo que se aplica (si el usuario
# lo pide) es update-crypto-policies --set, nunca un fichero suelto.

readonly CRYPTO_DIR=/etc/crypto-policies
readonly CRYPTO_BACKENDS=/etc/crypto-policies/back-ends
readonly CRYPTO_OPENSSL_CONF=/etc/pki/tls/openssl.cnf
# Drop-in de la version Slackware: en Fedora no se carga
readonly CRYPTO_OLD_DROPIN=/etc/ssl/openssl.cnf.d/50-hardening.cnf
# Back-ends sin los que ese programa se queda con su propia politica
readonly CRYPTO_KEY_BACKENDS=(opensslcnf gnutls nss opensshserver)
# Variables que redirigen TLS a otra CA o a otro openssl.cnf. Los valores
# legitimOS son rutas de /etc/pki (ca-trust extrae a /etc/pki/tls/certs).
readonly CRYPTO_ENV_VARS=(OPENSSL_CONF SSL_CERT_FILE SSL_CERT_DIR CURL_CA_BUNDLE GIT_SSL_CAINFO)
# Subpoliticas que aflojan lo que la politica base aprieta (AD-SUPPORT: RC4 y
# MD5 en Kerberos; SHA1: firmas SHA-1 en TLS y certificados; NO-ENFORCE-EMS:
# TLS 1.2 sin Extended Master Secret)
readonly CRYPTO_LAX_SUBPOLICIES=(AD-SUPPORT SHA1 NO-ENFORCE-EMS)

# Que hace cada politica y subpolitica, y que rompe. Comprobado en
# crypto-policies de Fedora 45 (policies/*.pol, policies/modules/*.pmod y los
# generadores de python/policygenerators). Se combinan con dos puntos:
# DEFAULT:NO-SHA1:NO-HMAC-SHA1.
declare -A CRYPTO_HELP=(
  [DEFAULT]='lo de serie: TLS 1.2 y 1.3, RSA y DH de 2048 bits como minimo, sin firmas SHA-1 en TLS ni en certificados; SHA-1 queda en HMAC (suites CBC-SHA1, hmac-sha1 de SSH), DNSSEC, firmas de RPM antiguos, PKCS#12 importados y S/MIME'
  [FUTURE]='mas estricta: RSA y DH de 3072 bits, solo AES-256 y ChaCha20 en TLS, sin RSA estatico, sin CBC en SSH y sin SHA-1 en ningun sitio. Rompe certificados RSA de 2048 bits (NAS, routers, webs de tu red) y servidores viejos'
  [NO-SHA1]='quita SHA-1 de hashes y firmas en todo: DNSSEC, firmas de paquetes RPM, PKCS#12 y S/MIME. Puede romper repositorios de terceros firmados con claves viejas (DSA/SHA-1), zonas DNSSEC firmadas con SHA-1 (se validan como inseguras) e importar .p12 antiguos'
  [NO-HMAC-SHA1]='quita HMAC-SHA1: desaparecen las suites TLS CBC-SHA1 (ECDHE-RSA-AES128-SHA...) y hmac-sha1 de SSH. Rompe servidores y equipos que solo ofrecen esas suites (firmware viejo, SSH muy antiguos)'
  [LEGACY]='compatibilidad con equipos viejos: vuelven SHA-1 en firmas y suites CBC antiguas. Solo de forma temporal'
  [AD-SUPPORT]='vuelven RC4 y MD5 en Kerberos, para dominios Active Directory antiguos'
  [SHA1]='vuelve a admitir firmas SHA-1 en TLS y en certificados (lo contrario de NO-SHA1)'
  [NO-ENFORCE-EMS]='admite TLS 1.2 sin Extended Master Secret (solo cambia algo con FIPS)'
  [FIPS]='solo algoritmos aprobados por FIPS 140; se activa con fips-mode-setup o en la instalacion, no solo con update-crypto-policies'
)
readonly CRYPTO_HELP
# Suites que ningun perfil de Fedora (ni LEGACY) admite nunca
readonly CRYPTO_WEAK_SUITES='RC4|3DES|DES|NULL|EXP|MD5|RC2|IDEA|SEED'

# usage: crypto_policy_name -> politica efectiva (DEFAULT, FUTURE, FIPS,
# DEFAULT:NO-SHA1...). En vivo manda el comando; con --root (imagen, tests) el
# binario del anfitrion no dice nada, asi que se lee el fichero de la raiz.
crypto_policy_name() {
  local out file
  if is_live_system && command -v update-crypto-policies >/dev/null 2>&1; then
    out=$(update-crypto-policies --show 2>/dev/null) || out=''
    if [[ -n "$out" ]]; then
      printf '%s\n' "$out"
      return 0
    fi
  fi
  for file in /etc/crypto-policies/config /etc/crypto-policies/state/current; do
    file=$(sysroot_path "$file")
    [[ -r "$file" ]] || continue
    out=$(head -n1 -- "$file" | tr -d '[:space:]')
    if [[ -n "$out" ]]; then
      printf '%s\n' "$out"
      return 0
    fi
  done
}

# usage: crypto_policy_installed -> 0 si hay crypto-policies y una politica
crypto_policy_installed() {
  [[ -d "$(sysroot_path "$CRYPTO_DIR")" && -n "$(crypto_policy_name)" ]]
}

# usage: crypto_policy_base NOMBRE -> nombre sin subpoliticas, en mayusculas
crypto_policy_base() {
  local name=${1%%:*}
  printf '%s\n' "${name^^}"
}

# usage: crypto_has_sub NOMBRE SUBPOLITICA -> 0 si la politica la lleva
crypto_has_sub() {
  local subs=${1#*:}
  [[ "$1" == *:* ]] || return 1
  [[ ":${subs^^}:" == *":${2^^}:"* ]]
}

# usage: crypto_without_lax NOMBRE -> ":SUB:SUB" con las subpoliticas de
# NOMBRE que no aflojan nada (vacio si no queda ninguna)
crypto_without_lax() {
  local part sub out=''
  local -a parts=()
  [[ "$1" == *:* ]] || return 0
  IFS=: read -ra parts <<<"${1#*:}"
  for part in "${parts[@]}"; do
    for sub in "${CRYPTO_LAX_SUBPOLICIES[@]}"; do
      [[ "${part^^}" != "$sub" ]] || continue 2
    done
    out+=":$part"
  done
  printf '%s' "$out"
}

# usage: crypto_describe NOMBRE ->"PARTE: que hace" de la base y de cada
# subpolitica de NOMBRE
crypto_describe() {
  local part
  local -a parts=()
  IFS=: read -ra parts <<<"${1^^}"
  for part in "${parts[@]}"; do
    printf '%s: %s\n' "$part" "${CRYPTO_HELP[$part]:-politica o modulo propio (mira /etc/crypto-policies/policies)}"
  done
}

# usage: crypto_guide NOMBRE -> INFO con las opciones utiles a partir de la
# politica actual y las ordenes para ponerlas, comprobarlas y deshacerlas
crypto_guide() {
  local name=$1 base keep line nosha1='' cbc=''
  base=$(crypto_policy_base "$name")
  # las propuestas parten de lo que ya hay (menos lo que afloja), nunca de
  # menos: con DEFAULT:NO-SHA1 no se propone volver a DEFAULT
  if [[ "$base" == DEFAULT || "$base" == FUTURE ]]; then
    keep=$base$(crypto_without_lax "$name")
  else
    base=DEFAULT keep=DEFAULT
  fi
  if [[ "$base" != FUTURE ]]; then
    crypto_has_sub "$name" NO-SHA1 || nosha1=$keep:NO-SHA1
    crypto_has_sub "$name" NO-HMAC-SHA1 || cbc=${nosha1:-$keep}:NO-HMAC-SHA1
  fi
  report_info "que hace la politica actual:"
  while IFS= read -r line; do report_detail '%s' "$line"; done < <(crypto_describe "$name")
  report_info "para endurecerla (se combinan con dos puntos; elige segun lo que uses):"
  if [[ "$base" != FUTURE ]]; then
    crypto_has_sub "$name" NO-SHA1 || report_detail 'NO-SHA1: %s' "${CRYPTO_HELP[NO-SHA1]}"
    crypto_has_sub "$name" NO-HMAC-SHA1 || report_detail 'NO-HMAC-SHA1: %s' "${CRYPTO_HELP[NO-HMAC-SHA1]}"
    report_detail 'FUTURE: %s' "${CRYPTO_HELP[FUTURE]}"
  else
    report_detail 'FUTURE ya quita SHA-1 y CBC-SHA1; no hay nada mas estricto de serie salvo FIPS'
  fi
  report_info "ordenes (como root; la politica vive en /etc, tambien en Silverblue y Kinoite, y aguanta las actualizaciones):"
  if [[ -n "$nosha1" ]]; then
    report_detail 'quitar SHA-1:   update-crypto-policies --set %s   (o: fedsec install --apply --crypto-policy %s crypto, que comprueba OpenSSL y sshd)' "$nosha1" "$nosha1"
  fi
  [[ -z "$cbc" ]] || report_detail 'y CBC-SHA1:     update-crypto-policies --set %s' "$cbc"
  report_detail 'ver la actual:  update-crypto-policies --show'
  report_detail 'volver atras:   update-crypto-policies --set %s' "${name:-DEFAULT}"
  report_detail 'entra al reiniciar (o al reiniciar cada programa: sshd, el navegador, dnf la coge en la siguiente orden)'
}

# usage: crypto_policy_strict NOMBRE -> 0 si es DEFAULT o mas estricta
crypto_policy_strict() {
  local sub
  case "$(crypto_policy_base "$1")" in
    DEFAULT | FUTURE | FIPS) ;;
    *) return 1 ;;
  esac
  for sub in "${CRYPTO_LAX_SUBPOLICIES[@]}"; do
    [[ ":${1#*:}:" != *":$sub:"* ]] || return 1
  done
  return 0
}

# usage: crypto_backend_file NOMBRE -> ruta del back-end (sin SYSROOT)
crypto_backend_file() {
  printf '%s/%s.config\n' "$CRYPTO_BACKENDS" "$1"
}

# usage: crypto_backend_ok NOMBRE -> 0 si el back-end existe y no esta vacio.
# Son enlaces absolutos a /usr/share/crypto-policies/<POLITICA>/: con --root el
# enlace apuntaria al anfitrion, asi que se resuelve tambien dentro de la raiz.
crypto_backend_ok() {
  local file target
  file=$(sysroot_path "$(crypto_backend_file "$1")")
  [[ -e "$file" ]] || return 1
  [[ -s "$file" ]] && return 0
  [[ -L "$file" ]] || return 1
  target=$(readlink -- "$file")
  [[ "$target" == /* ]] && [[ -s "$(sysroot_path "$target")" ]]
}

# usage: crypto_resolve_link RUTA -> RUTA con el enlace resuelto DENTRO de la
# raiz auditada (un enlace absoluto de una imagen apunta a la imagen, no al
# anfitrion). Deja RUTA tal cual si no es un enlace.
crypto_resolve_link() {
  local file=$1 target
  [[ -L "$file" ]] || {
    printf '%s\n' "$file"
    return 0
  }
  target=$(readlink -- "$file")
  if [[ "$target" == /* ]]; then
    printf '%s\n' "$(sysroot_path "$target")"
  else
    printf '%s\n' "$(dirname -- "$file")/$target"
  fi
}

# usage: crypto_openssl_reads_policy -> 0 si el openssl.cnf de la raiz incluye
# el back-end de la politica (sin esa linea, OpenSSL no aplica nada)
crypto_openssl_reads_policy() {
  local file
  file=$(crypto_resolve_link "$(sysroot_path "$CRYPTO_OPENSSL_CONF")")
  [[ -r "$file" ]] || return 1
  # con y sin "=": el original de Fedora lo escribe ".include = /etc/..."
  grep -qE "^[[:space:]]*\.include[[:space:]]*=?[[:space:]]*$CRYPTO_BACKENDS/opensslcnf\.config" "$file"
}

# usage: crypto_env_re -> regex de las variables que desvian TLS
crypto_env_re() {
  local var re=''
  for var in "${CRYPTO_ENV_VARS[@]}"; do
    re+="${re:+|}$var"
  done
  printf '^(%s)[[:space:]]*=' "$re"
}

# usage: crypto_lax_env -> "fichero: VARIABLE=valor" de cada variable de
# /etc/profile.d/*.sh o /etc/environment que saca TLS de /etc/pki.
crypto_lax_env() {
  local dir file re
  local -a files=()
  dir=$(sysroot_path /etc/profile.d)
  for file in "$dir"/*.sh "$(sysroot_path /etc/environment)"; do
    [[ -r "$file" ]] && files+=("$file")
  done
  ((${#files[@]})) || return 0
  re=$(crypto_env_re)
  VARRE="$re" ROOT="$FEDSEC_SYSROOT" awk '
    BEGIN { re = ENVIRON["VARRE"]; root = ENVIRON["ROOT"] }
    {
      line = $0
      sub(/^[[:space:]]+/, "", line)
      sub(/^export[[:space:]]+/, "", line)
      if (line !~ re) next
      i = index(line, "=")
      var = substr(line, 1, i - 1)
      val = substr(line, i + 1)
      sub(/[[:space:]]*#.*/, "", val)
      gsub(/["\047]/, "", val)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", val)
      # vacio o "$OTRA": se resuelve al arrancar la sesion, aqui no se sabe
      if (val == "" || val ~ /^\$/) next
      if (val ~ /^\/etc\/pki\//) next
      name = FILENAME
      if (root != "" && index(name, root) == 1) {
        name = substr(name, length(root) + 1)
      }
      print name ": " var "=" val
    }' "${files[@]}"
}

# usage: crypto_anchors_unowned -> anclas de /etc/pki/ca-trust/source/anchors
# que no vienen de un paquete rpm (anadidas a mano)
crypto_anchors_unowned() {
  local dir file owner
  dir=$(sysroot_path /etc/pki/ca-trust/source/anchors)
  [[ -d "$dir" ]] || return 0
  for file in "$dir"/*; do
    [[ -e "$file" ]] || continue
    # LC_ALL=C: pkg_owner reconoce el "not owned" de rpm en ingles
    owner=$(LC_ALL=C pkg_owner "/etc/pki/ca-trust/source/anchors/${file##*/}")
    [[ "$owner" == - ]] || continue
    printf '%s\n' "${file#"$FEDSEC_SYSROOT"}"
  done
}

# usage: crypto_openssl_suites [PROTOCOLO] -> suites que ofrece la politica
# efectiva, una por linea. Falla igual que openssl (solo en vivo: es el
# binario el que aplica la politica).
crypto_openssl_suites() {
  local out rc=0
  local -a args=(-s)
  [[ -n "${1:-}" ]] && args+=("$1")
  out=$(openssl ciphers "${args[@]}" 2>/dev/null) || rc=$?
  ((rc == 0)) || return "$rc"
  tr ':' '\n' <<<"$out" | sed '/^$/d'
}

# usage: crypto_openssl_audit [POLITICA_BASE] -> politica TLS efectiva de OpenSSL
crypto_openssl_audit() {
  local base=${1:-} suites proto old weak cbc
  if ! command -v openssl >/dev/null 2>&1; then
    report_skip "openssl no instalado: no se puede probar la politica TLS efectiva"
    return 0
  fi
  if ! suites=$(crypto_openssl_suites); then
    report_fail "openssl ciphers -s falla: la politica deja a OpenSSL sin poder crear un contexto TLS (fallan dnf, curl y todo lo que use OpenSSL)"
    return 0
  fi
  if [[ -z "$suites" ]]; then
    report_fail "openssl ciphers -s no ofrece ninguna suite: la politica deja OpenSSL sin TLS"
    return 0
  fi
  # TLS 1.0/1.1: el comando puede fallar (OpenSSL moderno ya no las tiene) o no
  # listar nada; en ambos casos no estan disponibles
  for proto in tls1 tls1_1; do
    old=$(crypto_openssl_suites "-$proto")
    if [[ -n "$old" ]]; then
      report_fail "la politica permite TLS ${proto#tls}: $(head -n3 <<<"$old" | paste -sd,) (usa DEFAULT o mas estricta)"
      break
    fi
  done
  weak=$(grep -E "$CRYPTO_WEAK_SUITES" <<<"$suites" | paste -sd, -) || true
  if [[ -n "$weak" ]]; then
    report_fail "suites debiles en la politica efectiva: $weak (RC4/3DES/DES/NULL/EXPORT/MD5 vienen de una politica LEGACY)"
  else
    report_pass "openssl ciphers -s: $(wc -l <<<"$suites") suites, sin RC4, 3DES, DES, NULL ni MD5"
  fi
  # CBC-SHA1: DEFAULT lo conserva por compatibilidad; FUTURE y FIPS no
  cbc=$(grep -E -- '-SHA$' <<<"$suites" | paste -sd, -) || true
  if [[ -n "$cbc" ]]; then
    if [[ "$base" == FUTURE || "$base" == FIPS ]]; then
      report_warn "la politica $base no deberia ofrecer suites CBC-SHA1 y ofrece: $cbc"
    else
      report_info "quedan suites CBC-SHA1 ($cbc): es el compromiso de DEFAULT; las quitan la subpolitica NO-HMAC-SHA1 (DEFAULT:NO-HMAC-SHA1) o FUTURE"
    fi
  fi
}

# usage: crypto_anchors_audit -> anclas de confianza que no vienen de un rpm
crypto_anchors_audit() {
  local unowned
  unowned=$(crypto_anchors_unowned)
  if [[ -n "$unowned" ]]; then
    report_warn "anclas de confianza anadidas a mano (no vienen de un paquete rpm: cualquiera que pueda escribir ahi se hace pasar por cualquier sitio):"
    indent_lines <<<"$unowned"
  else
    report_pass "sin anclas anadidas a mano en /etc/pki/ca-trust/source/anchors"
  fi
}

# usage: crypto_trust_audit -> almacen de confianza efectivo (necesita p11-kit
# y el sistema en marcha: trust lee lo extraido por ca-trust)
crypto_trust_audit() {
  local count
  if ! command -v trust >/dev/null 2>&1; then
    report_skip "trust no instalado (paquete p11-kit): no se puede contar el almacen efectivo"
    return 0
  fi
  if ! count=$(trust list --filter=ca-anchors 2>/dev/null | grep -c '^pkcs11:id='); then
    report_warn "trust list --filter=ca-anchors falla: el almacen de confianza no se puede leer"
  else
    report_pass "almacen de confianza legible: $count anclas de CA"
  fi
}

# usage: crypto_audit -> seccion "Criptografia (crypto-policies)" del informe
crypto_audit() {
  local name base backend lax out
  local -a missing=()
  section "Criptografia (crypto-policies)"
  if ! crypto_policy_installed; then
    report_fail "no hay crypto-policies (/etc/crypto-policies/config): sin politica de sistema cada programa usa la suya (TLS 1.0/1.1, SHA-1, RC4). Instala el paquete crypto-policies"
    return 0
  fi
  name=$(crypto_policy_name)
  base=$(crypto_policy_base "$name")
  if crypto_policy_strict "$name"; then
    report_pass "politica del sistema: $name (DEFAULT o mas estricta)"
  elif [[ "$base" == LEGACY ]]; then
    report_warn "politica del sistema: $name (LEGACY admite TLS 1.0/1.1, 3DES y suites CBC antiguas): update-crypto-policies --set DEFAULT"
  elif [[ "$base" == DEFAULT || "$base" == FUTURE || "$base" == FIPS ]]; then
    for lax in "${CRYPTO_LAX_SUBPOLICIES[@]}"; do
      crypto_has_sub "$name" "$lax" || continue
      report_warn "politica del sistema: $name ($lax afloja la base: ${CRYPTO_HELP[$lax]}): quitala con update-crypto-policies --set ${name%%:*}$(crypto_without_lax "$name")"
    done
  else
    report_warn "politica del sistema: $name (no es DEFAULT ni mas estricta): update-crypto-policies --set DEFAULT"
  fi

  # Lo que hace que la politica llegue de verdad a OpenSSL
  if crypto_openssl_reads_policy; then
    report_pass "$CRYPTO_OPENSSL_CONF carga $CRYPTO_BACKENDS/opensslcnf.config (la seccion efectiva es [crypto_policy])"
  else
    report_fail "$CRYPTO_OPENSSL_CONF no incluye $CRYPTO_BACKENDS/opensslcnf.config: OpenSSL no aplica la politica del sistema"
  fi
  if [[ -e "$(sysroot_path "$CRYPTO_OLD_DROPIN")" ]]; then
    report_info "queda $CRYPTO_OLD_DROPIN de la version Slackware: aqui no se carga nunca y no hace nada; borralo (la politica va por crypto-policies)"
  fi

  # Back-ends: sin el suyo, ese programa se queda sin politica
  for backend in "${CRYPTO_KEY_BACKENDS[@]}"; do
    crypto_backend_ok "$backend" || missing+=("$(crypto_backend_file "$backend")")
  done
  if ((${#missing[@]} == 0)); then
    report_pass "back-ends presentes: $(printf '%s, ' "${CRYPTO_KEY_BACKENDS[@]}" | sed 's/, $//') (sshd, GnuTLS y NSS siguen la politica)"
  else
    for out in "${missing[@]}"; do
      if [[ "$out" == *opensslcnf.config ]]; then
        report_fail "falta el back-end $out: OpenSSL (dnf, curl, ssh) se queda sin politica"
      else
        report_warn "falta el back-end $out: el programa que lo lee se queda con su propia politica"
      fi
    done
  fi

  # Variables de entorno que anulan la politica sin tocar la politica
  lax=$(crypto_lax_env)
  if [[ -n "$lax" ]]; then
    report_warn "variables de entorno que sacan TLS de /etc/pki (la politica deja de aplicarse en esas sesiones):"
    indent_lines <<<"$lax"
  else
    report_pass "ningun /etc/profile.d/*.sh ni /etc/environment desvia OPENSSL_CONF, SSL_CERT_*, CURL_CA_BUNDLE ni GIT_SSL_CAINFO"
  fi

  # Anclas anadidas a mano: se ven en los ficheros, tambien con --root
  crypto_anchors_audit

  if is_live_system; then
    crypto_openssl_audit "$base"
    crypto_trust_audit
    if command -v update-crypto-policies >/dev/null 2>&1; then
      # --check compara la politica configurada con los back-ends generados
      if out=$(update-crypto-policies --check 2>&1 >/dev/null); then
        report_pass "update-crypto-policies --check: los back-ends corresponden a $name"
      else
        report_warn "update-crypto-policies --check: ${out:-los back-ends no corresponden a $name}; regenera con update-crypto-policies --set $name"
      fi
    fi
  else
    report_skip "--root: openssl, trust y update-crypto-policies solo se prueban en el sistema en marcha; aqui se revisan los ficheros"
  fi

  crypto_guide "$name"
  report_info "nada que anadir en $CRYPTO_DIR/local.d:el back-end de OpenSSL ya fija TLS 1.2-1.3, SECLEVEL=2 y firmas modernas, y lo ahi anadido cae al final del fichero generado (dentro de [evp_properties])"
}

# usage: crypto_apply [--apply] [POLITICA] -> NO cambia la politica por su
# cuenta: sin --apply solo explica que haria update-crypto-policies --set
# (FUTURE por defecto) y que puede romper. Con --apply la cambia y comprueba
# que OpenSSL sigue cargando y sshd sigue validando.
crypto_apply() {
  local apply=0 policy=FUTURE name sshd_ok=0 reason line
  while (($#)); do
    case "$1" in
      --apply) apply=1 ;;
      -*) die "opcion desconocida para crypto: $1" ;;
      *) policy=$1 ;;
    esac
    shift
  done
  name=$(crypto_policy_name)
  if [[ "$name" == "$policy" ]]; then
    log_info "la politica ya es $name: no hay nada que cambiar"
    return 0
  fi
  log_info "politica actual: ${name:-ninguna}; fedsec no la cambia por su cuenta."
  log_info "propuesta: update-crypto-policies --set $policy"
  while IFS= read -r line; do log_info "  - $line"; done < <(crypto_describe "$policy")
  if [[ "$(crypto_policy_base "$policy")" == FUTURE ]]; then
    log_info "  - FUTURE: SECLEVEL=3, RSA y DH de 3072 bits como minimo, sin intercambio"
    log_info "    RSA estatico, sin CBC y sin AES-128 en TLS 1.2"
    log_info "  - rompe certificados RSA de 2048 bits (NAS, routers, servicios de tu red),"
    log_info "    servidores y dispositivos viejos, VPN de OpenVPN antiguas y contenedores"
    log_info "    con imagenes antiguas (RHEL 7, Java 8)"
    log_info "  - termino medio sin subir el tamano de clave: DEFAULT:NO-SHA1:NO-HMAC-SHA1"
    log_info "    (de serie: sin SHA-1 ni CBC-SHA1). Para quitar tambien el RSA estatico,"
    log_info "    un submodulo propio $CRYPTO_DIR/policies/modules/NO-RSAKX.pmod con"
    log_info "    'key_exchange = -RSA' y --set DEFAULT:NO-SHA1:NO-HMAC-SHA1:NO-RSAKX"
  fi
  log_info "  comprueba antes 'fedsec audit --only crypto' y ten a mano la vuelta atras"
  log_info "  (update-crypto-policies --set ${name:-DEFAULT}); entra al reiniciar (o al"
  log_info "  reiniciar cada programa) y en Silverblue/Kinoite tambien aguanta las actualizaciones"
  if ((!apply)); then
    log_info "no se cambia nada. Para aplicarlo: fedsec install --apply --crypto-policy $policy crypto"
    return 0
  fi
  is_live_system || die "no se puede cambiar la politica de un --root: hazlo en el sistema en marcha"
  require_root_for_live
  command -v update-crypto-policies >/dev/null 2>&1 ||
    die "update-crypto-policies no esta instalado (paquete crypto-policies)"
  # sshd puede validar antes y dejar de validar despues: solo se avisa del
  # cambio si antes validaba (si no, el fallo es suyo y no de la politica)
  if command -v sshd >/dev/null 2>&1 && sshd -t >/dev/null 2>&1; then
    sshd_ok=1
  fi
  log_info "aplicando: update-crypto-policies --set $policy"
  update-crypto-policies --set "$policy" || die "update-crypto-policies --set $policy ha fallado"
  # /etc/crypto-policies lo leen sshd y los servicios al arrancar: contexto
  relabel /etc/crypto-policies/config /etc/crypto-policies/back-ends
  if command -v openssl >/dev/null 2>&1 && ! reason=$(openssl ciphers -s 2>&1 >/dev/null); then
    log_error "la politica $policy deja a OpenSSL sin poder crear un contexto TLS ($reason)"
    die "revierte ya: update-crypto-policies --set ${name:-DEFAULT}"
  fi
  if ((sshd_ok)) && ! sshd -t >/dev/null 2>&1; then
    die "sshd ya no valida su configuracion con $policy: revierte con update-crypto-policies --set ${name:-DEFAULT} antes de reiniciarlo"
  fi
  log_info "politica aplicada: $(crypto_policy_name); OpenSSL carga y sshd valida su configuracion"
}
