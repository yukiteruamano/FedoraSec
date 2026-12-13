# shellcheck shell=bash
# Tests de la politica criptografica (lib/fedora/cryptopolicy.sh). Todo contra
# raices falsas: no se ejecuta ni openssl ni update-crypto-policies de verdad
# (con FEDSEC_SYSROOT esos caminos quedan detras de is_live_system).
# Lo carga run.sh. Funciones: test_crypto_*

# usage: crypto_root NOMBRE [POLITICA] -> raiz con crypto-policies completa
crypto_root() {
  local root="$WORK/crypto-$1" policy=${2:-DEFAULT} b
  rm -rf "$root"
  mkdir -p "$root/etc/crypto-policies/back-ends" "$root/etc/pki/tls" "$root/etc/profile.d"
  printf '%s\n' "$policy" >"$root/etc/crypto-policies/config"
  for b in opensslcnf gnutls nss opensshserver; do
    printf 'TLS.MinProtocol = TLSv1.2\n' >"$root/etc/crypto-policies/back-ends/$b.config"
  done
  printf '[ ssl_module ]\nsystem_default = crypto_policy\n\n[ crypto_policy ]\n.include = /etc/crypto-policies/back-ends/opensslcnf.config\n' \
    >"$root/etc/pki/tls/openssl.cnf"
  printf '%s\n' "$root"
}

test_crypto_sin_crypto_policies() {
  local root="$WORK/crypto-nada" out
  mkdir -p "$root/etc"
  out=$(FEDSEC_SYSROOT=$root crypto_audit)
  assert_contains "crypto: sin crypto-policies => FAIL" \
    "[FAIL] no hay crypto-policies (/etc/crypto-policies/config)" "$out"
}

test_crypto_politica_default() {
  local root out
  root=$(crypto_root default DEFAULT)
  out=$(FEDSEC_SYSROOT=$root crypto_audit)
  assert_contains "crypto: DEFAULT => PASS" "[PASS] politica del sistema: DEFAULT (DEFAULT o mas estricta)" "$out"
  assert_contains "crypto: DEFAULT carga el back-end en openssl.cnf" \
    "[PASS] /etc/pki/tls/openssl.cnf carga /etc/crypto-policies/back-ends/opensslcnf.config" "$out"
  assert_contains "crypto: DEFAULT con los cuatro back-ends" \
    "[PASS] back-ends presentes: opensslcnf, gnutls, nss, opensshserver" "$out"
  assert_eq "crypto: DEFAULT sin WARN ni FAIL" "0 0" \
    "$(grep -c WARN <<<"$out" || true) $(grep -c FAIL <<<"$out" || true)"
  assert_contains "crypto: --root omite lo que solo se prueba en vivo" \
    "[SKIP] --root: openssl, trust y update-crypto-policies" "$out"
}

test_crypto_politica_estricta() {
  local root out
  root=$(crypto_root future FUTURE)
  out=$(FEDSEC_SYSROOT=$root crypto_audit)
  assert_contains "crypto: FUTURE => PASS" "[PASS] politica del sistema: FUTURE" "$out"
  printf 'FIPS\n' >"$root/etc/crypto-policies/config"
  out=$(FEDSEC_SYSROOT=$root crypto_audit)
  assert_contains "crypto: FIPS => PASS" "[PASS] politica del sistema: FIPS" "$out"
  printf 'DEFAULT:FEDORA32\n' >"$root/etc/crypto-policies/config"
  out=$(FEDSEC_SYSROOT=$root crypto_audit)
  assert_contains "crypto: DEFAULT:FEDORA32 => PASS" "[PASS] politica del sistema: DEFAULT:FEDORA32" "$out"
}

test_crypto_politica_legacy() {
  local root out
  root=$(crypto_root legacy LEGACY)
  out=$(FEDSEC_SYSROOT=$root crypto_audit)
  assert_contains "crypto: LEGACY => WARN" "[WARN] politica del sistema: LEGACY" "$out"
  assert_contains "crypto: LEGACY pide la orden" "update-crypto-policies --set DEFAULT" "$out"
}

test_crypto_subpolitica_que_afloja() {
  local root out
  root=$(crypto_root adsupport 'DEFAULT:AD-SUPPORT')
  out=$(FEDSEC_SYSROOT=$root crypto_audit)
  assert_contains "crypto: DEFAULT:AD-SUPPORT => WARN" "[WARN] politica del sistema: DEFAULT:AD-SUPPORT" "$out"
  assert_contains "crypto: la subpolitica afloja la base" "AD-SUPPORT afloja la base" "$out"
  assert_contains "crypto: AD-SUPPORT es RC4 y MD5 en Kerberos" "vuelven RC4 y MD5 en Kerberos" "$out"
  assert_contains "crypto: quitarla deja la base" "quitala con update-crypto-policies --set DEFAULT" "$out"
  # SHA1 vuelve a admitir firmas SHA-1: afloja; NO-SHA1 se conserva al quitarla
  printf 'DEFAULT:NO-SHA1:SHA1\n' >"$root/etc/crypto-policies/config"
  out=$(FEDSEC_SYSROOT=$root crypto_audit)
  assert_contains "crypto: la subpolitica SHA1 => WARN" "(SHA1 afloja la base: vuelve a admitir firmas SHA-1" "$out"
  assert_contains "crypto: al quitarla se conservan las demas" "update-crypto-policies --set DEFAULT:NO-SHA1" "$out"
}

test_crypto_explica_las_opciones() {
  local root out
  root=$(crypto_root guia DEFAULT)
  out=$(FEDSEC_SYSROOT=$root crypto_audit)
  assert_contains "crypto: explica la politica actual" "DEFAULT: lo de serie: TLS 1.2 y 1.3" "$out"
  assert_contains "crypto: explica NO-SHA1 y lo que rompe" "NO-SHA1: quita SHA-1 de hashes y firmas en todo" "$out"
  assert_contains "crypto: explica NO-HMAC-SHA1" "NO-HMAC-SHA1: quita HMAC-SHA1" "$out"
  assert_contains "crypto: la orden para quitar SHA-1" "quitar SHA-1:   update-crypto-policies --set DEFAULT:NO-SHA1" "$out"
  assert_contains "crypto: la misma orden con fedsec" "fedsec install --apply --crypto-policy DEFAULT:NO-SHA1 crypto" "$out"
  assert_contains "crypto: como volver atras" "volver atras:   update-crypto-policies --set DEFAULT" "$out"
  assert_contains "crypto: cuando entra en vigor" "entra al reiniciar" "$out"

  # con NO-SHA1 puesta ya no se propone, y se explica lo que hace
  printf 'DEFAULT:NO-SHA1\n' >"$root/etc/crypto-policies/config"
  out=$(FEDSEC_SYSROOT=$root crypto_audit)
  assert_contains "crypto: DEFAULT:NO-SHA1 => PASS" "[PASS] politica del sistema: DEFAULT:NO-SHA1" "$out"
  assert_eq "crypto: NO-SHA1 puesta no se vuelve a proponer" 0 "$(grep -c 'quitar SHA-1:' <<<"$out" || true)"
  assert_contains "crypto: describe cada parte de la politica" "NO-SHA1: quita SHA-1" "$out"
  assert_contains "crypto: aun se propone NO-HMAC-SHA1" "DEFAULT:NO-SHA1:NO-HMAC-SHA1" "$out"
  assert_contains "crypto: volver atras es la actual" "volver atras:   update-crypto-policies --set DEFAULT:NO-SHA1" "$out"

  printf 'FUTURE\n' >"$root/etc/crypto-policies/config"
  out=$(FEDSEC_SYSROOT=$root crypto_audit)
  assert_contains "crypto: FUTURE ya lo quita todo" "FUTURE ya quita SHA-1 y CBC-SHA1" "$out"
  assert_eq "crypto: con FUTURE no se propone NO-SHA1" 0 "$(grep -c 'NO-SHA1' <<<"$out" || true)"
}

test_crypto_apply_explica_la_politica() {
  local root out
  root=$(crypto_root apply-sha1 DEFAULT)
  out=$(FEDSEC_SYSROOT=$root crypto_apply DEFAULT:NO-SHA1 2>&1)
  assert_contains "crypto_apply: la orden de NO-SHA1" "update-crypto-policies --set DEFAULT:NO-SHA1" "$out"
  assert_contains "crypto_apply: explica la subpolitica" "NO-SHA1: quita SHA-1 de hashes y firmas" "$out"
  assert_contains "crypto_apply: como aplicarlo" "fedsec install --apply --crypto-policy DEFAULT:NO-SHA1 crypto" "$out"
  assert_eq "crypto_apply: sin FUTURE no habla de RSA de 2048" 0 "$(grep -c 'rompe certificados RSA de 2048' <<<"$out" || true)"
}

test_crypto_backend_ausente() {
  local root out
  root=$(crypto_root backend DEFAULT)
  rm "$root/etc/crypto-policies/back-ends/nss.config"
  out=$(FEDSEC_SYSROOT=$root crypto_audit)
  assert_contains "crypto: back-end nss ausente => WARN" \
    "[WARN] falta el back-end /etc/crypto-policies/back-ends/nss.config" "$out"
  # vacio es como si faltara
  : >"$root/etc/crypto-policies/back-ends/opensslcnf.config"
  out=$(FEDSEC_SYSROOT=$root crypto_audit)
  assert_contains "crypto: back-end opensslcnf vacio => FAIL" \
    "[FAIL] falta el back-end /etc/crypto-policies/back-ends/opensslcnf.config" "$out"
}

test_crypto_backend_enlace_dentro_de_root() {
  local root out
  root=$(crypto_root enlace DEFAULT)
  mkdir -p "$root/usr/share/crypto-policies/DEFAULT"
  printf 'TLS.MinProtocol = TLSv1.2\n' >"$root/usr/share/crypto-policies/DEFAULT/nss.txt"
  rm "$root/etc/crypto-policies/back-ends/nss.config"
  ln -s /usr/share/crypto-policies/DEFAULT/nss.txt "$root/etc/crypto-policies/back-ends/nss.config"
  out=$(FEDSEC_SYSROOT=$root crypto_audit)
  assert_contains "crypto: un back-end enlazado a la raiz cuenta como presente" \
    "[PASS] back-ends presentes: opensslcnf, gnutls, nss, opensshserver" "$out"
}

test_crypto_openssl_lee_la_politica() {
  local root out
  root=$(crypto_root nopolitica DEFAULT)
  printf '[ ssl_module ]\nsystem_default = system_default_sect\n\n[ system_default_sect ]\nMinProtocol = TLSv1.2\n' \
    >"$root/etc/pki/tls/openssl.cnf"
  out=$(FEDSEC_SYSROOT=$root crypto_audit)
  assert_contains "crypto: openssl.cnf sin el back-end => FAIL" \
    "[FAIL] /etc/pki/tls/openssl.cnf no incluye /etc/crypto-policies/back-ends/opensslcnf.config" "$out"
  # /etc/ssl/openssl.cnf es un enlace absoluto: dentro de --root apunta a la raiz
  mkdir -p "$root/etc/ssl"
  ln -s /etc/pki/tls/openssl.cnf "$root/etc/ssl/openssl.cnf"
  printf '[ crypto_policy ]\n.include = /etc/crypto-policies/back-ends/opensslcnf.config\n' \
    >"$root/etc/pki/tls/openssl.cnf"
  out=$(FEDSEC_SYSROOT=$root crypto_audit)
  assert_contains "crypto: el enlace /etc/ssl/openssl.cnf se resuelve en la raiz => PASS" \
    "[PASS] /etc/pki/tls/openssl.cnf carga" "$out"
}

test_crypto_dropin_antiguo_no_hace_nada() {
  local root out
  root=$(crypto_root viejo DEFAULT)
  mkdir -p "$root/etc/ssl/openssl.cnf.d"
  printf '[ system_default_sect ]\nMinProtocol = TLSv1.2\n' >"$root/etc/ssl/openssl.cnf.d/50-hardening.cnf"
  out=$(FEDSEC_SYSROOT=$root crypto_audit)
  assert_contains "crypto: el drop-in de Slackware se senala como no-op" \
    "[INFO] queda /etc/ssl/openssl.cnf.d/50-hardening.cnf de la version Slackware" "$out"
}

test_crypto_env_laxante() {
  local root out
  root=$(crypto_root env DEFAULT)
  printf 'export SSL_CERT_FILE=/etc/ssl/certs/vieja.crt\n' >"$root/etc/profile.d/99-viejo.sh"
  printf 'SSL_CERT_FILE=/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem\n' >>"$root/etc/profile.d/99-viejo.sh"
  printf 'export GIT_SSL_CAINFO=/opt/git/ca.pem\n' >"$root/etc/environment"
  out=$(FEDSEC_SYSROOT=$root crypto_audit)
  assert_contains "crypto: SSL_CERT_FILE fuera de /etc/pki => WARN" \
    "[WARN] variables de entorno que sacan TLS de /etc/pki" "$out"
  assert_contains "crypto: se dice de que fichero y que variable" \
    "/etc/profile.d/99-viejo.sh: SSL_CERT_FILE=/etc/ssl/certs/vieja.crt" "$out"
  assert_contains "crypto: /etc/environment tambien" \
    "/etc/environment: GIT_SSL_CAINFO=/opt/git/ca.pem" "$out"
  assert_eq "crypto: el valor legitimo de /etc/pki no se avisa" 0 \
    "$(grep -c 'tls-ca-bundle' <<<"$out" || true)"
  rm "$root/etc/profile.d/99-viejo.sh" "$root/etc/environment"
  printf 'export SSL_CERT_DIR=/etc/pki/tls/certs\n' >"$root/etc/profile.d/99-pki.sh"
  out=$(FEDSEC_SYSROOT=$root crypto_audit)
  assert_contains "crypto: sin variables laxantes => PASS" \
    "[PASS] ningun /etc/profile.d/*.sh ni /etc/environment desvia" "$out"
}

test_crypto_anclas_a_mano() {
  local root out
  root=$(crypto_root anclas DEFAULT)
  # pkg_owner necesita rpm; sin el la respuesta es "?" y no se avisa
  command -v rpm >/dev/null 2>&1 || return 0
  mkdir -p "$root/etc/pki/ca-trust/source/anchors"
  printf 'x\n' >"$root/etc/pki/ca-trust/source/anchors/propia.crt"
  out=$(FEDSEC_SYSROOT=$root crypto_audit)
  assert_contains "crypto: un ancla sin paquete rpm => WARN" \
    "[WARN] anclas de confianza anadidas a mano" "$out"
  assert_contains "crypto: se nombra el ancla" "/etc/pki/ca-trust/source/anchors/propia.crt" "$out"
}

test_crypto_apply_no_cambia_nada_solo() {
  local root out rc=0
  root=$(crypto_root apply DEFAULT)
  out=$(FEDSEC_SYSROOT=$root crypto_apply 2>&1)
  assert_contains "crypto_apply: dice la orden, no la ejecuta" \
    "update-crypto-policies --set FUTURE" "$out"
  assert_contains "crypto_apply: avisa de lo que rompe" "rompe certificados RSA de 2048 bits" "$out"
  assert_contains "crypto_apply: propone el termino medio sin RSA estatico" "key_exchange = -RSA" "$out"
  assert_contains "crypto_apply: dice como aplicarlo de verdad" \
    "fedsec install --apply --crypto-policy FUTURE crypto" "$out"
  assert_contains "crypto_apply: sin --apply no toca nada" "no se cambia nada" "$out"
  assert_eq "crypto_apply: la politica sigue siendo la misma" DEFAULT \
    "$(cat "$root/etc/crypto-policies/config")"
  out=$(FEDSEC_SYSROOT=$root crypto_apply --apply FUTURE 2>&1) || rc=$?
  assert_eq "crypto_apply --apply: se niega con --root" 1 "$rc"
  assert_contains "crypto_apply --apply: lo explica" \
    "no se puede cambiar la politica de un --root" "$out"
  assert_eq "crypto_apply --apply: la politica no se ha tocado" DEFAULT \
    "$(cat "$root/etc/crypto-policies/config")"
}

test_crypto_no_hay_dropin_locald() {
  # Decision del traslado: en local.d no hay nada sensato que anadir (el
  # back-end ya lo fija todo y lo anadido cae en [evp_properties]).
  assert_eq "crypto: no se instala drop-in en /etc/crypto-policies/local.d" 0 \
    "$([[ -e $PROJECT/configs/opensslcnf-local.txt ]] && echo 1 || echo 0)"
  assert_eq "crypto: el modulo no menciona instalar en local.d" 0 \
    "$(grep -c 'local.d/00-fedsec' "$PROJECT/lib/fedora/cryptopolicy.sh" || true)"
}
