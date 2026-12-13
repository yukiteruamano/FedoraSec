# shellcheck shell=bash
# Paquetes y actualizaciones: dnf5/rpm en la tradicional y rpm-ostree/bootc en
# las de imagen. Todo es lectura: esta seccion no instala ni actualiza nada.
#
# Comprobado contra dnf5 5.4.9 (Fedora 45, lo que hay en el contenedor de
# desarrollo), porque no es lo que dicen las guias de dnf4:
#   - "advisory list --security-updates" NO existe: los avisos se piden con
#     "--security" y la severidad se lee de su columna Severity.
#     "--advisory-severities=critical" no descarta nada por si sola (pedir
#     critical devuelve tambien los Important).
#   - Los .repo no estan solo en /etc/yum.repos.d: reposdir por defecto es
#     /etc/yum.repos.d, /etc/distro.repos.d y /usr/share/dnf5/repos.d, y en
#     Fedora 45 los de Fedora viven en el ultimo (el primer directorio va vacio).
#   - Las claves no estan en /etc/pki/rpm-gpg sino en /usr/share/pki/rpm-gpg
#     (los .repo apuntan ahi con gpgkey=file://...).
#   - rpm no conserva el blob de firma de lo instalado: "rpm -q --qf %{SIGPGP}"
#     sale vacio para casi todos los paquetes, asi que rpmkeys --checksig solo
#     sirve sobre ficheros .rpm.

# Dias sin una transaccion de dnf5 a partir de los que se avisa
readonly DNF_MAX_AGE=30
# Lineas de deriva (rpm -Va) que se muestran antes de resumir el resto
readonly DNF_DRIFT_SHOW=10
# Lo que instala o cambia fedsec: rpm -Va lo marca como modificado y no es deriva
readonly DNF_DRIFT_IGNORE='(^|[[:space:]])(/etc/fedsec|/etc/sysctl\.d/90-local-sysctl\.conf|/etc/ssh/sshd_config\.d|/etc/sudoers\.d/50-fedsec)'

# usage: dnf_repo_files -> ficheros .repo que lee dnf5 (reposdir por defecto)
dnf_repo_files() {
  local dir
  for dir in /etc/yum.repos.d /etc/distro.repos.d /usr/share/dnf5/repos.d; do
    compgen -G "$(sysroot_path "$dir")/*.repo" || true
  done
}

# usage: dnf_repo_dump FICHERO -> "seccion<TAB>clave<TAB>valor" por cada clave.
# shell_conf_get no vale aqui: un .repo trae varias secciones (fedora.repo tiene
# fedora, fedora-debuginfo y fedora-source) y alli gana la ultima clave del
# fichero entero, no la de cada repo.
dnf_repo_dump() {
  awk '
    /^[[:space:]]*\[/ { s = $0; sub(/^[[:space:]]*\[/, "", s); sub(/\].*$/, "", s); next }
    /^[[:space:]]*[#;]/ || /^[[:space:]]*$/ { next }
    {
      i = index($0, "=")
      if (!i || s == "") next
      k = substr($0, 1, i - 1)
      v = substr($0, i + 1)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", k)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
      sub(/[[:space:]]+[#;].*$/, "", v)
      print s "\t" k "\t" v
    }' "$1"
}

# usage: packages_audit_repos -> gpgcheck y cifrado de cada repo activo
packages_audit_repos() {
  local conf main_gpg file sec key val id eff count=0
  local -a files=() order=() bad=() clear=()
  local -A gpg=() url=() on=() seen=() rel=()
  conf=$(sysroot_path /etc/dnf/dnf.conf)
  # dnf da gpgcheck=1 salvo que se diga otra cosa (dnf5.conf: gpgcheck, True)
  main_gpg=$(shell_conf_get "$conf" gpgcheck)
  [[ -n "$main_gpg" ]] || main_gpg=1

  mapfile -t files < <(dnf_repo_files)
  if ((${#files[@]} == 0)); then
    report_info "sin ficheros .repo en /etc/yum.repos.d, /etc/distro.repos.d ni /usr/share/dnf5/repos.d"
    return 0
  fi

  for file in "${files[@]}"; do
    while IFS=$'\t' read -r sec key val; do
      [[ -n "$sec" && "$sec" != main ]] || continue
      id="$file|$sec"
      if [[ -z "${seen[$id]+x}" ]]; then
        seen[$id]=1
        order+=("$id")
        rel[$id]="${file#"$FEDSEC_SYSROOT"}"
      fi
      case "${key,,}" in
        enabled) on[$id]="$val" ;;
        gpgcheck) gpg[$id]="$val" ;;
        baseurl | metalink | mirrorlist) url[$id]="$val" ;;
      esac
    done < <(dnf_repo_dump "$file")
  done

  for id in "${order[@]}"; do
    [[ "${on[$id]:-0}" == 1 || "${on[$id],,}" == true ]] || continue
    count=$((count + 1))
    eff=${gpg[$id]:-$main_gpg}
    case "${eff,,}" in
      0 | false | no) bad+=("$id") ;;
    esac
    case "${url[$id]:-}" in
      http://*) clear+=("$id") ;;
    esac
  done

  for id in "${bad[@]}"; do
    report_fail "repo ${id#*|} (${rel[$id]}): gpgcheck=0, dnf instalaria como root paquetes sin comprobar su firma (gpgcheck=1 en ese fichero)"
  done
  for id in "${clear[@]}"; do
    report_warn "repo ${id#*|} (${rel[$id]}): se descarga por http:// sin cifrar; con gpgcheck no pueden cambiarte los paquetes, pero si ocultarte actualizaciones (usa https://)"
  done
  if ((count == 0)); then
    report_info "ningun repo activo (enabled=1): dnf no instalara nada"
  elif ((${#bad[@]} == 0 && ${#clear[@]} == 0)); then
    report_pass "repos activos: $count, todos con gpgcheck=1 y por https"
  fi
}

# usage: packages_audit_keys -> anclas de confianza de rpm y firmas de la cache
packages_audit_keys() {
  local dir keyfile imported='' nkeys=0
  local -a cached=()

  for dir in /etc/pki/rpm-gpg /usr/share/pki/rpm-gpg; do
    for keyfile in "$(sysroot_path "$dir")"/RPM-GPG-KEY-*; do
      [[ -e "$keyfile" ]] && nkeys=$((nkeys + 1))
    done
  done

  if is_live_system && command -v rpm >/dev/null 2>&1; then
    imported=$(rpm -qa 'gpg-pubkey*' 2>/dev/null | grep -c .) || imported=0
  fi

  if [[ -n "$imported" && "$imported" != 0 ]]; then
    report_pass "claves de firma importadas en rpm: $imported ($nkeys ficheros RPM-GPG-KEY en /etc/pki/rpm-gpg y /usr/share/pki/rpm-gpg)"
  elif ((nkeys > 0)); then
    report_info "ficheros RPM-GPG-KEY: $nkeys; la base de rpm no se consulta con --root"
  elif [[ -n "$imported" ]]; then
    report_warn "ninguna clave de firma importada en rpm: dnf no podria verificar ningun paquete (dnf5 install fedora-gpg-keys)"
  else
    report_warn "sin claves de firma rpm (ni importadas ni en /etc/pki/rpm-gpg o /usr/share/pki/rpm-gpg): no hay con que verificar paquetes"
  fi

  is_live_system || return 0
  command -v rpmkeys >/dev/null 2>&1 || return 0
  mapfile -t cached < <(find /var/cache/libdnf5 /var/cache/dnf -type f -name '*.rpm' 2>/dev/null | head -n 50)
  if ((${#cached[@]} == 0)); then
    report_skip "firmas de los .rpm descargados: la cache esta vacia, y rpm no guarda la firma de lo ya instalado (la garantia son las claves importadas de arriba)"
  elif rpmkeys --checksig "${cached[@]}" 2>/dev/null | grep -q 'NOT OK'; then
    report_fail "hay .rpm en la cache con la firma rota: no los instales (borra /var/cache/dnf y /var/cache/libdnf5)"
  else
    report_pass "${#cached[@]} .rpm en la cache con firma correcta"
  fi
}

# usage: packages_audit_updates -> actualizaciones pendientes y su antiguedad
packages_audit_updates() {
  local out n last file age
  if ! is_live_system; then
    report_skip "actualizaciones pendientes: dnf5 consulta la base del sistema en marcha, no la de un --root"
  elif ! command -v dnf5 >/dev/null 2>&1; then
    report_skip "actualizaciones pendientes: dnf5 no esta instalado"
  elif out=$(dnf5 -q repoquery --upgrades --queryformat '%{name}\n' 2>/dev/null); then
    n=$(grep -c . <<<"$out") || n=0
    if ((n == 0)); then
      report_pass "sin actualizaciones pendientes"
    else
      report_warn "paquetes con actualizacion pendiente: $n. dnf5 upgrade (no automatico; reinicia si toca kernel o systemd)"
      head -n 5 <<<"$out" | indent_lines
      ((n <= 5)) || report_detail 'y %d mas (dnf5 repoquery --upgrades)' "$((n - 5))"
    fi
  else
    report_skip "actualizaciones pendientes: dnf5 repoquery --upgrades fallo (sin red o sin cache de repos)"
  fi

  # La fecha de la ultima transaccion: la base de historial si esta, y si no el
  # log (en Fedora 45 el contenedor trae dnf5.log y no history.sqlite).
  last=''
  for file in "$(sysroot_path /var/lib/dnf/history.sqlite)" "$(sysroot_path /var/log/dnf5.log)"; do
    if [[ -e "$file" ]]; then
      last=$file
      break
    fi
  done
  if [[ -z "$last" ]]; then
    report_skip "ultima actualizacion: no hay /var/lib/dnf/history.sqlite ni /var/log/dnf5.log"
    return 0
  fi
  age=$((($(date +%s) - $(stat -c %Y "$last")) / 86400))
  if ((age > DNF_MAX_AGE)); then
    report_warn "la ultima transaccion de dnf5 ($(basename "$last")) es de hace $age dias: los parches de seguridad de Fedora salen cada semana"
  else
    report_pass "ultima transaccion de dnf5 ($(basename "$last")) hace $age dias"
  fi
}

# usage: packages_audit_advisories -> avisos de seguridad sin aplicar
packages_audit_advisories() {
  local out total critical
  if ! is_live_system || ! command -v dnf5 >/dev/null 2>&1; then
    report_skip "avisos de seguridad: se consultan en el sistema en marcha con dnf5"
    return 0
  fi
  if ! dnf5 advisory --help >/dev/null 2>&1; then
    report_info "este dnf5 no tiene el subcomando advisory: los avisos de seguridad no se pueden listar (mira los paquetes con actualizacion pendiente)"
    return 0
  fi
  # Columnas: Name Type Severity Package Issued (--security filtra el Type)
  if ! out=$(dnf5 -q advisory list --security 2>/dev/null | awk '$2 == "security"'); then
    report_skip "avisos de seguridad: dnf5 advisory list fallo (sin red o sin cache de repos)"
    return 0
  fi
  total=$(grep -c . <<<"$out") || total=0
  critical=$(awk '$3 == "Critical"' <<<"$out" | grep -c .) || critical=0
  if ((critical > 0)); then
    report_fail "avisos de seguridad CRITICOS sin aplicar: $critical. dnf5 upgrade --security (revisa antes: es una actualizacion, no se hace sola)"
    head -n 3 <<<"$out" | indent_lines
  elif ((total > 0)); then
    report_warn "avisos de seguridad sin aplicar: $total (ninguno critico). dnf5 upgrade --security"
    awk '{print $3}' <<<"$out" | sort | uniq -c | while read -r n sev; do
      report_detail '%s %s' "$n" "$sev"
    done
  else
    report_pass "sin avisos de seguridad pendientes sobre lo instalado"
  fi
}

# usage: packages_audit_main_conf -> /etc/dnf/dnf.conf y los kernels que acumula
packages_audit_main_conf() {
  local conf limit keep
  conf=$(sysroot_path /etc/dnf/dnf.conf)
  if [[ ! -r "$conf" ]]; then
    report_info "sin /etc/dnf/dnf.conf: dnf usa sus valores por defecto"
    return 0
  fi

  limit=$(shell_conf_get "$conf" installonly_limit)
  if [[ -z "$limit" ]]; then
    report_pass "installonly_limit: sin definir, dnf guarda los 3 ultimos kernels (no acumula)"
  elif [[ ! "$limit" =~ ^[0-9]+$ ]]; then
    report_warn "installonly_limit='$limit' no es un numero en /etc/dnf/dnf.conf: dnf fallara al leer su configuracion"
  elif ((limit == 0 || limit > 3)); then
    report_warn "installonly_limit=$limit en /etc/dnf/dnf.conf: se acumulan kernels y /boot se llena (pon 3)"
  else
    report_pass "installonly_limit=$limit: no acumula kernels"
  fi

  keep=$(shell_conf_get "$conf" keepcache)
  case "${keep,,}" in
    1 | true | yes)
      report_warn "keepcache=${keep} en /etc/dnf/dnf.conf: los .rpm descargados se quedan en la cache (ocupan disco y dejan versiones sin parchear a mano); pon keepcache=0"
      ;;
  esac
}

# usage: rpm_drift_filter (stdin: salida de "rpm -Va") -> solo lo que tiene el
# contenido cambiado (5) o ha desaparecido (missing), sin lo que toca fedsec
rpm_drift_filter() {
  awk 'substr($1, 3, 1) == "5" || $1 == "missing"' | grep -vE "$DNF_DRIFT_IGNORE"
}

# usage: packages_audit_drift -> ficheros de paquetes rpm tocados a mano
packages_audit_drift() {
  local out count
  if ! is_live_system; then
    report_skip "deriva de ficheros (rpm -Va): solo se puede comprobar en el sistema en marcha"
    return 0
  fi
  if ! command -v rpm >/dev/null 2>&1; then
    report_skip "deriva de ficheros: rpm no esta instalado"
    return 0
  fi
  report_info "comprobando la deriva de ficheros con rpm -Va: verifica el hash de cada fichero instalado y puede tardar varios minutos"
  out=$(rpm -Va 2>/dev/null | rpm_drift_filter) || out=''
  count=$(grep -c . <<<"$out") || count=0
  if ((count == 0)); then
    report_pass "sin deriva: el contenido de los ficheros de los paquetes coincide con la base de rpm"
    return 0
  fi
  report_warn "ficheros de paquetes rpm con el contenido cambiado o desaparecidos (rpm -Va): $count. Puede ser una config editada a proposito (sale igual) o un binario sustituido"
  head -n "$DNF_DRIFT_SHOW" <<<"$out" | indent_lines
  ((count <= DNF_DRIFT_SHOW)) || report_detail 'y %d mas (rpm -Va)' "$((count - DNF_DRIFT_SHOW))"
  report_detail 'las configs de /etc que cambia fedsec no se cuentan; las editadas a mano, si'
}

# usage: ostree_container_ref < salida de "rpm-ostree status --json" -> la
# imagen del primer despliegue (el preparado, si hay uno) cuando viene de un
# registro de contenedores (bootc/OCI); vacio si viene de un remoto ostree
# (Silverblue/Kinoite clasicos)
ostree_container_ref() {
  sed -nE 's/^[[:space:]]*"container-image-reference"[[:space:]]*:[[:space:]]*"([^"]*)".*/\1/p' | head -n1
}

# usage: packages_audit_atomic -> despliegues de una imagen (Silverblue, bootc).
# rpm-ostree status vale para los dos origenes (remoto ostree o imagen OCI) y
# se lee sin root; "bootc status" exige root y solo habla de imagenes OCI.
packages_audit_atomic() {
  local out json ref origin n staged commits lay unsigned
  if ! command -v rpm-ostree >/dev/null 2>&1; then
    report_skip "sin rpm-ostree: no se puede auditar el despliegue de la imagen"
    return 0
  fi
  if ! out=$(rpm-ostree status 2>/dev/null) || [[ -z "$out" ]]; then
    report_skip "rpm-ostree status no devuelve nada: no se puede leer el estado de la imagen"
    return 0
  fi
  json=$(rpm-ostree status --json 2>/dev/null) || json=''
  ref=$(ostree_container_ref <<<"$json")
  case "$ref" in
    '')
      origin=$(awk '/^Deployments:/ { getline; sub(/^[[:space:]]*(●|\*)?[[:space:]]*/, ""); print; exit }' <<<"$out")
      report_info "despliegues de un remoto ostree firmado con GPG (rpm-ostree)${origin:+: $origin}"
      ;;
    ostree-unverified-*)
      report_warn "la imagen se descarga sin verificar su firma ($ref): quien controle el registro o la red puede cambiarte el sistema. Cambia a una referencia firmada: bootc switch --enforce-container-sigpolicy (o rpm-ostree rebase ostree-image-signed:...)"
      ;;
    *) report_pass "imagen de contenedor con firma verificada: $ref" ;;
  esac

  # un bloque por despliegue, cada uno con su Version y su Commit (BaseCommit
  # si lleva paquetes en capa)
  n=$(grep -c '^ *Version:' <<<"$out") || n=0
  commits=$(grep -oE '(Base)?Commit: [0-9a-f]{6,}' <<<"$out" | awk '{ print $2 }' | sort -u | grep -c .) || commits=0
  unsigned=$(grep -cE '^ *GPGSignature:' <<<"$out") || unsigned=0
  if ((unsigned)) && grep -E '^ *GPGSignature:' <<<"$out" | grep -qv 'Valid signature'; then
    report_warn "hay despliegues sin firma valida (GPGSignature): $(grep -E '^ *GPGSignature:' <<<"$out" | grep -v 'Valid signature' | head -n1 | sed 's/^ *//')"
  elif ((unsigned)); then
    report_pass "todos los despliegues con firma GPG valida"
  fi
  staged=0
  # el mismo criterio que platform_pending_update (lib/platform.sh)
  ostree_has_staged && staged=1

  if ((staged)); then
    report_warn "hay un despliegue descargado pendiente de reinicio: reinicia para aplicarlo (o rpm-ostree rollback para descartarlo)"
  else
    report_pass "sin despliegues pendientes de reinicio"
  fi
  if ((n > 1)); then
    if ((commits <= 1)); then
      report_warn "despliegues: $n, todos con el mismo commit. No hay a donde volver con rpm-ostree rollback (limpia con rpm-ostree cleanup -p)"
    else
      report_pass "despliegues: $n; hay uno anterior al que volver con rpm-ostree rollback"
    fi
  elif ((n == 1)); then
    report_warn "un solo despliegue: sin rpm-ostree rollback hasta que haya otro (rpm-ostree cleanup los borra)"
  fi
  lay=$(grep -oE '(Layered|Local)Packages: .*' <<<"$out" | head -n 2 | paste -sd';' -) || lay=''
  [[ -z "$lay" ]] || report_info "paquetes en capa: $lay"

  if ! is_live_system; then
    report_skip "actualizaciones de imagen: solo se consultan en el sistema en marcha"
  elif out=$(rpm-ostree upgrade --check 2>&1); then
    case "$out" in
      *'No upgrade available'*) report_pass "sin actualizaciones de imagen pendientes" ;;
      *) report_warn "hay una actualizacion de imagen disponible: rpm-ostree upgrade (no automatico; reinicia despues)" ;;
    esac
  else
    report_skip "rpm-ostree upgrade --check fallo (sin red?): no se sabe si hay actualizacion de imagen"
  fi

  report_info "auditd, AIDE o USBGuard en una imagen van en el sistema, no en un toolbox (un contenedor no protege al anfitrion): rpm-ostree install PAQUETE abre un despliegue nuevo, o una imagen propia con bootc. fedsec no lo ejecuta"
}

# usage: ostree_config_drift < salida de "ostree admin config-diff" -> los
# ficheros de /etc cambiados (M) o creados (A) respecto a la imagen, menos lo
# que pone fedsec; los borrados (D) tambien cuentan
ostree_config_drift() {
  awk 'NF >= 2 && $1 ~ /^[MAD]$/ { print $1, "/etc/" $2 }' |
    grep -Ev "$DNF_DRIFT_IGNORE" || true
}

# usage: packages_audit_drift_atomic -> en una imagen, /usr es composefs de
# solo lectura y ostree verifica su contenido: rpm -Va (minutos) no aporta.
# La deriva posible esta en /etc, que "ostree admin config-diff" compara con
# la /etc de la imagen al instante (exige root).
packages_audit_drift_atomic() {
  local out count
  report_info "/usr es de solo lectura y ostree verifica su contenido: no hace falta rpm -Va; la deriva posible esta en /etc"
  if ! is_live_system; then
    report_skip "deriva de /etc (ostree admin config-diff): solo se puede comprobar en el sistema en marcha"
    return 0
  fi
  if ! is_root; then
    report_skip "deriva de /etc: ostree admin config-diff exige root"
    return 0
  fi
  out=$(ostree admin config-diff 2>/dev/null | ostree_config_drift) || out=''
  count=$(grep -c . <<<"$out") || count=0
  if ((count == 0)); then
    report_pass "/etc coincide con la de la imagen (ostree admin config-diff)"
    return 0
  fi
  report_info "ficheros de /etc distintos de la imagen (ostree admin config-diff): $count. Casi todos son configuracion local normal (usuarios, red, hostname); revisa los que no reconozcas"
  head -n "$DNF_DRIFT_SHOW" <<<"$out" | indent_lines
  ((count <= DNF_DRIFT_SHOW)) || report_detail 'y %d mas (ostree admin config-diff)' "$((count - DNF_DRIFT_SHOW))"
}

packages_audit() {
  section "Paquetes y actualizaciones"
  if platform_is_atomic; then
    packages_audit_atomic
    packages_audit_drift_atomic
    return 0
  else
    packages_audit_repos
    packages_audit_keys
    packages_audit_updates
    packages_audit_advisories
    packages_audit_main_conf
  fi
  packages_audit_drift
}
