# shellcheck shell=bash
# Politicas de los navegadores y de Thunderbird de Flatpak ("fedsec install mozilla chromium"
# y su auditoria). Cada uno las lee de un sitio (segun sus paquetes de Flathub):
#   - Firefox (org.mozilla.firefox): extension sin gestionar
#     org.mozilla.firefox.systemconfig, que el sandbox ve en /app/etc/firefox:
#     /var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/ARCH/RAMA/policies/policies.json
#   - Chromium (org.chromium.Chromium): extension org.chromium.Chromium.Extension.<nombre>,
#     version 1: .../ARCH/1/policies/managed/*.json (el fichero, no un enlace)
#   - Chrome (com.google.Chrome) y Brave (com.brave.Browser): no tienen
#     extension; con --filesystem=host-etc su lanzador enlaza las de
#     /etc/opt/chrome y /etc/brave del equipo, las mismas que las del sistema
#
# Overrides de una app (lo que ve de mas): los del sistema en
# /var/lib/flatpak/overrides (ID o global) y los de cada usuario en
# ~/.local/share/flatpak/overrides. Un navegador con filesystems=host es un
# FAIL (un sitio web llega a todos tus ficheros); con devices=all, un WARN:
# Chrome y Brave lo traen de serie para las llaves FIDO2 y la webcam.
#
# Depende de secrets_users (lib/secrets.sh), pkg_install_hint (lib/platform.sh),
# desktop_flatpak_apps,
# desktop_flatpak_tokens, desktop_firefox_missing_policies,
# desktop_chromium_policy_missing, desktop_chromium_policy_report y
# desktop_thunderbird_report (lib/desktop.sh).

readonly FLATPAK_EXT_DIR=/var/lib/flatpak/extension
readonly FLATPAK_FIREFOX=org.mozilla.firefox
readonly FLATPAK_CHROMIUM=org.chromium.Chromium
# Version del punto de extension org.chromium.Chromium.Extension
readonly FLATPAK_CHROMIUM_EXT_VERSION=1
# Los que leen las politicas de /etc del equipo: "id|nombre|directorio"
readonly FLATPAK_HOST_ETC_BROWSERS=(
  "com.google.Chrome|Chrome|/etc/opt/chrome/policies/managed"
  "com.brave.Browser|Brave|/etc/brave/policies/managed"
)
# Thunderbird de Flatpak: org.mozilla.Thunderbird es el de Flathub (lo publica
# ya el propio Thunderbird, que tambien lo llama net.thunderbird.Thunderbird);
# org.mozilla.thunderbird, el id por defecto de su script de empaquetado. A
# diferencia de Firefox NO declara extension systemconfig: sus politicas van
# dentro de la app (/app/lib/thunderbird/distribution/policies.json, de solo
# lectura) y el sandbox no ve /etc/thunderbird del equipo. Si una version
# futura declara una extension *.systemconfig en su metadata, se usa como la de
# Firefox (flatpak_systemconfig_ext).
readonly FLATPAK_THUNDERBIRD_IDS='org.mozilla.Thunderbird net.thunderbird.Thunderbird org.mozilla.thunderbird'
# Navegadores (y el cliente de correo, que tambien pinta HTML de fuera) de
# Flatpak (ids de Flathub, los mismos de tools/chromium-ciphers.sh): un
# override que les abra el disco entero es un FAIL
readonly FLATPAK_BROWSERS=" org.mozilla.firefox org.chromium.Chromium com.google.Chrome com.brave.Browser $FLATPAK_THUNDERBIRD_IDS "

# usage: flatpak_app_branches ID -> "arch rama" de cada instalacion de la app
# ID, del sistema o de un usuario (app/ID/ARCH/RAMA), sin repetir
flatpak_app_branches() {
  local dir home arch branch
  local -a dirs=()
  dirs=("$(sysroot_path /var/lib/flatpak)")
  while IFS=$'\t' read -r _ home; do
    dirs+=("$home/.local/share/flatpak")
  done < <(secrets_users)
  for dir in "${dirs[@]}"; do
    for arch in "$dir/app/$1"/*; do
      [[ -d "$arch" && ! -L "$arch" && "${arch##*/}" != current ]] || continue
      for branch in "$arch"/*; do
        if [[ -d "$branch" ]]; then printf '%s %s\n' "${arch##*/}" "${branch##*/}"; fi
      done
    done
  done | awk '!seen[$0]++'
}

# usage: flatpak_installed ID -> 0 si la app ID esta instalada
flatpak_installed() {
  [[ -n "$(flatpak_app_branches "$1")" ]]
}

# usage: flatpak_thunderbird_ids -> los ids de Thunderbird de Flatpak que estan
flatpak_thunderbird_ids() {
  local id
  for id in $FLATPAK_THUNDERBIRD_IDS; do
    if flatpak_installed "$id"; then printf '%s\n' "$id"; fi
  done
}

# usage: flatpak_app_metadata ID ARCH RAMA -> el fichero metadata de esa
# instalacion (la del sistema primero, despues la de cada usuario)
flatpak_app_metadata() {
  local home file
  file="$(sysroot_path /var/lib/flatpak)/app/$1/$2/$3/active/metadata"
  if [[ -r "$file" ]]; then
    printf '%s\n' "$file"
    return 0
  fi
  while IFS=$'\t' read -r _ home; do
    file="$home/.local/share/flatpak/app/$1/$2/$3/active/metadata"
    if [[ -r "$file" ]]; then
      printf '%s\n' "$file"
      return 0
    fi
  done < <(secrets_users)
}

# usage: flatpak_systemconfig_ext ID ARCH RAMA -> "extension version" del punto
# de extension *.systemconfig que declara la app (vacio si no declara ninguno).
# Sin "version=", la extension va en la rama de la app (como la de Firefox).
flatpak_systemconfig_ext() {
  local meta
  meta=$(flatpak_app_metadata "$1" "$2" "$3")
  [[ -n "$meta" ]] || return 0
  awk -v branch="$3" '
    /^\[/ { if (name != "") { print name, (ver != "" ? ver : branch); exit }
            name = ""; ver = ""
            if ($0 ~ /^\[Extension [^]]+\.systemconfig\]$/) { name = $2; sub(/\]$/, "", name) }
            next }
    name != "" && /^version=/ { ver = substr($0, 9) }
    END { if (name != "") print name, (ver != "" ? ver : branch) }' "$meta"
}

# usage: flatpak_systemconfig_policy EXTENSION ARCH VERSION -> policies.json
# dentro de esa extension (la misma estructura que la de Firefox)
flatpak_systemconfig_policy() {
  printf '%s/%s/%s/%s/policies/policies.json\n' "$FLATPAK_EXT_DIR" "$1" "$2" "$3"
}

# usage: flatpak_thunderbird_targets -> "id arch rama extension version" de
# cada Thunderbird de Flatpak instalado (extension vacia si no la declara)
flatpak_thunderbird_targets() {
  local id arch branch ext
  while read -r id; do
    while read -r arch branch; do
      ext=$(flatpak_systemconfig_ext "$id" "$arch" "$branch")
      printf '%s %s %s %s\n' "$id" "$arch" "$branch" "${ext:-- -}"
    done < <(flatpak_app_branches "$id")
  done < <(flatpak_thunderbird_ids)
}

# usage: flatpak_firefox_policy ARCH RAMA -> donde lee Firefox de Flatpak su policies.json
flatpak_firefox_policy() {
  printf '%s/%s.systemconfig/%s/%s/policies/policies.json\n' "$FLATPAK_EXT_DIR" "$FLATPAK_FIREFOX" "$1" "$2"
}

# usage: flatpak_chromium_policy_dir ARCH -> directorio de politicas de la
# extension de fedsec para Chromium de Flatpak
flatpak_chromium_policy_dir() {
  printf '%s/%s.Extension.fedsec/%s/%s/policies/managed\n' "$FLATPAK_EXT_DIR" "$FLATPAK_CHROMIUM" "$1" "$FLATPAK_CHROMIUM_EXT_VERSION"
}

# usage: flatpak_policy_targets mozilla|chromium -> lineas de install_targets
# (lib/install.sh) para los navegadores de Flatpak instalados. Una extension
# en /var/lib/flatpak/extension vale tambien para una app instalada con --user.
flatpak_policy_targets() {
  local arch branch ext version
  case "$1" in
    mozilla)
      while read -r arch branch; do
        printf '%s %s %s %s\n' firefox-policies.json "$(flatpak_firefox_policy "$arch" "$branch")" 0644 keep=firefox-policies-v1.json,firefox-policies-v2.json
      done < <(flatpak_app_branches "$FLATPAK_FIREFOX")
      # Thunderbird: solo si su paquete declara una extension systemconfig
      while read -r _ arch _ ext version; do
        [[ "$ext" != - ]] || continue
        printf '%s %s %s %s\n' mozilla-policies.json "$(flatpak_systemconfig_policy "$ext" "$arch" "$version")" 0644 keep=mozilla-policies-v1.json
      done < <(flatpak_thunderbird_targets)
      ;;
    chromium)
      while read -r arch; do
        printf '%s %s %s\n' chromium-policies.json "$(flatpak_chromium_policy_dir "$arch")/fedsec.json" 0644
      done < <(flatpak_app_branches "$FLATPAK_CHROMIUM" | cut -d' ' -f1 | sort -u)
      ;;
  esac
}

# usage: flatpak_reads_host_dir DESTINO -> 0 si un navegador de Flatpak
# instalado lee las politicas de DESTINO en /etc del equipo (Chrome, Brave)
flatpak_reads_host_dir() {
  local entry id dir
  for entry in "${FLATPAK_HOST_ETC_BROWSERS[@]}"; do
    id=${entry%%|*} dir=${entry##*|}
    if [[ "$1" == "$dir"/* ]] && flatpak_installed "$id"; then return 0; fi
  done
  return 1
}

# usage: flatpak_has_host_etc ID -> 0 si todas las instalaciones de ID ven el
# /etc del equipo (host-etc, salvo que un override lo quite)
flatpak_has_host_etc() {
  local id meta overrides file
  local -a files=()
  while IFS=$'\t' read -r _ id meta overrides; do
    [[ "$id" == "$1" ]] || continue
    files=("$meta")
    while IFS= read -r file; do
      if [[ -r "$file" ]]; then files+=("$file"); fi
    done < <(tr '\t' '\n' <<<"$overrides")
    grep -qx 'host-etc' <<<"$(desktop_flatpak_tokens filesystems "${files[@]}")" || return 1
  done < <(desktop_flatpak_apps)
  return 0
}

# usage: flatpak_audit_firefox -> politicas de Firefox de Flatpak
flatpak_audit_firefox() {
  local arch branch file missing
  while read -r arch branch; do
    file=$(flatpak_firefox_policy "$arch" "$branch")
    if [[ ! -r "$(sysroot_path "$file")" ]]; then
      report_warn "Firefox de Flatpak ($branch) sin politicas: no lee /etc/firefox, sino $file (fedsec install --apply mozilla)"
      continue
    fi
    missing=$(desktop_firefox_missing_policies "$(sysroot_path "$file")")
    if [[ -n "$missing" ]]; then
      report_warn "Firefox de Flatpak ($branch): a $file le falta:$missing"
    else
      report_pass "Firefox de Flatpak ($branch): HTTPS obligatorio, DNS del sistema, sin telemetria ni IA y extensiones solo de addons.mozilla.org"
    fi
  done < <(flatpak_app_branches "$FLATPAK_FIREFOX")
}

# usage: flatpak_audit_thunderbird -> politicas de Thunderbird de Flatpak: en
# su extension systemconfig si la declara; si no, se dice que no hay forma de
# ponerselas desde el equipo y que hacer
flatpak_audit_thunderbird() {
  local id arch branch ext version file
  while read -r id arch branch ext version; do
    if [[ "$ext" != - ]]; then
      file=$(flatpak_systemconfig_policy "$ext" "$arch" "$version")
      desktop_thunderbird_report "Thunderbird de Flatpak ($id, $branch)" "$file" "$(sysroot_path "$file")"
      continue
    fi
    report_info "Thunderbird de Flatpak ($id, $branch) no admite politicas del equipo: su paquete no declara extension systemconfig (Firefox si), solo lee las que trae dentro (/app/lib/thunderbird/distribution, de solo lectura) y el sandbox no ve /etc/thunderbird. fedsec no puede imponerle por politica el DNS del sistema, la telemetria apagada ni el origen de las extensiones: ajustalo a mano (Ajustes > Privacidad y seguridad), o usa el Thunderbird del sistema ($(pkg_install_hint thunderbird)), que lee /etc/thunderbird/policies (fedsec install --apply mozilla). Las suites TLS debiles si se le quitan, en el user.js de cada perfil: fedsec browsers --apply"
  done < <(flatpak_thunderbird_targets)
}

# usage: flatpak_audit_chromium -> politicas de Chromium, Chrome y Brave de Flatpak
flatpak_audit_chromium() {
  local arch entry id name dir
  while read -r arch; do
    # Cualquier extension org.chromium.Chromium.Extension.* vale (la de fedsec u otra)
    desktop_chromium_policy_report "Chromium de Flatpak" "extension $FLATPAK_CHROMIUM.Extension, no /etc/chromium: $(flatpak_chromium_policy_dir "$arch")" \
      "$(sysroot_path "$FLATPAK_EXT_DIR")/$FLATPAK_CHROMIUM.Extension."*"/$arch/$FLATPAK_CHROMIUM_EXT_VERSION/policies/managed"
  done < <(flatpak_app_branches "$FLATPAK_CHROMIUM" | cut -d' ' -f1 | sort -u)
  for entry in "${FLATPAK_HOST_ETC_BROWSERS[@]}"; do
    IFS='|' read -r id name dir <<<"$entry"
    flatpak_installed "$id" || continue
    if ! flatpak_has_host_etc "$id"; then
      report_warn "$name de Flatpak no ve /etc del equipo (le han quitado host-etc) y no lee las politicas de $dir: flatpak override --filesystem=host-etc:ro $id"
    else
      desktop_chromium_policy_report "$name de Flatpak" "$dir, que su lanzador enlaza con host-etc" "$(sysroot_path "$dir")"
    fi
  done
}

# usage: flatpak_audit_overrides -> navegadores de Flatpak con todo el disco
# (filesystems=host) o todos los dispositivos (devices=all): un sitio web que
# corre dentro llega a tus claves y a tu camara. Para el resto de apps eso es
# un WARN (desktop_audit_flatpak); en un navegador, todo el disco es un FAIL.
flatpak_audit_overrides() {
  local scope id meta overrides file fs devs flag kind total=0 bad=0 seen=' '
  local -a files=()
  while IFS=$'\t' read -r scope id meta overrides; do
    [[ "$FLATPAK_BROWSERS" == *" $id "* ]] || continue
    kind='el navegador'
    [[ " $FLATPAK_THUNDERBIRD_IDS " != *" $id "* ]] || kind='el cliente de correo'
    files=("$meta")
    while IFS= read -r file; do
      if [[ -r "$file" ]]; then files+=("$file"); fi
    done < <(tr '\t' '\n' <<<"$overrides")
    fs=" $(desktop_flatpak_tokens filesystems "${files[@]}" | paste -sd' ' -) "
    devs=" $(desktop_flatpak_tokens devices "${files[@]}" | paste -sd' ' -) "
    flag=--system
    [[ "$scope" == sistema ]] || flag=--user
    [[ "$scope" == "sistema, para "* ]] || total=$((total + 1))
    # el override de un usuario sobre la app del sistema: solo cuenta lo que
    # anada (lo que ya tiene el sistema se dijo, y se quita, con --system)
    if [[ "$scope" == "sistema, para "* ]]; then
      [[ "$seen" == *" $id:host "* ]] && fs=${fs// host / }
      [[ "$seen" == *" $id:home "* ]] && fs=${fs// home / }
      [[ "$seen" == *" $id:all "* ]] && devs=${devs// all / }
    elif [[ "$scope" == sistema ]]; then
      [[ "$fs" != *" host "* ]] || seen+="$id:host "
      [[ "$fs" != *" home "* ]] || seen+="$id:home "
      [[ "$devs" != *" all "* ]] || seen+="$id:all "
    fi
    if [[ "$fs" == *" host "* ]]; then
      report_fail "$kind $id de Flatpak ($scope) ve todo el disco (filesystems=host): cualquier pagina (o correo en HTML) puede leer tus claves y tus ficheros. Quitalo: flatpak override $flag --nofilesystem=host $id"
      bad=1
    elif [[ "$fs" == *" home "* ]]; then
      # un navegador no necesita el directorio personal entero: sus descargas
      # van a xdg-download
      report_warn "$kind $id de Flatpak ($scope) ve todo tu directorio personal, claves SSH y tokens incluidos (filesystems=home): flatpak override $flag --nofilesystem=home $id"
      bad=1
    fi
    if [[ "$devs" == *" all "* ]]; then
      # Chrome y Brave lo traen en su propio manifiesto: sin el no funcionan
      # las llaves FIDO2/U2F ni la webcam (Flatpak aun no tiene portal para
      # ellas). Es un compromiso a decidir, no un fallo de configuracion.
      report_warn "$kind $id de Flatpak ($scope) tiene todos los dispositivos (devices=all): una pagina que escape del sandbox del navegador llega a la webcam, el USB y los discos. Lo trae el propio paquete porque sin el no van las llaves FIDO2 ni la webcam; si no las usas: flatpak override $flag --nodevice=all $id"
      bad=1
    fi
  done < <(desktop_flatpak_apps)
  if ((total && !bad)); then
    report_pass "navegadores de Flatpak ($total) sin acceso a todo el disco ni a todos los dispositivos por override"
  fi
  return 0
}

# usage: flatpak_selinux_type_bad CONTEXTO -> 0 si el tipo es de home (o sin
# etiquetar): un policies.json escrito desde /home conserva esa etiqueta y el
# sandbox del navegador no puede leerlo
flatpak_selinux_type_bad() {
  local type=${1##*:}
  type=${type%%:*}
  case "$type" in
    *_home_t | unlabeled_t | default_t) return 0 ;;
  esac
  return 1
}

# usage: flatpak_audit_selinux -> etiqueta de los directorios de politicas de
# Flatpak. Solo en vivo y con SELinux activo: fuera de ahi no hay etiquetas
# que mirar. Es un `ls -Zd` por directorio, nada de recorrer el arbol.
flatpak_audit_selinux() {
  local dir ctx bad=''
  is_live_system || return 0
  selinux_enforcing || return 0
  for dir in "$(sysroot_path "$FLATPAK_EXT_DIR")" "$(sysroot_path /var/lib/flatpak/overrides)"; do
    [[ -d "$dir" ]] || continue
    ctx=$(stat -c %C -- "$dir" 2>/dev/null) || continue
    [[ -n "$ctx" && "$ctx" != '?' ]] || continue
    flatpak_selinux_type_bad "$ctx" && bad+="$dir ($ctx) "
  done
  [[ -n "$bad" ]] || return 0
  report_warn "${bad% }: etiqueta de SELinux de home o sin etiquetar; un sandbox no lo lee. Arreglalo con: restorecon -RF $(sysroot_path "$FLATPAK_EXT_DIR")"
}
