# shellcheck shell=bash
# Escritorio: sesion grafica (X11 o Wayland), escritorio GNOME (bloqueo de
# pantalla), elevacion de privilegios del escritorio (polkit), permisos de las
# apps de Flatpak, politicas de los navegadores (HTTPS obligatorio, origen de
# las extensiones) y caducidad de las claves del agente SSH. Solo lectura; las
# politicas las instalan "fedsec install mozilla" y "fedsec install chromium".
# Depende de services_proc_comms y services_user (lib/services.sh),
# secrets_users (lib/secrets.sh), svc_enabled (lib/platform.sh) y, para los
# navegadores de Flatpak, de lib/flatpakpol.sh.

# Navegadores Chromium del sistema: "nombre|binarios|directorio de politicas".
# Chromium si esta en los repos de Fedora (binarios chromium-browser, no
# "chromium": eso es de Debian) y su paquete trae /etc/chromium/policies;
# Chrome y Brave solo existen si se anade su repositorio, y entonces sus rutas
# son las de siempre (/opt/google/chrome, /opt/brave.com). Ninguna se da por
# hecha: si el binario no esta, no se audita (para eso estan los de Flatpak).
readonly DESKTOP_CHROMIUM=(
  "Chromium|/usr/bin/chromium-browser /usr/lib64/chromium-browser/chromium-browser /usr/lib64/chromium/chromium /usr/bin/chromium|/etc/chromium/policies/managed"
  "Chrome|/opt/google/chrome/chrome|/etc/opt/chrome/policies/managed"
  "Brave|/opt/brave.com/brave/brave /usr/bin/brave-browser|/etc/brave/policies/managed"
)
# Compositores Wayland (nombre en /proc/<pid>/comm)
readonly DESKTOP_WAYLAND=" Xwayland kwin_wayland sway weston labwc Hyprland wayfire river "

# usage: desktop_chromium_entry DESTINO -> la linea de DESKTOP_CHROMIUM cuyas
# politicas van en DESTINO (vacio si ninguna)
desktop_chromium_entry() {
  local entry
  for entry in "${DESKTOP_CHROMIUM[@]}"; do
    if [[ "$1" == "${entry##*|}"/* ]]; then
      printf '%s\n' "$entry"
      return 0
    fi
  done
}

# usage: desktop_chromium_installed LINEA -> 0 si alguno de sus binarios esta
desktop_chromium_installed() {
  local bins bin
  bins=${1#*|}
  bins=${bins%|*}
  for bin in $bins; do
    [[ ! -x "$(sysroot_path "$bin")" ]] || return 0
  done
  return 1
}

# Firefox y Thunderbird del sistema: el RPM de Fedora (/usr/lib64), el del
# repositorio de Mozilla (/usr/lib) o el tarball en /opt. Todos leen las
# politicas de /etc/<app>/policies/policies.json en Linux. Los de Flatpak no
# tienen binario en el equipo: los audita lib/flatpakpol.sh.
readonly DESKTOP_FIREFOX_BINS='/usr/lib64/firefox/firefox /usr/lib/firefox/firefox /usr/bin/firefox /opt/firefox/firefox'
readonly DESKTOP_THUNDERBIRD_BINS='/usr/lib64/thunderbird/thunderbird /usr/lib/thunderbird/thunderbird /usr/bin/thunderbird /opt/thunderbird/thunderbird'
readonly DESKTOP_THUNDERBIRD_POLICY=/etc/thunderbird/policies/policies.json

# usage: desktop_any_executable "RUTAS" -> 0 si alguna es un ejecutable
desktop_any_executable() {
  local bin
  for bin in $1; do
    [[ ! -x "$(sysroot_path "$bin")" ]] || return 0
  done
  return 1
}

# usage: desktop_firefox_installed -> 0 si hay un Firefox del sistema
desktop_firefox_installed() {
  desktop_any_executable "$DESKTOP_FIREFOX_BINS"
}

# usage: desktop_thunderbird_installed -> 0 si hay un Thunderbird del sistema
desktop_thunderbird_installed() {
  desktop_any_executable "$DESKTOP_THUNDERBIRD_BINS"
}

# usage: desktop_chromium_missing DESTINO -> motivo si el navegador de DESTINO
# no esta instalado (para lib/install.sh); vacio si lo esta
desktop_chromium_missing() {
  local entry
  [[ "$1" != "$FLATPAK_EXT_DIR"/* ]] || return 0 # solo se listan si la app esta
  entry=$(desktop_chromium_entry "$1")
  if [[ -n "$entry" ]] && desktop_chromium_installed "$entry"; then return 0; fi
  flatpak_reads_host_dir "$1" && return 0
  printf '%s no esta instalado (ni del sistema ni de Flatpak)\n' "${entry%%|*}"
}

# usage: desktop_audit_session -> en X11 cualquier aplicacion lee el teclado y
# la pantalla de las demas; Wayland las aisla
desktop_audit_session() {
  local comms names name pid args
  has_runtime || return 0
  comms=$(services_proc_comms)
  names=" $(cut -f2 <<<"$comms" | sort -u | paste -sd' ' -) "
  # GNOME: el compositor es gnome-shell y su comm no distingue X11 (--x11) de
  # Wayland, asi que se mira su linea de comandos
  while IFS=$'\t' read -r pid name; do
    [[ "$name" == gnome-shell ]] || continue
    args=$(tr '\0' ' ' <"$FEDSEC_PROC/$pid/cmdline" 2>/dev/null) || continue
    if [[ " $args " != *" --x11 "* ]]; then
      report_pass "sesion grafica GNOME Wayland (gnome-shell): las aplicaciones no ven el teclado ni la pantalla de las demas"
      return 0
    fi
  done < <(services_proc_comms)
  for name in $DESKTOP_WAYLAND; do
    if [[ "$names" == *" $name "* ]]; then
      report_pass "sesion grafica Wayland ($name): las aplicaciones no ven el teclado ni la pantalla de las demas"
      return 0
    fi
  done
  if [[ "$names" == *" Xorg "* || "$names" == *" X "* ]]; then
    report_info "sesion grafica X11: cualquier aplicacion (o extension de un IDE) puede leer lo que tecleas en otra y capturar la pantalla. La sesion Wayland (GNOME o Plasma) lo evita"
  fi
}

# usage: desktop_flavor -> gnome | kde | "" (escritorio del sistema). Manda lo
# que declare /etc/environment, luego el gestor de sesion que arranca y por
# ultimo las sesiones instaladas. Vacio: ninguno de los dos.
desktop_flavor() {
  local desk file
  local -a sessions=()
  desk=$(shell_conf_get "$(sysroot_path /etc/environment)" XDG_CURRENT_DESKTOP)
  desk=${desk,,}
  case "$desk" in
    *gnome*) printf 'gnome\n' ;;
    *kde* | *plasma*) printf 'kde\n' ;;
    '')
      if svc_enabled gdm.service; then
        printf 'gnome\n'
      elif svc_enabled sddm.service; then
        printf 'kde\n'
      else
        # El glob va dentro de la raiz que se audita, no en la del que ejecuta
        for desk in "$(sysroot_path /usr/share/wayland-sessions)"/*.desktop \
          "$(sysroot_path /usr/share/xsessions)"/*.desktop; do
          [[ -e "$desk" ]] && sessions+=("${desk##*/}")
        done
        for file in "${sessions[@]}"; do
          case "$file" in
            gnome* | org.gnome*) printf 'gnome\n' && return 0 ;;
            plasma*) printf 'kde\n' && return 0 ;;
          esac
        done
      fi
      ;;
  esac
}

# usage: desktop_dconf_get ESQUEMA CLAVE -> ultimo valor que fijan los perfiles
# de dconf del sistema (/etc/dconf/db/*.d, p. ej. local.d/00-fedsec); vacio si
# ninguno lo hace y queda el valor de serie. El esquema va como en gsettings
# (org.gnome.desktop.screensaver); en dconf es la misma ruta con barras.
desktop_dconf_get() {
  local group=$1 key=$2 dir file value='' new
  group=${group//.//}
  for dir in "$(sysroot_path /etc/dconf/db)"/*.d; do
    [[ -d "$dir" ]] || continue
    while IFS= read -r file; do
      # un fichero puede fijar la clave varias veces (gana la ultima del fichero)
      new=$(awk -v g="[$group]" -v k="$key" '
        /^\[/ { sec = $0; next }
        sec == g && index($0, k "=") == 1 { v = substr($0, length(k) + 2) }
        END {
          if (v == "") exit
          sub(/[[:space:]]*#.*/, "", v)
          gsub(/[[:space:]"\047]/, "", v)
          print v
        }' "$file")
      [[ -z "$new" ]] || value=$new
    done < <(find "$dir" -maxdepth 1 -type f 2>/dev/null | sort)
  done
  [[ -z "$value" ]] || printf '%s\n' "$value"
}

# usage: desktop_dconf_locked ESQUEMA CLAVE -> 0 si algun perfil la fija
# (/etc/dconf/db/*.d/locks): entonces el usuario no puede cambiarla
desktop_dconf_locked() {
  local dir
  for dir in "$(sysroot_path /etc/dconf/db)"/*.d/locks; do
    [[ -d "$dir" ]] || continue
    if grep -rqxF -- "/${1//.//}/$2" "$dir" 2>/dev/null; then return 0; fi
  done
  return 1
}

# usage: desktop_gnome_key GRUPO CLAVE -> valor efectivo de una clave de GNOME:
# gsettings si se audita la sesion en marcha (el usuario que lo lanza), si no
# los perfiles de dconf del sistema; vacio si nadie la fija.
desktop_gnome_key() {
  local value
  if is_live_system && command -v gsettings >/dev/null 2>&1 &&
    [[ -n "${DBUS_SESSION_BUS_ADDRESS:-}${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]]; then
    value=$(gsettings get "$1" "$2" 2>/dev/null) || value=''
    # "uint32 300" -> "300"; "true" se queda igual
    value=${value#* }
    if [[ -n "$value" ]]; then
      printf "%s\n" "${value//\'/}"
      return 0
    fi
  fi
  desktop_dconf_get "$1" "$2"
}

# usage: desktop_audit_gnome -> bloqueo de pantalla del escritorio GNOME por
# inactividad (en KDE lo audita lib/boot.sh con kscreenlockerrc)
desktop_audit_gnome() {
  local lock idle
  case "$(desktop_flavor)" in
    kde)
      report_info "escritorio KDE: el bloqueo de pantalla se audita aparte, con kscreenlockerrc"
      return 0
      ;;
    gnome) ;;
    *)
      report_info "no se detecta el escritorio (ni GNOME ni KDE): no hay bloqueo de pantalla que auditar"
      return 0
      ;;
  esac
  lock=$(desktop_gnome_key org.gnome.desktop.screensaver lock-enabled)
  idle=$(desktop_gnome_key org.gnome.desktop.session idle-delay)
  if [[ "$lock" == false ]]; then
    report_warn "GNOME con el bloqueo de pantalla desactivado (org.gnome.desktop.screensaver lock-enabled=false): queda abierta tu sesion al que pase por delante"
  elif [[ "$idle" == 0 ]]; then
    report_warn "GNOME no bloquea la pantalla por inactividad (org.gnome.desktop.session idle-delay=0): cualquiera que llegue a tu mesa tiene tu sesion abierta"
  else
    report_pass "GNOME bloquea la pantalla por inactividad (lock-enabled, idle-delay=${idle:-300})"
  fi
  if ! desktop_dconf_locked org.gnome.desktop.screensaver lock-enabled; then
    report_info "el bloqueo de pantalla no esta fijado para todos los usuarios: cada uno puede desactivarlo (dconf lock /org/gnome/desktop/screensaver/lock-enabled, en /etc/dconf/db/local.d/locks)"
  fi
}

# usage: desktop_polkit_blanket FICHERO -> 0 si esa regla concede permiso sin
# ninguna condicion: es root para cualquiera que se conecte a la sesion
desktop_polkit_blanket() {
  local code
  # Lo comentado no cuenta (//, no /* */: suficiente para ver si hay condiciones)
  code=$(sed 's://.*::' "$1")
  grep -q 'polkit\.Result\.\(YES\|AUTH_ADMIN_KEEP\)' <<<"$code" || return 1
  ! grep -qE '(^|[^[:alnum:]_])if([^[:alnum:]_]|$)' <<<"$code"
}

# usage: desktop_audit_polkit -> en Fedora el "sudo grafico" es polkit: una
# regla propia que conceda permiso sin condiciones equivale a root sin
# contrasena. Las reglas de Fedora (/usr/share/polkit-1/rules.d) no se auditan.
desktop_audit_polkit() {
  local dir file loose line
  local -a files=() dirs=()
  dirs=("$(sysroot_path /etc/polkit-1/rules.d)" "$(sysroot_path /run/polkit-1/rules.d)")
  for dir in "${dirs[@]}"; do
    [[ -d "$dir" && -r "$dir" ]] || continue
    for file in "$dir"/*.rules; do
      [[ -e "$file" ]] || continue
      files+=("$file")
      if desktop_polkit_blanket "$file"; then
        report_fail "regla de polkit que concede permiso sin condiciones (root sin contrasena desde el escritorio): $file"
      else
        report_info "regla propia de polkit: $file (revisala: una condicion mal puesta da root sin contrasena)"
      fi
    done
  done
  if ((${#files[@]})); then
    loose=$(loose_paths "${files[@]}" | paste -sd' ' -)
    if [[ -n "$loose" ]]; then
      report_fail "reglas de polkit que puede cambiar alguien que no es root (root para ese usuario): $loose"
    fi
  fi
  # Formato antiguo (.pkla), que Fedora 45 todavia lee si esta polkit-pkla-compat
  dir="$(sysroot_path /etc/polkit-1/localauthority)"
  if [[ -d "$dir" && -r "$dir" ]]; then
    loose=$({ grep -rlE '^[[:space:]]*AllowAny[[:space:]]*=[[:space:]]*yes' "$dir" 2>/dev/null || true; } | paste -sd" " -)
    if [[ -n "$loose" ]]; then
      report_fail "regla .pkla de polkit que permite cualquier accion sin contrasena: $loose"
    fi
  fi
  # Fedora trae una regla que da root sin contrasena al grupo empower (run0 --empower)
  if [[ -e "$(sysroot_path /usr/share/polkit-1/rules.d/empower.rules)" ]]; then
    line=$(awk -F: '$1 == "empower" { print $4; exit }' "$(sysroot_path /etc/group)" 2>/dev/null)
    if [[ -n "$line" ]]; then
      report_fail "el grupo empower tiene miembros ($line): la regla de Fedora empower.rules les da root sin contrasena (run0). Quitalos: gpasswd -d USUARIO empower"
    fi
  fi
  if ((${#files[@]} == 0)) && has_runtime; then
    if [[ -d "$(sysroot_path /etc/polkit-1/rules.d)" && ! -r "$(sysroot_path /etc/polkit-1/rules.d)" ]]; then
      report_skip "sin root no se leen las reglas de polkit (/etc/polkit-1/rules.d, 0750 de polkitd)"
    else
      report_pass "polkit sin reglas propias: la elevacion de privilegios del escritorio pide contrasena (auth_admin)"
    fi
  fi
}

# usage: desktop_flatpak_tokens CLAVE FICHERO... -> valores finales de CLAVE en
# [Context]: metadata y overrides en orden; "!valor" quita uno anterior
desktop_flatpak_tokens() {
  local key=$1
  shift
  (($#)) || return 0
  awk -v key="$key" '
    FNR == 1 { sec = "" }
    /^\[/ { sec = $0; next }
    sec == "[Context]" && index($0, key "=") == 1 {
      n = split(substr($0, length(key) + 2), t, ";")
      for (i = 1; i <= n; i++) {
        v = t[i]
        if (v == "") continue
        neg = substr(v, 1, 1) == "!"
        if (neg) v = substr(v, 2)
        sub(/:(ro|rw|create)$/, "", v)
        if (neg) delete have[v]; else have[v] = 1
      }
    }
    END { for (v in have) print v }' "$@"
}

# usage: desktop_flatpak_apps -> "ambito<TAB>id<TAB>metadata<TAB>overrides..."
# de cada app instalada (ambito: "sistema" o el usuario). Los overrides de un
# usuario valen tambien para las apps del sistema que el ejecuta: por cada
# usuario que tiene alguno, otra linea con ambito "sistema, para USUARIO".
desktop_flatpak_apps() {
  local meta id name home scope overrides
  local -a dirs=() users=()
  dirs=("sistema"$'\t'"$(sysroot_path /var/lib/flatpak)")
  while IFS=$'\t' read -r name home; do
    dirs+=("$name"$'\t'"$home/.local/share/flatpak")
    users+=("$name"$'\t'"$home/.local/share/flatpak/overrides")
  done < <(secrets_users)
  local entry dir sysover user userover
  sysover=$(sysroot_path /var/lib/flatpak/overrides)
  for entry in "${dirs[@]}"; do
    scope=${entry%%$'\t'*}
    dir=${entry#*$'\t'}
    for meta in "$dir"/app/*/current/active/metadata; do
      [[ -r "$meta" ]] || continue
      id=${meta#"$dir"/app/}
      id=${id%%/*}
      overrides="$sysover/global"$'\t'"$sysover/$id"
      if [[ "$scope" != sistema ]]; then
        printf '%s\t%s\t%s\t%s\n' "$scope" "$id" "$meta" "$overrides"$'\t'"$dir/overrides/global"$'\t'"$dir/overrides/$id"
        continue
      fi
      printf '%s\t%s\t%s\t%s\n' "$scope" "$id" "$meta" "$overrides"
      for user in "${users[@]}"; do
        userover=${user#*$'\t'}
        [[ -r "$userover/global" || -r "$userover/$id" ]] || continue
        printf '%s\t%s\t%s\t%s\n' "sistema, para ${user%%$'\t'*}" "$id" "$meta" "$overrides"$'\t'"$userover/global"$'\t'"$userover/$id"
      done
    done
  done
}

# usage: desktop_join ELEMENTO... -> los elementos separados por ", "
desktop_join() {
  local out=$1
  shift
  while (($#)); do
    out+=", $1"
    shift
  done
  printf '%s' "$out"
}

# usage: desktop_audit_flatpak -> apps de Flatpak que ven todo el disco, tu
# directorio personal (claves SSH, tokens) o todos los dispositivos. Una linea
# por permiso con todas las apps: con 30 apps instaladas, un aviso por app y
# permiso tapa el resto del informe. Una app del sistema solo se repite "para
# USUARIO" si el override de ese usuario le da algo que el sistema no.
desktop_audit_flatpak() {
  local scope id meta overrides file fs devs socks label total=0
  local -a files=() x11=() host=() home=() alldev=()
  while IFS=$'\t' read -r scope id meta overrides; do
    files=("$meta")
    while IFS= read -r file; do
      if [[ -r "$file" ]]; then files+=("$file"); fi
    done < <(tr '\t' '\n' <<<"$overrides")
    fs=" $(desktop_flatpak_tokens filesystems "${files[@]}" | paste -sd' ' -) "
    devs=" $(desktop_flatpak_tokens devices "${files[@]}" | paste -sd' ' -) "
    socks=" $(desktop_flatpak_tokens sockets "${files[@]}" | paste -sd' ' -) "
    if [[ "$socks" == *" x11 "* && " ${x11[*]} " != *" $id "* ]]; then x11+=("$id"); fi
    # Los navegadores se auditan en flatpak_audit_overrides
    if [[ "$FLATPAK_BROWSERS" == *" $id "* ]]; then continue; fi
    case "$scope" in
      sistema) label=$id; total=$((total + 1)) ;;
      "sistema, para "*) label="$id (override de ${scope#sistema, para })" ;;
      *) label="$id (de $scope, --user)"; total=$((total + 1)) ;;
    esac
    if [[ "$fs" == *" host "* ]]; then
      [[ " ${host[*]} " == *" $id "* ]] || host+=("$label")
    elif [[ "$fs" == *" home "* ]]; then
      [[ " ${home[*]} " == *" $id "* ]] || home+=("$label")
    fi
    if [[ "$devs" == *" all "* ]]; then
      [[ " ${alldev[*]} " == *" $id "* ]] || alldev+=("$label")
    fi
  done < <(desktop_flatpak_apps)
  if ((${#host[@]})); then
    report_warn "apps de Flatpak que ven todo el disco (filesystems=host): $(desktop_join "${host[@]}"). Quitaselo a las que no lo necesiten: flatpak override --system --nofilesystem=host APP (--user en las de usuario y en los overrides de usuario)"
  fi
  if ((${#home[@]})); then
    report_warn "apps de Flatpak que ven todo tu directorio personal, claves SSH y tokens incluidos (filesystems=home): $(desktop_join "${home[@]}"). flatpak override --system --nofilesystem=home APP, y dale solo la carpeta que use (--filesystem=xdg-documents)"
  fi
  if ((${#alldev[@]})); then
    report_warn "apps de Flatpak con todos los dispositivos (devices=all: webcam, USB, discos, teclado): $(desktop_join "${alldev[@]}"). Las de juegos, video, escaner o camara suelen necesitarlo; en el resto: flatpak override --system --nodevice=all APP"
  fi
  if ((total && ${#host[@]} + ${#home[@]} + ${#alldev[@]} == 0)); then
    report_pass "$total apps de Flatpak sin acceso a todo el disco, al directorio personal ni a todos los dispositivos"
  fi
  if ((${#x11[@]})); then
    report_info "apps de Flatpak con acceso a X11 (en una sesion X11 ven el teclado y la pantalla de las demas): ${x11[*]}"
  fi
}

# usage: desktop_json_flat FICHERO -> el JSON sin espacios (comparacion textual)
desktop_json_flat() {
  tr -d ' \t\r\n' <"$1"
}

# usage: desktop_firefox_missing_policies FICHERO -> lo que le falta a ese
# policies.json (" HttpsOnlyMode=force_enabled ..."); vacio si nada
desktop_firefox_missing_policies() {
  local json missing=''
  # "Default" directamente dentro de AIControls, detras de cualquier otra clave
  # suya ({...} sin anidar mas: "Translations":{"Value":...})
  local ai_default='"AIControls":\{([^{}]*\{[^{}]*\})*[^{}]*"Default":\{[^}]*"Value":"blocked"'
  json=$(desktop_json_flat "$1")
  [[ "$json" =~ \"HttpsOnlyMode\":\"(force_enabled|enabled)\" ]] || missing+=' HttpsOnlyMode=force_enabled'
  [[ "$json" == *'"install_sources":'* ]] || missing+=' ExtensionSettings.install_sources'
  # Sin DoH propio: los nombres van al DNS del sistema (el de tu red, con su filtrado)
  [[ "$json" =~ \"DNSOverHTTPS\":\{[^}]*\"Enabled\":false ]] || missing+=' DNSOverHTTPS.Enabled=false'
  # Sin trafico que no se ha pedido, sin telemetria y sin funciones de IA
  [[ "$json" == *'"NetworkPrediction":false'* ]] || missing+=' NetworkPrediction=false'
  [[ "$json" == *'"DisableTelemetry":true'* ]] || missing+=' DisableTelemetry=true'
  [[ "$json" == *'"DisableFirefoxStudies":true'* ]] || missing+=' DisableFirefoxStudies=true'
  [[ "$json" =~ $ai_default ]] || missing+=' AIControls.Default=blocked'
  printf '%s\n' "$missing"
}

# usage: desktop_thunderbird_missing_policies FICHERO -> lo que le falta a ese
# policies.json de Thunderbird; vacio si nada. Thunderbird no tiene
# HttpsOnlyMode ni las de IA de Firefox: TLS 1.2 como minimo, DNS del sistema
# (DNSOverHTTPS, desde Thunderbird 91), sin telemetria y extensiones solo de
# addons.thunderbird.net
desktop_thunderbird_missing_policies() {
  local json missing=''
  json=$(desktop_json_flat "$1")
  [[ "$json" =~ \"SSLVersionMin\":\"tls1\.[23]\" ]] || missing+=' SSLVersionMin=tls1.2'
  [[ "$json" =~ \"DNSOverHTTPS\":\{[^}]*\"Enabled\":false ]] || missing+=' DNSOverHTTPS.Enabled=false'
  [[ "$json" == *'"DisableTelemetry":true'* ]] || missing+=' DisableTelemetry=true'
  [[ "$json" == *'"install_sources":'* ]] || missing+=' ExtensionSettings.install_sources'
  printf '%s\n' "$missing"
}

# usage: desktop_thunderbird_report NOMBRE FICHERO_MOSTRADO FICHERO -> PASS o
# WARN segun lo que le falta a FICHERO (que puede no existir)
desktop_thunderbird_report() {
  local name=$1 shown=$2 file=$3 missing
  if [[ ! -r "$file" ]]; then
    report_warn "$name sin politicas ($shown): acepta TLS 1.0/1.1, manda telemetria y deja instalar extensiones de cualquier sitio (fedsec install --apply mozilla)"
    return 0
  fi
  missing=$(desktop_thunderbird_missing_policies "$file")
  if [[ -n "$missing" ]]; then
    report_warn "$name: a $shown le falta:$missing (fedsec diff mozilla)"
  else
    report_pass "$name: TLS 1.2 como minimo, DNS del sistema, sin telemetria y extensiones solo de addons.thunderbird.net"
  fi
}

# usage: desktop_audit_thunderbird -> politicas de fedsec en el Thunderbird del
# sistema (lee /etc/thunderbird/policies/policies.json)
desktop_audit_thunderbird() {
  desktop_thunderbird_installed || return 0
  desktop_thunderbird_report Thunderbird "$DESKTOP_THUNDERBIRD_POLICY" "$(sysroot_path "$DESKTOP_THUNDERBIRD_POLICY")"
}

# usage: desktop_audit_mozilla_presence -> INFO si no hay ni Firefox ni
# Thunderbird, ni del sistema ni de Flatpak (como con Chromium: no se inventa
# un aviso de un programa que no esta)
desktop_audit_mozilla_presence() {
  if desktop_firefox_installed || desktop_thunderbird_installed; then return 0; fi
  flatpak_installed "$FLATPAK_FIREFOX" && return 0
  [[ -z "$(flatpak_thunderbird_ids)" ]] || return 0
  report_info "sin Firefox ni Thunderbird instalados (ni RPM, ni repositorio de Mozilla, ni /opt, ni Flatpak): no hay politicas de Mozilla que auditar"
}

# Lo que fedsec pone a Chrome, Chromium y Brave: "politica|valor en JSON"
readonly DESKTOP_CHROMIUM_POLICIES=(
  'HttpsOnlyMode|"force_enabled"'
  'DnsOverHttpsMode|"off"'
  'NetworkPredictionOptions|2'
  'MetricsReportingEnabled|false'
  'GenAILocalFoundationalModelSettings|1'
)
# Y ademas a Brave (configs/brave-policies.json)
readonly DESKTOP_BRAVE_POLICIES=(
  'BraveAIChatEnabled|false'
  'BraveP3AEnabled|false'
)

# usage: desktop_chromium_policy_missing NOMBRE DIRECTORIO... -> " politica=valor"
# de las politicas de fedsec para ese navegador que ningun *.json de esos
# directorios pone
desktop_chromium_policy_missing() {
  local name=$1 dir file entry json='' missing=''
  local -a wanted=("${DESKTOP_CHROMIUM_POLICIES[@]}")
  shift
  if [[ "$name" == Brave* ]]; then wanted+=("${DESKTOP_BRAVE_POLICIES[@]}"); fi
  for dir in "$@"; do
    for file in "$dir"/*.json; do
      if [[ -r "$file" ]]; then json+=$(desktop_json_flat "$file"); fi
    done
  done
  for entry in "${wanted[@]}"; do
    [[ "$json" == *"\"${entry%%|*}\":${entry#*|}"* ]] || missing+=" ${entry%%|*}=${entry#*|}"
  done
  printf '%s\n' "${missing//\"/}"
}

# usage: desktop_chromium_policy_report NOMBRE DONDE DIRECTORIO... -> PASS o
# WARN segun las politicas de fedsec que ponen esos directorios
desktop_chromium_policy_report() {
  local name=$1 where=$2 missing why=''
  shift 2
  missing=$(desktop_chromium_policy_missing "$name" "$@")
  if [[ "$missing" == *HttpsOnlyMode* ]]; then
    report_warn "$name sin politicas de fedsec (HTTPS obligatorio, DNS del sistema, sin telemetria ni IA, sin extensiones instaladas fuera de la tienda; $where): fedsec install --apply chromium"
  elif [[ -n "$missing" ]]; then
    if [[ "$missing" == *DnsOverHttpsMode* ]]; then why=' (sin DnsOverHttpsMode usa su propio DNS cifrado y se salta el de tu red)'; fi
    report_warn "$name: a sus politicas ($where) les falta:$missing$why: fedsec install --apply chromium"
  else
    report_pass "$name: HTTPS obligatorio, DNS del sistema y sin telemetria ni IA por politica ($where)"
  fi
}

# usage: desktop_audit_firefox -> politicas de fedsec en el Firefox del sistema
# (el RPM lee /etc/firefox/policies/policies.json; el de Flatpak, su extension)
desktop_audit_firefox() {
  local file missing
  desktop_firefox_installed || return 0
  file=$(sysroot_path /etc/firefox/policies/policies.json)
  if [[ ! -r "$file" ]]; then
    report_warn "Firefox sin politicas: ni HTTPS obligatorio ni extensiones limitadas a addons.mozilla.org (fedsec install --apply mozilla)"
    return 0
  fi
  missing=$(desktop_firefox_missing_policies "$file")
  if [[ -n "$missing" ]]; then
    report_warn "Firefox: a /etc/firefox/policies/policies.json le falta:$missing (fedsec diff mozilla)"
  else
    report_pass "Firefox: HTTPS obligatorio, DNS del sistema, sin telemetria ni IA y extensiones solo de addons.mozilla.org"
  fi
}

# usage: desktop_audit_chromium -> politicas de Chrome, Chromium y Brave del
# sistema (los de Flatpak: flatpak_audit_chromium)
desktop_audit_chromium() {
  local entry name found=0
  for entry in "${DESKTOP_CHROMIUM[@]}"; do
    desktop_chromium_installed "$entry" || continue
    found=$((found + 1))
    name=${entry%%|*}
    desktop_chromium_policy_report "$name" "${entry##*|}" "$(sysroot_path "${entry##*|}")"
  done
  # Fedora no trae Chrome ni Brave (cada uno su repositorio); Chromium si esta
  # en sus repos y su paquete crea /etc/chromium/policies. No se da por hecho
  # ninguna de las tres: si no hay binario, no se audita.
  ((found)) || report_info "sin Chrome, Chromium ni Brave instalados como RPM: Chrome y Brave van por su repositorio y Chromium esta en los de Fedora"
}

# usage: desktop_audit_agent -> un ssh-agent sin -t guarda las claves hasta
# cerrar la sesion; cualquier proceso tuyo puede pedirle firmas
desktop_audit_agent() {
  local pid comm args uid
  local -a forever=() timed=()
  has_runtime || return 0
  while IFS=$'\t' read -r pid comm; do
    [[ "$comm" == ssh-agent ]] || continue
    args=$(tr '\0' ' ' <"$FEDSEC_PROC/$pid/cmdline" 2>/dev/null) || continue
    uid=$(awk '/^Uid:/ { print $2; exit }' "$FEDSEC_PROC/$pid/status" 2>/dev/null) || true
    if [[ " $args" =~ [[:space:]]-t[[:space:]]?[0-9] ]]; then
      timed+=("$(services_user "${uid:-?}")")
    else
      forever+=("$(services_user "${uid:-?}")")
    fi
  done < <(services_proc_comms)
  if ((${#forever[@]})); then
    report_info "ssh-agent sin caducidad de claves (de: $(printf '%s\n' "${forever[@]}" | sort -u | paste -sd' ' -)): las claves cargadas quedan a disposicion de cualquier programa tuyo hasta cerrar la sesion. Usa ssh-add -t 1h (o ssh-agent -t 3600); ssh-add -c pide confirmacion en cada uso (con ksshaskpass)"
  elif ((${#timed[@]})); then
    report_pass "ssh-agent con caducidad de claves (-t)"
  fi
}

desktop_audit() {
  section "Escritorio (sesion, GNOME, polkit, Flatpak, navegadores, agente SSH)"
  desktop_audit_session
  desktop_audit_gnome
  desktop_audit_polkit
  desktop_audit_flatpak
  flatpak_audit_overrides
  flatpak_audit_selinux
  desktop_audit_firefox
  desktop_audit_thunderbird
  desktop_audit_chromium
  flatpak_audit_firefox
  flatpak_audit_thunderbird
  flatpak_audit_chromium
  desktop_audit_mozilla_presence
  desktop_audit_agent
}
