# Completado de fedsec para bash.
# Activarlo (en ~/.bashrc, tambien en el de root):
#   source /opt/fedsec/completions/fedsec.bash
# No necesita el paquete bash-completion.

# usage: _fedsec_backup_ids ROOT -> ids de las copias de seguridad de esa raiz
_fedsec_backup_ids() {
  local dir="${1%/}/var/lib/fedsec/backups" entry
  [[ -r "$dir" ]] || return 0
  for entry in "$dir"/*/; do
    entry=${entry%/}
    entry=${entry##*/}
    if [[ "$entry" =~ ^[0-9]{8}-[0-9]{6}$ ]]; then printf '%s\n' "$entry"; fi
  done
}

# usage: _fedsec_users ROOT -> cuentas de persona (UID >= 1000) de esa raiz
_fedsec_users() {
  local name uid
  [[ -r "${1%/}/etc/passwd" ]] || return 0
  while IFS=: read -r name _ uid _; do
    if [[ "$uid" =~ ^[0-9]+$ ]] && ((uid >= 1000 && uid != 65534)); then printf '%s\n' "$name"; fi
  done <"${1%/}/etc/passwd"
}

# usage: _fedsec_accepted ROOT CUR -> textos aceptados de esa raiz que empiezan
# por CUR, entrecomillados para la linea de comandos (llevan espacios)
_fedsec_accepted() {
  local file="${1%/}/etc/fedsec/aceptados" cur=$2 line
  [[ -r "$file" ]] || return 0
  # Lo que se lleva escrito puede abrir comillas o escapar espacios: se compara
  # sin ellas
  cur=${cur#[\'\"]}
  cur=${cur//\\/}
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
    if [[ "$line" == "$cur"* ]]; then printf '%q\n' "$line"; fi
  done <"$file"
}

# usage: _fedsec_unused LISTA -> palabras de LISTA que aun no estan en la linea
_fedsec_unused() {
  local word used
  for word in $1; do
    used=" ${COMP_WORDS[*]:0:COMP_CWORD} "
    if [[ "$used" != *" $word "* ]]; then printf '%s\n' "$word"; fi
  done
}

_fedsec() {
  local cur=${COMP_WORDS[COMP_CWORD]:-} first=1 root='' cmd
  local commands="audit kconfig diff install list-backups rollback restore browsers accept help"
  # INSTALL_COMPONENTS e INSTALL_OPTIONAL (lib/install.sh); un test lo comprueba
  local components="sysctl mozilla chromium modprobe ssh ssh-client sudoers docker podman journald coredump auditd cron dns networkmanager postfix nfs avahi firewall podman-prune cmdline crypto sysctl-privacy pam-hardening pwage su-restrict cron-allow ssh-off audit-immutable"
  # AUDIT_KEYS (bin/fedsec); un test lo comprueba
  local sections="sysctl kconfig cmdline crypto browsers system ssh services time fstab privesc secrets boot logging mail packages firewall nfs avahi docker containers podman desktop networkmanager dns selinux deep"
  COMPREPLY=()

  # Opcion global: fedsec --root DIR <comando>
  if ((COMP_CWORD > 1)) && [[ "${COMP_WORDS[1]:-}" == --root ]]; then
    if ((COMP_CWORD == 2)); then
      compopt -o filenames 2>/dev/null
      mapfile -t COMPREPLY < <(compgen -d -- "$cur")
      return 0
    fi
    root=${COMP_WORDS[2]:-}
    root=${root/#\~/$HOME}
    first=3
  fi

  if ((COMP_CWORD == first)); then
    if ((first == 1)); then commands+=" --root"; fi
    # Alias (--restore, -h, --help): solo si ya se ha empezado con "-"
    if [[ "$cur" == -* ]]; then commands+=" --restore -h --help"; fi
    mapfile -t COMPREPLY < <(compgen -W "$commands" -- "$cur")
    return 0
  fi

  cmd=${COMP_WORDS[first]:-}
  case "$cmd" in
    audit)
      # tras --only, las secciones (y las demas opciones)
      if [[ " ${COMP_WORDS[*]:0:COMP_CWORD} " == *" --only "* ]]; then
        mapfile -t COMPREPLY < <(compgen -W "$(_fedsec_unused "--deep --problems $sections")" -- "$cur")
      else
        mapfile -t COMPREPLY < <(compgen -W "$(_fedsec_unused '--deep --problems --only --save')" -- "$cur")
      fi
      ;;
    accept)
      if ((COMP_CWORD == first + 1)); then
        mapfile -t COMPREPLY < <(compgen -W '--list --remove' -- "$cur")
      elif ((COMP_CWORD == first + 2)) && [[ "${COMP_WORDS[first + 1]}" == --remove ]]; then
        # el texto a quitar: uno de los aceptados
        mapfile -t COMPREPLY < <(_fedsec_accepted "$root" "$cur")
      fi
      ;;
    kconfig)
      # un solo fichero
      if ((COMP_CWORD == first + 1)); then
        compopt -o filenames 2>/dev/null
        mapfile -t COMPREPLY < <(compgen -f -- "$cur")
      fi
      ;;
    diff) mapfile -t COMPREPLY < <(compgen -W "$(_fedsec_unused "$components")" -- "$cur") ;;
    install) mapfile -t COMPREPLY < <(compgen -W "$(_fedsec_unused "--apply --force --crypto-policy $components")" -- "$cur") ;;
    restore | --restore) mapfile -t COMPREPLY < <(compgen -W "$(_fedsec_unused "--dry-run $components")" -- "$cur") ;;
    rollback)
      # un solo id: si ya hay uno escrito no se ofrecen mas
      if [[ " ${COMP_WORDS[*]:0:COMP_CWORD} " =~ \ [0-9]{8}-[0-9]{6}\  ]]; then
        mapfile -t COMPREPLY < <(compgen -W "$(_fedsec_unused '--dry-run')" -- "$cur")
      else
        mapfile -t COMPREPLY < <(compgen -W "$(_fedsec_unused '--dry-run') $(_fedsec_backup_ids "$root")" -- "$cur")
      fi
      ;;
    browsers)
      # --check, --apply y --undo se excluyen entre si
      if [[ " ${COMP_WORDS[*]:0:COMP_CWORD} " =~ \ --(check|apply|undo)\  ]]; then
        mapfile -t COMPREPLY < <(compgen -W "$(_fedsec_unused "$(_fedsec_users "$root")")" -- "$cur")
      else
        mapfile -t COMPREPLY < <(compgen -W "--check --apply --undo $(_fedsec_unused "$(_fedsec_users "$root")")" -- "$cur")
      fi
      ;;
  esac
  return 0
}

complete -F _fedsec fedsec
