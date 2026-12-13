# shellcheck shell=bash
# Tests de la configuracion de podman (lib/podman.sh) sobre un arbol falso con
# lo que deja containers-common de Fedora 45 (registries.conf y policy.json en
# /usr/share/containers). Usa fake_unit (test_services.sh). Lo carga run.sh.

# usage: pm_fedora ROOT -> podman de serie de Fedora 45
pm_fedora() {
  local root=$1 share="$1/usr/share/containers"
  rm -rf "$root"
  mkdir -p "$root/usr/bin" "$root/etc/containers" "$share/containers.conf.d" "$share/registries.conf.d"
  install -m 0755 /dev/null "$root/usr/bin/podman"
  printf 'root:x:0:0::/root:/bin/bash\nana:x:1000:1000::/home/ana:/bin/bash\n' >"$root/etc/passwd"
  mkdir -p "$root/home/ana"
  printf '[containers]\n#label = true\n\n[engine]\n#seccomp_profile = "/usr/share/containers/seccomp.json"\n' >"$share/containers.conf"
  printf '[containers]\nlog_driver = "journald"\n[engine]\nruntime = "crun"\n' >"$share/containers.conf.d/00-vendor.conf"
  printf '# unqualified-search-registries = ["example.com"]\n' >"$share/registries.conf"
  printf 'unqualified-search-registries = ["registry.fedoraproject.org", "registry.access.redhat.com", "docker.io"]\nshort-name-mode="enforcing"\n' \
    >"$share/registries.conf.d/00-vendor.conf"
  printf '{\n  "default": [\n    {\n      "type": "insecureAcceptAnything"\n    }\n  ],\n  "transports": {}\n}\n' >"$share/policy.json"
}

test_podman_fedora_defaults() {
  local root="$WORK/pm-def" out
  pm_fedora "$root"
  out=$(FEDSEC_SYSROOT=$root podman_audit)
  assert_contains "podman: containers.conf de serie => PASS" "[PASS] podman (del sistema): SELinux, seccomp" "$out"
  assert_contains "podman: short-name-mode del 00-vendor => PASS" "[PASS] podman (del sistema): short-name-mode=enforcing" "$out"
  assert_contains "podman: lista los registros de busqueda" "(registry.fedoraproject.org registry.access.redhat.com docker.io)" "$out"
  assert_contains "podman: policy.json de /usr/share => INFO" \
    "policy.json acepta cualquier imagen sin comprobar su firma (/usr/share/containers/policy.json" "$out"
  assert_contains "podman: no_new_privileges, con el aviso de toolbox" "No lo pongas global si usas toolbox o distrobox" "$out"
  assert_eq "podman: lo de serie no da WARN ni FAIL" 0 "$(grep -cE '\[(WARN|FAIL)\]' <<<"$out" || true)"
  assert_eq "podman: un usuario sin configuracion propia no sale" 0 "$(grep -c 'de ana' <<<"$out" || true)"

  rm -f "$root/usr/bin/podman"
  assert_contains "podman: sin podman => SKIP" "[SKIP] podman no esta instalado" "$(FEDSEC_SYSROOT=$root podman_audit)"
}

test_podman_conf_weakened() {
  local root="$WORK/pm-conf" out
  pm_fedora "$root"
  mkdir -p "$root/etc/containers/containers.conf.d"
  printf '[containers]\nlabel = false\nnetns = "host"\ndefault_capabilities = [\n  "CHOWN",\n  "SYS_ADMIN", # para fuse\n]\n\n[engine]\nlabel = true\n' \
    >"$root/etc/containers/containers.conf.d/90-mio.conf"
  printf '[containers]\nseccomp_profile = "unconfined"\n' >"$root/etc/containers/containers.conf"
  out=$(FEDSEC_SYSROOT=$root podman_audit_conf 'del sistema')
  assert_contains "podman: label=false => WARN con el fichero" \
    "[WARN] podman (del sistema): label=false en /etc/containers/containers.conf.d/90-mio.conf" "$out"
  assert_contains "podman: seccomp unconfined => FAIL" "[FAIL] podman (del sistema): seccomp_profile=unconfined en /etc/containers/containers.conf" "$out"
  assert_contains "podman: netns=host => WARN" "[WARN] podman (del sistema): netns=host" "$out"
  assert_contains "podman: capacidades de una lista de varias lineas" "da a todos los contenedores SYS_ADMIN" "$out"
  assert_eq "podman: con avisos no hay PASS general" 0 "$(grep -c 'capacidades de serie para todos' <<<"$out" || true)"

  # el .d gana a containers.conf: label vuelve a true
  printf '[containers]\nlabel = true\n' >"$root/etc/containers/containers.conf.d/95-arreglo.conf"
  out=$(FEDSEC_SYSROOT=$root podman_audit_conf 'del sistema')
  assert_eq "podman: el ultimo fichero gana" 0 "$(grep -c 'label=false' <<<"$out" || true)"

  # lo de un usuario: su containers.conf se suma al del sistema
  rm -rf "$root/etc/containers/containers.conf.d" "$root/etc/containers/containers.conf"
  mkdir -p "$root/home/ana/.config/containers"
  printf '[containers]\nno_new_privileges = true\npidns = "host"\n' >"$root/home/ana/.config/containers/containers.conf"
  out=$(FEDSEC_SYSROOT=$root podman_audit)
  assert_contains "podman: el del usuario se audita aparte" "[WARN] podman (de ana): pidns=host" "$out"
  assert_contains "podman: no_new_privileges del usuario => PASS" "[PASS] podman (de ana): no_new_privileges=true" "$out"
}

test_podman_registries_and_policy() {
  local root="$WORK/pm-reg" out
  pm_fedora "$root"
  mkdir -p "$root/etc/containers/registries.conf.d"
  printf 'short-name-mode = "permissive"\n\n[[registry]]\nlocation = "registro.lan:5000"\ninsecure = true\n\n[[registry]]\nlocation = "localhost:5000"\ninsecure = true\n' \
    >"$root/etc/containers/registries.conf.d/50-lan.conf"
  out=$(FEDSEC_SYSROOT=$root podman_audit_registries 'del sistema')
  assert_contains "podman: short-name-mode permissive => WARN" \
    "[WARN] podman (del sistema): short-name-mode=permissive en /etc/containers/registries.conf.d/50-lan.conf" "$out"
  assert_contains "podman: registro remoto sin TLS => WARN" "registros con insecure = true (registro.lan:5000)" "$out"
  assert_eq "podman: localhost sin TLS no se avisa" 0 "$(grep -c 'localhost:5000' <<<"$out" || true)"

  # /etc/containers/policy.json sustituye al de /usr/share
  printf '{ "default": [ { "type": "reject" } ], "transports": {} }\n' >"$root/etc/containers/policy.json"
  out=$(FEDSEC_SYSROOT=$root podman_audit_policy 'del sistema')
  assert_contains "podman: policy.json de /etc con reject => PASS" "[PASS] podman (del sistema): policy.json rechaza por defecto" "$out"
}

test_podman_socket() {
  local root="$WORK/pm-sock" out
  pm_fedora "$root"
  fd_unit_file "$root" podman.socket podman.service
  assert_eq "podman: podman.socket sin habilitar no se dice nada" "" "$(FEDSEC_SYSROOT=$root podman_audit_socket)"
  fake_unit "$root" podman.socket
  out=$(FEDSEC_SYSROOT=$root podman_audit_socket)
  assert_contains "podman: API de root habilitada => INFO" "[INFO] podman.socket (la API de root" "$out"
  assert_contains "podman: la orden apaga socket y servicio" "systemctl disable --now podman.socket podman.service" "$out"
  mkdir -p "$root/etc/systemd/system/podman.socket.d"
  printf '[Socket]\nListenStream=\nListenStream=0.0.0.0:2375\n' >"$root/etc/systemd/system/podman.socket.d/tcp.conf"
  out=$(FEDSEC_SYSROOT=$root podman_audit_socket)
  assert_contains "podman: API por TCP => FAIL" "[FAIL] podman.socket escucha por TCP (0.0.0.0:2375" "$out"
}

test_podman_quadlets() {
  local root="$WORK/pm-ql" out dir
  pm_fedora "$root"
  dir="$root/etc/containers/systemd"
  mkdir -p "$dir"
  printf '[Container]\nImage=docker.io/library/nginx\nPodmanArgs=--privileged\nNetwork=host\nVolume=/etc:/host-etc:ro\nAutoUpdate=registry\n' >"$dir/web.container"
  printf '[Container]\nImage=quay.io/x/y\nSecurityLabelDisable=true\nAddCapability=NET_ADMIN SYS_TIME\nVolume=/run/podman/podman.sock:/run/podman/podman.sock\n' >"$dir/admin.container"
  printf '[Container]\nImage=quay.io/x/z@sha256:abc\nUserNS=auto\nVolume=/srv/datos:/datos:Z\n' >"$dir/bien.container"
  out=$(FEDSEC_SYSROOT=$root podman_audit_quadlets)
  assert_contains "quadlet: --privileged de root => FAIL" "[FAIL] Quadlet /etc/containers/systemd/web.container: --privileged en un contenedor de root" "$out"
  assert_contains "quadlet: Network=host => WARN" "[WARN] Quadlet /etc/containers/systemd/web.container: Network=host" "$out"
  assert_contains "quadlet: monta /etc => WARN" "monta /etc del equipo" "$out"
  assert_contains "quadlet: AutoUpdate sin firmas => WARN" "AutoUpdate=registry sin firmas obligatorias" "$out"
  assert_contains "quadlet: sin UserNS de root => INFO" "[INFO] Quadlet /etc/containers/systemd/web.container: contenedor de root sin UserNS=" "$out"
  assert_contains "quadlet: sin SELinux => WARN" "[WARN] Quadlet /etc/containers/systemd/admin.container: sin separacion de SELinux" "$out"
  assert_contains "quadlet: capacidad peligrosa => WARN" "capacidades peligrosas (NET_ADMIN)" "$out"
  assert_contains "quadlet: socket de podman => WARN" "monta el socket de un motor (/run/podman/podman.sock)" "$out"
  assert_contains "quadlet: el bueno => PASS" "[PASS] Quadlet /etc/containers/systemd/bien.container" "$out"

  # con firmas obligatorias, AutoUpdate no se avisa
  printf '{ "default": [ { "type": "reject" } ] }\n' >"$root/etc/containers/policy.json"
  out=$(FEDSEC_SYSROOT=$root podman_audit_quadlets)
  assert_eq "quadlet: AutoUpdate con firmas no se avisa" 0 "$(grep -c AutoUpdate <<<"$out" || true)"

  # los de un usuario: --privileged es WARN (raiz-menos)
  mkdir -p "$root/home/ana/.config/containers/systemd"
  printf '[Container]\nImage=x\nPodmanArgs=--privileged\n' >"$root/home/ana/.config/containers/systemd/dev.container"
  out=$(FEDSEC_SYSROOT=$root podman_audit_quadlets "$root/home/ana")
  assert_contains "quadlet: --privileged raiz-menos => WARN" "[WARN] Quadlet /home/ana/.config/containers/systemd/dev.container: --privileged (raiz-menos" "$out"
  assert_eq "quadlet: el de usuario no pide UserNS" 0 "$(grep -c UserNS <<<"$out" || true)"
}

test_podman_logs() {
  local root="$WORK/pm-logs" out
  pm_fedora "$root"
  # de serie (journald en 00-vendor.conf): PASS y la sugerencia del tope en fichero
  out=$(FEDSEC_SYSROOT=$root podman_audit_logs 'del sistema')
  assert_contains "podman logs: journald de serie => PASS" \
    "[PASS] podman (del sistema): logs de los contenedores al journal (log_driver=journald, lo de serie)" "$out"
  assert_contains "podman logs: sin tope en fichero => INFO con la orden" "fedsec install --apply podman (10 MiB" "$out"

  # el drop-in de fedsec, instalado de verdad
  "$FEDSEC" --root "$root" install --apply podman >/dev/null
  assert_eq "podman install: el drop-in queda en containers.conf.d" \
    "$(cat "$PROJECT/configs/podman-fedsec.conf")" "$(cat "$root/etc/containers/containers.conf.d/50-fedsec.conf")"
  out=$(FEDSEC_SYSROOT=$root podman_audit_logs 'del sistema')
  assert_contains "podman logs: con el drop-in => PASS con el tope" "y, los que vayan a fichero, con tope de 10MiB" "$out"
  assert_eq "podman logs: con el drop-in ya no se sugiere" 0 "$(grep -c 'install --apply podman' <<<"$out" || true)"

  # un usuario que pasa a k8s-file: hereda el tope del sistema
  mkdir -p "$root/home/ana/.config/containers"
  printf '[containers]\nlog_driver = "k8s-file"\n' >"$root/home/ana/.config/containers/containers.conf"
  out=$(FEDSEC_SYSROOT=$root podman_audit_logs 'de ana' "$root/home/ana")
  assert_contains "podman logs: k8s-file con el tope del sistema => PASS" \
    "[PASS] podman (de ana): logs de los contenedores en fichero (k8s-file) con tope de 10MiB" "$out"
  # ...y sin el drop-in, WARN
  rm -f "$root/etc/containers/containers.conf.d/50-fedsec.conf"
  out=$(FEDSEC_SYSROOT=$root podman_audit_logs 'de ana' "$root/home/ana")
  assert_contains "podman logs: k8s-file sin tope => WARN" \
    "[WARN] podman (de ana): log_driver=k8s-file en /home/ana/.config/containers/containers.conf sin tope" "$out"
  # un usuario sin containers.conf propio no sale
  rm -f "$root/home/ana/.config/containers/containers.conf"
  assert_eq "podman logs: usuario sin configuracion propia, nada" "" \
    "$(FEDSEC_SYSROOT=$root podman_audit_logs 'de ana' "$root/home/ana")"

  rm -f "$root/usr/bin/podman"
  out=$("$FEDSEC" --root "$root" install --apply podman 2>&1)
  assert_contains "podman install: sin podman no se instala" "podman no esta instalado, no se instala" "$out"
}

test_podman_prune_units() {
  local unit
  unit=$(cat "$PROJECT/configs/fedsec-podman-prune.service")
  assert_eq "prune: nunca system prune (borraria los toolbox parados)" 0 \
    "$(grep -v '^#' <<<"$unit" | grep -c 'system prune' || true)"
  assert_eq "prune: nunca --external ni --volumes" 0 "$(grep -v '^#' <<<"$unit" | grep -cE -- '--external|--volumes' || true)"
  assert_contains "prune: las colgantes siempre" "ExecStart=/usr/bin/podman image prune --force" "$unit"
  assert_contains "prune: las sin usar, con plazo configurable" \
    'ExecStart=/usr/bin/podman image prune --all --force --filter until=${FEDSEC_PODMAN_KEEP}' "$unit"
  assert_contains "prune: 30 dias de serie" "Environment=FEDSEC_PODMAN_KEEP=720h" "$unit"
  assert_contains "prune: semanal" "OnCalendar=weekly" "$(cat "$PROJECT/configs/fedsec-podman-prune.timer")"
}

test_podman_storage_and_prune() {
  local root="$WORK/pm-store" out
  pm_fedora "$root"
  assert_contains "podman espacio: sin almacen => INFO" "podman: sin imagenes todavia" \
    "$(FEDSEC_SYSROOT=$root podman_audit_storage)"

  mkdir -p "$root/var/lib/containers/storage/overlay" "$root/home/ana/.local/share/containers/storage"
  head -c 4096 /dev/zero >"$root/var/lib/containers/storage/overlay/capa"
  out=$(FEDSEC_SYSROOT=$root podman_audit_storage)
  assert_contains "podman espacio: root sin limpieza => INFO" \
    "[INFO] podman (de root): imagenes y contenedores en /var/lib/containers/storage (" "$out"
  assert_contains "podman espacio: dice que no hay tope y como limpiar" "fedsec install --apply podman-prune" "$out"
  assert_contains "podman espacio: el de cada usuario" "[INFO] podman (de ana): imagenes y contenedores en /home/ana/.local/share/containers/storage" "$out"

  # opcional: install sin componentes no lo pone
  "$FEDSEC" --root "$root" install --apply >/dev/null 2>&1 || true
  assert_eq "prune: no va en el install por defecto" 0 \
    "$([[ -e $root/etc/systemd/system/fedsec-podman-prune.timer ]] && echo 1 || echo 0)"

  out=$("$FEDSEC" --root "$root" install --apply podman-prune 2>&1)
  assert_eq "prune: unidad de root" "$(cat "$PROJECT/configs/fedsec-podman-prune.timer")" \
    "$(cat "$root/etc/systemd/system/fedsec-podman-prune.timer")"
  assert_eq "prune: la misma unidad para los usuarios" "$(cat "$PROJECT/configs/fedsec-podman-prune.service")" \
    "$(cat "$root/etc/systemd/user/fedsec-podman-prune.service")"
  out=$(FEDSEC_SYSROOT=$root podman_audit_storage)
  assert_contains "prune: instalada sin activar => la orden de root" \
    "systemctl daemon-reload && systemctl enable --now fedsec-podman-prune.timer" "$out"
  assert_contains "prune: instalada sin activar => la orden global" "systemctl --global enable fedsec-podman-prune.timer" "$out"

  # activada (los enlaces que dejan systemctl enable y --global enable)
  mkdir -p "$root/etc/systemd/system/timers.target.wants" "$root/etc/systemd/user/timers.target.wants"
  ln -s /etc/systemd/system/fedsec-podman-prune.timer "$root/etc/systemd/system/timers.target.wants/"
  out=$(FEDSEC_SYSROOT=$root podman_audit_storage)
  assert_contains "prune: activada para root => PASS" \
    "[PASS] podman (de root): imagenes y contenedores en /var/lib/containers/storage" "$out"
  assert_contains "prune: ana aun sin activar" "[INFO] podman (de ana)" "$out"
  ln -s /etc/systemd/user/fedsec-podman-prune.timer "$root/etc/systemd/user/timers.target.wants/"
  out=$(FEDSEC_SYSROOT=$root podman_audit_storage)
  assert_contains "prune: --global enable => PASS para ana" "[PASS] podman (de ana)" "$out"
  assert_eq "prune: activada en todo, sin INFO" 0 "$(grep -c '\[INFO\]' <<<"$out" || true)"
}
