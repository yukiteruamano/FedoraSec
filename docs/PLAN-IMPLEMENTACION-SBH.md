# Plan de implementación: portabilidad de sbh a FedoraSec

Referencia: `docs/INFORME-SILVERBLUE-PRIVACY-HARDENING.md` (sección 0,
alcance definitivo). Origen: `silverblue-privacy-hardening`
(`harden-workstation.sh`, `browsers/`). No se instalan paquetes nuevos; solo
drop-ins, ediciones mínimas con `editconf`, auditoría de solo lectura y
componentes opcionales nombrados por el usuario.

## Principios

1. **Auditar primero**: toda medida tiene una comprobación PASS/WARN/INFO
   con explicación y orden de remediación. El usuario decide con
   `fedsec accept` o aplicándola.
2. **Aplicar solo si se nombra**: las medidas que cambian algo entran en
   `INSTALL_OPTIONAL` como componentes nuevos; los cambios de configuración
   que el usuario ya decidió (journald 3 meses, modprobe, coredump, reglas
   audit) se integran en los ficheros y componentes existentes.
3. **Reversible**: backup/rollback/restore de FedoraSec; validación previa
   (`install_precheck`) y `--dry-run`/simulación siempre.
4. **Sin duplicar configuración**: se integra en los ficheros de `configs/`
   existentes siempre que se pueda; los componentes nuevos usan rutas
   propias sin pisar drop-ins de otros.
5. **Atómica y tradicional**: nada ejecuta `rpm-ostree`, `grubby` ni
   `restorecon` fuera de `lib/platform.sh`; sin cron nuevo (systemd timers o
   lo existente); tests con árboles falsos.

---

## Fase 1 — Cambios en configuración existente

### Paso 1. `journald`: retención de 3 meses
- `configs/journald-fedsec.conf`: `MaxRetentionSec=1year` →
  `MaxRetentionSec=3month`; actualizar el comentario del fichero.
- `README.md`: fila de `journald-fedsec.conf`: "un año de retención" →
  "3 meses de retención".
- `lib/logging.sh` (`logging_audit_journald`): añadir PASS/INFO leyendo la
  retención efectiva (`MaxRetentionSec`), avisando si supera 3 meses o falta.
- Aceptación: `fedsec install --apply journald` reinstala el drop-in;
  `fedsec audit --only logging` muestra la retención; `make check` verde.

### Paso 2. `coredump`: `ProcessSizeMax=0` + límite `core 0`
- `configs/coredump-fedsec.conf`: añadir `ProcessSizeMax=0` en `[Coredump]`.
- Nuevo `configs/limits-coredump.conf`:
  `*    hard    core    0` → `/etc/security/limits.d/50-fedsec-coredump.conf`.
- `lib/install.sh`: en `install_targets` del componente `coredump`, añadir
  la segunda línea de destino; `install_precheck` sigue sin herramienta
  externa (fichero de texto).
- `install.sh`: añadir `limits-coredump.conf` a `REQUIRED_CONFIGS`.
- `README.md`: actualizar fila `coredump-fedsec.conf` y nueva fila.
- `lib/logging.sh::logging_audit_coredump`: PASS si `Storage=none` y
  `ProcessSizeMax=0`; comprobar el límite `hard core 0` de limits.d.
- Aceptación: `fedsec diff coredump` muestra ambos destinos;
  `fedsec restore coredump` los revierte; audit revisa ambos.

### Paso 3. `modprobe`: nuevos módulos (sin `usb-storage`)
- `configs/modprobe-hardening.conf`: añadir en la sección de sistemas de
  ficheros/protocolos: `install freevxfs /bin/false`, `install squashfs
  /bin/false`, `install udf /bin/false`, `install dccp /bin/false`.
  **No** añadir `usb-storage`. Comentario de `squashfs`: si algo lo usa, se
  comenta la línea.
- `lib/system.sh::system_audit_modules`/`system_audit_blocklist` ya contrasta
  la lista con `/lib/modules/<release>`; comprobar que los 4 nuevos salen
  como módulos cargables (o aviso de compilados dentro, que es informativo).
- `README.md`: no hace falta tabla nueva (el destino no cambia); actualizar
  si se documenta la lista.
- Aceptación: `fedsec diff modprobe`/`install --apply modprobe`; audit sin
  FAIL; `lsmod | grep` refleja que no se cargan.

### Paso 4. `audit-rules`: `io-uring`, `af-alg` y `-c`
- `configs/audit-rules`:
  - añadir `-c` (continuar si una regla falla; va tras `-b 8192`).
  - añadir las 4 reglas no CIS del origen con claves `fedsec-*`:
    `-a always,exit -F arch=b64 -S io_uring_setup -k fedsec-io-uring`,
    `-a always,exit -F arch=b32 -S io_uring_setup -k fedsec-io-uring`,
    `-a always,exit -F arch=b64 -S socket -F a0=38 -k fedsec-af-alg`,
    `-a always,exit -F arch=b32 -S socket -F a0=38 -k fedsec-af-alg`.
  - actualizar la cabecera de comentarios (claves nuevas, `-c`).
  - **No** añadir `-e 2` al fichero base (ver Paso 9).
- `lib/logging.sh`: `logging_audit_rules`/`logging_audit_auditd` mencionan
  las claves en los consejos de `ausearch`; comprobar que la validación con
  `augenrules --check` sigue pasando en `install_precheck`.
- Aceptación: `fedsec diff auditd` valida con `augenrules --check`;
  `fedsec audit --only logging` lee las reglas cargadas.

### Paso 5. `browsers`: fusionar políticas de Chrome, Brave y Firefox
Ficheros: `configs/chromium-policies.json`, `configs/brave-policies.json`,
`configs/firefox-policies.json` (los tres se copian también a Flatpak vía
`flatpak_policy_targets`; no cambia código de instalación).

**Chromium (RPM y Flatpak)** — añadir las claves no presentes del origen:
- Red/privacidad: `BlockThirdPartyCookies: true`, `HttpsUpgradesEnabled:
  true`, `WebRtcLocalIpsAllowedUrls: []`, `SafeBrowsingDeepScanningEnabled:
  false`, `PasswordLeakDetectionEnabled: false`, `DownloadRestrictions: 4`,
  `PromptForDownloadLocation: true`, `BrowserSignin: 0`, `SyncDisabled:
  true`, `RemoteDebuggingAllowed: false`.
- Permisos por defecto a bloqueado (valor 2): `DefaultGeolocationSetting`,
  `DefaultSensorsSetting`, `DefaultSerialGuardSetting`,
  `DefaultWebUsbGuardSetting`, `DefaultWebBluetoothGuardSetting`,
  `DefaultWebHidGuardSetting`, `DefaultFileSystemReadGuardSetting`,
  `DefaultFileSystemWriteGuardSetting`, `DefaultLocalFontsSetting`,
  `DefaultWindowManagementSetting`, `DefaultIdleDetectionSetting`,
  `DefaultClipboardSetting`, `DefaultNotificationsSetting`,
  `DefaultPopupsSetting`, `DefaultAutomaticDownloadsSetting`,
  `DefaultInsecureContentSetting`, y `VideoCaptureAllowed: false`,
  `AudioCaptureAllowed: false`, `ScreenCaptureAllowed: false`.
- **No** fusionar (se dejan como están/documentados, requieren decisión):
  `ExtensionInstallBlocklist: ["*"]` + allowlist (rompe extensiones),
  `WebRtcIPHandling: disable_non_proxied_udp` (puede romper videollamadas;
  se mantiene `default_public_interface_only`), `DeveloperToolsAvailability:
  0` (bloquea DevTools), `PrintingEnabled`, `IncognitoModeAvailability`.

**Brave (`brave-policies.json`)** — añadir: `BravePlaylistEnabled: false`,
`BraveSpeedreaderEnabled: false`, `BraveDeAmpEnabled: true`,
`BraveDebouncingEnabled: true`,
`BraveTrackingQueryParametersFilteringEnabled: true`,
`BraveGlobalPrivacyControlEnabled: true`, `BraveReduceLanguageEnabled:
true`, `DefaultBraveAdblockSetting: 2`, `DefaultBraveFingerprintingV2Setting:
3`, `DefaultBraveHttpsUpgradeSetting: 2`, `DefaultBraveReferrersSetting:
2`, `FeedbackSurveysEnabled: false`, `WebRtcEventLogCollectionAllowed:
false`, `UserFeedbackAllowed: false`.

**Firefox (`firefox-policies.json`)** — añadir:
- `Permissions` bloqueando cámara, micrófono, ubicación, notificaciones y
  realidad virtual (`BlockNewRequests: true`, `Locked: true`).
- `PostQuantumKeyAgreementEnabled: true`, `DisableFirefoxAccounts: true`,
  `PasswordManagerEnabled: false`, `OfferToSaveLogins: false`,
  `AutofillAddressEnabled: false`, `AutofillCreditCardEnabled: false`.
- `DisableFeedbackCommands`, `DisableRemoteImprovements`,
  `DontCheckDefaultBrowser`, `SkipTermsOfUse`, `VisualSearchEnabled:
  false`, `IPProtectionAvailable: false`, `GenerativeAI` (bloqueado),
  `SSLVersionMin: tls1.2`.
- `EnableTrackingProtection`: añadir `Cryptomining: true`,
  `Fingerprinting: true`, `EmailTracking: true`,
  `SuspectedFingerprinting: true` manteniendo el resto.
- `Preferences`: añadir las del origen que faltan:
  `security.tls.version.enable-deprecated=false`,
  `security.ssl.require_safe_negotiation=true`,
  `security.tls.enable_0rtt_data=false`,
  `media.peerconnection.ice.no_host=true`,
  `browser.xul.error_pages.expert_bad_cert=true`,
  `browser.tabs.crashReporting.sendReport=false`,
  `browser.crashReports.unsubmittedCheck.autoSubmit2=false`,
  `browser.discovery.enabled=false`, `security.csp.reporting.enabled=false`,
  `network.auth.subresource-http-auth-allow=1`,
  `geo.provider.use_geoclue=false`, `signon.formlessCapture.enabled=false`,
  `browser.download.always_ask_before_handling_new_types=true`,
  `browser.download.manager.addToRecentDocs=false`,
  `browser.sessionstore.privacy_level=2`, `privacy.userContext.enabled=true`,
  `privacy.userContext.ui.enabled=true`, todos los `browser.ml.*`/
  `extensions.ml.enabled`/`browser.translations.enable`/
  `browser.urlbar.quicksuggest.mlEnabled`/`pdfjs.enableAltText*` a
  `false` (locked).
- **No** fusionar por decisión: `SearchEngines.Default: DuckDuckGo` (cambia
  el buscador por defecto), `extensions.enabledScopes: 5`.
- `ExtensionSettings`: añadir `installation_mode: "allowed"` manteniendo
  `install_sources` actual; `install_sources` se conserva.
- También revisar `configs/mozilla-policies.json` (Thunderbird): no forma
  parte del foco Chrome/Brave/Firefox; no se toca salvo que se pida.
- `tests/test_browsers.sh` y `tests/test_system.sh`/`fixes_desktop`: añadir
  comprobaciones de que los JSON validan (`jq`/python json) y las claves
  críticas están presentes.
- `lib/desktop.sh`: el informe de políticas existente
  (`desktop_chromium_policy_report`, `desktop_audit_firefox`) sigue
  leyendo los JSON; ampliar, si es sencillo, el PASS/WARN para las claves
  nuevas importantes (HTTPS-only, DoH off, bloqueo de terceros).
- Aceptación: JSON válidos; `fedsec diff chromium mozilla` (mozilla no
  cambia) y `fedsec install --apply chromium` aplican; `chrome://policy`,
  `brave://policy`, `about:policies` muestran las claves.

---

## Fase 2 — Auditoría nueva (sin instalar nada)

### Paso 6. `sysctl` extras del origen
- `lib/sysctl.sh`: nueva función `sysctl_audit_privacy` (llamada desde
  `sysctl_audit`) que lee los valores vivos (`/proc/sys`) y reporta
  WARN/INFO para: `kernel.io_uring_disabled` (recomendado 2),
  `kernel.sysrq` (recomendado 0; FedoraSec lo deja en 176, explicar la
  diferencia), `kernel.warn_limit`/`kernel.oops_limit` (recomendados 100),
  `vm.mmap_rnd_bits`/`vm.mmap_rnd_compat_bits` (32/16),
  `kernel.kexec_load_disabled` (1), `net.core.bpf_jit_harden` (2),
  `kernel.yama.ptrace_scope` (3 recomendado KSPP/KSPP; 2 si se necesita
  depurar; 3 es unidireccional hasta reiniciar).
- **No** cambiar los valores por defecto de `90-local-sysctl.conf`.
- Aceptación: tests en `tests/test_sysctl.sh` con `/proc/sys` falso
  comprobando PASS/WARN/INFO de cada clave; `fedsec audit --only sysctl`.

### Paso 7. `logging`: auditd.conf, journald y coredump
- `lib/logging.sh::logging_audit_auditd`: leer `/etc/audit/auditd.conf` y
  reportar PASS/WARN de `max_log_file` (32), `num_logs` (40),
  `max_log_file_action` (ROTATE), `space_left_action` (SYSLOG o SUSPEND),
  explicando por qué no HALT/KEEP_LOGS.
- `logging_audit_journald`: PASS/WARN de `MaxRetentionSec` (esperado 3month
  o menos estricto) y recordar que el tope de tamaño manda.
- `logging_audit_coredump`: ampliar con `ProcessSizeMax=0` y el límite
  `hard core 0` de `/etc/security/limits.d`.
- `tests`: ampliar el test de logging (o crear `tests/test_logging.sh` si no
  existe uno que cubra estas funciones) con ficheros falsos.

### Paso 8. `privesc` y `system`: valores PAM, pwage, cron y permisos
- `lib/privesc.sh::privesc_audit_login`: leer
  `/etc/security/faillock.conf` (`deny` ≤ 5, `unlock_time` ≥ 900),
  `/etc/security/pwquality.conf` + `pwquality.conf.d/` (`minlen` ≥ 15,
  `minclass` ≥ 4, `dictcheck`), `/etc/security/pwhistory.conf` (`remember`
  ≥ 24); WARN con la orden de remediación (authselect o editar).
- `privesc_audit_cron` (nueva, llamada desde `privesc_audit`): comprobar
  existencia/permisos de `/etc/cron.allow` y `/etc/at.allow` (0600, root) y
  que contengan solo root (y el usuario si se decide), avisando si faltan
  mientras cronie está instalado. Reutilizar `svc_exists`.
- `lib/system.sh::system_audit_accounts`: añadir comprobación de
  `PASS_MIN_DAYS`/`PASS_WARN_AGE` como INFO (política), manteniendo
  `PASS_MAX_DAYS` informativo (NIST no exige caducidad).
- `lib/system.sh::system_audit_permissions`: añadir `system_check_mode
  /etc/audit/auditd.conf 640`, `/boot/grub2/grub.cfg`/`grubenv` 600 según
  variante (comprobar con `sysroot_path` y `platform_is_atomic`), y WARN
  informativo de dotfiles legibles por otros en homes (no bloqueante;
  opcional).
- Tests en `tests/test_privesc.sh` y `tests/test_system.sh` con raíces
  falsas.

### Paso 9. `services`: `passim` y guest tools
- `lib/services.sh`: añadir a `SERVICES_RISKY`:
  `"passim.service|passim|caché LAN de firmware de fwupd..."`.
- Nueva `services_audit_guesttools` llamada desde `services_audit`: detectar
  si la máquina es VM (`systemd-detect-virt` o `/sys/class/dmi/id/...`
  mediante `FEDSEC_SYS`) y, si no lo es, comprobar paquetes RPM de guest
  tools (`rpm -q` vía `pkg_owner`/`rpm` según `platform.sh`): si existen,
  reportar INFO/WARN con la orden de retirada (`pkg_remove_hint`:
  `rpm-ostree override remove ...` en atómica o `dnf5 remove ...` en
  tradicional). **No** ejecutar la retirada.
- Tests en `tests/test_services.sh`: `SERVICES_RISKY` incluye passim; caso
  VM vs no-VM con DMI falso.

### Paso 10. `ssh`: estado del servidor y aviso de apagado
- `lib/ssh.sh::ssh_audit`: si sshd no está en uso ya emite INFO;
  añadir detección explícita de unidades enmascaradas
  (`sshd.service`, `sshd.socket`, `sshd-unix-local.socket`,
  `sshd-vsock.socket`) con PASS/INFO y, si está activo sin necesidad,
  recordar el componente `ssh-off`.
- **No** tocar kargs (`systemd.ssh_auto=no` queda descartado por decisión).
- Tests en `tests/test_ssh.sh`.

---

## Fase 3 — Componentes opcionales nuevos (`INSTALL_OPTIONAL`)

Todos se añaden a `INSTALL_OPTIONAL` en `lib/install.sh`, a
`install_targets` (o `install_apply`), a `completions/fedsec.bash` y
`completions/_fedsec`, a `install.sh` (`REQUIRED_CONFIGS` si usan fichero
nuevo de `configs/`) y a `README.md` (tabla config → destino → componente).

### Paso 11. `sysctl-privacy`
- Nuevo `configs/91-privacy-sysctl.conf` con las claves del Paso 6 y
  `kernel.yama.ptrace_scope = 3` (comentario: cambiar a 2 si se usa gdb/
  strace; la 3 es unidireccional hasta reiniciar). Destino
  `/etc/sysctl.d/91-privacy-sysctl.conf` 0644.
- `install_apply`: caso `sysctl-privacy` → `sysctl_apply_live` con el 91.
- `install_precheck`: validar con `sysctl -p --dry-run`? usar el mismo
  criterio que `sysctl` (comprobar que las claves existen/comportamiento).
- Auditoría: `fedsec diff sysctl-privacy` debe mostrar el contenido; el
  informe WARN de la Fase 2 baja a PASS al estar puesto.

### Paso 12. `pam-hardening`
- Ficheros: `configs/pwquality-fedsec.conf` →
  `/etc/security/pwquality.conf.d/90-fedsec.conf` (`minlen = 15`,
  `minclass = 4`, `dictcheck = 1`); ediciones con `editconf`
  (`conf_edit_settings`) de `/etc/security/faillock.conf`
  (`deny = 5`, `unlock_time = 900`) y `/etc/security/pwhistory.conf`
  (`remember = 24`). **No** editar `/etc/pam.d/`.
- `install_precheck`: comprobar formato de las claves y, si existe
  `authselect`, no romper nada (solo informar que faltan
  `with-faillock`/`with-pwquality`/`with-pwhistory` si no están).
- `install_apply`: mensaje con el comando authselect que corresponda.
- Auditoría: los WARN del Paso 8 pasan a PASS/INFO.

### Paso 13. `pwage`
- Ediciones con `editconf` de `/etc/login.defs`:
  `PASS_MAX_DAYS 365`, `PASS_MIN_DAYS 1`, `PASS_WARN_AGE 14`.
- Para cuentas existentes no se automatiza `/etc/shadow`: `install_apply`
  imprime las órdenes `chage -M 365 -m 1 -W 14 USUARIO` para cada cuenta
  humana y se documenta. (Alternativa futura: implementar con backup de
  `shadow`; de momento solo `login.defs`.)
- Auditoría: `login.defs` con los valores (PASS/INFO) y `chage -l` por
  cuenta como INFO.
- `install_precheck`: valores numéricos razonables (evitar 0 que
  bloquee o caduque al instante).

### Paso 14. `su-restrict`
- Edición con `editconf` de `/etc/pam.d/su`: añadir
  `auth required pam_wheel.so use_uid` (grupo `wheel`; variante documentada
  `group=sugroup` si se prefiere grupo vacío). Validar que la línea no
  existe ya (idempotente).
- `install_precheck`: comprobar que el fichero existe y es legible.
- `install_apply`: recordar probar `su -` sin romper `sudo`.
- Auditoría ya existente (`privesc_audit_su`) debe pasar a PASS.

### Paso 15. `cron-allow`
- `configs/cron-allow` → `/etc/cron.allow` 0600 root, contenido `root`;
  `configs/at-allow` → `/etc/at.allow` 0600 root, contenido `root`.
  Documentar en los comentarios de los ficheros cómo añadir un usuario que
  necesite `crontab`/`at`.
- `install_precheck`: directorio `/etc` escribible; sin herramienta externa.
- Auditoría del Paso 8 pasa a PASS.

### Paso 16. `ssh-off`
- Acción: enmascarar `sshd.service`, `sshd.socket` y, si existen,
  `sshd-unix-local.socket` y `sshd-vsock.socket` (mismas unidades que el
  origen, sin kargs). Implementarlo con `systemctl mask` y dejando las
  rutas de las unidades en la copia de seguridad (o symlinks gestionados
  por el instalador) para que `rollback`/`restore` hagan `systemctl unmask`.
- `install_precheck`: `systemctl --version` y comprobar que `sshd` está
  instalado; aviso si hay una sesión SSH remota (mismo `INSTALL_FORCE` que
  el componente `ssh`).
- `install_apply`: `systemctl daemon-reload`; mensaje de cómo revertir
  (`systemctl unmask sshd.service sshd.socket`).
- Auditoría: PASS/INFO con unidades enmascaradas.

### Paso 17. `audit-immutable`
- Nuevo `configs/audit-finalize.rules`: `-e 2` (solo comentario y línea).
  Destino `/etc/audit/rules.d/99-finalize.rules` 0640.
- `install_precheck`: `augenrules --check` con el fichero temporal (misma
  validación que `auditd`).
- `install_apply`: aviso de que las reglas quedan bloqueadas hasta
  reiniciar y que para cambiarlas hay que reiniciar (o retirar el
  componente y reiniciar).
- Auditoría: `logging_audit_auditd` informa si `-e 2` está presente.

### Paso 18. Opcionales por confirmar (no se implementan sin luz verde)
- `sin-impresion` (enmascarar `cups.service`, `cups.socket`,
  `cups-browsed.service`) y `sin-bluetooth` (enmascarar
  `bluetooth.service` si no se usa). Mismo patrón que `ssh-off`.
- `perms`: componente que aplique permisos de `auditd.conf`/`/boot/grub2`/
  dotfiles; de momento queda solo como auditoría.

---

## Fase 4 — KDE (opcional, requiere confirmación)

El origen usa GNOME (GDM, dconf, geoclue). FedoraSec se usa en KDE, así que
se propone una auditoría KDE separada, sin dconf/GDM:
- `lib/desktop.sh`: nueva `desktop_audit_kde` (llamada desde
  `desktop_audit`) que lea `~/.config/kscreenlockerrc`
  (`[Daemon] Autolock=true`, `Timeout` ≤ 900) y `~/.config/kdeglobals` /
  `~/.config/kactivitymanagerdrc` para recientes si se confirma; avisos
  informativos, sin escribir nada.
- No se toca `geoclue`/GDM; no se instala nada.
- Pendiente: confirmar qué claves KDE se quieren auditar.

---

## Fase 5 — Documentación, completados y verificación

- `install.sh`: `REQUIRED_CONFIGS` con los ficheros nuevos que use algún
  componente existente/instalado por defecto (`limits-coredump.conf` y los
  que se añadan a configs/).
- `completions/fedsec.bash` y `completions/_fedsec`: añadir componentes
  nuevos (`sysctl-privacy pam-hardening pwage su-restrict cron-allow
  ssh-off audit-immutable`, y los que se aprueben en el Paso 18).
- `README.md`: estructura (módulos/ficheros nuevos), tabla config → destino
  → componente, y comandos de ejemplo; actualizar journald a 3 meses.
- `docs/PRUEBA-DE-CAMPO.md`: añadir la prueba manual de cada paso (reiniciar
  journald, `sysctl --system`, `modprobe`, `augenrules --check`, probar
  `su`, `crontab`, `ssh`, `chrome://policy`, `about:policies`).
- Tests: ejecutar `make lint` y `make test` (y `make check` si hay
  shellcheck/`systemd-analyze`); añadir casos de regresión por cada cambió en
  los `tests/test_*.sh` correspondientes.
- Criterio de cierre: `make check` verde, `git diff` revisado, sin cambios
  fuera del alcance (no se tocan `resolved`, `firewall`, `cmdline`,
  `networkmanager`, `netmgr`, `selinux`, `auto*`, `chrony`, etc.).

---

## Orden de ejecución

1. journald (3 meses)
2. coredump (`ProcessSizeMax=0` + limits.d)
3. modprobe (4 módulos, sin usb-storage)
4. audit-rules (`io-uring`, `af-alg`, `-c`)
5. browsers (Chrome, Brave, Firefox)
6. sysctl: auditoría + componente `sysctl-privacy`
7. logging: auditoría auditd.conf/journald/coredump
8. privesc/system: PAM, cron, pwage info, permisos
9. services: passim + guest tools
10. ssh: estado + componente `ssh-off`
11. componentes opcionales restantes (`pam-hardening`, `pwage`,
    `su-restrict`, `cron-allow`, `audit-immutable`)
12. [opcional] KDE y `sin-impresion`/`sin-bluetooth`
13. docs, completados, `make check` y prueba manual
