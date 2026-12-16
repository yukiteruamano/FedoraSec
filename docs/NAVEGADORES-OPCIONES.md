# Políticas de navegadores: claves agresivas del origen (opcionales)

FedoraSec instala las políticas base de `configs/chromium-policies.json`,
`configs/brave-policies.json` y `configs/firefox-policies.json` (RPM y
Flatpak). De silverblue-privacy-hardening **solo se han fusionado las claves
seguras**; las siguientes quedan documentadas aquí como opcionales y **no se
aplican por defecto** porque rompen flujos habituales o dependen del gusto del
usuario. Para activar una, añádela al JSON correspondiente de `configs/`,
ejecuta `fedsec install --apply chromium` o `fedsec install --apply mozilla`
(según el navegador), y para volver atrás quita la clave y reinstala.

## Chromium / Chrome / Brave (`configs/chromium-policies.json`)

| Clave | Efecto | Por qué no se aplica por defecto |
|-------|--------|----------------------------------|
| `"ExtensionInstallBlocklist": ["*"]` + `"ExtensionInstallAllowlist": [...]` | Bloquea todas las extensiones salvo las IDs permitidas | Rompe cualquier extensión que use el usuario (gestores de contraseñas, uBlock, etc.). Si se activa, hay que listar en `ExtensionInstallAllowlist` las IDs que se quieran permitir |
| `"WebRtcIPHandling": "disable_non_proxied_udp"` | Impide UDP fuera de proxy en WebRTC | Puede romper videollamadas (Meet, Jitsi, etc.). FedoraSec deja `default_public_interface_only` |
| `"DeveloperToolsAvailability": 0` | Desactiva las herramientas de desarrollo | Impide inspeccionar páginas, depurar o usar extensiones que dependan de DevTools |
| `"IncognitoModeAvailability": 0` | Deja el modo incógnito como está (el valor 1 lo desactiva) | Decisión de uso personal |
| `"PrintingEnabled": true` | Mantiene la impresión | Decisión de uso personal; no es una medida de privacidad |

## Firefox (`configs/firefox-policies.json`)

| Clave | Efecto | Por qué no se aplica por defecto |
|-------|--------|----------------------------------|
| `"DisableFirefoxAccounts": true` | Desactiva cuentas y Sync de Firefox | Rompe la sincronización entre equipos; los tests de FedoraSec comprueban expresamente que no se bloquean las cuentas |
| `"SearchEngines": { "Default": "DuckDuckGo" }` | Cambia el buscador por defecto | Preferencia del usuario, no una medida técnica |
| `"Preferences": { "extensions.enabledScopes": { "Value": 5, "Status": "locked" } }` | Restringe desde dónde se instalan extensiones | Puede impedir instalar extensiones fuera de los canales habituales; FedoraSec ya limita `install_sources` a addons.mozilla.org |

## Otras claves del origen no incluidas

- `ExtensionSettings` de Firefox mantiene `install_sources` y añade
  `installation_mode: "allowed"` (ya presente); no se restringe más para no
  romper la instalación normal desde AMO.
- Las claves de `browsers/brave/policies.json` que ya estaban en
  `configs/brave-policies.json` o en `configs/chromium-policies.json` no se
  duplican; las nuevas se fusionaron en el fichero correspondiente.
- Cualquier clave de este documento puede probarse primero a mano en
  `chrome://policy`, `brave://policy` o `about:policies` después de
  `fedsec install --apply chromium`/`mozilla`.
