# flic_twist – Flic Twist rechtstreeks op een ESP32 (ESPHome)

*[English](README.md) · Nederlands*

Een ESPHome external component waarmee een ESP32 zelf als "Flic hub" werkt voor
[Flic Twist](https://flic.io/flic-twist)-knoppen. De ESP32 koppelt de Twists, houdt ze
permanent verbonden en geeft knopdrukken, draaien en de standen door aan Home Assistant.

## Waarom

Met de Flic-integratie van Home Assistant (via Bluetooth-proxy's) zit de verbinding met de
Twist in Home Assistant zelf. Bij elke herstart van Home Assistant valt die weg, de Twist
stopt na korte tijd met adverteren en slaapt tot je hem aanraakt: de eerste klik daarna komt
pas na ~10 s binnen.

Met deze component zit de verbinding op de ESP32. Home Assistant kan herstarten zonder dat
de Twist het merkt; de eerste klik daarna werkt direct.

## Wat je krijgt in Home Assistant

Per Twist een eigen apparaat (via `esphome: devices:`) met:

| Entiteit | Type | Toelichting |
|---|---|---|
| Knop | `event` | `click`, `double_click`, `hold`, `up`, `down`, `twist_increment`, `twist_decrement`, `push_twist_increment`, `push_twist_decrement` – dezelfde event-types als de Flic-integratie |
| Twist position | `number` 0–100 % | stand bij gewoon draaien; zetten vanuit HA verplaatst de stand in de Twist (ledring) |
| Push-twist position | `number` 0–100 % | stand bij indrukken + draaien |
| Batterij | `sensor` (V) | elk uur bijgewerkt |
| Signaalsterkte | `sensor` (dBm) | RSSI van de verbinding, elke minuut |
| Verbonden | `binary_sensor` | sessie met de Twist actief |
| Koppeling vergeten | `button` | wist de koppeling op de ESP32 |

Bestaande automatiseringen van de Flic-integratie werken na het vervangen van de entity-id's
(de draai-events hebben geen attributen zoals `mode_percentage`; lees de stand uit de
`number`-entiteit, die wordt vóór het event bijgewerkt).

## Gebruik

Zie [example.yaml](example.yaml). In het kort:

```yaml
external_components:
  - source: github://10us-10/flic-twist-esphome
    components: [flic_twist]

esp32_ble:
  max_connections: 4        # één per Twist

esp32_ble_tracker:
  scan_parameters:
    active: true

flic_twist:
  - mac_address: AA:BB:CC:DD:EE:01
    device_id: twist_woonkamer   # uit esphome: devices:
```

- Alleen ESP-IDF (`esp32: framework: type: esp-idf`), getest met ESPHome 2026.11 op een
  gewone ESP32 (esp32dev).
- Bij meer dan één Twist is `device_id` verplicht; ESPHome waarschuwt als `max_connections`
  te laag is.
- Zet `api: reboot_timeout: 0s`, anders herstart de ESP32 als Home Assistant 15 min weg is.
- Een Bluetooth-proxy op dezelfde ESP32 is niet nodig en niet getest.

## Koppelen

1. Haal de Twist eerst weg uit de Flic-app of de Flic-integratie van Home Assistant (of schakel
   die uit): een Twist praat met één client tegelijk.
2. Flash de ESP32 met de Twist in de config.
3. Houd de Twist ~7 s ingedrukt tot de led knippert. De ESP32 koppelt hem en bewaart de
   koppelsleutel in het flashgeheugen; een herstart of update van de ESP32 overleeft dat.

### MAC-adres vinden

Zet de Twist in koppelmodus; de log van een ESP32 met deze component meldt
`Twist in koppelmodus gezien: AA:BB:CC:DD:EE:FF`. In Home Assistant staat het adres ook bij
het apparaat van de Flic-integratie (verbinding "bluetooth").

## Goed om te weten

- **Nette verbreking = slapende Twist.** Verbreekt de ESP32 de verbinding netjes, dan adverteert
  de Twist niet meer en slaapt hij tot je hem aanraakt. Bij verlies van de verbinding (herstart,
  stroom weg) adverteert hij wel en verbindt hij binnen ~7 s opnieuw. Daarom negeert de
  component het verbreekverzoek dat ESPHome bij een OTA-update stuurt.
- **Slaapt de Twist toch** (bv. ESP32 lang zonder stroom), dan wekt de eerste aanraking hem;
  de klik komt ~1,5 s later alsnog door.
- **Klikken terwijl Home Assistant weg is** komen bij de ESP32 binnen maar worden niet bewaard.
- **Firmware:** Twist-firmware 1 en 2 werken (verschillend event-formaat, automatisch herkend).
- **Bereik:** tot ongeveer -85 dBm werkt het betrouwbaar; kijk naar de sensor Signaalsterkte.

## Hoe het werkt

Zie [docs/protocol.md](docs/protocol.md): koppelen (X25519 + Ed25519), sessie (quick verify),
Chaskey-LTS-MAC per pakket, events en standen.

## Licentie

Apache-2.0, zie [LICENSE](LICENSE) en [NOTICE](NOTICE). De protocolafhandeling is een vertaling
van [pyflic-ble](https://github.com/50ButtonsEach/pyflic-ble) (Shortcut Labs, Apache-2.0);
crypto via [Monocypher](https://monocypher.org). Niet gelieerd aan Shortcut Labs / Flic.
