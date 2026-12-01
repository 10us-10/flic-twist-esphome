# flic_twist – Flic Twist directly on an ESP32 (ESPHome)

*English · [Nederlands](README.nl.md)*

An ESPHome external component that turns an ESP32 into a "Flic hub" for
[Flic Twist](https://flic.io/flic-twist) buttons. The ESP32 pairs the Twists, keeps them
connected permanently and reports presses, rotation and positions to Home Assistant.

## Why

With the Flic integration in Home Assistant (via Bluetooth proxies), the connection to the
Twist lives inside Home Assistant. Every time Home Assistant restarts, that connection drops;
the Twist soon stops advertising and sleeps until it is touched, so the first press afterwards
arrives only after ~10 s.

With this component the connection lives on the ESP32. Home Assistant can restart without the
Twist noticing, and the first press afterwards works immediately.

## What you get in Home Assistant

One device per Twist (via `esphome: devices:`) with:

| Entity | Type | Notes |
|---|---|---|
| Knop (button) | `event` | `click`, `double_click`, `hold`, `up`, `down`, `twist_increment`, `twist_decrement`, `push_twist_increment`, `push_twist_decrement` – the same event types as the Flic integration |
| Twist position | `number` 0–100 % | position for plain rotation; setting it from HA moves the position on the Twist (LED ring) |
| Push-twist position | `number` 0–100 % | position for press + rotate |
| Batterij (battery) | `sensor` (V) | updated hourly |
| Signaalsterkte (signal strength) | `sensor` (dBm) | RSSI of the connection, every minute |
| Verbonden (connected) | `binary_sensor` | session with the Twist is active |
| Koppeling vergeten (forget pairing) | `button` | erases the pairing on the ESP32 |

The default entity names are Dutch; override any of them in YAML, for example
`button: {name: "Button"}` or `battery: {name: "Battery"}` under a Twist.

Existing automations written for the Flic integration work after replacing the entity IDs. The
rotation events carry no attributes such as `mode_percentage`: read the position from the
`number` entity instead, which is updated before the event fires.

## Usage

See [example.yaml](example.yaml). In short:

```yaml
external_components:
  - source: github://10us-10/flic-twist-esphome
    components: [flic_twist]

esp32_ble:
  max_connections: 4        # one per Twist

esp32_ble_tracker:
  scan_parameters:
    active: true

flic_twist:
  - mac_address: AA:BB:CC:DD:EE:01
    device_id: twist_living_room   # from esphome: devices:
```

- ESP-IDF only (`esp32: framework: type: esp-idf`). Tested with ESPHome 2026.11 on a plain
  ESP32 (esp32dev), with up to three Twists per ESP32.
- With more than one Twist, `device_id` is required; ESPHome warns when `max_connections` is
  too low.
- Set `api: reboot_timeout: 0s`, otherwise the ESP32 reboots when Home Assistant has been away
  for 15 minutes.
- A Bluetooth proxy on the same ESP32 is not needed and has not been tested.

## Pairing

1. Remove the Twist from the Flic app or from Home Assistant's Flic integration first (or disable
   it there): a Twist talks to one client at a time.
2. Flash the ESP32 with the Twist in its config.
3. Hold the Twist for ~7 s until the LED blinks. The ESP32 pairs it and stores the pairing key in
   flash; reboots and updates of the ESP32 keep it.

### Finding the MAC address

Put the Twist in pairing mode; the log of an ESP32 running this component reports
`Twist in koppelmodus gezien: AA:BB:CC:DD:EE:FF` ("Twist seen in pairing mode"). In Home
Assistant the address is also listed on the Flic integration's device (connection "bluetooth").

## Good to know

- **A clean disconnect puts the Twist to sleep.** If the ESP32 closes the connection cleanly, the
  Twist stops advertising and sleeps until it is touched. When the connection is *lost* (reboot,
  power cut) it does advertise and reconnects within ~7 s. That is why the component ignores the
  disconnect request ESPHome sends at the start of an OTA update.
- **If the Twist does fall asleep** (e.g. the ESP32 was unpowered for a long time), the first touch
  wakes it; the press still comes through ~1.5 s later.
- **Presses while Home Assistant is down** reach the ESP32 but are not buffered.
- **Firmware:** Twist firmware 1 and 2 both work (different event format, detected automatically).
- **Range:** reliable down to about -85 dBm; watch the signal strength sensor.
- Log messages are in Dutch.

## How it works

See [docs/protocol.md](docs/protocol.md) (Dutch): pairing (X25519 + Ed25519), session (quick
verify), Chaskey-LTS MAC per packet, events and positions.

## License

Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). The protocol handling is a translation of
[pyflic-ble](https://github.com/50ButtonsEach/pyflic-ble) (Shortcut Labs, Apache-2.0); crypto via
[Monocypher](https://monocypher.org). Not affiliated with Shortcut Labs / Flic.
