# Flic Twist – protocol zoals deze component het gebruikt

Bron: [pyflic-ble](https://github.com/50ButtonsEach/pyflic-ble) (`handlers/twist.py`, `client.py`,
`protocol.py`, `security.py`, `rotate_tracker.py`) plus metingen met echte Twists (firmware 1 en 2).
De Flic 2-protocolspecificatie beschrijft de Twist niet. Alle getallen zijn little-endian.

## Advertentie
- **Koppelmodus** (~7 s ingedrukt): service-UUID `00c90000-2cbd-4f2a-a725-5ccd960ffb7d`, naam
  `T0` + firmware (2 cijfers) + URL-safe base64 van de laagste 3 adresbytes, manufacturer data
  0x030F `02 | hoogste 3 adresbytes | flags` (bit 0 adrestype, bit 1 al verbonden). Adres PUBLIC.
- **Gekoppeld / gewoon aangeraakt:** geen UUID en geen naam → herkennen alleen op MAC-adres.
- Na **verlies** van de verbinding adverteert de Twist een tijd; na een **nette verbreking** door de
  host (LL terminate) niet: dan slaapt hij tot aanraking.

## GATT
| | UUID | handle | eigenschap |
|---|---|---|---|
| service | `00c90000-2cbd-4f2a-a725-5ccd960ffb7d` | 0x000e–0x0013 | |
| TX (host → knop) | `00c90001-…` | 0x0010 | write without response |
| RX (knop → host) | `00c90002-…` | 0x0012 | notify (CCCD aanzetten) |

MTU 140 (geen fragmentatie; het grootste pakket is 117 bytes). Verbindingsparameters na het
opzetten: interval 80–90 (×1,25 ms), latency 17, supervision timeout 800 (8 s).
Zonder sessie verbreekt de Twist na 40 s.

## Pakketformaat
`[opcode:1][payload]`, na quick verify `+ [MAC:5]`. Geen frame header, geen pings.

Host → knop: `00` FullVerify1, `02` FullVerify2, `05` QuickVerify, `07` GetFirmware,
`0C` InitButtonEvents, `0E` UpdateTwistPosition, `11` GetBattery.
Knop → host: `00`/`01` FullVerifyResp1/2, `02` FullVerifyFail (1 = niet in koppelmodus),
`04` Firmware, `05` QuickVerifyNegative, `06` QuickVerifyResp, `07` DisconnectedVerifiedLink
(0 = ongeldige handtekening, 1 = andere client), `08` InitButtonEventsResp, `09` ButtonEvent,
`0A` TwistEvent, `10` Battery (mV, u16).

## Koppelen (full verify)
1. → `00 | tmp_id:u32`
2. ← `00 | tmp_id:4 | sig:64 | bd_addr:6 | addr_type:1 | ecdh_pub:32 | dev_random:8`
3. Ed25519-check van `sig` over `bd_addr | addr_type | ecdh_pub` met de publieke Twist-sleutel
   `a8b7df10434f565069e4131f5b13f1d9056faf2b61cf929b05d02d630bdaf48b`; probeer
   `sig[32] = (sig[32] & 0xFC) | v` voor v = 0..3, de geslaagde v gaat mee in de afleiding.
4. X25519: eigen sleutelpaar, `shared = X25519(priv, ecdh_pub)`, `client_random` 8 bytes.
5. `fvs = SHA256(shared | v | dev_random | client_random | 0x00)`;
   `verifier = HMAC-SHA256(fvs, "AT")[0:16]`; `PK = HMAC-SHA256(fvs, "PK")`,
   `pairing_id = u32(PK[0:4])`, `pairing_key = PK[4:20]`.
6. → `02 | my_pub:32 | client_random:8 | 0x00 | verifier:16`
7. ← `01 …` (firmware u32 @42, batterij u16 @46, serienummer 11 bytes @48) of `02 reden`.
8. pairing_id + pairing_key in NVS; daarna direct quick verify op dezelfde verbinding.

## Sessie (quick verify)
1. → `05 | client_random:7 | 0x00 | tmp_id:u32 | pairing_id:u32`
2. ← `06 | button_random:8 | tmp_id:4` (zonder MAC) of `05` (koppeling onbekend).
3. `session_key = Chaskey16(subkeys(pairing_key), client_random | 0x00 | button_random)`,
   MAC-sleutels = `subkeys(session_key)`.

## MAC per pakket (Chaskey-LTS, 16 rondes, 5 bytes)
Startstate `k0 ^ teller_lo, k1 ^ teller_hi, k2 ^ richting, k3` (richting 1 = naar knop,
0 = van knop), daarna de pakketbytes als Chaskey-blokken. Tellers per richting beginnen op 0 en
tellen per pakket op. Een foute MAC naar de knop → `07 00` en einde sessie.

## Events aanzetten (InitButtonEvents)
→ `0C | event_count:u32 | 13 × (u32 led_mode|flags|positie<<16, timeout:u8) | boot_id:u32 | 2`
- Modus 0–11 = slots (gewoon draaien = modus 0), modus 12 = indrukken + draaien.
- De Twist onthoudt standen niet: de hub geeft ze bij elke sessie mee (0..49152 = 0..100 %).
- event_count/boot_id = laatst ontvangen → de knop stuurt alleen gemiste events.
- Antwoord: `08 | has_queued:1 + timestamp:47 | event_count:4 | boot_id:4 [| api:1]`.
  **Firmware 1 stuurt geen api-byte (15 bytes) en 7-byte events; firmware 2: 16 bytes en 8-byte
  events (met modus-index).**
- Nieuwe boot_id (batterij gewisseld): opgeslagen events ouder dan 15 s negeren; anders ouder
  dan 60 s.

## Knop-events (`09`)
`09 | event_count:u32 | n × (7 of 8) bytes`: timestamp 48 bit (1/32768 s), byte 6 =
`type:4 | was_queued:1 | queued_last:1 | (mode_lo:2)`. Type: bits 1-0 = 0 up, 1 down,
2 click (~340 ms na up), 3 hold (~0,5 s); bit 3 bij up = dubbelklik.

## Draaien (`0A`) en standen
`0A | flags (modus:4, min_update_was_top:1, hub_update_too_old:1) | total:s24 | min:s24 |
max:s24 | hub_counter:u16`, ongeveer elke 112 ms.
- Per modus positie en ondergrens bijhouden (SDK-algoritme `MultiModeRotateTracker.apply`);
  stand = positie − ondergrens, begrensd op 0..49152.
- Stand zetten: → `0E | modus | new_min:s48 | aantal ontvangen draaipakketten:u32`,
  met `new_min = positie − gewenste stand`. `hub_update_too_old` → opnieuw sturen.

## Crypto op de ESP32
SHA-256/HMAC uit mbedTLS (ESP-IDF), X25519 en Ed25519 uit Monocypher, Chaskey zelf geschreven
(`flic_crypto.cpp`).
