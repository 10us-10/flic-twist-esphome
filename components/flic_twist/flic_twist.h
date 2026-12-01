#pragma once

#ifdef USE_ESP32

#include <vector>

#include "esphome/components/binary_sensor/binary_sensor.h"
#include "esphome/components/button/button.h"
#include "esphome/components/esp32_ble_client/ble_client_base.h"
#include "esphome/components/event/event.h"
#include "esphome/components/number/number.h"
#include "esphome/components/sensor/sensor.h"
#include "esphome/core/component.h"
#include "esphome/core/preferences.h"

namespace esphome::flic_twist {

namespace espbt = esphome::esp32_ble_tracker;

static constexpr int NUM_MODES = 13;      // 0-11 = slots, 12 = indrukken + draaien
static constexpr int PUSH_TWIST_MODE = 12;
static constexpr int32_t D360 = 49152;    // eenheden per volledige slag = 100 %

/// Koppelgegevens, bewaard in NVS.
struct PairingData {
  uint32_t magic;
  uint32_t pairing_id;
  uint8_t pairing_key[16];
  char serial[12];
};

/// Voortgang van de event-stroom, zodat de knop na herverbinden alleen gemiste events stuurt.
struct EventSyncData {
  uint32_t magic;
  uint32_t event_count;
  uint32_t boot_id;
};

/// Standen per modus (0..D360), zodat ze een herstart van de ESP32 overleven.
struct PositionData {
  uint32_t magic;
  uint16_t units[NUM_MODES];
};

enum class ProtoState : uint8_t {
  IDLE,
  WAIT_FULL_VERIFY_1,
  WAIT_FULL_VERIFY_2,
  WAIT_QUICK_VERIFY,
  WAIT_INIT_EVENTS,
  SESSION,
};

class FlicTwist;

/// Stand van een modus als number; zetten vanuit HA verplaatst de stand in de Twist.
class TwistPositionNumber : public number::Number {
 public:
  void set_parent(FlicTwist *parent, uint8_t mode) {
    this->parent_ = parent;
    this->mode_ = mode;
  }

 protected:
  void control(float value) override;
  FlicTwist *parent_{nullptr};
  uint8_t mode_{0};
};

class ForgetPairingButton : public button::Button {
 public:
  void set_parent(FlicTwist *parent) { this->parent_ = parent; }

 protected:
  void press_action() override;
  FlicTwist *parent_{nullptr};
};

class FlicTwist : public esp32_ble_client::BLEClientBase {
 public:

  void setup() override;
  void dump_config() override;
  bool parse_device(const espbt::ESPBTDevice &device) override;
  bool gattc_event_handler(esp_gattc_cb_event_t event, esp_gatt_if_t gattc_if,
                           esp_ble_gattc_cb_param_t *param) override;
  void gap_event_handler(esp_gap_ble_cb_event_t event, esp_ble_gap_cb_param_t *param) override;

  /// Verbreken op verzoek van buitenaf (ESPHome doet dat bij elke OTA-update) negeren.
  void disconnect() override;

  bool has_pairing() const { return this->pairing_.magic == PAIRING_MAGIC; }
  void forget_pairing();

  /// Stand van een modus zetten (0-100 %), bv. vanuit HA.
  void set_position(uint8_t mode, float percent);

  void set_button_event(event::Event *e) { this->button_event_ = e; }
  void set_position_number(uint8_t mode, TwistPositionNumber *n) { this->position_numbers_[mode] = n; }
  void set_battery_sensor(sensor::Sensor *s) { this->battery_sensor_ = s; }
  void set_connected_sensor(binary_sensor::BinarySensor *s) { this->connected_sensor_ = s; }
  void set_rssi_sensor(sensor::Sensor *s) { this->rssi_sensor_ = s; }

 protected:
  static constexpr uint32_t PAIRING_MAGIC = 0x464C5431;    // "FLT1"
  static constexpr uint32_t EVENTS_MAGIC = 0x464C4531;     // "FLE1"
  static constexpr uint32_t POSITIONS_MAGIC = 0x464C5031;  // "FLP1"

  void on_services_discovered_();
  void start_protocol_();
  void reset_protocol_();
  void fail_(const char *reason);
  void expect_(ProtoState state, uint32_t timeout_ms = 10000);
  void set_connected_(bool connected);

  // Versturen
  bool write_raw_(const std::vector<uint8_t> &packet);
  bool write_signed_(std::vector<uint8_t> packet);
  void send_full_verify_1_();
  void send_quick_verify_();
  void send_init_button_events_();
  void send_update_position_(uint8_t mode);
  void request_battery_();

  // Ontvangen
  void on_notify_(const uint8_t *data, uint16_t len);
  void handle_full_verify_1_(const uint8_t *d, size_t n);
  void handle_full_verify_2_(const uint8_t *d, size_t n);
  void handle_quick_verify_(const uint8_t *d, size_t n);
  void handle_init_response_(const uint8_t *d, size_t n);
  void handle_button_events_(const uint8_t *d, size_t n);
  void handle_twist_event_(const uint8_t *d, size_t n);
  void check_incoming_mac_(const uint8_t *d, size_t n);

  // Standen (SDK-algoritme, zoals pyflic MultiModeRotateTracker)
  int32_t mode_units_(uint8_t mode) const;
  void rebase_(uint8_t mode, int32_t units);
  void publish_position_(uint8_t mode);
  void save_positions_();

  void save_event_sync_();
  void fire_(const char *event_type);

  uint16_t tx_handle_{0};  // host -> knop (00c90001)
  uint16_t rx_handle_{0};  // knop -> host (00c90002), notify

  ProtoState proto_{ProtoState::IDLE};
  uint32_t tmp_id_{0};

  // Tussenstand koppelen
  uint32_t new_pairing_id_{0};
  uint8_t new_pairing_key_[16]{};

  // Quick verify
  uint8_t client_random_[7]{};

  // Sessie
  uint32_t mac_keys_[12]{};
  uint64_t tx_counter_{0};
  uint64_t rx_counter_{0};
  uint8_t event_size_{8};         // 7 (V1, firmware 1) of 8 (V2) bytes per knop-event
  uint64_t queued_cutoff_ms_{0};  // opgeslagen events van voor dit tijdstip negeren
  uint32_t twist_packets_{0};     // ontvangen draai-pakketten in deze sessie

  // Standen per modus: absolute positie en ondergrens; stand = positie - ondergrens (0..D360)
  int64_t positions_[NUM_MODES]{};
  int64_t mins_[NUM_MODES]{};
  int published_pct_[NUM_MODES];  // laatst gepubliceerde hele procent (-1 = nog niet)

  PairingData pairing_{};
  EventSyncData events_{};
  ESPPreferenceObject pairing_pref_;
  ESPPreferenceObject events_pref_;
  ESPPreferenceObject positions_pref_;

  event::Event *button_event_{nullptr};
  TwistPositionNumber *position_numbers_[NUM_MODES]{};
  sensor::Sensor *battery_sensor_{nullptr};
  binary_sensor::BinarySensor *connected_sensor_{nullptr};
  sensor::Sensor *rssi_sensor_{nullptr};

  void request_rssi_();
};

}  // namespace esphome::flic_twist

#endif  // USE_ESP32
