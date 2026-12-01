#ifdef USE_ESP32

#include "flic_twist.h"
#include "flic_crypto.h"

#include <cinttypes>
#include <cstring>

#include <esp_attr.h>
#include <esp_system.h>

#include "esphome/core/helpers.h"
#include "esphome/core/log.h"

namespace esphome::flic_twist {

static const char *const TAG = "flic_twist";

// Logregels van een Twist beginnen met zijn adres, zodat meerdere Twists uit elkaar te houden zijn.
#define TLOGE(fmt, ...) ESP_LOGE(TAG, "[%s] " fmt, this->address_str(), ##__VA_ARGS__)
#define TLOGW(fmt, ...) ESP_LOGW(TAG, "[%s] " fmt, this->address_str(), ##__VA_ARGS__)
#define TLOGI(fmt, ...) ESP_LOGI(TAG, "[%s] " fmt, this->address_str(), ##__VA_ARGS__)
#define TLOGD(fmt, ...) ESP_LOGD(TAG, "[%s] " fmt, this->address_str(), ##__VA_ARGS__)
#define TLOGV(fmt, ...) ESP_LOGV(TAG, "[%s] " fmt, this->address_str(), ##__VA_ARGS__)

// Eerste Twist-instantie: meldt Twists in koppelmodus (anders logt elke instantie hetzelfde).
static void *first_instance = nullptr;

static const espbt::ESPBTUUID TWIST_SERVICE_UUID =
    espbt::ESPBTUUID::from_raw("00c90000-2cbd-4f2a-a725-5ccd960ffb7d");
static const espbt::ESPBTUUID TWIST_TX_UUID = espbt::ESPBTUUID::from_raw("00c90001-2cbd-4f2a-a725-5ccd960ffb7d");
static const espbt::ESPBTUUID TWIST_RX_UUID = espbt::ESPBTUUID::from_raw("00c90002-2cbd-4f2a-a725-5ccd960ffb7d");

// Ed25519-sleutel waarmee Flic de identiteit van elke Twist ondertekent.
static const uint8_t TWIST_ED25519_PUBLIC_KEY[32] = {
    0xa8, 0xb7, 0xdf, 0x10, 0x43, 0x4f, 0x56, 0x50, 0x69, 0xe4, 0x13, 0x1f, 0x5b, 0x13, 0xf1, 0xd9,
    0x05, 0x6f, 0xaf, 0x2b, 0x61, 0xcf, 0x92, 0x9b, 0x05, 0xd0, 0x2d, 0x63, 0x0b, 0xda, 0xf4, 0x8b};

// Opcodes host -> knop
static const uint8_t OP_FULL_VERIFY_REQ_1 = 0x00;
static const uint8_t OP_FULL_VERIFY_REQ_2 = 0x02;
static const uint8_t OP_QUICK_VERIFY_REQ = 0x05;
static const uint8_t OP_INIT_BUTTON_EVENTS = 0x0C;
static const uint8_t OP_UPDATE_TWIST_POSITION = 0x0E;
static const uint8_t OP_GET_BATTERY_REQ = 0x11;

// Opcodes knop -> host
static const uint8_t OP_FULL_VERIFY_RESP_1 = 0x00;
static const uint8_t OP_FULL_VERIFY_RESP_2 = 0x01;
static const uint8_t OP_FULL_VERIFY_FAIL = 0x02;
static const uint8_t OP_FIRMWARE_RESP = 0x04;
static const uint8_t OP_QUICK_VERIFY_NEGATIVE = 0x05;
static const uint8_t OP_QUICK_VERIFY_RESP = 0x06;
static const uint8_t OP_DISCONNECTED_VERIFIED_LINK = 0x07;
static const uint8_t OP_INIT_BUTTON_EVENTS_RESP = 0x08;
static const uint8_t OP_BUTTON_EVENT = 0x09;
static const uint8_t OP_TWIST_EVENT = 0x0A;
static const uint8_t OP_BATTERY_RESP = 0x10;


static const size_t MAC_SIZE = 5;
static const uint32_t BATTERY_INTERVAL_MS = 60 * 60 * 1000;  // batterij elk uur opvragen

static inline uint32_t le32(const uint8_t *p) {
  return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
static inline uint16_t le16(const uint8_t *p) { return uint16_t(p[0]) | (uint16_t(p[1]) << 8); }
static inline uint64_t le48(const uint8_t *p) {
  uint64_t v = 0;
  for (int i = 5; i >= 0; i--)
    v = (v << 8) | p[i];
  return v;
}
static inline int32_t les24(const uint8_t *p) {
  int32_t v = int32_t(p[0]) | (int32_t(p[1]) << 8) | (int32_t(p[2]) << 16);
  if (v & 0x800000)
    v -= 0x1000000;
  return v;
}
static inline void put_le32(std::vector<uint8_t> &v, uint32_t x) {
  for (int i = 0; i < 4; i++)
    v.push_back((x >> (8 * i)) & 0xFF);
}

// Ruwe pakketten alleen op VERBOSE-niveau (met meerdere Twists wordt de log anders onleesbaar).
static void log_hex(const char *addr, const char *label, const uint8_t *d, size_t n) {
#if ESPHOME_LOG_LEVEL >= ESPHOME_LOG_LEVEL_VERBOSE
  char hex[esphome::format_hex_pretty_size(160)];
  format_hex_pretty_to(hex, d, std::min<size_t>(n, 160), ' ');
  ESP_LOGV(TAG, "[%s] %s (%u) %s", addr, label, (unsigned) n, hex);
#endif
}

// ---------------------------------------------------------------------------
// Levenscyclus
// ---------------------------------------------------------------------------

void FlicTwist::setup() {
  BLEClientBase::setup();
  if (first_instance == nullptr)
    first_instance = this;
  uint32_t hash = fnv1_hash("flic_twist_pairing") ^ uint32_t(this->address_);
  this->pairing_pref_ = global_preferences->make_preference<PairingData>(hash);
  this->events_pref_ = global_preferences->make_preference<EventSyncData>(hash ^ 0x5A5A5A5A);
  if (!this->pairing_pref_.load(&this->pairing_) || this->pairing_.magic != PAIRING_MAGIC)
    memset(&this->pairing_, 0, sizeof(this->pairing_));
  if (!this->events_pref_.load(&this->events_) || this->events_.magic != EVENTS_MAGIC)
    memset(&this->events_, 0, sizeof(this->events_));

  // Standen terugzetten; ze gaan bij de volgende verbinding mee naar de Twist.
  this->positions_pref_ = global_preferences->make_preference<PositionData>(hash ^ 0xA5A5A5A5);
  PositionData pos{};
  bool have_pos = this->positions_pref_.load(&pos) && pos.magic == POSITIONS_MAGIC;
  for (int m = 0; m < NUM_MODES; m++) {
    this->rebase_(m, have_pos ? std::min<int32_t>(pos.units[m], D360) : 0);
    this->published_pct_[m] = -1;
    this->publish_position_(m);
  }

  this->set_connected_(false);
  this->set_interval("battery", BATTERY_INTERVAL_MS, [this]() { this->request_battery_(); });
  this->set_interval("rssi", 60000, [this]() { this->request_rssi_(); });
}

void FlicTwist::dump_config() {
  ESP_LOGCONFIG(TAG, "Flic Twist:");
  if (this->address_ == 0) {
    ESP_LOGCONFIG(TAG, "  Geen mac_address: alleen scannen");
    return;
  }
  ESP_LOGCONFIG(TAG, "  Adres: %s", this->address_str());
  if (this->has_pairing()) {
    ESP_LOGCONFIG(TAG, "  Gekoppeld: ja (pairing_id 0x%08" PRIx32 ", serienummer %s)", this->pairing_.pairing_id,
                  this->pairing_.serial);
    ESP_LOGCONFIG(TAG, "  Events: count %" PRIu32 ", boot_id 0x%08" PRIx32, this->events_.event_count,
                  this->events_.boot_id);
  } else {
    ESP_LOGCONFIG(TAG, "  Gekoppeld: nee (zet de Twist in koppelmodus: ~7 s ingedrukt houden)");
  }
}

void FlicTwist::forget_pairing() {
  TLOGW("Koppeling gewist");
  memset(&this->pairing_, 0, sizeof(this->pairing_));
  memset(&this->events_, 0, sizeof(this->events_));
  this->pairing_pref_.save(&this->pairing_);
  this->events_pref_.save(&this->events_);
  global_preferences->sync();
  if (this->state() != espbt::ClientState::IDLE)
    BLEClientBase::disconnect();
}

void FlicTwist::disconnect() {
  // Een nette verbreking laat de Twist meteen slapen tot hij aangeraakt wordt. Laten we de
  // verbinding staan tot de herstart, dan ziet de Twist een uitval, blijft hij adverteren en
  // verbindt hij binnen enkele seconden na het opstarten vanzelf weer.
  TLOGI("Verzoek om te verbreken genegeerd (Twist blijft verbonden tot de herstart)");
}

void TwistPositionNumber::control(float value) { this->parent_->set_position(this->mode_, value); }

void ForgetPairingButton::press_action() { this->parent_->forget_pairing(); }

bool FlicTwist::parse_device(const espbt::ESPBTDevice &device) {
  bool is_twist = false;
  for (auto &uuid : device.get_service_uuids()) {
    if (uuid == TWIST_SERVICE_UUID) {
      is_twist = true;
      break;
    }
  }
  // Twists in koppelmodus melden (handig om het adres van een nieuwe Twist te vinden).
  // Alleen de eerste instantie, en hooguit eens per 10 s, anders loopt de log over.
  static uint32_t last_pairing_log = 0;
  if (is_twist && first_instance == this && (last_pairing_log == 0 || millis() - last_pairing_log > 10000)) {
    last_pairing_log = millis();
    char addr[espbt::ESPBTDevice::MAC_ADDRESS_PRETTY_BUFFER_SIZE];
    device.address_str_to(addr);
    ESP_LOGI(TAG, "Twist in koppelmodus gezien: %s (naam '%s', rssi %d)", addr, device.get_name().c_str(),
             device.get_rssi());
  }
  return BLEClientBase::parse_device(device);
}

bool FlicTwist::gattc_event_handler(esp_gattc_cb_event_t event, esp_gatt_if_t gattc_if,
                                    esp_ble_gattc_cb_param_t *param) {
  if (!BLEClientBase::gattc_event_handler(event, gattc_if, param))
    return false;

  switch (event) {
    case ESP_GATTC_OPEN_EVT:
      if (param->open.status == ESP_GATT_OK) {
        TLOGI("Verbonden");
        // Waakhond: komt het protocol niet op gang (services/notificaties blijven hangen),
        // dan opnieuw beginnen. expect_() vervangt deze timeout zodra het protocol loopt.
        this->set_timeout("proto", 15000, [this]() { this->fail_("Protocol start niet"); });
      }
      break;
    case ESP_GATTC_SEARCH_CMPL_EVT:
      this->on_services_discovered_();
      break;
    case ESP_GATTC_WRITE_DESCR_EVT:
      // CCCD geschreven: notificaties staan aan, protocol kan beginnen.
      if (param->write.status == ESP_GATT_OK && this->rx_handle_ != 0 && this->proto_ == ProtoState::IDLE) {
        this->start_protocol_();
      } else if (param->write.status != ESP_GATT_OK) {
        TLOGE("Notificaties aanzetten mislukt (status %d)", param->write.status);
      }
      break;
    case ESP_GATTC_NOTIFY_EVT:
      if (param->notify.handle == this->rx_handle_)
        this->on_notify_(param->notify.value, param->notify.value_len);
      break;
    case ESP_GATTC_DISCONNECT_EVT:
      TLOGW("Verbinding verbroken (reden 0x%02x)", param->disconnect.reason);
      this->reset_protocol_();
      this->tx_handle_ = 0;
      this->rx_handle_ = 0;
      break;
    default:
      break;
  }
  return true;
}

void FlicTwist::on_services_discovered_() {
  auto *tx = this->get_characteristic(TWIST_SERVICE_UUID, TWIST_TX_UUID);
  auto *rx = this->get_characteristic(TWIST_SERVICE_UUID, TWIST_RX_UUID);
  if (tx == nullptr || rx == nullptr) {
    TLOGE("Twist-service niet gevonden");
    BLEClientBase::disconnect();
    return;
  }
  this->tx_handle_ = tx->handle;
  this->rx_handle_ = rx->handle;
  if (this->register_for_notify(rx->handle) != ESP_OK) {
    TLOGE("Aanmelden voor notificaties mislukt");
    BLEClientBase::disconnect();
  }
}

// ---------------------------------------------------------------------------
// Protocol-toestanden
// ---------------------------------------------------------------------------

void FlicTwist::start_protocol_() {
  if (this->has_pairing()) {
    this->send_quick_verify_();
  } else {
    TLOGI("Nog niet gekoppeld: koppelen starten");
    this->send_full_verify_1_();
  }
}

void FlicTwist::reset_protocol_() {
  this->cancel_timeout("proto");
  this->proto_ = ProtoState::IDLE;
  this->tx_counter_ = 0;
  this->rx_counter_ = 0;
  this->twist_packets_ = 0;
  memset(this->mac_keys_, 0, sizeof(this->mac_keys_));
  this->set_connected_(false);
}

void FlicTwist::set_connected_(bool connected) {
  if (this->connected_sensor_ != nullptr)
    this->connected_sensor_->publish_state(connected);
}

void FlicTwist::fail_(const char *reason) {
  TLOGE("%s; verbinding verbreken, over 10 s opnieuw", reason);
  this->reset_protocol_();
  BLEClientBase::disconnect();
  // Niet meteen opnieuw: anders blijft de ESP32 de Twist bestoken als iets structureel mis is.
  this->set_auto_connect(false);
  this->set_timeout("retry", 10000, [this]() { this->set_auto_connect(true); });
}

void FlicTwist::expect_(ProtoState state, uint32_t timeout_ms) {
  this->proto_ = state;
  if (state == ProtoState::SESSION) {
    this->cancel_timeout("proto");
    return;
  }
  this->set_timeout("proto", timeout_ms, [this]() { this->fail_("Geen antwoord van de Twist"); });
}

bool FlicTwist::write_raw_(const std::vector<uint8_t> &packet) {
  if (this->tx_handle_ == 0)
    return false;
  log_hex(this->address_str(), "TX", packet.data(), packet.size());
  auto err = esp_ble_gattc_write_char(this->gattc_if_, this->conn_id_, this->tx_handle_, packet.size(),
                                      const_cast<uint8_t *>(packet.data()), ESP_GATT_WRITE_TYPE_NO_RSP,
                                      ESP_GATT_AUTH_REQ_NONE);
  if (err != ESP_OK) {
    TLOGW("Schrijven mislukt: %d", err);
    return false;
  }
  return true;
}

bool FlicTwist::write_signed_(std::vector<uint8_t> packet) {
  uint8_t mac[MAC_SIZE];
  crypto::chaskey_mac5(this->mac_keys_, 1, this->tx_counter_, packet.data(), packet.size(), mac);
  this->tx_counter_++;
  packet.insert(packet.end(), mac, mac + MAC_SIZE);
  return this->write_raw_(packet);
}

void FlicTwist::send_full_verify_1_() {
  crypto::random_bytes(reinterpret_cast<uint8_t *>(&this->tmp_id_), 4);
  std::vector<uint8_t> p{OP_FULL_VERIFY_REQ_1};
  put_le32(p, this->tmp_id_);
  this->write_raw_(p);
  this->expect_(ProtoState::WAIT_FULL_VERIFY_1);
}

void FlicTwist::send_quick_verify_() {
  crypto::random_bytes(reinterpret_cast<uint8_t *>(&this->tmp_id_), 4);
  crypto::random_bytes(this->client_random_, sizeof(this->client_random_));
  std::vector<uint8_t> p{OP_QUICK_VERIFY_REQ};
  p.insert(p.end(), this->client_random_, this->client_random_ + 7);
  p.push_back(0x00);  // signatureVariant 0, encryptionVariant 0 (altijd bij de Twist)
  put_le32(p, this->tmp_id_);
  put_le32(p, this->pairing_.pairing_id);
  this->write_raw_(p);
  this->expect_(ProtoState::WAIT_QUICK_VERIFY);
}

void FlicTwist::send_init_button_events_() {
  std::vector<uint8_t> p{OP_INIT_BUTTON_EVENTS};
  put_le32(p, this->events_.event_count);
  // De Twist onthoudt standen niet: elke sessie krijgt ze van ons terug.
  for (int mode = 0; mode < NUM_MODES; mode++) {
    int32_t units = this->mode_units_(mode);
    // De Twist begint elke modus opnieuw bij ondergrens 0 en deze positie.
    this->rebase_(mode, units);
    // ledMode 1 (standaard), geen klik-flags, timeout 0.
    uint32_t packed = 1u | (uint32_t(units & 0xFFFF) << 16);
    put_le32(p, packed);
    p.push_back(0);
  }
  put_le32(p, this->events_.boot_id);
  p.push_back(2);  // api_version
  this->write_signed_(p);
  this->expect_(ProtoState::WAIT_INIT_EVENTS);
}

void FlicTwist::on_notify_(const uint8_t *data, uint16_t len) {
  if (len < 1)
    return;
  log_hex(this->address_str(), "RX", data, len);
  size_t n = len;

  // Na quick verify draagt elk pakket van de knop een MAC van 5 bytes.
  bool signed_phase = this->proto_ == ProtoState::WAIT_INIT_EVENTS || this->proto_ == ProtoState::SESSION;
  if (signed_phase && n > MAC_SIZE + 1) {
    this->check_incoming_mac_(data, n);
    n -= MAC_SIZE;
  }

  uint8_t op = data[0];
  if (op == OP_DISCONNECTED_VERIFIED_LINK && this->proto_ != ProtoState::WAIT_FULL_VERIFY_1) {
    uint8_t reason = n > 1 ? data[1] : 0xFF;
    TLOGE("Twist beëindigt de sessie: %s (%d)",
             reason == 0 ? "ongeldige handtekening" : (reason == 1 ? "andere client" : "onbekend"), reason);
    this->fail_("Sessie beëindigd door de Twist");
    return;
  }

  switch (this->proto_) {
    case ProtoState::WAIT_FULL_VERIFY_1:
      if (op == OP_FULL_VERIFY_RESP_1)
        this->handle_full_verify_1_(data, n);
      else if (op == OP_FULL_VERIFY_FAIL)
        this->fail_(n > 1 && data[1] == 1 ? "Koppelen geweigerd: Twist staat niet in koppelmodus"
                                          : "Koppelen geweigerd");
      break;
    case ProtoState::WAIT_FULL_VERIFY_2:
      if (op == OP_FULL_VERIFY_RESP_2)
        this->handle_full_verify_2_(data, n);
      else if (op == OP_FULL_VERIFY_FAIL)
        this->fail_(n > 1 && data[1] == 1 ? "Koppelen geweigerd: Twist staat niet in koppelmodus"
                                          : "Koppelen geweigerd (verifier niet geaccepteerd)");
      break;
    case ProtoState::WAIT_QUICK_VERIFY:
      if (op == OP_QUICK_VERIFY_RESP)
        this->handle_quick_verify_(data, n);
      else if (op == OP_QUICK_VERIFY_NEGATIVE)
        this->fail_("Twist kent deze koppeling niet (opnieuw koppelen nodig)");
      break;
    case ProtoState::WAIT_INIT_EVENTS:
      if (op == OP_INIT_BUTTON_EVENTS_RESP)
        this->handle_init_response_(data, n);
      break;
    case ProtoState::SESSION:
      if (op == OP_BUTTON_EVENT) {
        this->handle_button_events_(data, n);
      } else if (op == OP_TWIST_EVENT) {
        this->handle_twist_event_(data, n);
      } else if (op == OP_BATTERY_RESP && n >= 3) {
        uint16_t mv = le16(data + 1);
        TLOGI("Batterij: %u mV", mv);
        if (this->battery_sensor_ != nullptr)
          this->battery_sensor_->publish_state(mv / 1000.0f);
      } else if (op == OP_FIRMWARE_RESP && n >= 5) {
        TLOGI("Firmware: %" PRIu32, le32(data + 1));
      } else {
        TLOGD("Onbekend pakket, opcode 0x%02x", op);
      }
      break;
    default:
      break;
  }
}

void FlicTwist::check_incoming_mac_(const uint8_t *d, size_t n) {
  // Alleen ter diagnose: pyflic en de officiële SDK controleren inkomende MAC's niet.
  uint8_t mac[MAC_SIZE];
  for (uint64_t c = this->rx_counter_; c < this->rx_counter_ + 4; c++) {
    crypto::chaskey_mac5(this->mac_keys_, 0, c, d, n - MAC_SIZE, mac);
    if (memcmp(mac, d + n - MAC_SIZE, MAC_SIZE) == 0) {
      TLOGV("MAC ok (teller %" PRIu64 ")", c);
      this->rx_counter_ = c + 1;
      return;
    }
  }
  TLOGW("MAC van de Twist klopt niet (verwachte teller %" PRIu64 ")", this->rx_counter_);
}

// ---------------------------------------------------------------------------
// Koppelen (full verify)
// ---------------------------------------------------------------------------

void FlicTwist::handle_full_verify_1_(const uint8_t *d, size_t n) {
  // 00 | tmp_id:4 | sig:64 | bd_addr:6 | addr_type:1 | ecdh_pub:32 | dev_random:8
  if (n < 116) {
    this->fail_("FullVerifyResponse1 te kort");
    return;
  }
  if (le32(d + 1) != this->tmp_id_) {
    TLOGD("FullVerifyResponse1 voor andere tmp_id, genegeerd");
    return;
  }
  const uint8_t *sig = d + 5;
  const uint8_t *signed_data = d + 69;  // bd_addr | addr_type | ecdh_pub = 39 bytes
  const uint8_t *button_pub = d + 76;
  const uint8_t *dev_random = d + 108;

  int variant = crypto::ed25519_verify_variant(TWIST_ED25519_PUBLIC_KEY, signed_data, 39, sig);
  if (variant < 0) {
    this->fail_("Handtekening van de Twist ongeldig (geen echte Flic Twist?)");
    return;
  }
  TLOGI("Handtekening van de Twist geldig (variant %d)", variant);

  uint8_t secret[32], my_pub[32], shared[32], client_random[8];
  crypto::x25519_keypair(secret, my_pub);
  crypto::x25519_shared(secret, button_pub, shared);
  crypto::random_bytes(client_random, sizeof(client_random));

  // fullVerifySecret = SHA256(shared | variant | dev_random | client_random | 0x00)
  uint8_t buf[32 + 1 + 8 + 8 + 1];
  memcpy(buf, shared, 32);
  buf[32] = uint8_t(variant);
  memcpy(buf + 33, dev_random, 8);
  memcpy(buf + 41, client_random, 8);
  buf[49] = 0x00;  // Twist: clientVariant 0
  uint8_t fvs[32];
  crypto::sha256(buf, sizeof(buf), fvs);

  uint8_t verifier[32], pk[32];
  crypto::hmac_sha256(fvs, 32, reinterpret_cast<const uint8_t *>("AT"), 2, verifier);
  crypto::hmac_sha256(fvs, 32, reinterpret_cast<const uint8_t *>("PK"), 2, pk);
  this->new_pairing_id_ = le32(pk);
  memcpy(this->new_pairing_key_, pk + 4, 16);

  // 02 | my_pub:32 | client_random:8 | flags:1 (altijd 0) | verifier:16
  std::vector<uint8_t> p{OP_FULL_VERIFY_REQ_2};
  p.insert(p.end(), my_pub, my_pub + 32);
  p.insert(p.end(), client_random, client_random + 8);
  p.push_back(0x00);
  p.insert(p.end(), verifier, verifier + 16);

  memset(secret, 0, sizeof(secret));
  memset(shared, 0, sizeof(shared));
  memset(fvs, 0, sizeof(fvs));

  this->write_raw_(p);
  this->expect_(ProtoState::WAIT_FULL_VERIFY_2);
}

void FlicTwist::handle_full_verify_2_(const uint8_t *d, size_t n) {
  if (n < 75) {
    this->fail_("FullVerifyResponse2 te kort");
    return;
  }
  uint32_t firmware = le32(d + 42);
  uint16_t battery = le16(d + 46);

  PairingData pd{};
  pd.magic = PAIRING_MAGIC;
  pd.pairing_id = this->new_pairing_id_;
  memcpy(pd.pairing_key, this->new_pairing_key_, 16);
  memcpy(pd.serial, d + 48, 11);
  pd.serial[11] = '\0';
  this->pairing_ = pd;
  this->pairing_pref_.save(&this->pairing_);
  // Nieuwe koppeling: knop begint met een schone event-telling.
  memset(&this->events_, 0, sizeof(this->events_));
  this->events_pref_.save(&this->events_);
  global_preferences->sync();
  memset(this->new_pairing_key_, 0, sizeof(this->new_pairing_key_));

  TLOGI("GEKOPPELD: serienummer %s, firmware %" PRIu32 ", batterij %u mV (pairing_id 0x%08" PRIx32 ")",
        this->pairing_.serial, firmware, battery, this->pairing_.pairing_id);

  // Meteen een sessie opzetten met de nieuwe koppeling.
  this->send_quick_verify_();
}

// ---------------------------------------------------------------------------
// Sessie (quick verify) en events
// ---------------------------------------------------------------------------

void FlicTwist::handle_quick_verify_(const uint8_t *d, size_t n) {
  // 06 | button_random:8 | tmp_id:4
  if (n < 13) {
    this->fail_("QuickVerifyResponse te kort");
    return;
  }
  if (le32(d + 9) != this->tmp_id_) {
    TLOGD("QuickVerifyResponse voor andere tmp_id, genegeerd");
    return;
  }
  uint8_t kdf[16];
  memcpy(kdf, this->client_random_, 7);
  kdf[7] = 0x00;
  memcpy(kdf + 8, d + 1, 8);

  uint32_t pairing_keys[12];
  uint8_t session_key[16];
  crypto::chaskey_subkeys(this->pairing_.pairing_key, pairing_keys);
  crypto::chaskey16(pairing_keys, kdf, session_key);
  crypto::chaskey_subkeys(session_key, this->mac_keys_);
  memset(pairing_keys, 0, sizeof(pairing_keys));
  memset(session_key, 0, sizeof(session_key));

  this->tx_counter_ = 0;
  this->rx_counter_ = 0;
  TLOGI("Sessie opgezet (quick verify)");
  this->send_init_button_events_();
}

void FlicTwist::handle_init_response_(const uint8_t *d, size_t n) {
  // 08 | packed48 (bit 0 has_queued, 47 bit timestamp) | event_count:4 | boot_id:4 [| api:1]
  // Firmware 1 stuurt geen api-byte (15 bytes) en dan zijn knop-events 7 bytes (V1);
  // met api-byte >= 2 zijn ze 8 bytes (V2, met modus-index).
  if (n < 15) {
    this->fail_("InitButtonEventsResponse te kort");
    return;
  }
  uint64_t packed = le48(d + 1);
  bool has_queued = packed & 1;
  uint64_t now_ms = (packed >> 1) * 1000 / 32768;
  uint32_t event_count = le32(d + 7);
  uint32_t boot_id = le32(d + 11);
  uint8_t api = n >= 16 ? d[15] : 1;
  this->event_size_ = api >= 2 ? 8 : 7;
  bool new_boot = boot_id != this->events_.boot_id;
  // Kent de knop onze boot_id niet (eerste keer of na batterijwissel), dan stuurt hij alle
  // opgeslagen events opnieuw; oude daarvan negeren (zoals pyflic: ouder dan 15 s).
  // Anders alleen events van meer dan 60 s geleden negeren: een klik die de Twist wekt
  // moet doorkomen, een klik van een kwartier terug niet meer.
  uint64_t max_age = new_boot ? 15000 : 60000;
  this->queued_cutoff_ms_ = now_ms > max_age ? now_ms - max_age : 0;
  TLOGI("Events actief: event_count %" PRIu32 ", boot_id 0x%08" PRIx32 "%s, api %u (events %u bytes)",
           event_count, boot_id, new_boot ? " (nieuw)" : "", api, this->event_size_);
  if (has_queued)
    TLOGI("Twist heeft opgeslagen events");
  this->events_.event_count = event_count;
  this->events_.boot_id = boot_id;
  this->save_event_sync_();
  this->expect_(ProtoState::SESSION);
  this->set_connected_(true);

  // Aanbevolen verbindingsparameters (100-112,5 ms, latency 17, timeout 8 s).
  this->update_conn_params_(80, 90, 17, 800, "flic");

  this->request_battery_();
  this->request_rssi_();
}

void FlicTwist::request_rssi_() {
  if (this->proto_ != ProtoState::SESSION || this->rssi_sensor_ == nullptr)
    return;
  esp_ble_gap_read_rssi(this->remote_bda_);
}

void FlicTwist::gap_event_handler(esp_gap_ble_cb_event_t event, esp_ble_gap_cb_param_t *param) {
  BLEClientBase::gap_event_handler(event, param);
  // GAP-events gaan naar alle clients: alleen het antwoord voor onze Twist verwerken.
  if (event == ESP_GAP_BLE_READ_RSSI_COMPLETE_EVT && this->rssi_sensor_ != nullptr &&
      param->read_rssi_cmpl.status == ESP_BT_STATUS_SUCCESS &&
      memcmp(param->read_rssi_cmpl.remote_addr, this->remote_bda_, sizeof(esp_bd_addr_t)) == 0) {
    this->rssi_sensor_->publish_state(param->read_rssi_cmpl.rssi);
  }
}

void FlicTwist::request_battery_() {
  if (this->proto_ != ProtoState::SESSION)
    return;
  std::vector<uint8_t> p{OP_GET_BATTERY_REQ};
  this->write_signed_(p);
}

void FlicTwist::fire_(const char *event_type) {
  if (this->button_event_ != nullptr)
    this->button_event_->trigger(event_type);
}

void FlicTwist::handle_button_events_(const uint8_t *d, size_t n) {
  // 09 | event_count:4 | n x (7 of 8) bytes
  // Per event: timestamp 48 bit (1/32768 s), byte 6 = type:4 | was_queued:1 | queued_last:1 | (V2: mode_lo:2),
  // V2 byte 7 bits 0-1 = mode_hi.
  if (n < 5)
    return;
  uint32_t event_count = le32(d + 1);
  for (size_t off = 5; off + this->event_size_ <= n; off += this->event_size_) {
    const uint8_t *e = d + off;
    uint64_t ts_ms = le48(e) * 1000 / 32768;
    uint8_t type = e[6] & 0x0F;
    bool queued = e[6] & 0x10;
    int mode = this->event_size_ == 8 ? (((e[6] >> 6) & 0x03) | ((e[7] & 0x03) << 2)) : -1;
    static const char *const BASE[] = {"up", "down", "click", "hold"};
    const char *name = ((type & 0x08) && (type & 0x03) == 0) ? "double_click" : BASE[type & 0x03];
    if (queued && ts_ms < this->queued_cutoff_ms_) {
      TLOGD("Oud event uit wachtrij genegeerd: %s (t=%" PRIu64 " ms)", name, ts_ms);
      continue;
    }
    TLOGI("Knop: %s (type 0x%x, modus %d, t=%" PRIu64 " ms%s)", name, type, mode, ts_ms,
             queued ? ", uit wachtrij" : "");
    this->fire_(name);
  }
  this->events_.event_count = event_count;
  this->save_event_sync_();
}

void FlicTwist::handle_twist_event_(const uint8_t *d, size_t n) {
  // 0A | flags | total:s24 | min:s24 | max:s24 | hub_counter:u16
  if (n < 13)
    return;
  uint8_t flags = d[1];
  uint8_t mode = flags & 0x0F;
  bool min_update_was_top = flags & 0x10;
  bool hub_update_too_old = flags & 0x20;
  int32_t total = les24(d + 2);
  int32_t min_d = les24(d + 5);
  int32_t max_d = les24(d + 8);
  if (mode >= NUM_MODES)
    mode = 0;
  this->twist_packets_++;

  // Positie en ondergrens bijwerken (SDK-algoritme, pyflic MultiModeRotateTracker.apply;
  // in de standaardmodus zijn alle 13 modi begrensd op 0..100 %).
  int64_t new_pos = this->positions_[mode] + total;
  int64_t bottom = new_pos - min_d;
  int64_t top = new_pos - max_d;
  int64_t cur_min = this->mins_[mode];
  if (min_update_was_top) {
    cur_min = std::min(cur_min, bottom);
    if (top > cur_min + D360)
      cur_min = top - D360;
  } else {
    if (top > cur_min + D360)
      cur_min = top - D360;
    cur_min = std::min(cur_min, bottom);
  }
  if (new_pos < cur_min) {
    cur_min = new_pos;
  } else if (new_pos > cur_min + D360) {
    cur_min = new_pos - D360;
  }
  this->mins_[mode] = cur_min;
  this->positions_[mode] = new_pos;

  TLOGD("Draai: modus %u, delta %" PRId32 ", stand %.1f %%%s", mode, total,
           this->mode_units_(mode) * 100.0f / D360, hub_update_too_old ? ", hub_update_too_old" : "");
  if (mode != 0 && mode != PUSH_TWIST_MODE)
    TLOGW("Onverwachte draaimodus %u", mode);

  // De Twist liet een stand-update van ons vallen: opnieuw sturen, dan lopen beide gelijk.
  if (hub_update_too_old)
    this->send_update_position_(mode);

  int old_pct = this->published_pct_[mode];
  this->publish_position_(mode);
  int new_pct = this->published_pct_[mode];
  if (old_pct >= 0 && new_pct != old_pct) {
    bool push = mode == PUSH_TWIST_MODE;
    if (new_pct > old_pct) {
      this->fire_(push ? "push_twist_increment" : "twist_increment");
    } else {
      this->fire_(push ? "push_twist_decrement" : "twist_decrement");
    }
    this->save_positions_();
  }
}

// ---------------------------------------------------------------------------
// Standen
// ---------------------------------------------------------------------------

int32_t FlicTwist::mode_units_(uint8_t mode) const {
  int64_t bounded = this->positions_[mode] - this->mins_[mode];
  return int32_t(std::max<int64_t>(0, std::min<int64_t>(D360, bounded)));
}

void FlicTwist::rebase_(uint8_t mode, int32_t units) {
  this->positions_[mode] = units;
  this->mins_[mode] = 0;
}

void FlicTwist::publish_position_(uint8_t mode) {
  int pct = int(lroundf(this->mode_units_(mode) * 100.0f / D360));
  if (pct == this->published_pct_[mode])
    return;
  this->published_pct_[mode] = pct;
  if (this->position_numbers_[mode] != nullptr)
    this->position_numbers_[mode]->publish_state(pct);
}

void FlicTwist::save_positions_() {
  PositionData pos{};
  pos.magic = POSITIONS_MAGIC;
  for (int m = 0; m < NUM_MODES; m++)
    pos.units[m] = uint16_t(this->mode_units_(m));
  // Zonder sync: ESPHome schrijft periodiek weg; draaien geeft veel wijzigingen.
  this->positions_pref_.save(&pos);
}

void FlicTwist::set_position(uint8_t mode, float percent) {
  if (mode >= NUM_MODES)
    return;
  percent = std::max(0.0f, std::min(100.0f, percent));
  int32_t units = int32_t(lroundf(percent / 100.0f * D360));
  if (this->proto_ == ProtoState::SESSION) {
    // Ondergrens zo verschuiven dat de huidige positie op de gewenste stand valt;
    // de Twist doet hetzelfde met de nieuwe ondergrens.
    this->mins_[mode] = this->positions_[mode] - units;
    this->send_update_position_(mode);
  } else {
    // Geen sessie: bij de volgende verbinding gaat deze stand mee in InitButtonEvents.
    this->rebase_(mode, units);
  }
  TLOGI("Stand modus %u gezet op %.0f %%", mode, percent);
  this->publish_position_(mode);
  // Ook als de afgeronde procent gelijk bleef, HA de gekozen waarde laten zien.
  if (this->position_numbers_[mode] != nullptr)
    this->position_numbers_[mode]->publish_state(this->published_pct_[mode]);
  this->save_positions_();
}

void FlicTwist::send_update_position_(uint8_t mode) {
  if (this->proto_ != ProtoState::SESSION)
    return;
  // 0E | mode:1 | new_min:s48 | num_received_update_packets:u32
  std::vector<uint8_t> p{OP_UPDATE_TWIST_POSITION, mode};
  uint64_t new_min = uint64_t(this->mins_[mode]);
  for (int i = 0; i < 6; i++)
    p.push_back((new_min >> (8 * i)) & 0xFF);
  put_le32(p, this->twist_packets_);
  this->write_signed_(p);
}

void FlicTwist::save_event_sync_() {
  this->events_.magic = EVENTS_MAGIC;
  // Zonder sync: ESPHome schrijft het periodiek weg, dat spaart flash bij veel klikken.
  this->events_pref_.save(&this->events_);
}

}  // namespace esphome::flic_twist

#endif  // USE_ESP32
