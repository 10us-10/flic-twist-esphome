#include "flic_crypto.h"

#include <cstring>

#include <esp_random.h>
#include <mbedtls/md.h>
#include <mbedtls/sha256.h>

extern "C" {
#include "monocypher-ed25519.h"
#include "monocypher.h"
}

namespace esphome::flic_twist::crypto {

static inline uint32_t rotl(uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }

static inline uint32_t load_le32(const uint8_t *p) {
  return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

static inline void store_le32(uint8_t *p, uint32_t v) {
  p[0] = v & 0xFF;
  p[1] = (v >> 8) & 0xFF;
  p[2] = (v >> 16) & 0xFF;
  p[3] = (v >> 24) & 0xFF;
}

// 16 Chaskey-LTS-rondes, met de rotatie van v2 voor en na (zoals pyflic).
static void permute(uint32_t &v0, uint32_t &v1, uint32_t &v2, uint32_t &v3) {
  v2 = rotl(v2, 16);
  for (int i = 0; i < 16; i++) {
    v0 = v0 + v1;
    v1 = v0 ^ rotl(v1, 5);
    v2 = v3 + rotl(v2, 16);
    v3 = v2 ^ rotl(v3, 8);
    v2 = v2 + v1;
    v0 = v3 + rotl(v0, 16);
    v1 = v2 ^ rotl(v1, 7);
    v3 = v0 ^ rotl(v3, 13);
  }
  v2 = rotl(v2, 16);
}

static void times2(uint32_t &v0, uint32_t &v1, uint32_t &v2, uint32_t &v3) {
  uint32_t c = ((v3 >> 31) & 1) * 0x87;
  v3 = (v3 << 1) | (v2 >> 31);
  v2 = (v2 << 1) | (v1 >> 31);
  v1 = (v1 << 1) | (v0 >> 31);
  v0 = (v0 << 1) ^ c;
}

void chaskey_subkeys(const uint8_t key[16], uint32_t out[12]) {
  uint32_t v0 = load_le32(key), v1 = load_le32(key + 4), v2 = load_le32(key + 8), v3 = load_le32(key + 12);
  out[0] = v0;
  out[1] = v1;
  out[2] = v2;
  out[3] = v3;
  times2(v0, v1, v2, v3);
  out[4] = v0;
  out[5] = v1;
  out[6] = v2;
  out[7] = v3;
  times2(v0, v1, v2, v3);
  out[8] = v0;
  out[9] = v1;
  out[10] = v2;
  out[11] = v3;
}

void chaskey_mac5(const uint32_t keys[12], uint32_t direction, uint64_t counter, const uint8_t *data, size_t len,
                  uint8_t out[5]) {
  uint32_t v0 = keys[0] ^ uint32_t(counter & 0xFFFFFFFF);
  uint32_t v1 = keys[1] ^ uint32_t(counter >> 32);
  uint32_t v2 = keys[2] ^ direction;
  uint32_t v3 = keys[3];

  // Eerste permutatie zonder data (zoals pyflic: counter/richting vormen het eerste blok).
  permute(v0, v1, v2, v3);

  size_t offset = 0;
  while (true) {
    int ko = 0;
    if (len >= 16) {
      v0 ^= load_le32(data + offset);
      v1 ^= load_le32(data + offset + 4);
      v2 ^= load_le32(data + offset + 8);
      v3 ^= load_le32(data + offset + 12);
      offset += 16;
      len -= 16;
      if (len == 0)
        ko = 4;
    } else {
      uint8_t tmp[16] = {0};
      memcpy(tmp, data + offset, len);
      tmp[len] = 0x01;
      v0 ^= load_le32(tmp);
      v1 ^= load_le32(tmp + 4);
      v2 ^= load_le32(tmp + 8);
      v3 ^= load_le32(tmp + 12);
      ko = 8;
    }
    if (ko != 0) {
      v0 ^= keys[ko];
      v1 ^= keys[ko + 1];
      v2 ^= keys[ko + 2];
      v3 ^= keys[ko + 3];
    }
    permute(v0, v1, v2, v3);
    if (ko != 0) {
      v0 ^= keys[ko];
      v1 ^= keys[ko + 1];
      store_le32(out, v0);
      out[4] = v1 & 0xFF;
      return;
    }
  }
}

void chaskey16(const uint32_t keys[12], const uint8_t in[16], uint8_t out[16]) {
  uint32_t v0 = keys[0] ^ keys[4] ^ load_le32(in);
  uint32_t v1 = keys[1] ^ keys[5] ^ load_le32(in + 4);
  uint32_t v2 = keys[2] ^ keys[6] ^ load_le32(in + 8);
  uint32_t v3 = keys[3] ^ keys[7] ^ load_le32(in + 12);
  permute(v0, v1, v2, v3);
  store_le32(out, v0 ^ keys[4]);
  store_le32(out + 4, v1 ^ keys[5]);
  store_le32(out + 8, v2 ^ keys[6]);
  store_le32(out + 12, v3 ^ keys[7]);
}

void sha256(const uint8_t *data, size_t len, uint8_t out[32]) { mbedtls_sha256(data, len, out, 0); }

bool hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len, uint8_t out[32]) {
  const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  return info != nullptr && mbedtls_md_hmac(info, key, key_len, data, len, out) == 0;
}

int ed25519_verify_variant(const uint8_t public_key[32], const uint8_t *msg, size_t msg_len, const uint8_t sig[64]) {
  uint8_t s[64];
  memcpy(s, sig, 64);
  for (int variant = 0; variant < 4; variant++) {
    s[32] = (sig[32] & 0xFC) | variant;
    if (crypto_ed25519_check(s, public_key, msg, msg_len) == 0)
      return variant;
  }
  return -1;
}

void x25519_keypair(uint8_t secret[32], uint8_t public_key[32]) {
  random_bytes(secret, 32);
  crypto_x25519_public_key(public_key, secret);
}

void x25519_shared(const uint8_t secret[32], const uint8_t their_public[32], uint8_t shared[32]) {
  crypto_x25519(shared, secret, their_public);
}

void random_bytes(uint8_t *out, size_t len) { esp_fill_random(out, len); }

}  // namespace esphome::flic_twist::crypto
