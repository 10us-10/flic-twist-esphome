#pragma once

#include <cstddef>
#include <cstdint>

// Cryptografie voor het Flic Twist-protocol (vertaling van pyflic_ble/security.py).
namespace esphome::flic_twist::crypto {

/// Chaskey-subsleutels: k[0..3] = sleutel, k[4..7] = K1, k[8..11] = K2.
void chaskey_subkeys(const uint8_t key[16], uint32_t out[12]);

/// Chaskey-LTS (16 rondes) MAC van 5 bytes met richting en pakketteller.
/// direction 1 = host -> knop, 0 = knop -> host.
void chaskey_mac5(const uint32_t keys[12], uint32_t direction, uint64_t counter, const uint8_t *data, size_t len,
                  uint8_t out[5]);

/// Chaskey-LTS over precies 16 bytes, 16 bytes uitvoer (afleiding sessiesleutel).
void chaskey16(const uint32_t keys[12], const uint8_t in[16], uint8_t out[16]);

void sha256(const uint8_t *data, size_t len, uint8_t out[32]);
bool hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len, uint8_t out[32]);

/// Ed25519-handtekening controleren; 4 varianten van sig[32] (bits 0-1).
/// Geeft de geslaagde variant (0-3) terug, of -1.
int ed25519_verify_variant(const uint8_t public_key[32], const uint8_t *msg, size_t msg_len, const uint8_t sig[64]);

/// X25519: nieuw sleutelpaar en gedeeld geheim.
void x25519_keypair(uint8_t secret[32], uint8_t public_key[32]);
void x25519_shared(const uint8_t secret[32], const uint8_t their_public[32], uint8_t shared[32]);

void random_bytes(uint8_t *out, size_t len);

}  // namespace esphome::flic_twist::crypto
