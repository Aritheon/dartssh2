// helix_ssh_crypto: native SSH transport crypto for the Aritheon dartssh2 fork.
//
// FROZEN C ABI, version 1 (Helix spec 2026-12-13-ssh-native-crypto-design.md §5.2).
// Any change to this file goes through the orchestrator first. CONTRACT.md states what the
// Dart side may assume (ownership, buffer lengths, error codes, threads).
//
// Built on aws-lc-rs (AWS-LC), non-FIPS build. Client side only: "tx" is client-to-server.
//
// General rules for every function:
// - Every function that returns int32_t returns HSC_OK (0) or one HSC_ERR_* code.
// - Buffers are (pointer, length) pairs. Lengths are checked before anything is read.
//   A NULL pointer is accepted only with a length of 0.
// - Output parameters are written only when the call returns HSC_OK.
// - Native code never keeps a caller pointer after the call returns.
// - The per-packet path (hsc_dir_seal, hsc_dir_open_len, hsc_dir_open) allocates no packet-sized
//   buffer. aws-lc-rs allocates one small HMAC context per seal/open; AWS-LC cleanses it on free.
// - hsc_*_free(NULL) is a no-op. Freeing zeroizes every secret the object holds.
// - A Rust panic never crosses this boundary. It becomes HSC_ERR_INTERNAL and poisons the
//   handle: every later call on that handle returns HSC_ERR_POISONED.

#ifndef HELIX_SSH_CRYPTO_H
#define HELIX_SSH_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HSC_ABI_VERSION 1u

// ---- Status codes ---------------------------------------------------------------------------
#define HSC_OK 0
#define HSC_ERR_ARG 1          // NULL, bad length, cap too small, unknown alg, wrong call order: a caller bug
#define HSC_ERR_PACKET 2       // bad packet length, alignment or padding (attacker-reachable)
#define HSC_ERR_MAC 3          // MAC mismatch; no bytes are reported anywhere
#define HSC_ERR_PEER_KEY 4     // invalid peer public value: length, encoding, point, all-zero X25519, DH range
#define HSC_ERR_SIG 5          // signature did not verify
#define HSC_ERR_INTERNAL 6     // AWS-LC failure or caught panic; the handle is now poisoned
#define HSC_ERR_POISONED 7     // the handle was poisoned by an earlier panic
#define HSC_ERR_NOT_READY 8    // hsc_init has not returned HSC_OK in this process
#define HSC_ERR_KEY 9          // private key rejected: malformed PKCS#8, wrong algorithm, or unsupported size
#define HSC_ERR_KEY_WEAK 10    // RSA private key below 2048 bits: refused as too weak

// ---- Key exchange algorithms ----------------------------------------------------------------
#define HSC_KEX_MLKEM768_X25519_SHA256 1u  // mlkem768x25519-sha256
#define HSC_KEX_CURVE25519_SHA256 2u       // curve25519-sha256, curve25519-sha256@libssh.org
#define HSC_KEX_ECDH_P256 3u               // ecdh-sha2-nistp256 (SHA-256)
#define HSC_KEX_ECDH_P384 4u               // ecdh-sha2-nistp384 (SHA-384)
#define HSC_KEX_ECDH_P521 5u               // ecdh-sha2-nistp521 (SHA-512)
#define HSC_KEX_DH_G14_SHA256 6u           // diffie-hellman-group14-sha256 (RFC 3526 group 14)

// ---- Packet protection ----------------------------------------------------------------------
#define HSC_CIPHER_AES128_CTR 1u       // aes128-ctr
#define HSC_CIPHER_AES256_CTR 2u       // aes256-ctr
#define HSC_MAC_HMAC_SHA256 1u         // hmac-sha2-256
#define HSC_MAC_HMAC_SHA512 2u         // hmac-sha2-512
#define HSC_MAC_HMAC_SHA256_ETM 3u     // hmac-sha2-256-etm@openssh.com
#define HSC_MAC_HMAC_SHA512_ETM 4u     // hmac-sha2-512-etm@openssh.com

// ---- Signatures -----------------------------------------------------------------------------
#define HSC_SIG_ED25519 1u             // ssh-ed25519
#define HSC_SIG_ECDSA_P256 2u          // ecdsa-sha2-nistp256 (SHA-256)
#define HSC_SIG_ECDSA_P384 3u          // ecdsa-sha2-nistp384 (SHA-384)
#define HSC_SIG_ECDSA_P521 4u          // ecdsa-sha2-nistp521 (SHA-512)
#define HSC_SIG_RSA_SHA256 5u          // rsa-sha2-256, user-auth signing only (no RSA host keys by policy)

// ---- Sizes ----------------------------------------------------------------------------------
#define HSC_KEX_PUB_MAX 1216u          // largest client_pub: hybrid C_INIT = ML-KEM-768 ek (1184) || X25519 (32)
#define HSC_HASH_MAX 64u               // largest exchange hash H (SHA-512)
#define HSC_SIG_MAX 1024u              // largest signature (RSA-8192)
#define HSC_RECV_PACKET_MAX 35000u     // largest accepted packet_len on receive (unchanged from today)
#define HSC_SEND_PACKET_MAX 262144u    // largest packet_len hsc_dir_seal produces (OpenSSH PACKET_MAX_SIZE)

typedef struct hsc_kex hsc_kex;   // one key-exchange attempt
typedef struct hsc_dir hsc_dir;   // one direction of the binary packet protocol
typedef struct hsc_key hsc_key;   // one imported user private key

// ---- Process ------------------------------------------------------------------------------------

// Idempotent and thread-safe. Runs one known-answer test per primitive, once per process, and
// caches the verdict. HSC_OK = ready. Anything else = SSH must not start (fail closed, spec §5.6).
// Until it has returned HSC_OK, hsc_kex_new, hsc_verify and hsc_key_import return HSC_ERR_NOT_READY.
int32_t hsc_init(void);

// Returns HSC_ABI_VERSION. Callable before hsc_init. The Dart side refuses a mismatch.
uint32_t hsc_abi_version(void);

// ---- Key exchange -------------------------------------------------------------------------------
// Call order: hsc_kex_new -> hsc_kex_finish -> hsc_kex_derive -> hsc_kex_free.
// Out-of-order calls, or a second finish or derive, return HSC_ERR_ARG.

// Generates the ephemeral key pair and writes the client's public value to client_pub:
//   HYBRID: ML-KEM-768 ek (1184) || X25519 public (32) = 1216 bytes (C_INIT)
//   CURVE25519: 32 bytes
//   ECDH_P256/P384/P521: SEC1 uncompressed point (0x04 || x || y), 65 / 97 / 133 bytes
//   DH_G14: e as unsigned big-endian bytes, minimal length (no leading zero byte), at most 256 bytes
// cap >= HSC_KEX_PUB_MAX is always enough. *out receives the new object.
int32_t hsc_kex_new(uint32_t alg, hsc_kex **out, uint8_t *client_pub, size_t cap, size_t *len);

// Validates the server's public value and computes K and H.
//   server_pub: HYBRID: ML-KEM-768 ciphertext (1088) || X25519 public (32) = exactly 1120 bytes (S_REPLY)
//               CURVE25519: exactly 32 bytes; an all-zero shared secret is rejected (RFC 8731 §3)
//               ECDH: SEC1 uncompressed point of exact length, on the curve, not infinity
//               DH_G14: f as unsigned big-endian bytes, 1..257 bytes (leading zeros allowed), 1 < f < p-1
//   Any failure here returns HSC_ERR_PEER_KEY, and the kex can then only be freed.
//   h_prefix: the exchange-hash input up to but excluding K, encoded by the caller
//             (string V_C, string V_S, string I_C, string I_S, string K_S, then Q_C/e and Q_S/f
//             in their SSH encodings).
//   H = HASH(h_prefix || enc(K)), where HASH is SHA-256 (HYBRID, CURVE25519, ECDH_P256, DH_G14),
//   SHA-384 (ECDH_P384) or SHA-512 (ECDH_P521), and enc(K) is:
//     mpint(K) for CURVE25519 (the 32 output bytes read as a big-endian integer), ECDH (the
//     x-coordinate) and DH_G14 (the shared secret); string(SHA-256(K_mlkem || K_x25519)) for HYBRID.
//   H is written to h_out (cap >= HSC_HASH_MAX is always enough). K never leaves native memory.
int32_t hsc_kex_finish(hsc_kex *k, const uint8_t *server_pub, size_t len,
                       const uint8_t *h_prefix, size_t prefix_len,
                       uint8_t *h_out, size_t cap, size_t *h_len);

// Derives keys A..F (RFC 4253 §7.2, with the key-extension rule) from K, H and session_id
// (the H of the connection's first kex, 1..64 bytes), and creates the two directions:
//   *tx = client-to-server (IV A, key C, MAC key E), *rx = server-to-client (IV B, key D, MAC key F).
// K is zeroized before this returns, whether it succeeds or not.
int32_t hsc_kex_derive(hsc_kex *k, const uint8_t *session_id, size_t sid_len,
                       uint32_t c2s_cipher, uint32_t c2s_mac,
                       uint32_t s2c_cipher, uint32_t s2c_mac,
                       hsc_dir **tx, hsc_dir **rx);

// Frees the kex and zeroizes its ephemeral private key and K. NULL is a no-op.
void hsc_kex_free(hsc_kex *k);

// ---- Binary packet protocol ---------------------------------------------------------------------
// One hsc_dir per direction; rekey replaces both. seq is the caller's SSH sequence number
// (the caller owns the 2^32 wrap). Padding is minimal (4..19 bytes, the packet aligned to 16)
// and its content is random.

// Exact size of the sealed packet for payload_len bytes: 4 + packet_len + mac_len.
// Returns 0 if packet_len would exceed HSC_SEND_PACKET_MAX, or if d is NULL or poisoned.
size_t hsc_dir_sealed_len(const hsc_dir *d, size_t payload_len);

// Writes uint32 packet_len || padding_length || payload || padding (encrypted as the MAC mode
// requires) || MAC to out. cap >= hsc_dir_sealed_len(d, len). *out_len = bytes written.
int32_t hsc_dir_seal(hsc_dir *d, uint32_t seq, const uint8_t *payload, size_t len,
                     uint8_t *out, size_t cap, size_t *out_len);

// Reads packet_len from the head of a packet, without changing any state (may be called again).
//   EtM: head holds at least the 4 plaintext length bytes. Plain: head holds at least the first
//   16 encrypted bytes. Checks: packet_len <= HSC_RECV_PACKET_MAX, 16-byte alignment and the
//   minimum length (HSC_ERR_PACKET). The caller then waits for 4 + packet_len + mac_len bytes.
int32_t hsc_dir_open_len(hsc_dir *d, const uint8_t *head, size_t len, uint32_t *packet_len);

// Verifies and decrypts one whole packet. len must equal 4 + packet_len + mac_len.
// EtM: the MAC is checked before anything is decrypted. MAC failure -> HSC_ERR_MAC.
// padding_length < 4 or >= packet_len -> HSC_ERR_PACKET. cap >= packet_len - 5 is always enough.
// The payload is written to payload, its length to *payload_len. State advances only on HSC_OK.
int32_t hsc_dir_open(hsc_dir *d, uint32_t seq, const uint8_t *wire, size_t len,
                     uint8_t *payload, size_t cap, size_t *payload_len);

// Frees the direction and zeroizes its keys, counter and buffers. NULL is a no-op.
void hsc_dir_free(hsc_dir *d);

// ---- Host-key signature verification -------------------------------------------------------------
// pub: ED25519 32 bytes; ECDSA SEC1 uncompressed point. sig: ED25519 64 bytes; ECDSA fixed r || s
// (32+32 / 48+48 / 66+66, each left-padded with zeros). Returns HSC_OK or HSC_ERR_SIG
// (HSC_ERR_ARG for an unknown alg or HSC_SIG_RSA_SHA256).
int32_t hsc_verify(uint32_t alg, const uint8_t *pub, size_t pub_len,
                   const uint8_t *sig, size_t sig_len,
                   const uint8_t *msg, size_t msg_len);

// ---- User-auth signing ---------------------------------------------------------------------------

// Imports a private key from PKCS#8 DER (RFC 5208 v1 or RFC 5958 v2), for every alg.
// The bytes are copied into the native object; the caller should zeroize its buffer right after.
// RSA: 2048..8192-bit moduli; below 2048 -> HSC_ERR_KEY_WEAK; malformed or above 8192 -> HSC_ERR_KEY.
int32_t hsc_key_import(uint32_t alg, const uint8_t *pkcs8, size_t len, hsc_key **out);

// Signs msg. ED25519: 64 bytes. ECDSA: fixed r || s. RSA: PKCS#1 v1.5 with SHA-256, modulus-length
// bytes. cap >= HSC_SIG_MAX is always enough.
int32_t hsc_key_sign(hsc_key *key, const uint8_t *msg, size_t len,
                     uint8_t *sig, size_t cap, size_t *sig_len);

// Frees the key and zeroizes it. NULL is a no-op.
void hsc_key_free(hsc_key *key);

// ---- Test-only entry points ------------------------------------------------------------------------
// Present only in builds with the Cargo feature `test-vectors`. Never in a shipped artifact:
// the release gate requires that `nm` shows no hsc_test_ symbol.
#ifdef HSC_TEST_VECTORS

// Like hsc_kex_new, with a fixed ephemeral private key:
//   CURVE25519: 32-byte scalar. ECDH: big-endian scalar of 32 / 48 / 66 bytes.
//   DH_G14: x as big-endian bytes, at most 256. HYBRID: ML-KEM-768 dk (2400) || X25519 scalar (32).
int32_t hsc_test_kex_new_with_keys(uint32_t alg, const uint8_t *priv, size_t priv_len,
                                   hsc_kex **out, uint8_t *client_pub, size_t cap, size_t *len);

// Makes every later padding of this direction the constant byte `byte` (differential tests).
int32_t hsc_test_dir_set_padding(hsc_dir *d, uint8_t byte);

#endif  // HSC_TEST_VECTORS

#ifdef __cplusplus
}
#endif

#endif  // HELIX_SSH_CRYPTO_H
