# helix_ssh_crypto (SSH native core) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Rust crate `native/helix_ssh_crypto/` in the Aritheon/dartssh2 fork that exposes the C ABI of spec §5.2 over
aws-lc-rs (non-FIPS), covering exactly the primitives Helix negotiates (spec §2.1), behind ACVP, Wycheproof and fuzz gates.

**Architecture:** A packet engine and kex objects live in Rust behind opaque handles. Dart (lane `ssh-native-fork`) makes
one leaf FFI call per packet. All `unsafe` sits in `src/ffi.rs` and `src/dh.rs` (plus `src/test_kat.rs` only under the
`test-vectors` feature, only if needed). Every other module is `#![forbid(unsafe_code)]`. Every `extern "C"` body runs in
`catch_unwind`, maps errors to `int32_t` codes and poisons the handle on panic.

**Tech Stack:** Rust 1.100.1 (stable, pinned), aws-lc-rs 1.20.0 (`non-fips`), aws-lc-sys 0.48.0 (DH group 14 only),
zeroize 1.9.2; dev: serde_json 1.0.157; fuzz: libfuzzer-sys 0.4.13, cargo-fuzz 0.13.2; checks: cargo-deny 0.22.3,
cargo-audit 0.23.0.

**Spec:** Helix `docs/superpowers/specs/2026-12-13-ssh-native-crypto-design.md` (sections §2.1, §4.2, §5.2–§5.7, §6
native-core rows, §8 R2/R3/R4/R6). Lane brief: `.orchestra/lanes/ssh-native-core/task.md` + `briefs/rust-native-wave2.md`.

## Global Constraints

- Primitives: exactly §2.1 — AES-128/256-CTR; HMAC-SHA-256/512, plain and EtM; random padding; mlkem768x25519-sha256;
  curve25519-sha256; ecdh-sha2-nistp256/384/521; diffie-hellman-group14-sha256; exchange hash + RFC 4253 §7.2 keys;
  Ed25519 and ECDSA P-256/384/521 verify; Ed25519, ECDSA P-256/384/521 and RSA PKCS#1 v1.5 SHA-256 sign. Nothing from §2.2.
  No new cipher.
- aws-lc-rs non-FIPS, configured only through Cargo features (hooks strip the environment). Never claim "FIPS-validated".
- `unsafe` only in `ffi.rs`, `dh.rs` (and `test_kat.rs` under `test-vectors`); each block has a `// SAFETY:` comment.
- Crate lints: `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, unsafe_op_in_unsafe_fn)]`.
- Release profile: `panic = "unwind"`, `opt-level = "s"`, `lto = "fat"`, `codegen-units = 1`, `strip = true`.
- MAC/tag compares: aws-lc (`CRYPTO_memcmp` through aws-lc-rs) or `subtle`, never `==` on secret bytes.
- No secret in any log or error. Secrets in `Zeroizing`/`ZeroizeOnDrop` types; aws-lc-rs key types' drop behaviour is
  checked in source and recorded (file:line) in `CONTRACT.md`.
- Exact versions (`=x.y.z`) in `Cargo.toml`; committed `Cargo.lock`; `deny.toml` bans unknown registries and git sources.
- Receive limit: `packet_len ≤ 35000` (today's `SSHPacket.maxLength`). Packets are aligned to 16 bytes (AES block).
- Padding: minimal length, ≥ 4 bytes, aligned to 16, contents from `RAND_bytes` (aws-lc-rs `rand`).
- Heavy commands (`cargo build --release` for many targets, `cargo install`, full fuzz runs) through
  `.orchestra/bin/heavy.sh`. Toolchain via `~/.cargo/bin/<tool>` or PATH set inside the command; never edit shell files
  or `~/.cargo/config.toml`.
- Lane file ownership: in the fork only `native/**`, `test/fixtures/acvp/**`, `test/fixtures/wycheproof/**` (and this
  plan). Fuzz lives at `native/helix_ssh_crypto/fuzz/` (inside `native/**`). Never `lib/**`, `hook/**`, the fork's pubspec.
- After the header is frozen (Task 1), any header change is an outbox `question` first.

## Decisions this plan makes (for the orchestrator to approve with the plan)

1. **Header deviations from §5.2 sketch** (all additive or naming): an extra error code `HSC_ERR_NOT_READY` (any call
   before a successful `hsc_init`) and `HSC_ERR_KEY` (private key import rejected: malformed or unsupported size);
   test-only symbols renamed to the single prefix `hsc_test_` (`hsc_test_kex_new_with_keys`, `hsc_test_dir_set_padding`)
   so the release `nm` gate is one pattern; client-only (tx = client→server).
2. **Formats:** EC points uncompressed SEC1 only (exact lengths 65/97/133; OpenSSH always sends uncompressed — compressed
   is rejected as `HSC_ERR_PEER_KEY`). DH `e` out = minimal unsigned big-endian; `f` in = unsigned big-endian, leading
   zeros allowed, 1..=257 bytes. Private keys for `hsc_key_import` = PKCS#8 DER (v1 or v2) for every algorithm.
   ECDSA signatures = fixed `r||s`.
3. **Receive checks** (deliberate tightening the spec names): block alignment, minimum length, `padding_length ≥ 4`
   (OpenSSH's own rule), all before any buffering by Dart. Send cap: `packet_len ≤ 262144` (OpenSSH `PACKET_MAX_SIZE`),
   so no send that works today can start failing; `hsc_dir_sealed_len` returns 0 above it.
4. **CTR state:** one-shot in-place aws-lc-rs CTR with an explicit 128-bit counter per direction, advanced by
   `bytes/16` per packet (packets are always block multiples). Proven by a test that N sealed packets equal one
   continuous aws-lc-rs streaming CTR keystream, including a counter wrap at 2¹²⁸. Fallback if the API does not allow
   in-place: aws-lc-rs streaming key + the per-direction scratch buffer.
5. **Open path:** `hsc_dir_open_len` is pure (re-decrypts block 0 on a stack buffer; no hidden state), so Dart may call it
   repeatedly. `hsc_dir_open` copies the wire into a per-direction scratch buffer (allocated once at derive, zeroized on
   free), verifies, decrypts in place, copies the payload out. No per-packet allocation.
6. **DH group 14:** prime from AWS-LC's `BN_get_rfc3526_prime_2048` (no hand-typed constant), `g = 2`, full-length private
   exponent (AWS-LC default; stronger than today's 224-bit), `DH_compute_key_padded`, explicit `1 < f < p-1` check before
   AWS-LC's own check.
7. **RSA user keys:** aws-lc-rs signs with RSA keys of 2048–8192 bits. Keys below 2048 bits (still accepted by OpenSSH
   ≥ 1024) would fail with `HSC_ERR_KEY` — a behaviour change for any user with an RSA-1024 key. **Recommend accept**
   (RSA-1024 is below every current guideline); lane 2/3 surface a clear error. Needs the orchestrator's yes.
8. **Fuzz toolchain:** cargo-fuzz needs nightly for sanitizers. Install one pinned nightly (`nightly-2026-12-12`, minimal
   profile) used only by `native/helix_ssh_crypto/fuzz/rust-toolchain.toml`. Fallback: stable with `cargo fuzz -s none`
   if that builds.
9. **Fixtures:** ACVP files copied unmodified from `usnistgov/ACVP-Server@c719d09b` (the same commit as today's ML-KEM
   files); each file's git blob SHA is checked against the GitHub tree API at that commit before its sha256 is recorded.
   SHA2-* ACVP files are skipped (5.8 MB, not in §6's list; SHA-2 is exercised by HMAC, ECDSA and RSA vectors). Total
   added ≈ 3.0 MB. Wycheproof pinned to one `C2SP/wycheproof` commit, same check.
10. **Dependencies:** aws-lc-rs with `default-features = false, features = ["non-fips", "alloc", "prebuilt-nasm"]`
    (`prebuilt-nasm` acts only on Windows x86_64, where the hook cannot pass NASM through the environment).

## The frozen ABI (Task 1 writes this as `include/helix_ssh_crypto.h`, with doc comments)

```c
#define HSC_ABI_VERSION 1u
// status codes (int32_t)
#define HSC_OK 0
#define HSC_ERR_ARG 1          // null, bad length, too-small cap, unknown alg, wrong call order: a caller bug
#define HSC_ERR_PACKET 2       // bad packet length / alignment / padding
#define HSC_ERR_MAC 3          // MAC mismatch (no bytes reported)
#define HSC_ERR_PEER_KEY 4     // invalid peer public value (length, point, all-zero, DH range)
#define HSC_ERR_SIG 5          // signature did not verify
#define HSC_ERR_INTERNAL 6     // aws-lc failure or caught panic (handle now poisoned)
#define HSC_ERR_POISONED 7     // handle was poisoned by an earlier panic
#define HSC_ERR_NOT_READY 8    // hsc_init not run or failed
#define HSC_ERR_KEY 9          // private key rejected (malformed or unsupported size)
// kex
#define HSC_KEX_MLKEM768_X25519_SHA256 1u
#define HSC_KEX_CURVE25519_SHA256 2u
#define HSC_KEX_ECDH_P256 3u   // SHA-256
#define HSC_KEX_ECDH_P384 4u   // SHA-384
#define HSC_KEX_ECDH_P521 5u   // SHA-512
#define HSC_KEX_DH_G14_SHA256 6u
#define HSC_CIPHER_AES128_CTR 1u
#define HSC_CIPHER_AES256_CTR 2u
#define HSC_MAC_HMAC_SHA256 1u
#define HSC_MAC_HMAC_SHA512 2u
#define HSC_MAC_HMAC_SHA256_ETM 3u
#define HSC_MAC_HMAC_SHA512_ETM 4u
#define HSC_SIG_ED25519 1u
#define HSC_SIG_ECDSA_P256 2u  // SHA-256
#define HSC_SIG_ECDSA_P384 3u  // SHA-384
#define HSC_SIG_ECDSA_P521 4u  // SHA-512
#define HSC_SIG_RSA_SHA256 5u  // hsc_key_* only (no RSA verify: RSA host keys are excluded by policy)
// sizes
#define HSC_KEX_PUB_MAX 1216u  // hybrid C_INIT = ek(1184) || x25519(32)
#define HSC_HASH_MAX 64u
#define HSC_SIG_MAX 1024u      // RSA-8192
#define HSC_RECV_PACKET_MAX 35000u
#define HSC_SEND_PACKET_MAX 262144u

typedef struct hsc_kex hsc_kex; typedef struct hsc_dir hsc_dir; typedef struct hsc_key hsc_key;

int32_t  hsc_init(void);
uint32_t hsc_abi_version(void);
int32_t  hsc_kex_new(uint32_t alg, hsc_kex **out, uint8_t *client_pub, size_t cap, size_t *len);
int32_t  hsc_kex_finish(hsc_kex *k, const uint8_t *server_pub, size_t len,
                        const uint8_t *h_prefix, size_t prefix_len, uint8_t *h_out, size_t cap, size_t *h_len);
int32_t  hsc_kex_derive(hsc_kex *k, const uint8_t *session_id, size_t sid_len,
                        uint32_t c2s_cipher, uint32_t c2s_mac, uint32_t s2c_cipher, uint32_t s2c_mac,
                        hsc_dir **tx, hsc_dir **rx);
void     hsc_kex_free(hsc_kex *k);
size_t   hsc_dir_sealed_len(const hsc_dir *d, size_t payload_len);   // 0 = too large / bad handle
int32_t  hsc_dir_seal(hsc_dir *d, uint32_t seq, const uint8_t *payload, size_t len, uint8_t *out, size_t cap, size_t *out_len);
int32_t  hsc_dir_open_len(hsc_dir *d, const uint8_t *head, size_t len, uint32_t *packet_len); // EtM: len>=4; plain: len>=16
int32_t  hsc_dir_open(hsc_dir *d, uint32_t seq, const uint8_t *wire, size_t len,   // len == 4 + packet_len + mac_len
                      uint8_t *payload, size_t cap, size_t *payload_len);          // cap >= packet_len - 5
void     hsc_dir_free(hsc_dir *d);
int32_t  hsc_verify(uint32_t alg, const uint8_t *pub, size_t pub_len, const uint8_t *sig, size_t sig_len,
                    const uint8_t *msg, size_t msg_len);
int32_t  hsc_key_import(uint32_t alg, const uint8_t *pkcs8, size_t len, hsc_key **out);
int32_t  hsc_key_sign(hsc_key *key, const uint8_t *msg, size_t len, uint8_t *sig, size_t cap, size_t *sig_len);
void     hsc_key_free(hsc_key *key);

#ifdef HSC_TEST_VECTORS   // only in builds with Cargo feature `test-vectors`; never in a shipped artifact
// priv: X25519 32-byte scalar | ECDH big-endian scalar (32/48/66) | DH x big-endian (<=256) | hybrid: ML-KEM-768 dk (2400) || X25519 scalar (32)
int32_t hsc_test_kex_new_with_keys(uint32_t alg, const uint8_t *priv, size_t priv_len,
                                   hsc_kex **out, uint8_t *client_pub, size_t cap, size_t *len);
int32_t hsc_test_dir_set_padding(hsc_dir *d, uint8_t byte);   // padding = constant byte (differential tests)
#endif
```

Semantics the header doc-comments state: `hsc_kex_finish` once per kex (second call `HSC_ERR_ARG`; a peer-key failure
leaves the kex finished-and-failed); `K` = mpint (X25519 big-endian bytes as given, ECDH x-coordinate, DH secret) or
`string(SHA-256(K_mlkem || K_x25519))` for the hybrid; `H = HASH(h_prefix || enc(K))`; `hsc_kex_derive` once, then `K`
is zeroized; `*_free(NULL)` is a no-op; outputs are written only on `HSC_OK`.

## Review Focus

- Sequence number `0xFFFFFFFF` then `0`: MAC must use the exact `seq` given → Task 4 test `seq_wrap_macs_use_given_seq`.
- AES-CTR counter carry across packets and across 2⁶⁴/2¹²⁸ → Task 4 test `ctr_counter_continuity_and_wrap`.
- Non-EtM receive calling `open_len` twice, then `open` → identical result, no state advance → Task 4 test
  `open_len_is_pure`.
- Payload 0 bytes, 32768 bytes, `packet_len` 35000 accepted and 35001 rejected; send above 262144 → `sealed_len == 0`
  → Task 4 test `length_limits`.
- RSA key sizes 2048/3072/4096 sign; 1024 → `HSC_ERR_KEY` (Decision 7) → Task 7 test `rsa_key_sizes`.

---

### Task 0: Toolchain and tools (milestone 2, part 1)

**Files:** none in the repo.

- [ ] **Step 1:** Download `https://static.rust-lang.org/rustup/dist/aarch64-apple-darwin/rustup-init` and
  `rustup-init.sha256` with `curl -C -` into `$CLAUDE_JOB_DIR/tmp/rustup/`; `shasum -a 256 -c` must print `OK`.
- [ ] **Step 2:** `rustup-init -y --no-modify-path --profile minimal --default-toolchain none`. Record rustup version.
- [ ] **Step 3 (heavy):** `cargo install --locked cargo-deny@0.22.3 cargo-audit@0.23.0 cargo-fuzz@0.13.2`. The nightly of
  Decision 8 is installed by the fuzz dir's toolchain file on first use (Task 10).

### Task 1: Crate skeleton, frozen header, contract (milestone 2, part 2 → "header frozen")

**Files:**
- Create: `native/helix_ssh_crypto/{Cargo.toml,Cargo.lock,rust-toolchain.toml,deny.toml,build.rs,CONTRACT.md}`
- Create: `native/helix_ssh_crypto/include/helix_ssh_crypto.h`
- Create: `native/helix_ssh_crypto/src/{lib.rs,consts.rs,ffi.rs}` (ffi: every symbol present, returning
  `HSC_ERR_NOT_READY`/`HSC_ERR_ARG` until implemented)
- Test: `native/helix_ssh_crypto/tests/header.rs`

**Interfaces:** Produces `consts.rs` with one `pub const` per header `#define` (same names, Rust types `i32`/`u32`/`usize`),
and the exported symbol set later tasks fill in.

- [ ] **Step 1: Failing test** `header_matches_consts`: parse every `#define HSC_*` in the header, assert each equals the
  Rust constant of the same name, and that the header declares exactly the `extern "C"` names the crate exports (list
  from a `const EXPORTS: &[&str]` in `ffi.rs`). Plus `abi_version_is_1`.
- [ ] **Step 2:** `cargo test --test header` → FAIL (missing header / consts).
- [ ] **Step 3:** Write the files. `rust-toolchain.toml`: `channel = "1.100.1"`, `profile = "minimal"`, components
  `clippy, rustfmt`, targets `aarch64-apple-darwin, x86_64-apple-darwin, aarch64-apple-ios, aarch64-apple-ios-sim,
  aarch64-linux-android, armv7-linux-androideabi, x86_64-linux-android`. `crate-type = ["cdylib", "rlib"]`.
  `build.rs` emits `cargo:rustc-cdylib-link-arg=-Wl,-z,max-page-size=16384` when `CARGO_CFG_TARGET_OS == "android"`
  (R2, independent of the hook). `deny.toml`: licences allow-list (Apache-2.0, ISC, MIT, BSD-3-Clause, OpenSSL,
  Unicode-3.0 — trimmed to what the tree actually needs), `unknown-registry = "deny"`, `unknown-git = "deny"`,
  advisories deny. `CONTRACT.md` (§5.6a): ownership (handles are owned by the caller from `*_new`/`derive`/`import` until
  `*_free`; native never retains caller pointers past a call), buffer rules per function, the error-code → Dart error
  table of §5.5, threads (no global mutable state besides the `hsc_init` verdict; a handle must not be used from two
  threads at once; distinct handles are independent), the test-only symbols and the release `nm` gate, init/fail-closed.
- [ ] **Step 4:** `cargo test --test header` → PASS; `cargo build` OK; `Cargo.lock` generated.
- [ ] **Step 5:** Commit (`git add` explicit paths). Write outbox `progress` **"header frozen"** (path, SHA, ≤10 lines).

### Task 2: Pinned fixtures

**Files:**
- Create: `test/fixtures/acvp/<dir>/internalProjection.json` for `ACVP-AES-CTR-1.0`, `HMAC-SHA2-256-2.0`,
  `HMAC-SHA2-512-2.0`, `ECDSA-SigVer-FIPS186-5`, `ECDSA-SigGen-FIPS186-5`, `EDDSA-SigVer-1.0`,
  `KAS-ECC-SSC-Sp800-56Ar3`, `KAS-FFC-SSC-Sp800-56Ar3`, `RSA-SigGen-FIPS186-5`
- Modify: `test/fixtures/acvp/README.md` (append rows: file, sha256; same commit)
- Create: `test/fixtures/wycheproof/README.md` + `testvectors_v1/` files: `x25519_test.json`,
  `ecdh_secp{256r1,384r1,521r1}_ecpoint_test.json`, `ecdsa_secp256r1_sha256_p1363_test.json`,
  `ecdsa_secp384r1_sha384_p1363_test.json`, `ecdsa_secp521r1_sha512_p1363_test.json`, `ed25519_test.json`,
  `hmac_sha256_test.json`, `hmac_sha512_test.json`, ML-KEM-768 decaps file(s) if present at the pin, and an RSA
  PKCS#1 v1.5 signature-generation file if present (else RSA rests on ACVP SigGen)
- Test: `native/helix_ssh_crypto/tests/fixtures.rs`

- [ ] **Step 1: Failing test** `fixture_hashes_match_readme`: for every row of both READMEs, sha256 of the file equals the
  recorded value (sha256 via aws-lc-rs `digest`).
- [ ] **Step 2:** Run → FAIL (files missing).
- [ ] **Step 3:** Download each file (resumable), check `git hash-object` == blob SHA from the GitHub tree API at the pin
  (ACVP blob SHAs already read: AES-CTR `aee5de83…`, HMAC-256 `f5dc5d6f…`, HMAC-512 `85323cd7…`, ECDSA-SigVer
  `7521f54e…`, ECDSA-SigGen `cb75d48d…`, EDDSA-SigVer `f68f86e0…`, KAS-ECC `5b3564ef…`, KAS-FFC `53849653…`,
  RSA-SigGen `bd805939…`), then record sha256.
- [ ] **Step 4:** Run → PASS. Commit.

### Task 3: FFI guard, init and KATs

**Files:**
- Create: `src/guard.rs` (safe: `Handle<T> { poisoned: bool, inner: T }`, `fn call<T>(h: &mut Handle<T>, f: impl FnOnce(&mut T) -> Result<(), Error>) -> i32`)
- Create: `src/error.rs` (`enum Error { Arg, Packet, Mac, PeerKey, Sig, Internal, NotReady, Key }` → codes; no payload)
- Create: `src/init.rs` (`static VERDICT: OnceLock<i32>`; `pub fn ready() -> Result<(), Error>`; one KAT per primitive:
  AES-128/256-CTR, HMAC-SHA-256/512, SHA-256/384/512, X25519 RFC 7748 §5.2 vector, ECDH P-256, ML-KEM-768
  keygen→encaps→decaps consistency, DH14 fixed-exponent, Ed25519 RFC 8032 test 1 verify, ECDSA P-256 verify, RSA
  sign→verify). Task 3 lands the framework with the symmetric KATs; Tasks 5, 6 and 7 each add their primitive's KAT
  to `init.rs` in the same commit as the primitive, and a test `init_covers_every_primitive` lists them)
- Modify: `src/ffi.rs`
- Test: `tests/boundary.rs`, unit tests in `guard.rs`

- [ ] **Step 1: Failing tests** `panic_returns_internal_then_poisoned` (a closure that panics → `HSC_ERR_INTERNAL`, next
  call → `HSC_ERR_POISONED`), `calls_before_init_are_not_ready` (fresh process: `hsc_kex_new` → `HSC_ERR_NOT_READY`; run
  as its own test binary so `hsc_init` has not run), `init_is_idempotent_and_fast` (twice → `HSC_OK`, < 50 ms),
  `null_and_free_null` (every pointer arg null → `HSC_ERR_ARG`; `*_free(NULL)` no crash).
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement. Every `extern "C"` body: `catch_unwind(AssertUnwindSafe(..))`; null/len checks before
  `slice::from_raw_parts`; outputs written only on success.
- [ ] **Step 4:** Run → PASS. Commit.

### Task 4: Packet engine (`hsc_dir_*`)

**Files:**
- Create: `src/packet.rs` (`pub struct Dir`, `pub(crate) fn Dir::new(cipher: u32, mac: u32, key: &[u8], iv: &[u8;16], mac_key: &[u8]) -> Result<Dir, Error>`,
  `sealed_len`, `seal`, `open_len`, `open`; holds aws-lc-rs CTR keys, `u128` counter, `hmac::Key`, EtM flag,
  `Zeroizing<Vec<u8>>` scratch of `4 + HSC_RECV_PACKET_MAX`)
- Modify: `src/ffi.rs`
- Test: `tests/packet.rs`, `tests/acvp_sym.rs`

**Interfaces:** Consumes `guard`, `error`. Produces `Dir::new` (used by Task 5's derive).

- [ ] **Step 1: Failing tests**
  - `acvp_aes_ctr` (every AFT case of 128/256-bit keys in `ACVP-AES-CTR-1.0` that has a full 16-byte IV, through the
    same CTR call `Dir` uses), `acvp_hmac_sha256`, `acvp_hmac_sha512` (truncated `macLen` cases compare the prefix),
    `wycheproof_hmac`.
  - `seal_open_roundtrip_all_pairs` (2 ciphers × 4 MACs; payload 0, 1, 15, 16, 17, 1000, 32768).
  - `ctr_counter_continuity_and_wrap` (IV = `ff..ff` and `00..00ffffffffffffffff`: 50 sealed packets == one aws-lc-rs
    streaming CTR keystream over their concatenation).
  - `seq_wrap_macs_use_given_seq`, `mac_mismatch_rejected` (flip a byte in every region → `HSC_ERR_MAC`; MAC failure
    leaves state unchanged), `etm_checks_mac_before_decrypt` (EtM with bad MAC never touches the payload buffer).
  - `open_len_is_pure`, `length_limits`, `bad_lengths` (unaligned, < minimum, `padding_length < 4`, `len != 4 +
    packet_len + mac_len`, `cap < packet_len - 5` → `HSC_ERR_PACKET`/`HSC_ERR_ARG`).
  - `padding_is_random` (256 packets: adjacent-increment rate < 5%, not all zero), `sealed_len_matches_today`
    (formula: EtM aligns `1+payload+pad`, plain aligns `5+payload+pad`, to 16, `pad ≥ 4`; matches
    `ssh_transport.dart:291-294` and `ssh_packet.dart:34-38` at `dab06fe` for payload 0..=64).
  - `mac_compare_is_constant_time_api` — structural: grep-style test that `packet.rs` contains no `==` on tag slices
    (the verify goes through the chosen CT function).
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement per Decisions 3–5. Seal: build packet in `out`, MAC (plain: over `seq||plaintext`), encrypt in
  place, MAC (EtM: over `seq||len||ciphertext`). Open: length checks → (EtM) MAC check → copy to scratch → decrypt →
  (plain) MAC check → padding check → copy payload; counter advances only on `HSC_OK`.
- [ ] **Step 4:** Run → PASS. Commit.

### Task 5: Key exchange (X25519, ECDH, hybrid), exchange hash, derive

**Files:**
- Create: `src/kex.rs` (`pub struct Kex { alg, state: Fresh(Ephemeral) | Finished { k_enc: Zeroizing<Vec<u8>>, h: Vec<u8> } | Done | Failed }`,
  `Kex::new(alg) -> (Kex, Vec<u8> client_pub)`, `pub(crate) Kex::with_keys(alg, priv)`, `finish`, `derive -> (Dir, Dir)`)
- Create: `src/kdf.rs` (`fn derive_key(hash, k_enc, h, letter: u8, session_id, len) -> Zeroizing<Vec<u8>>` with the
  RFC 4253 §7.2 extension `K_n = HASH(K || H || K_1 .. K_{n-1})`; `fn mpint(bytes) -> Vec<u8>`)
- Modify: `src/ffi.rs` (+ `hsc_test_kex_new_with_keys`, `hsc_test_dir_set_padding` under `#[cfg(feature = "test-vectors")]`)
- Test: `tests/kex.rs`, `tests/acvp_kex.rs`

- [ ] **Step 1: Failing tests**
  - `rfc7748_x25519` (§5.2 + §6.1 vectors via `with_keys`), `wycheproof_x25519` (every `invalid` and the all-zero-output
    cases → `HSC_ERR_PEER_KEY`; `valid` → expected shared), `x25519_all_zero_rejected`.
  - `acvp_kas_ecc_ssc` (P-256/384/521 groups: `with_keys(dIUT)` + `QeCAVS` → `Z`), `wycheproof_ecdh_ecpoint` (invalid and
    off-curve → `HSC_ERR_PEER_KEY`), `ecdh_off_curve_y_plus_1` (FT5 shape), `compressed_point_rejected`.
  - `mlkem_acvp_decaps` (existing `ML-KEM-encapDecap-FIPS203` decapsulation groups, ML-KEM-768 only, via dk import),
    `wycheproof_mlkem768` (if pinned), `hybrid_reply_len_must_be_1120`, `hybrid_k_encoding` (K = `string(SHA-256(Kpq||Kcl))`).
  - `kdf_matches_python_hashlib` (K/H/session-id KAT computed with Python `hashlib` and pasted as constants, covering a
    64-byte HMAC-SHA-512 key from a SHA-256 kex → extension used), `mpint_encoding` (leading zero strip, `0x00` when high
    bit set, zero value).
  - `call_order` (finish twice, derive before finish, derive twice → `HSC_ERR_ARG`).
  - `end_to_end_two_parties`: a test-only server side built from aws-lc-rs primitives in the test file computes the same
    K/H; derived client `tx` seals, a server-side `Dir` built from the server's view of keys C/E opens.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement with aws-lc-rs `agreement` (X25519, ECDH_P256/384/521; private keys via `PrivateKey`), `kem`
  (ML_KEM_768), `digest`. Explicit checks: exact lengths, leading `0x04`, all-zero X25519 output. ML-KEM dk import: the
  safe API if aws-lc-rs exposes it, else `test_kat.rs` under `test-vectors` (spec §5.6b); if keyGen-from-seed is not
  exposed, keyGen vectors rest on AWS-LC's certificate and this is recorded.
- [ ] **Step 4:** Run → PASS. Commit.

### Task 6: DH group 14 (`src/dh.rs`, the second `unsafe` module)

**Files:** Create `src/dh.rs`; modify `src/kex.rs`. Test: `tests/dh.rs`.

**Interfaces:** `pub(crate) struct Dh` (owns `*mut DH`, `Drop` → `DH_free`, which clears the private key); `Dh::generate() -> (Dh, Vec<u8> e)`,
`Dh::with_private(x: &[u8])` (test-vectors + KAT only), `Dh::compute(&self, f: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error>`.

- [ ] **Step 1: Failing tests** `acvp_kas_ffc_ssc_modp2048` (every MODP-2048 case: `x`, peer `y` → `Z`),
  `f_out_of_range` (f = 0, 1, p-1, p, p+1, 2²⁰⁴⁸ → `HSC_ERR_PEER_KEY`), `f_leading_zeros_ok`, `f_len_258_rejected`,
  `e_is_minimal_big_endian`, `dh_end_to_end` (two `Dh` agree).
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement per Decision 6; confirm in aws-lc source that `DH_compute_key_padded` also checks the peer
  value and record the file:line.
- [ ] **Step 4:** Run → PASS. Commit.

### Task 7: Host-key verify and user-auth signing

**Files:** Create `src/sig.rs` (`verify(alg, pub, sig, msg)`, `pub struct Key`, `Key::import(alg, pkcs8)`, `Key::sign`). Modify `src/ffi.rs`. Test: `tests/sig.rs`, `tests/acvp_sig.rs`.

- [ ] **Step 1: Failing tests** `acvp_eddsa_sigver` (Ed25519 groups only), `acvp_ecdsa_sigver` (P-256/SHA-256,
  P-384/SHA-384, P-521/SHA-512 groups only — the pairs SSH uses), `acvp_ecdsa_siggen` (sign `message` with `d`, verify
  with `Q` and with our verify), `acvp_rsa_siggen_pkcs1v15_sha256` (byte-equal; PKCS#8 built in the test from the
  vector's components), `wycheproof_ecdsa_p1363`, `wycheproof_ed25519`, `rsa_key_sizes`, `bad_pkcs8_is_key_error`,
  `sig_wrong_len_is_sig_error`, `ed25519_sign_deterministic`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** aws-lc-rs `signature`: `ED25519`, `ECDSA_P{256_SHA256,384_SHA384,521_SHA512}_FIXED(_SIGNING)`,
  `Ed25519KeyPair::from_pkcs8_maybe_unchecked`, `EcdsaKeyPair::from_pkcs8`, `RsaKeyPair::from_pkcs8` + `RSA_PKCS1_SHA256`.
- [ ] **Step 4:** Run → PASS. Commit.

### Task 8: Zeroization

**Files:** Modify `src/{kex,packet,sig}.rs` (test-only accessors under `#[cfg(test)]`). Test: unit tests.

- [ ] **Step 1: Failing tests** `k_cleared_after_derive` (state is `Done`, the former `k_enc` buffer reads all zero via a
  `#[cfg(test)]` hook that zeroizes-and-inspects), `kex_drop_zeroizes` / `dir_drop_zeroizes` (a `#[cfg(test)]` drop
  observer records that each secret field's `zeroize()` ran), `secret_types_are_zeroizing` (compile-time
  `fn assert_zod<T: ZeroizeOnDrop>()` on every secret holder), `no_secret_in_debug` (no `Debug` on secret types:
  compile-fail doc test).
- [ ] **Step 2–4:** red → implement → green. Record in `CONTRACT.md` where each aws-lc-rs key type clears its memory
  (source file:line in the vendored crate at the pinned version). Commit.

### Task 9: Fuzz targets (milestone 3, last part)

**Files:** Create `native/helix_ssh_crypto/fuzz/{Cargo.toml,Cargo.lock,rust-toolchain.toml,fuzz_targets/dir_open.rs,fuzz_targets/kex_finish.rs}`.

- [ ] **Step 1:** `dir_open`: build a `Dir` for each pair from the input's first bytes, then `open_len` + `open` on the
  rest; assert the result is `HSC_OK` or an `HSC_ERR_*` other than `INTERNAL`/`POISONED`. `kex_finish`: each alg,
  arbitrary `server_pub` and `h_prefix`; same assertion.
- [ ] **Step 2 (heavy):** `cargo fuzz run <target> -- -max_total_time=1800` per target (spec §6: 30 min each). Record
  the command, executions, coverage and "no crash" lines. Commit the corpus only if < 1 MB.
- [ ] **Step 3:** Commit.

### Task 10: Builds and release-artifact gates (milestone 4)

- [ ] **Step 1 (heavy):** `cargo build --release --target` each of `aarch64-apple-darwin`, `x86_64-apple-darwin`,
  `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `aarch64-linux-android`, `armv7-linux-androideabi`,
  `x86_64-linux-android` (Flutter's default ABIs; Helix sets no `abiFilters`). Android linker/CC through
  `CARGO_TARGET_<T>_LINKER` / `CC_<t>` env pointing at NDK 28.2.13676358's `<triple>24-clang` (Flutter minSdk 24) —
  set inside the command only.
- [ ] **Step 2:** `llvm-objdump -p` on every Android `.so` shows `align 2**14` on every LOAD.
- [ ] **Step 3:** `nm -gU` on every release artifact shows no `hsc_test_` symbol and all ABI symbols; a
  `--features test-vectors` build does show them (proves the gate can fail).
- [ ] **Step 4:** Record stripped sizes per target. Windows is not built here (owner's PC) → "not covered".

### Task 11: Static checks (milestone 5)

- [ ] `cargo fmt --check`; `cargo clippy --all-targets --all-features -- -D warnings`; `cargo deny check`;
  `cargo audit`; `unsafe` location check: `grep -rn "unsafe" src | grep -v -e "^src/ffi.rs" -e "^src/dh.rs" -e "^src/test_kat.rs"`
  prints only `forbid(unsafe_code)` lines. Each must be clean or the finding explained. Commit any fixes.

§8 coverage: R2 → Task 1 `build.rs` + Task 10 Step 2; R3 → pinned `rust-toolchain.toml`, Cargo features only, Task 0;
R4 (`native_toolchain_rust` pin) belongs to lane `ssh-native-fork`'s hook — this crate does not depend on it; R6 → Task 11.

### Task 12: Close-out (milestone 6)

- [ ] `superpowers:requesting-code-review` on the whole crate diff (`dab06fe..HEAD`), with the spec; fix or answer every
  finding.
- [ ] `superpowers:verification-before-completion`: re-run `cargo test` (default and `--features test-vectors`), the static
  checks and the artifact gates; quote real counts.
- [ ] Write `kg-audit-pending.md` and `kg-writeback-pending.jsonl` in the lane dir; outbox `report` (branch, SHAs,
  commands + results, dependency licences, not-covered list); append `DONE`.
