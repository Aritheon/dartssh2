# helix_ssh_crypto: the Dart-side contract (spec §5.6a)

What the Dart side (fork lane `ssh-native-fork`) may assume about `include/helix_ssh_crypto.h`, ABI version 1.
The header comments are normative for each function. This file states the cross-cutting rules. A change to either
file is a change to the frozen ABI: ask the orchestrator first.

## 1. Loading and fail-closed (spec §5.6)

- `hsc_abi_version()` may be called first, before anything else. It returns `HSC_ABI_VERSION` (1). Refuse any
  other value.
- `hsc_init()` runs one known-answer test per primitive, once per process, and caches the verdict. It is idempotent
  and thread-safe. Only `HSC_OK` means ready. Any other value, or a symbol-lookup failure, means SSH is turned off
  for the process (`SSHCryptoUnavailableError`). There is no Dart fallback for any algorithm.
- Native code fails closed too: until `hsc_init` has returned `HSC_OK`, `hsc_kex_new`, `hsc_verify` and
  `hsc_key_import` return `HSC_ERR_NOT_READY`. Every other object can only come from those three.

## 2. Ownership

- `hsc_kex_new`, `hsc_kex_derive` and `hsc_key_import` hand the caller an owned handle. The caller frees each one
  exactly once with the matching `hsc_*_free` (a `NativeFinalizer` plus an explicit free on close and rekey).
  `hsc_*_free(NULL)` is a no-op. Using a handle after its free is undefined behaviour, as in C.
- An `hsc_kex` and the two `hsc_dir` it derived are independent: freeing the kex right after `hsc_kex_derive`
  is correct and recommended.
- Native code never keeps a caller pointer after a call returns. Input buffers are read during the call only;
  output buffers are written during the call only.
- **Private keys:** `hsc_key_import` copies the PKCS#8 bytes into a native key object and does not keep the
  caller's buffer by reference. **The caller must zeroize its PKCS#8 buffer right after the call**, whatever the
  call returned. The Dart heap copy of the parsed key that exists before the call is the residual risk the spec
  records (§5.4).
- Secrets that never cross the boundary: ephemeral kex private keys, `K`, session keys A–F, MAC keys, CTR state.
  `H` (the exchange hash) is returned, because it is signed into the user-auth challenge.

## 3. Buffers and lengths

- Every buffer is a `(pointer, length)` pair. A NULL pointer is accepted only with length 0; otherwise NULL is
  `HSC_ERR_ARG`. Lengths are checked before any byte is read.
- Output parameters (`*out`, `*len`, `*h_len`, `*out_len`, `*payload_len`, `*sig_len`, `*packet_len`, `*tx`,
  `*rx`) are written only when the call returns `HSC_OK`.
- Capacities that are always enough: `client_pub` `HSC_KEX_PUB_MAX` (1216); `h_out` `HSC_HASH_MAX` (64); `sig`
  `HSC_SIG_MAX` (1024); `hsc_dir_seal` out `hsc_dir_sealed_len(d, len)` exactly; `hsc_dir_open` payload
  `packet_len - 5`. A smaller capacity is `HSC_ERR_ARG`.
- `Uint8List.address` is safe for every buffer argument: every function is a leaf call that neither re-enters Dart
  nor keeps the pointer.

### Packet lengths (deliberate rules, spec §5.2 and decision D3)

| Rule | Where | Error |
|---|---|---|
| `packet_len ≤ 35000` (`HSC_RECV_PACKET_MAX`, unchanged from today) | `hsc_dir_open_len`, `hsc_dir_open` | `HSC_ERR_PACKET` |
| packet aligned to 16 bytes (EtM: `packet_len`; plain: `4 + packet_len`) and at least one block | same | `HSC_ERR_PACKET` |
| `4 ≤ padding_length < packet_len` (OpenSSH's own receive rule) | `hsc_dir_open` | `HSC_ERR_PACKET` |
| `len == 4 + packet_len + mac_len` exactly | `hsc_dir_open` | `HSC_ERR_ARG` |
| send `packet_len ≤ 262144` (`HSC_SEND_PACKET_MAX`, OpenSSH `PACKET_MAX_SIZE`) | `hsc_dir_sealed_len` returns 0, `hsc_dir_seal` `HSC_ERR_ARG` | — |

`hsc_dir_open_len` is pure: it decrypts block 0 on a stack buffer and changes no state, so it may be called again.
A direction's counter advances only when `hsc_dir_seal` / `hsc_dir_open` return `HSC_OK`. The caller keeps its own
`SSHPacketSN` and passes `seq` on every call; native never tracks or wraps it.

### Encodings

- EC public values: SEC1 **uncompressed** only (`0x04 || x || y`): 65 / 97 / 133 bytes. Compressed points are
  `HSC_ERR_PEER_KEY` (OpenSSH always sends uncompressed).
- DH group 14: `e` out is unsigned big-endian, minimal length. `f` in is unsigned big-endian, 1..257 bytes,
  leading zeros allowed. Both must satisfy `1 < value < p-1` (`e` is checked after generation, `f` before use).
- ECDSA signatures in and out: fixed `r || s`, each left-padded to the field size (32 / 48 / 66). The Dart side
  converts to and from the SSH mpint blob.
- Private keys: PKCS#8 DER (RFC 5208 v1 or RFC 5958 v2) for every algorithm.

### Key sizes (decision D7)

| Operation | Accepted | Refused |
|---|---|---|
| RSA user-auth signing (`hsc_key_import`, `HSC_SIG_RSA_SHA256`) | 2048–8192-bit moduli | < 2048 → `HSC_ERR_KEY_WEAK` (distinct, so the UI can say "this RSA key is too weak; create an Ed25519 or RSA-4096 key"); > 8192 or malformed → `HSC_ERR_KEY` |
| RSA host-key verification | not offered: Helix's policy negotiates no RSA host key (spec §2.2) | `hsc_verify` with an RSA alg → `HSC_ERR_ARG` |


**Per-packet allocation.** `hsc_dir_seal`, `hsc_dir_open_len` and `hsc_dir_open` allocate no packet-sized buffer: the receive scratch is allocated once per direction. aws-lc-rs 1.20.0 allocates one small HMAC context per seal/open (`hmac::Context::with_key`, src/hmac.rs:218,222), and AWS-LC cleanses it on free (`OPENSSL_free`, §8). A raw aws-lc-sys HMAC would avoid it, but only with new `unsafe` outside ffi.rs/dh.rs (spec §5.5). Revisit only if lane 3's bench shows the allocation matters. `tests/review_noalloc.rs` keeps the repro, `#[ignore]`d with this reason.
## 4. Error codes → Dart errors (spec §5.5)

No error carries bytes, lengths of secrets, or any key material.

| Code | Meaning | Dart error |
|---|---|---|
| `HSC_ERR_ARG` (1) | NULL, bad length, small cap, unknown alg, wrong call order: a bug on our side | `StateError` |
| `HSC_ERR_PACKET` (2) | bad packet length, alignment or padding | `SSHPacketError` |
| `HSC_ERR_MAC` (3) | MAC mismatch | `SSHPacketError('MAC mismatch')` |
| `HSC_ERR_PEER_KEY` (4) | invalid server public value | `SSHHandshakeError` |
| `HSC_ERR_SIG` (5) | host signature did not verify | `SSHHostkeyError('Signature verification failed')` |
| `HSC_ERR_INTERNAL` (6) / `HSC_ERR_POISONED` (7) | AWS-LC failure or caught panic / handle poisoned | `SSHStateError`; close the connection |
| `HSC_ERR_NOT_READY` (8) | `hsc_init` has not succeeded | `SSHCryptoUnavailableError` |
| `HSC_ERR_KEY` (9) | private key malformed, wrong algorithm or unsupported size | user-auth key error |
| `HSC_ERR_KEY_WEAK` (10) | RSA key under 2048 bits | user-auth key error with the "too weak" wording |

## 5. Threads and isolates

- The library holds no global mutable state other than the cached `hsc_init` verdict (a `OnceLock`).
- Distinct handles are fully independent and may be used from different threads or isolates at the same time.
- One handle must not be used from two threads at the same time (an `SSHTransport` lives in one isolate).
- A handle may move between threads between calls.

## 6. Panics

Every exported function body runs inside `catch_unwind`. A panic returns `HSC_ERR_INTERNAL` and poisons that handle:
every later call on it returns `HSC_ERR_POISONED` (and `hsc_dir_sealed_len` returns 0). Freeing a poisoned handle is
allowed and still zeroizes it.

## 7. Test-only symbols

`hsc_test_kex_new_with_keys` and `hsc_test_dir_set_padding` exist only with the Cargo feature `test-vectors`. The
build hook never enables it. Release gate: `nm` on every shipped library must show no `hsc_test_` symbol.

## 8. Zeroization sources

Where each secret is wiped, at the pinned versions (aws-lc-rs 1.20.0, aws-lc-sys 0.48.0; paths are in the vendored
crates under `~/.cargo/registry/src/*/`).

**This crate's own buffers** (Rust heap), checked at run time by `tests/zeroize.rs`. A spy global allocator scans every
freed block for the session's secrets (private scalar, shared secret, derived keys C/D/E/F, a plaintext payload) during a
full kex → derive → seal/open → drop. It holds a permanent positive control, and a planted unwiped copy in `kex.rs`
made it fail.

| Secret | Holder | Wiped by |
|---|---|---|
| Shared secret, K (mpint/string encoded) | `Zeroizing<Vec<u8>>` (`kex.rs` `agree`, `State::Finished.k_enc`, `kdf::mpint/string`) | `zeroize` on drop; `derive` consumes K |
| Hybrid `SHA256(K_pq ‖ K_x25519)` | `Vec` in `kex.rs` `finish` | explicit `zeroize()` right after encoding |
| Derived keys and IVs A–F | `Zeroizing<Vec<u8>>` from `kdf::derive_key` (capacity reserved up front, so no reallocation leaves a copy) | `zeroize` on drop, after AWS-LC has copied them into its key objects |
| DH shared secret | `Zeroizing<Vec<u8>>` (`dh.rs` `compute`) | `zeroize` on drop |
| Packet plaintext in transit | `Dir.scratch: Zeroizing<Vec<u8>>`, plain-mode first block `Zeroizing<[u8; 16]>` | wiped after each `open`, and on drop |
| CTR counter | `Dir.counter` | `zeroize()` in `impl Drop for Dir` |

**AWS-LC and aws-lc-rs objects** (key schedules and private keys live in C memory):

| Type | Wiped at |
|---|---|
| AES key (`cipher::UnboundCipherKey` → `SymmetricCipherKey`, `AesKey`) | aws-lc-rs `cipher/key.rs:55` (`impl Drop for SymmetricCipherKey`, zeroizes key bytes at `:71`) and `cipher/key.rs:118` (`impl Drop for AesKey`) |
| `hmac::Key` / HMAC contexts | aws-lc-rs `hmac.rs:249` (`impl Drop for LcHmacCtx`) and `hmac.rs:258` (`impl Drop for CleanseOnDrop`) |
| `kem::SharedSecret` (ML-KEM K_pq) | aws-lc-rs `kem.rs:538` (`impl Drop for SharedSecret`, `zeroize` at `:540`) |
| Every AWS-LC heap allocation: EC private scalars, Ed25519 and X25519 keys, ML-KEM decapsulation keys, RSA BIGNUMs | aws-lc `crypto/mem.c:195`: `OPENSSL_free` cleanses the whole allocation before freeing it. Reached via `ec_key.c:110` → `:45` (EC), `evp_extra/p_ed25519_asn1.c:17` (Ed25519), `fipsmodule/kem/kem.c:246-251` (ML-KEM), and `fipsmodule/bn/bn.c:45` (BIGNUM limbs, as freed by `RSA_free`) |
| DH private and public values | aws-lc `fipsmodule/dh/dh.c:58-62` (`BN_clear_free`); our own private `Bn` in `dh.rs` uses `BN_clear_free` too |

This crate never installs AWS-LC memory hooks (`free_impl` / `OPENSSL_memory_free`), which are the only paths around
the cleanse in `OPENSSL_free`.

**Not covered:** stack residue (for example the `digest::Digest` of the hybrid K, or a block mid-encryption) and copies
the caller makes. Dart (lane 2) owns its buffers, including the PKCS#8 bytes, which it zeroizes right after
`hsc_key_import` (§2).
