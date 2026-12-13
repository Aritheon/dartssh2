# dartssh2 fork on helix_ssh_crypto (lane ssh-native-fork) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Wire the fork's SSH transport, key exchange, host-key verify and user-auth signing to the native
`helix_ssh_crypto` library (frozen ABI v1), fail closed when it cannot load, and keep today's Dart crypto only as a
test oracle.

**Architecture:** `@Native(isLeaf: true)` externals bind the 15 production symbols. A small Dart facade
(`lib/src/crypto/`) owns handles (`Finalizable` + `NativeFinalizer`), maps `HSC_ERR_*` to the fork's errors and runs the
process-wide readiness check. `SSHTransport` takes the native branch for kex, verify, seal and open; the existing Dart
code stays in place and is reachable only through the test-only oracle switch. `hook/build.dart` builds the crate with
`native_toolchain_rust` 1.1.2.

**Tech Stack:** Dart 3.13.7 (Flutter 3.47.9 via `fl.sh`), `dart:ffi` `@Native`, `hooks` / `code_assets`,
`native_toolchain_rust` 1.1.2, Rust 1.100.1 (rustup 1.29.3, standard `~/.rustup` / `~/.cargo`).

**Spec:** Helix `docs/superpowers/specs/2026-12-13-ssh-native-crypto-design.md` §2.1, §5.1–§5.7, §6 (fork rows),
§8 R4/R5/R7. ABI: `native/helix_ssh_crypto/include/helix_ssh_crypto.h` + `CONTRACT.md` (frozen at `36f6aa2`).

## Global Constraints

- Never edit `native/**`. A header or behaviour change goes to the orchestrator as a `question`.
- My files only: `lib/src/**`, `hook/**`, `pubspec.yaml`, `test/src/**` (plus this plan). `git add` explicit paths.
- No push, PR, tag or fork push. No `git stash`. Merge `core/feat/ssh-native-core` whenever lane 1 lands more.
- Dart only through `ORCH/bin/fl.sh 3.47.9 dart …`; full suite and AOT builds through `ORCH/bin/heavy.sh`.
- Every command that can reach the hook sets `RUSTUP_HOME=/Users/shailsharaff/.rustup CARGO_HOME=/Users/shailsharaff/.cargo PATH=/Users/shailsharaff/.cargo/bin:$PATH`.
- rustup must never install a toolchain into a scratch home: after every hook run, `/private/tmp/orch-home/*/.rustup`
  must not exist.
- No Dart fallback for any algorithm outside tests. The oracle switch is `const bool.fromEnvironment('DARTSSH2_DART_CRYPTO')`
  or a test-only injection that takes effect only while asserts are on; never an environment variable.
- No Dart API returns kex secrets (ephemeral private keys, `K`, keys A–F). The PKCS#8 buffer is zeroized after import.
- Error mapping exactly as CONTRACT.md §4. No error text carries key, MAC or packet bytes.
- Algorithm policy unchanged: Helix's `kHelixSshAlgorithms` offer and the per-server kex line stay identical (R5).
- Exact pin `native_toolchain_rust: 1.1.2` (R4). Dart SDK floor `>=3.10.0 <4.0.0` (stable hooks, `Uint8List.address`).
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Decisions this plan makes (for approval with the plan)

| # | Decision | Why |
|---|---|---|
| D1 | `hook/build.dart` resolves `CARGO_HOME` = the directory above the `rustup` found on the hook's `PATH`, `RUSTUP_HOME` = its sibling `.rustup`, checks that `<RUSTUP_HOME>/toolchains/<channel>-<host>` exists (else throws, naming the path: never installs), and injects `RUSTUP_HOME`, `CARGO_HOME` and `RUSTUP_AUTO_INSTALL=0` into **every** rustup call by driving native_toolchain_rust's `RustBuildRunner` with an env-injecting `ProcessRunner`. | Measured: the hook runner keeps only `HOME`/`PATH`/… (hooks_runner `includeHookEnvironmentVariable`), so `RUSTUP_HOME`/`CARGO_HOME` never arrive, and under fl.sh `HOME` is a scratch dir. `RustBuilder.run` calls `rustup show active-toolchain` with the inherited env (its `extraCargoEnvironmentVariables` reach only `cargo build`), and rustup 1.29.3 then auto-installs the pinned toolchain into `$HOME/.rustup` (reproduced against a dead dist server). With `RUSTUP_AUTO_INSTALL=0` it refuses instead. The internal classes are importable and the package is pinned exactly; an upstream issue draft goes in the lane dir. |
| D2 | The `test-vectors` build (fixed kex keys, fixed padding) is built **by the tests**, not the hook: `cargo build --features test-vectors` into `.dart_tool/hsc_test_vectors/`, loaded with `DynamicLibrary.open`. All calls in a fixed-key test go to that one library. | CONTRACT §7: "The build hook never enables it." The asset the hook builds keeps the release shape. |
| D3 | Oracle selection is per transport: `SSHTransport(..., debugDartCrypto: true)` takes effect only while asserts are on (it throws `StateError` otherwise), or program-wide with `-DDARTSSH2_DART_CRYPTO=true`. A server-mode transport requires the oracle (the library is client-only). `SSHKeyPair.sign` follows the const define only; today's Dart bodies move to `dartSign` for the differential tests. | Differential tests need native and Dart in one process; `dart test` does not pass `-D` defines (measured). |
| D4 | In native mode the KEXINIT offer is the caller's list filtered to what the library implements, order kept; an empty category throws `ArgumentError` at construction. | `kHelixSshAlgorithms` is exactly the native set, so Helix's offer is unchanged (R5). The fork's defaults lose CBC, SHA-1/MD5/-96 MACs, group1/group14-sha1/GEX and RSA host keys, which native never implements (spec §2.2). |
| D5 | `SSHTransport`'s constructor calls `SshNativeCrypto.ensureReady()` first; on failure it destroys the socket and throws `SSHCryptoUnavailableError` synchronously, before any byte is written. | Spec §5.6a: fail fast, before KEXINIT. |
| D6 | Signing imports, signs and frees per `sign()` call (once per login). Key errors surface as a new `SSHKeyRejectedError(tooWeak: bool)`, so lane 3 can word `HSC_ERR_KEY_WEAK`. | No long-lived native key handle and no finalizer for one. |
| D7 | The speed bench lives at `test/src/crypto/native_bench.dart`, built AOT with `dart build cli -t`. | `tool/` is outside my row; `dart compile exe` refuses packages with hooks. |

**For lane 3 (not mine to change):** depending on native_toolchain_rust 1.1.2 moves Helix's lock to `hooks` ≥ 2.1,
`code_assets` 2.2.x and `native_toolchain_c` 0.19.6 (all inside sqlite3 3.5.2's bounds).

## Review Focus

1. **A socket chunk splits a packet at any byte**, inside the 4/16 head bytes or the MAC. `hsc_dir_open_len` is pure, so
   it is called again on the next chunk. Test (Task 3): a sealed stream fed one byte per chunk.
2. **Rekey with packets in flight.** Server data sealed with the old keys can arrive after our NEWKEYS but before theirs:
   rx switches only at their NEWKEYS, tx only after ours. Test (Task 3): rekey loopback with traffic both ways.
3. **Async host-key prompt.** The TOFU callback resolves later; the dirs are derived before it and freed if the user
   rejects. Test (Task 2): reject the key, assert the facade's live-handle counter returns to 0.
4. **Isolates.** `Isolate.run` SFTP reads build their own transports. Test (Task 3): a loopback inside `Isolate.run`.
5. **A handle used after close.** `sendPacket` after `close()` throws `SSHStateError` and never reaches freed native
   memory; a double close and a finalizer after an explicit free do nothing. Test (Task 3).

---

### Task 0: Build hook, pubspec, toolchain proof

**Files:**
- Modify: `pubspec.yaml` (sdk `>=3.10.0 <4.0.0`; deps `hooks: ^2.1.0`, `code_assets: ^2.2.0`, `native_toolchain_rust: 1.1.2`)
- Create: `hook/build.dart`, `hook/rust_toolchain_env.dart`
- Test: `test/src/hook/rust_toolchain_env_test.dart`

**Interfaces:**
- Produces: `Map<String, String> rustToolchainEnv({required String pathVar, required String channel, required String hostTriple, required bool Function(String) dirExists, required String? Function(String) which})`
  → `{RUSTUP_HOME, CARGO_HOME, RUSTUP_AUTO_INSTALL: '0'}`, or `StateError` naming the missing toolchain dir. Task 5
  reuses it. Asset name: `src/crypto/hsc_ffi.dart` (i.e. `package:dartssh2/src/crypto/hsc_ffi.dart`).

- [ ] Write `rust_toolchain_env_test.dart`: (a) `PATH=/x/.cargo/bin:/usr/bin`, rustup at `/x/.cargo/bin/rustup`, existing `/x/.rustup/toolchains/1.100.1-aarch64-apple-darwin` → `RUSTUP_HOME=/x/.rustup`, `CARGO_HOME=/x/.cargo`, `RUSTUP_AUTO_INSTALL=0`; (b) toolchain dir missing → `StateError` whose message contains that path and "will not install"; (c) no rustup on PATH → `StateError`.
- [ ] Run it, see it fail (file missing).
- [ ] Implement `rust_toolchain_env.dart` and `hook/build.dart`: read the channel from `native/helix_ssh_crypto/rust-toolchain.toml`; build `RustBuildRunner` from `package:native_toolchain_rust/src/…` wired exactly as `RustBuilder.run` wires it, with a `ProcessRunner` implementation that merges the env into every invocation; crate `native/helix_ssh_crypto`, release, no extra features.
- [ ] Green. Then the proof: `RUSTUP_HOME=… CARGO_HOME=… PATH=… heavy.sh fl.sh 3.47.9 dart test test/src/hook`; the hook log shows `rustup show active-toolchain` → `1.100.1-aarch64-apple-darwin`, the dylib exists under `.dart_tool/hooks_runner/`, and `/private/tmp/orch-home/misc-3.47.9/.rustup` does not exist. Repeat once without the three variables on the command line (only PATH with `~/.cargo/bin`), which proves the hook does not need them. Record both.
- [ ] Commit `build(native): hook builds helix_ssh_crypto with the pinned toolchain`.

### Task 1: Bindings, readiness check, typed errors

**Files:**
- Create: `lib/src/crypto/hsc_ffi.dart` (constants, 15 `@Native(isLeaf: true)` externals, opaque `HscKex`/`HscDir`/`HscKey`)
- Create: `lib/src/crypto/ssh_native_crypto.dart` (facade), `lib/src/crypto/ssh_native_crypto_stub.dart` (no `dart:ffi`), `lib/src/crypto/ssh_crypto.dart` (conditional export on `dart.library.ffi`)
- Modify: `lib/src/ssh_errors.dart` (`SSHCryptoUnavailableError extends SSHError`; `SSHKeyRejectedError extends SSHError` with `final bool tooWeak`), `lib/dartssh2.dart` (export both)
- Test: `test/src/crypto/ssh_native_crypto_test.dart`

**Interfaces:**
- Produces:
  - `class SshNativeCrypto { static void ensureReady(); @visibleForTesting static void ensureReadyWith({required int Function() abiVersion, required int Function() init}); }` — `hsc_abi_version` must be 1, then `hsc_init` must be 0; symbol/asset lookup errors and non-zero results become `SSHCryptoUnavailableError`, cached per isolate and thrown on every later call. `ensureReadyWith` uses a fresh cache.
  - `void checkHsc(int code)`: 0 → return; 1 → `StateError`; 2 → `SSHPacketError('Malformed packet')`; 3 → `SSHPacketError('MAC mismatch')`; 4 → `SSHHandshakeError('Invalid server key exchange value')`; 5 → `SSHHostkeyError('Signature verification failed')`; 6/7 → `SSHStateError('Native crypto failure')`; 8 → `SSHCryptoUnavailableError`; 9 → `SSHKeyRejectedError(tooWeak: false)`; 10 → `SSHKeyRejectedError(tooWeak: true)`.
  - Out-parameters use `Uint64List(1).address.cast<…>()` (valid for `size_t*` and pointer-out on 32- and 64-bit little-endian targets; measured to work as a leaf argument), so no `package:ffi`.

- [ ] Tests: `ensureReady()` succeeds against the hook-built library; `ensureReadyWith(abiVersion: () => 2, …)` throws `SSHCryptoUnavailableError`, and so does the next call; `init: () => 6` throws it; a test-file `@Native` external with a bogus `assetId`, used as `abiVersion`, throws it (the real missing-asset error); a probe loading a truncated copy of the built dylib with `DynamicLibrary.open` throws it; `checkHsc(c)` for every code 0–10 gives the type above.
- [ ] Run, see them fail (files missing).
- [ ] Implement. Prove the stub keeps a web build compiling: `fl.sh 3.47.9 dart compile js` of a two-line entry importing `package:dartssh2/dartssh2.dart` (if the fork already fails to compile for web at `36f6aa2`, record that and drop the check).
- [ ] Green, `dart analyze` clean, commit `feat(native): @Native bindings, fail-closed readiness, typed errors`.

### Task 2: Native kex, exchange hash and host-key verify in the transport

**Files:**
- Modify: `lib/src/crypto/ssh_native_crypto.dart` (`NativeKex`, `nativeVerify`, debug live-handle counter), `lib/src/ssh_kex_utils.dart` (split `exchangeHashPrefix(...)` out of `computeExchangeHash`, which becomes `digest(prefix || sharedSecret)`), `lib/src/ssh_transport.dart` (constructor for D3/D4/D5; `_handleMessageKexInit`, `_sendKexDHInit`, `_handleMessageKexReply`, `_verifyHostkey`, `_applyLocalKeys`, `_applyRemoteKeys`, `_handleMessageNewKeys`, `close`, `closeWithError`)
- Create: `test/src/crypto/oracle_peer.dart` (test helper), `test/src/crypto/native_kex_transport_test.dart`

**Interfaces:**
- Consumes: Task 1.
- Produces:
  - `class NativeKex implements Finalizable { factory NativeKex(SSHKexType t); Uint8List get clientPublic; Uint8List finish(Uint8List serverPub, Uint8List hPrefix); (NativeDir, NativeDir) derive(Uint8List sessionId, SSHCipherType c2s, SSHMacType c2sMac, SSHCipherType s2c, SSHMacType s2cMac); void free(); }` — `finish` returns only `H`; nothing returns `K`. DH `e` arrives as minimal unsigned bytes and is sent and hashed as `mpint`.
  - `bool nativeVerify(SSHHostkeyType t, Uint8List pub, Uint8List sig, Uint8List msg)`; ECDSA converts the blob's mpint `r`, `s` to fixed `r || s` of 32/48/66 bytes, Ed25519 passes the raw 32/64 bytes.
  - `NativeDir` (shape used here, filled in Task 3): `int get macLength; void free();`.
  - `oracle_peer.dart`: `class OraclePeer { OraclePeer({required SSHKexType kex, required SSHHostkeyType hostkey, required SSHCipherType cipher, required SSHMacType mac}); SSHSocket get clientSocket; SSHTransport get server; Uint8List? get serverExchangeHash; }` — an in-memory socket pair; the server is `SSHTransport(isServer: true, debugDartCrypto: true)` whose `onPacket` answers KEXDH_INIT/ECDH_INIT with Dart primitives (the X25519/ECDH/DH14 kex classes as the server side; hybrid = pqcrypto ML-KEM encaps + X25519, `K = string(SHA-256(K_mlkem || K_x25519))`), signs `H` with `test/fixtures/<alg>/ssh_host_*_key`, sets `_sharedSecret`/`_exchangeHash`/`_sessionId` by mirrors and then sends NEWKEYS and applies keys with the transport's own Dart code.
- State rules: derive right after the host signature verifies, before `onVerifyHostKey`; hold `_pendingRx`; tx goes live after our NEWKEYS is sent, rx at their NEWKEYS; free the kex right after derive; free pending and old dirs on rekey, on TOFU reject and in `close`/`closeWithError`.

- [ ] Tests (native client ↔ `OraclePeer`): each of the 6 kex × {ed25519, ecdsa256, ecdsa384, ecdsa521} reaches `onReady` with the client's `_exchangeHash` equal to `peer.serverExchangeHash`; after kex a native client has `_kex == null`, `_encryptCipher == null`, `_sharedSecret == null` (no `K` in the Dart heap); peer values → `SSHHandshakeError`: hybrid S_REPLY of 32 bytes, X25519 all-zero public, P-256 `(x, y+1)`, compressed `0x02 || x`, DH `f` ∈ {0, 1, p-1, p}; one flipped host-signature byte → `SSHHostkeyError('Signature verification failed')`; TOFU reject → `done` errors with `SSHHostkeyError` and the live-handle counter is 0; the default `SSHAlgorithms()` KEXINIT lists equal the native subset in default order (D4); `SSHTransport(isServer: true)` without the oracle throws `UnsupportedError`.
- [ ] Run, see them fail for the expected reasons (native kex not wired).
- [ ] Implement.
- [ ] Green, plus the existing suite. The mirror-based Dart-path tests keep their injected Dart state and must still pass; a test that now takes the native branch but asserts Dart internals gets `debugDartCrypto: true`, and a native twin test is added next to it (never weaken an assertion). Commit `feat(native): native key exchange and host-key verify in the transport`.

### Task 3: Packet engine in the transport

**Files:**
- Modify: `lib/src/crypto/ssh_native_crypto.dart` (`NativeDir` seal/open), `lib/src/ssh_transport.dart` (`sendPacket`, `_consumeEncryptedPacket`)
- Test: `test/src/crypto/native_packet_transport_test.dart`

**Interfaces:**
- Produces: `class NativeDir implements Finalizable { int get macLength; Uint8List seal(int seq, Uint8List payload); int? openLength(Uint8List head); Uint8List open(int seq, Uint8List wire); void free(); }` — `seal` allocates `hsc_dir_sealed_len` bytes once and passes `payload.address`/`out.address` (no copies); `openLength` returns `null` while `head` is shorter than 4 (EtM) or 16 (plain); `open` allocates `packet_len - 5` bytes and returns a `sublistView`. `hsc_dir_sealed_len == 0` → `StateError('Packet too large')`.
- Receive rule: `total = 4 + packet_len + macLength`; wait until `_buffer.length >= total`; `_buffer.consume(total)` (a view) → `open`.

- [ ] Tests over `OraclePeer`, all 8 cipher×MAC pairs (kex x25519): 200 random payloads each way, log-uniform 0–32768 plus 0, 1, 15, 16, 17, 32767, 32768, delivered byte-identical; a sealed stream fed one byte per chunk; client rekey mid-traffic with packets queued both ways; sequence wrap (both sides' SN at `2^32 - 3`, then 6 packets); one flipped ciphertext byte → `done` errors `SSHPacketError('MAC mismatch')` (EtM and plain); `packet_len` 35001, 17 (unaligned) and 8 (under one block) → `SSHPacketError`; `sendPacket` after `close()` → `SSHStateError`, double close is a no-op; a loopback handshake + 10 packets inside `Isolate.run`.
- [ ] Run red (no native seal/open yet).
- [ ] Implement.
- [ ] Green + existing suite. Commit `feat(native): one leaf call per packet, zero copies`.

### Task 4: Native user-auth signing

**Files:**
- Create: `lib/src/crypto/pkcs8.dart` (DER writers: Ed25519 per RFC 8410 from the 32-byte seed; EC `ECPrivateKey` with the curve OID and the public point; RSA `rsaEncryption` + `RSAPrivateKey` with dp = d mod (p-1), dq = d mod (q-1), qinv = q⁻¹ mod p)
- Modify: `lib/src/crypto/ssh_native_crypto.dart` (`Uint8List nativeSign(int hscSigAlg, Uint8List pkcs8, Uint8List msg)` zero-fills `pkcs8` in `finally`), `lib/src/ssh_key_pair.dart` (`sign` → native unless the const define; today's bodies move to `@visibleForTesting dartSign`) for `OpenSSHRsaKeyPair`, `RsaPrivateKey`, `OpenSSHEd25519KeyPair`, `OpenSSHEcdsaKeyPair`
- Test: `test/src/crypto/native_sign_test.dart`

- [ ] Tests: each fixture key (ed25519, ecdsa 256/384/521, rsa, rsa-passphrase) `sign(m)` verifies with the Dart public-key `verify`; Ed25519 and RSA `sign(m)` equal `dartSign(m)` byte for byte over 50 random messages; an ECDSA native signature verifies in Dart and a `dartSign` signature verifies with `nativeVerify`; the buffer given to `nativeSign` is all zeros afterwards, after success and after `HSC_ERR_KEY`; the 1024-bit RSA key from Wycheproof `rsa_pkcs1_1024_sig_gen_test.json` → `SSHKeyRejectedError` with `tooWeak == true`; a truncated PKCS#8 → `tooWeak == false`.
- [ ] Red, implement, green, existing suite. Commit `feat(native): user-auth signing through hsc_key, PKCS#8 zeroized`.

### Task 5: Fixed-key differential and ACVP through the native path

**Files:**
- Create: `test/src/crypto/hsc_test_vectors_lib.dart` (builds the `test-vectors` cdylib once per run with Task 0's env into `.dart_tool/hsc_test_vectors/`, debug profile; `lookupFunction` bindings over `malloc`'d buffers), `test/src/crypto/native_differential_test.dart`, `test/src/crypto/native_acvp_test.dart`

- [ ] Differential: for each kex, a fixed client private key gives the same `H` natively as the Dart classes fed that key; with `hsc_test_dir_set_padding(0x5a)`, native `seal` equals a Dart reference packet (pointycastle AES-CTR + HMAC over `len || padlen || payload || 0x5a…`, keys A–F from `SSHKexUtils.deriveKey` on the same `K` and `H`) byte for byte for all 8 pairs, ≥ 10⁴ cases per pair, log-uniform 0–32768 plus edges, `seq` crossing `2^32 - 1 → 0`; Dart reference packets open natively; native padding without the fixed byte passes `_consecutiveFraction < 0.05` over 256 packets, and every padding is 4..19 bytes with the packet 16-aligned.
- [ ] ACVP/Wycheproof via native: ML-KEM-768 encapDecap decapsulation cases (`dk || fixed X25519 scalar`, then `c || X25519 pub` → `H` equals the Dart `H` built from the vector's `k`) and keyGen cases (`dk` → the `ek` inside `client_pub` equals the vector's `ek`; seed derivation rests on AWS-LC's validation, spec §5.6b); EdDSA SigVer and ECDSA SigVer (P-256/384/521 with their SSH hashes) through `nativeVerify`; KAS-ECC-SSC and KAS-FFC-SSC (MODP-2048 only) through fixed-key kex → `H` over `mpint(Z)`; Wycheproof X25519 low-order and ECDH invalid points → `SSHHandshakeError`, ECDSA P1363 and Ed25519 `result` matches `nativeVerify`. AES-CTR, HMAC, SSH-KDF and RSA SigGen vectors cannot be expressed through the ABI (no raw primitive, keys never leave, no private key in the file); lane 1's Rust tests own them, and the test file says so.
- [ ] Red (files missing), implement, green. Commit `test(native): fixed-key differential and ACVP through the native path`.

### Task 6: Release-mode fail-closed proof

**Files:**
- Create: `test/src/crypto/aot_probe_main.dart`, `test/src/crypto/aot_fail_closed_test.dart` (tag `aot`, timeout 10 min)

- [ ] Test: `dart build cli -t test/src/crypto/aot_probe_main.dart -o <tmp>`; the bundle prints `ready`, `oracle-refused` (`debugDartCrypto: true` throws `StateError` with asserts off) and `define=false`; with the bundle's dylib deleted it prints `unavailable SSHCryptoUnavailableError`; with the dylib truncated to 4 KiB, the same; `nm` on the bundled dylib shows no `hsc_test_` symbol.
- [ ] Red, implement, green. Commit `test(native): AOT bundle fails closed without the library`.

### Task 7: Gates and close-out (no new production code)

- [ ] Gate 1: `RUSTUP_HOME=… CARGO_HOME=… PATH=… heavy.sh fl.sh 3.47.9 dart test` — counts (baseline at `36f6aa2`: +327, all passed).
- [ ] Gate 2: `dart test test/src/kex/mlkem768_acvp_test.dart test/src/crypto/native_acvp_test.dart`.
- [ ] Gate 6: scratch Helix worktree from `orch/merge-train` under `.worktrees/ssh-native-fork/`, uncommitted `pubspec_overrides.yaml` (`dependency_overrides: dartssh2: path: <lane>/dartssh2-fork`), `fl.sh 3.47.9 flutter pub get`, then `heavy.sh fl.sh 3.47.9 dart run tool/pq_ssh_e2e.dart` and `… --mutations`; each server's kex line equals the same run on unmodified `orch/merge-train`; remove the scratch worktree.
- [ ] Gate 7: `test/src/crypto/native_bench.dart` (the baseline's rows: 8192 × 32 KiB, receive rows check the payload; Dart rows through the transport's Dart code, native rows through `NativeDir` from an in-process kex whose server side the oracle computes); `heavy.sh fl.sh 3.47.9 dart build cli -t test/src/crypto/native_bench.dart -o build/bench`, then `heavy.sh build/bench/bundle/bin/native_bench --mib 256`. The bench also prints the median and p99 time of one native `seal` call on a 32 KiB payload: the time each leaf call holds the GC (R7).
- [ ] Dart-side mutations, each applied by hand and reverted, each must turn a test red (evidence only): seal passes `seq = 0`; `ensureReady` swallows the failure; `checkHsc` treats 3 as success; the PKCS#8 zero-fill removed; rx activated at our NEWKEYS instead of theirs.
- [ ] `superpowers:requesting-code-review` on `git diff 36f6aa2..HEAD -- lib hook pubspec.yaml test` (a fresh reviewer gets the diff and the spec sections), fix the findings, `superpowers:verification-before-completion`, then lane-dir `kg-audit-pending.md` + `kg-writeback-pending.jsonl`, the D1 upstream issue draft, and the outbox `report`.
