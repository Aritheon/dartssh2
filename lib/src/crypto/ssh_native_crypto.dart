import 'dart:ffi';
import 'dart:math';
import 'dart:typed_data';

import 'package:dartssh2/src/algorithm/ssh_cipher_type.dart';
import 'package:dartssh2/src/algorithm/ssh_hostkey_type.dart';
import 'package:dartssh2/src/algorithm/ssh_kex_type.dart';
import 'package:dartssh2/src/algorithm/ssh_mac_type.dart';
import 'package:dartssh2/src/crypto/hsc_ffi.dart';
import 'package:dartssh2/src/crypto/ssh_crypto.dart';
import 'package:dartssh2/src/hostkey/hostkey_ecdsa.dart';
import 'package:dartssh2/src/hostkey/hostkey_ed25519.dart';
import 'package:dartssh2/src/ssh_errors.dart';
import 'package:meta/meta.dart';

class SshNativeCrypto {
  // Per isolate (Dart statics are): null = not probed yet, true = ready, or the
  // cached failure, thrown again on every later call.
  static Object? _verdict;

  /// Live [NativeKex] and [NativeDir] handles in this isolate: +1 on create,
  /// -1 on an explicit free (a finalizer-run free is not counted).
  @visibleForTesting
  static int debugLiveHandles = 0;

  /// Throws [SSHCryptoUnavailableError] unless the native library loads,
  /// speaks ABI v1 and passes `hsc_init`. Fail closed: no Dart fallback.
  static void ensureReady() {
    final verdict = _verdict ??= _probe(hscAbiVersion, hscInit);
    if (verdict is SSHCryptoUnavailableError) throw verdict;
  }

  /// Replaces this isolate's cached verdict with a fresh probe of the given
  /// functions; later [ensureReady] calls see that verdict.
  @visibleForTesting
  static void ensureReadyWith({
    required int Function() abiVersion,
    required int Function() init,
  }) {
    _verdict = _probe(abiVersion, init);
    ensureReady();
  }

  static Object _probe(int Function() abiVersion, int Function() init) {
    try {
      if (abiVersion() != hscAbiVersionExpected) {
        return SSHCryptoUnavailableError('Native SSH crypto ABI mismatch');
      }
      if (init() != hscOk) {
        return SSHCryptoUnavailableError('Native SSH crypto self-test failed');
      }
      return true;
    } catch (_) {
      // A missing asset, unloadable library or absent symbol throws from the
      // first call (ArgumentError today); any throw means unavailable.
      return SSHCryptoUnavailableError(
        'Native SSH crypto library could not be loaded',
      );
    }
  }
}

final _kexFinalizer = NativeFinalizer(
  Native.addressOf<NativeFunction<Void Function(Pointer<HscKex>)>>(
    hscKexFree,
  ).cast(),
);

final _dirFinalizer = NativeFinalizer(
  Native.addressOf<NativeFunction<Void Function(Pointer<HscDir>)>>(
    hscDirFree,
  ).cast(),
);

/// One native key exchange (`hsc_kex`): [clientPublic], then [finish] with
/// the server's value, then [derive], then [free]. Nothing returns K.
class NativeKex implements Finalizable {
  Pointer<HscKex> _ptr;
  final Uint8List _clientPublic;

  NativeKex._(this._ptr, this._clientPublic) {
    _kexFinalizer.attach(this, _ptr.cast(), detach: this);
    SshNativeCrypto.debugLiveHandles++;
  }

  factory NativeKex(SSHKexType type) {
    final alg = switch (type) {
      SSHKexType.mlkem768x25519Sha256 => hscKexMlkem768X25519Sha256,
      SSHKexType.x25519 => hscKexCurve25519Sha256,
      SSHKexType.nistp256 => hscKexEcdhP256,
      SSHKexType.nistp384 => hscKexEcdhP384,
      SSHKexType.nistp521 => hscKexEcdhP521,
      SSHKexType.dh14Sha256 => hscKexDhG14Sha256,
      _ => throw SSHAlgorithmUnsupportedError('kex'),
    };
    SshNativeCrypto.ensureReady();
    final out = Uint64List(1), len = Uint64List(1);
    final pub = Uint8List(hscKexPubMax);
    checkHsc(
      hscKexNew(
        alg,
        out.address.cast(),
        pub.address,
        pub.length,
        len.address.cast(),
      ),
    );
    return NativeKex._(
      Pointer.fromAddress(out[0]),
      Uint8List.fromList(Uint8List.sublistView(pub, 0, len[0])),
    );
  }

  /// The client's kex value (Q_C, e as minimal unsigned bytes, or C_INIT).
  Uint8List get clientPublic => Uint8List.fromList(_clientPublic);

  /// Validates [serverPub], computes K and returns only H =
  /// HASH([hPrefix] || enc(K)). A bad server value is [SSHHandshakeError].
  Uint8List finish(Uint8List serverPub, Uint8List hPrefix) {
    final h = Uint8List(hscHashMax), len = Uint64List(1);
    checkHsc(
      hscKexFinish(
        _live,
        serverPub.address,
        serverPub.length,
        hPrefix.address,
        hPrefix.length,
        h.address,
        h.length,
        len.address.cast(),
      ),
    );
    return Uint8List.fromList(Uint8List.sublistView(h, 0, len[0]));
  }

  /// Derives keys A..F and returns (tx = client-to-server, rx =
  /// server-to-client). Unsupported algorithms throw
  /// [SSHAlgorithmUnsupportedError] before anything native runs.
  (NativeDir, NativeDir) derive(
    Uint8List sessionId,
    SSHCipherType c2s,
    SSHMacType c2sMac,
    SSHCipherType s2c,
    SSHMacType s2cMac,
  ) {
    final c1 = _cipher(c2s), m1 = _mac(c2sMac);
    final c2 = _cipher(s2c), m2 = _mac(s2cMac);
    final tx = Uint64List(1), rx = Uint64List(1);
    checkHsc(
      hscKexDerive(
        _live,
        sessionId.address,
        sessionId.length,
        c1,
        m1,
        c2,
        m2,
        tx.address.cast(),
        rx.address.cast(),
      ),
    );
    return (
      NativeDir._(Pointer.fromAddress(tx[0]), m1),
      NativeDir._(Pointer.fromAddress(rx[0]), m2),
    );
  }

  /// Frees the kex (zeroizing its private key and K). Idempotent.
  void free() {
    if (_ptr == nullptr) return;
    _kexFinalizer.detach(this);
    hscKexFree(_ptr);
    _ptr = nullptr;
    SshNativeCrypto.debugLiveHandles--;
  }

  Pointer<HscKex> get _live => _ptr == nullptr
      ? throw SSHStateError('Native key exchange used after free')
      : _ptr;

  static int _cipher(SSHCipherType c) => switch (c) {
    SSHCipherType.aes128ctr => hscCipherAes128Ctr,
    SSHCipherType.aes256ctr => hscCipherAes256Ctr,
    _ => throw SSHAlgorithmUnsupportedError('cipher'),
  };

  static int _mac(SSHMacType m) => switch (m) {
    SSHMacType.hmacSha256 => hscMacHmacSha256,
    SSHMacType.hmacSha512 => hscMacHmacSha512,
    SSHMacType.hmacSha256Etm => hscMacHmacSha256Etm,
    SSHMacType.hmacSha512Etm => hscMacHmacSha512Etm,
    _ => throw SSHAlgorithmUnsupportedError('mac'),
  };
}

/// One direction of the binary packet protocol (`hsc_dir`).
class NativeDir implements Finalizable {
  Pointer<HscDir> _ptr;
  final int _mac;

  NativeDir._(this._ptr, this._mac) {
    _dirFinalizer.attach(this, _ptr.cast(), detach: this);
    SshNativeCrypto.debugLiveHandles++;
  }

  int get macLength =>
      _mac == hscMacHmacSha256 || _mac == hscMacHmacSha256Etm ? 32 : 64;

  bool get isEtm => _mac == hscMacHmacSha256Etm || _mac == hscMacHmacSha512Etm;

  /// The live native handle for seal/open; [SSHStateError] after [free].
  @internal
  Pointer<HscDir> get handle => _ptr == nullptr
      ? throw SSHStateError('Native packet direction used after free')
      : _ptr;

  /// The largest payload [seal] always takes: packet_len = 1 + payload +
  /// padding (at most 19 at block 16) stays <= HSC_SEND_PACKET_MAX.
  static const maxSealPayload = hscSendPacketMax - 20;

  /// The whole wire packet for [payload]: one leaf call, no copies.
  Uint8List seal(int seq, Uint8List payload) {
    final d = handle;
    final n = hscDirSealedLen(d, payload.length);
    if (n == 0) {
      // 0 is both "over HSC_SEND_PACKET_MAX" and "poisoned".
      throw payload.length > maxSealPayload
          ? SSHPacketError('Packet too large')
          : SSHStateError('Native crypto failure');
    }
    final out = Uint8List(n), len = Uint64List(1);
    checkHsc(
      hscDirSeal(
        d,
        seq,
        payload.address,
        payload.length,
        out.address,
        n,
        len.address.cast<Size>(),
      ),
    );
    return out;
  }

  /// packet_len from the head of a packet, or null until [head] holds 4
  /// (EtM) or 16 (plain) bytes. Pure: call it again as more bytes arrive.
  int? openLength(Uint8List head) {
    if (head.length < (isEtm ? 4 : 16)) return null;
    final len = Uint32List(1);
    checkHsc(hscDirOpenLen(handle, head.address, head.length, len.address));
    return len[0];
  }

  /// The payload of one whole packet ([wire] = 4 + packet_len + MAC).
  Uint8List open(int seq, Uint8List wire) {
    final d = handle;
    final packetLen = wire.length - 4 - macLength;
    final payload = Uint8List(max(0, packetLen - 5)), len = Uint64List(1);
    checkHsc(
      hscDirOpen(
        d,
        seq,
        wire.address,
        wire.length,
        payload.address,
        payload.length,
        len.address.cast<Size>(),
      ),
    );
    return Uint8List.sublistView(payload, 0, len[0]);
  }

  /// Frees the direction (zeroizing its keys). Idempotent.
  void free() {
    if (_ptr == nullptr) return;
    _dirFinalizer.detach(this);
    hscDirFree(_ptr);
    _ptr = nullptr;
    SshNativeCrypto.debugLiveHandles--;
  }
}

/// Verifies a host-key signature natively. [pub] and [sig] are the SSH
/// blobs (as in KEX_REPLY); [msg] is H. False for a bad signature.
bool nativeVerify(
  SSHHostkeyType type,
  Uint8List pub,
  Uint8List sig,
  Uint8List msg,
) {
  final int alg;
  final Uint8List rawPub, rawSig;
  switch (type) {
    case SSHHostkeyType.ed25519:
      alg = hscSigEd25519;
      rawPub = SSHEd25519PublicKey.decode(pub).key;
      rawSig = SSHEd25519Signature.decode(sig).signature;
    case SSHHostkeyType.ecdsa256:
    case SSHHostkeyType.ecdsa384:
    case SSHHostkeyType.ecdsa521:
      final field = switch (type) {
        SSHHostkeyType.ecdsa256 => 32,
        SSHHostkeyType.ecdsa384 => 48,
        _ => 66,
      };
      alg = switch (field) {
        32 => hscSigEcdsaP256,
        48 => hscSigEcdsaP384,
        _ => hscSigEcdsaP521,
      };
      rawPub = SSHEcdsaPublicKey.decode(pub).q;
      final s = SSHEcdsaSignature.decode(sig);
      try {
        rawSig = ecdsaFixedRS(s.r, s.s, field);
      } on ArgumentError {
        return false;
      }
    default:
      throw SSHAlgorithmUnsupportedError('host key');
  }
  SshNativeCrypto.ensureReady();
  final code = hscVerify(
    alg,
    rawPub.address,
    rawPub.length,
    rawSig.address,
    rawSig.length,
    msg.address,
    msg.length,
  );
  if (code == hscErrSig) return false;
  checkHsc(code);
  return true;
}

/// Signs [msg] with the PKCS#8 private key [pkcs8] (`HSC_SIG_*` [alg]):
/// import, sign, free. Returns the raw signature (Ed25519 64 bytes, ECDSA
/// fixed r||s, RSA modulus-length). [pkcs8] is zero-filled before this
/// returns or throws, always. Key errors are [SSHKeyRejectedError].
Uint8List nativeSign(int alg, Uint8List pkcs8, Uint8List msg) {
  try {
    SshNativeCrypto.ensureReady();
    final out = Uint64List(1);
    checkHsc(
      hscKeyImport(alg, pkcs8.address, pkcs8.length, out.address.cast()),
    );
    final key = Pointer<HscKey>.fromAddress(out[0]);
    try {
      final sig = Uint8List(hscSigMax), len = Uint64List(1);
      checkHsc(
        hscKeySign(
          key,
          msg.address,
          msg.length,
          sig.address,
          sig.length,
          len.address.cast<Size>(),
        ),
      );
      return Uint8List.fromList(Uint8List.sublistView(sig, 0, len[0]));
    } finally {
      hscKeyFree(key);
    }
  } finally {
    pkcs8.fillRange(0, pkcs8.length, 0);
  }
}
