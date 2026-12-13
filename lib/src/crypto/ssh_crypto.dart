import 'dart:typed_data';

import 'package:dartssh2/src/ssh_errors.dart';

export 'ssh_native_crypto_stub.dart'
    if (dart.library.ffi) 'ssh_native_crypto.dart';

// HSC_SIG_* (helix_ssh_crypto.h), here rather than in hsc_ffi.dart so code
// that also compiles for the web can name them.
const hscSigEd25519 = 1;
const hscSigEcdsaP256 = 2;
const hscSigEcdsaP384 = 3;
const hscSigEcdsaP521 = 4;
const hscSigRsaSha256 = 5;

/// The Dart crypto oracle ([what] names the switch that asked for it) is
/// test-only: returns true when asserts are on, throws [StateError] when they
/// are off (every AOT/product build), so a stray define or flag can never
/// silently downgrade a release build to the non-constant-time Dart code.
bool dartCryptoOracleGuard(String what) {
  var assertsOn = false;
  assert(assertsOn = true);
  if (!assertsOn || const bool.fromEnvironment('dart.vm.product')) {
    throw StateError('$what is test-only (asserts are off)');
  }
  return true;
}

/// Maps a helix_ssh_crypto result code to the fork's errors (CONTRACT.md §4).
/// No error text carries key, MAC or packet bytes.
void checkHsc(int code) {
  switch (code) {
    case 0:
      return;
    case 1:
      throw StateError('Native crypto rejected an argument');
    case 2:
      throw SSHPacketError('Malformed packet');
    case 3:
      throw SSHPacketError('MAC mismatch');
    case 4:
      throw SSHHandshakeError('Invalid server key exchange value');
    case 5:
      throw SSHHostkeyError('Signature verification failed');
    case 6:
    case 7:
      throw SSHStateError('Native crypto failure');
    case 8:
      throw SSHCryptoUnavailableError('Native SSH crypto is not initialised');
    case 9:
      throw SSHKeyRejectedError(tooWeak: false);
    case 10:
      throw SSHKeyRejectedError(tooWeak: true);
    default:
      throw StateError('Unknown native crypto result');
  }
}

/// ECDSA `r`, `s` (from the SSH signature blob's mpints) as the fixed
/// `r || s` that `hsc_verify` takes: each unsigned, left-padded to
/// [fieldBytes] (32 / 48 / 66). Throws [ArgumentError] for a negative value
/// or one longer than the field.
Uint8List ecdsaFixedRS(BigInt r, BigInt s, int fieldBytes) {
  final out = Uint8List(2 * fieldBytes);
  for (final (i, v) in [(0, r), (1, s)]) {
    if (v.isNegative || v.bitLength > 8 * fieldBytes) {
      throw ArgumentError('ECDSA scalar out of range');
    }
    var x = v;
    for (var j = (i + 1) * fieldBytes - 1; x > BigInt.zero; j--) {
      out[j] = (x & _byte).toInt();
      x >>= 8;
    }
  }
  return out;
}

final _byte = BigInt.from(0xff);
