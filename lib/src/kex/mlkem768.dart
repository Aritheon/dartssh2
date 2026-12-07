// @dart=3.10
import 'dart:typed_data';

import 'package:pqcrypto/pqcrypto.dart';

/// ML-KEM-768 (FIPS 203), as used by the client side of a hybrid key
/// exchange: generate a fresh key pair, then decapsulate the server's
/// ciphertext once.
///
/// An interface so the implementation can be swapped (crypto-agility)
/// without touching the key exchange.
abstract interface class MlKem768 {
  static const encapsulationKeyBytes = 1184;
  static const decapsulationKeyBytes = 2400;
  static const ciphertextBytes = 1088;
  static const sharedSecretBytes = 32;

  /// A fresh random key pair `(ek, dk)`.
  (Uint8List ek, Uint8List dk) keyGen();

  /// The 32-byte shared secret for [ct]. A ciphertext of the right length
  /// that fails the re-encryption check yields the implicit-rejection secret
  /// (FIPS 203 §6.3); a wrong-length [ct] or malformed [dk] throws
  /// [ArgumentError].
  Uint8List decaps(Uint8List dk, Uint8List ct);
}

/// [MlKem768] on `pqcrypto` 0.4.5 (pinned exactly; pure Dart, not
/// constant-time). Acceptable for the client of a hybrid kex: each key pair is
/// fresh and decapsulates once, and X25519 still protects the exchange.
/// Gated by the NIST ACVP vectors in test/src/kex/mlkem768_acvp_test.dart.
final class PqcryptoMlKem768 implements MlKem768 {
  const PqcryptoMlKem768();

  static final _kem = PqcKem.kyber768;

  @override
  (Uint8List, Uint8List) keyGen() => _kem.generateKeyPair();

  /// ML-KEM.KeyGen_internal(d, z) (FIPS 203 Algorithm 16).
  (Uint8List ek, Uint8List dk) keyGenInternal(Uint8List d, Uint8List z) {
    if (d.length != 32 || z.length != 32) {
      throw ArgumentError('d and z must be 32 bytes each');
    }
    return _kem.generateKeyPair(Uint8List.fromList([...d, ...z]));
  }

  /// ML-KEM.Encaps_internal(ek, m) (FIPS 203 Algorithm 17): `(c, K)`. The
  /// client never encapsulates; this serves the vector gate and test servers.
  (Uint8List c, Uint8List k) encapsInternal(Uint8List ek, Uint8List m) {
    if (m.length != 32) throw ArgumentError('m must be 32 bytes');
    return _kem.encapsulate(ek, m);
  }

  @override
  Uint8List decaps(Uint8List dk, Uint8List ct) => _kem.decapsulate(dk, ct);
}
