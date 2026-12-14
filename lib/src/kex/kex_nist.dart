import 'dart:typed_data';

import 'package:dartssh2/src/ssh_errors.dart';
import 'package:dartssh2/src/ssh_kex.dart';
import 'package:dartssh2/src/utils/bigint.dart';
import 'package:dartssh2/src/utils/list.dart';
import 'package:pointycastle/ecc/curves/secp256r1.dart';
import 'package:pointycastle/ecc/curves/secp384r1.dart';
import 'package:pointycastle/ecc/curves/secp521r1.dart';
import 'package:pointycastle/ecc/ecc_fp.dart' as fp;
import 'package:pointycastle/pointycastle.dart';

/// The Elliptic Curve Diffie-Hellman (ECDH) key exchange method generates a
/// shared secret from an ephemeral local elliptic curve private key and
/// ephemeral remote elliptic curve public key.
class SSHKexNist implements SSHKexECDH {
  /// The elliptic curve domain parameters.
  final ECDomainParameters curve;

  /// The length of the shared secret in bytes.
  final int secretBits;

  /// Secret random number.
  late final BigInt privateKey;

  /// Public key.
  @override
  late final Uint8List publicKey;

  SSHKexNist({required this.curve, required this.secretBits}) {
    privateKey = _generatePrivateKey();
    final c = curve.G * privateKey;
    publicKey = c!.getEncoded(false);
  }

  SSHKexNist.p256() : this(curve: ECCurve_secp256r1(), secretBits: 256);

  SSHKexNist.p384() : this(curve: ECCurve_secp384r1(), secretBits: 384);

  SSHKexNist.p521() : this(curve: ECCurve_secp521r1(), secretBits: 521);

  /// Compute shared secret.
  @override
  BigInt computeSecret(Uint8List remotePubilcKey) {
    final s = _validatedPeerPoint(remotePubilcKey);
    return (s * privateKey)!.x!.toBigInteger()!;
  }

  /// Decodes the peer's ephemeral public key and validates it as SP 800-56A
  /// r3 §5.6.2.3.4 asks (RFC 5656 §4): not the point at infinity, both
  /// coordinates in [0, q), and on the curve. Full validation's n·Q = O step
  /// is implied here: P-256, P-384 and P-521 have cofactor 1.
  ///
  /// Fails closed: any decode failure of these attacker-chosen bytes becomes
  /// an [SSHHandshakeError] (other errors would escape the socket listener),
  /// and no message carries the bytes.
  ECPoint _validatedPeerPoint(Uint8List encoded) {
    final invalid = SSHHandshakeError('ecdh: invalid peer public key');
    // RFC 5656 §4 / OpenSSH: uncompressed only. pointycastle would also take
    // the SEC1 hybrid forms 0x06/0x07 (without their parity check) and 0x02/3.
    if (encoded.isEmpty || encoded[0] != 0x04) throw invalid;
    final ECPoint? point;
    try {
      point = curve.curve.decodePoint(encoded);
    } catch (_) {
      throw invalid;
    }
    if (point == null || point.isInfinity) throw invalid;

    final q = (curve.curve as fp.ECCurve).q!;
    final x = point.x!.toBigInteger()!;
    final y = point.y!.toBigInteger()!;
    if (x.isNegative || x >= q || y.isNegative || y >= q) throw invalid;

    final a = curve.curve.a!.toBigInteger()!;
    final b = curve.curve.b!.toBigInteger()!;
    if ((y * y - (x * x * x + a * x + b)) % q != BigInt.zero) throw invalid;
    return point;
  }

  BigInt _generatePrivateKey() {
    late BigInt x;
    do {
      x = decodeBigIntWithSign(1, randomBytes(secretBits ~/ 8)) % curve.n;
    } while (x == BigInt.zero);
    return x;
  }
}
