import 'dart:typed_data';

import 'package:dartssh2/src/kex/kex_nist.dart';
import 'package:dartssh2/src/ssh_errors.dart';
import 'package:dartssh2/src/utils/bigint.dart';
import 'package:pointycastle/ecc/ecc_fp.dart' as fp;
import 'package:test/test.dart';

void main() {
  test('SSHKexECDH.nistp256', () {
    final kex1 = SSHKexNist.p256();
    final kex2 = SSHKexNist.p256();
    final secret1 = kex1.computeSecret(kex2.publicKey);
    final secret2 = kex2.computeSecret(kex1.publicKey);
    expect(secret1, secret2);
  });

  test('SSHKexECDH.nistp384', () {
    final kex1 = SSHKexNist.p384();
    final kex2 = SSHKexNist.p384();
    final secret1 = kex1.computeSecret(kex2.publicKey);
    final secret2 = kex2.computeSecret(kex1.publicKey);
    expect(secret1, secret2);
  });

  test('SSHKexECDH.nistp521', () {
    final kex1 = SSHKexNist.p521();
    final kex2 = SSHKexNist.p521();
    final secret1 = kex1.computeSecret(kex2.publicKey);
    final secret2 = kex2.computeSecret(kex1.publicKey);
    expect(secret1, secret2);
  });

  group('SSHKexNist', () {
    test('generate keys and compute shared secret (P-256)', () {
      final kex = SSHKexNist.p256();
      final remoteKex = SSHKexNist.p256();

      final secret1 = kex.computeSecret(remoteKex.publicKey);
      final secret2 = remoteKex.computeSecret(kex.publicKey);

      expect(secret1, equals(secret2), reason: 'Shared secrets do not match.');
    });

    test('generate keys and compute shared secret (P-384)', () {
      final kex = SSHKexNist.p384();
      final remoteKex = SSHKexNist.p384();

      final secret1 = kex.computeSecret(remoteKex.publicKey);
      final secret2 = remoteKex.computeSecret(kex.publicKey);

      expect(secret1, equals(secret2), reason: 'Shared secrets do not match.');
    });

    test('generate keys and compute shared secret (P-521)', () {
      final kex = SSHKexNist.p521();
      final remoteKex = SSHKexNist.p521();

      final secret1 = kex.computeSecret(remoteKex.publicKey);
      final secret2 = remoteKex.computeSecret(kex.publicKey);

      expect(secret1, equals(secret2), reason: 'Shared secrets do not match.');
    });

    test('generate private key within valid range', () {
      final kex = SSHKexNist.p256();
      final privateKey = kex.privateKey;

      expect(privateKey, isNot(equals(BigInt.zero)),
          reason: 'Private key should not be zero.');
      expect(privateKey < kex.curve.n, isTrue,
          reason: 'Private key should be less than curve order.');
    });
  });

  group('FT5 peer point validation (SP 800-56A r3 §5.6.2.3.4)', () {
    final curves = {
      'P-256': SSHKexNist.p256,
      'P-384': SSHKexNist.p384,
      'P-521': SSHKexNist.p521,
    };

    Uint8List bigEndian(BigInt v, int length) {
      final out = Uint8List(length);
      for (var i = length - 1; i >= 0; i--) {
        out[i] = (v & BigInt.from(0xff)).toInt();
        v >>= 8;
      }
      return out;
    }

    for (final entry in curves.entries) {
      final kex = entry.value();
      final valid = kex.curve.G.getEncoded(false);
      final length = (valid.length - 1) ~/ 2;
      final q = (kex.curve.curve as fp.ECCurve).q!;
      final gy = decodeBigIntWithSign(1, valid.sublist(1 + length));
      final a = kex.curve.curve.a!.toBigInteger()!;
      final b = kex.curve.curve.b!.toBigInteger()!;
      // Smallest x with no point on the curve: x^3 + ax + b is a non-residue.
      var offCurveX = BigInt.zero;
      while ((offCurveX.pow(3) + a * offCurveX + b)
              .modPow((q - BigInt.one) >> 1, q) !=
          q - BigInt.one) {
        offCurveX += BigInt.one;
      }

      final bad = <String, Uint8List>{
        '(x, y+1)': Uint8List.fromList(valid)
          ..setRange(
              1 + length, valid.length, bigEndian(gy + BigInt.one, length)),
        'infinity': Uint8List.fromList([0x00]),
        'x = q': Uint8List.fromList(valid)
          ..setRange(1, 1 + length, bigEndian(q, length)),
        'bad prefix': Uint8List.fromList(valid)..[0] = 0x05,
        // M2: SEC1 hybrid prefixes; pointycastle decodes them like 0x04
        // without the parity check. OpenSSH sends and accepts only 0x04.
        'hybrid prefix 0x06': Uint8List.fromList(valid)..[0] = 0x06,
        'hybrid prefix 0x07': Uint8List.fromList(valid)..[0] = 0x07,
        'truncated': valid.sublist(0, valid.length - 1),
        'empty': Uint8List(0),
        'compressed, x not on the curve':
            Uint8List.fromList([0x02, ...bigEndian(offCurveX, length)]),
      };

      for (final b in bad.entries) {
        test('${entry.key} rejects ${b.key}', () {
          expect(
            () => kex.computeSecret(b.value),
            throwsA(isA<SSHHandshakeError>().having(
                (e) => e.message, 'message', 'ecdh: invalid peer public key')),
          );
        });
      }
    }
  });
}
