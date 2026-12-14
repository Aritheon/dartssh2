import 'dart:typed_data';

import 'package:dartssh2/src/kex/kex_x25519.dart';
import 'package:dartssh2/src/ssh_errors.dart';
import 'package:test/test.dart';

void main() {
  test('SSHKexX25519', () {
    final kex1 = SSHKexX25519();
    final kex2 = SSHKexX25519();
    final secret1 = kex1.computeSecret(kex2.publicKey);
    final secret2 = kex2.computeSecret(kex1.publicKey);
    expect(secret1, secret2);
  });
  group('SSHKexX25519', () {
    late SSHKexX25519 kex;

    setUp(() {
      kex = SSHKexX25519();
    });

    test('should generate a 32-byte private key', () {
      expect(kex.privateKey.length, equals(32));
    });

    test('should generate a 32-byte public key', () {
      expect(kex.publicKey.length, equals(32));
    });

    test('should compute shared secret correctly', () {
      // Generate a new SSHKexX25519 instance to act as the remote party
      final remoteKex = SSHKexX25519();

      // Compute the shared secret using the local private key and remote public key
      final sharedSecret = kex.computeSecret(remoteKex.publicKey);

      // Compute the shared secret using the remote private key and local public key
      final remoteSharedSecret = remoteKex.computeSecret(kex.publicKey);

      // Assert that both shared secrets are equal
      expect(sharedSecret, equals(remoteSharedSecret));
    });

    // FT5b: a wrong-length server key is a handshake failure. An
    // ArgumentError is not an SSHError and escaped the socket listener.
    for (final length in [0, 31, 33]) {
      test('rejects a $length-byte peer key as a handshake error', () {
        expect(
          () => kex.computeSecret(Uint8List(length)),
          throwsA(isA<SSHHandshakeError>().having((e) => e.message, 'message',
              'curve25519 reply must be 32 bytes, got $length')),
        );
      });
    }

    test('should handle valid inputs for scalar multiplication indirectly', () {
      // This test is intended to indirectly verify the behavior of scalar multiplication
      // through the public method computeSecret.

      final validPublicKey = kex.publicKey;

      // Test valid scenario using computeSecret
      final validKex = SSHKexX25519();
      final validSharedSecret = validKex.computeSecret(validPublicKey);

      expect(validSharedSecret, isNotNull);
      expect(validSharedSecret.bitLength, greaterThan(0));
    });
  });

  group('FT4 low-order peer keys (RFC 8731 §3)', () {
    // u = 0 and u = 1 both give an all-zero shared secret.
    final lowOrder = {
      'u=0': Uint8List(32),
      'u=1': Uint8List(32)..[0] = 1,
    };
    for (final entry in lowOrder.entries) {
      test('rejects ${entry.key}', () {
        expect(
          () => SSHKexX25519().computeSecret(entry.value),
          throwsA(isA<SSHHandshakeError>().having((e) => e.message, 'message',
              'curve25519: invalid peer public key')),
        );
      });
    }
  });
}
