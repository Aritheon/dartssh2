import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/crypto/pkcs8.dart';
import 'package:dartssh2/src/crypto/ssh_crypto.dart';
import 'package:dartssh2/src/hostkey/hostkey_ecdsa.dart';
import 'package:dartssh2/src/hostkey/hostkey_ed25519.dart';
import 'package:dartssh2/src/hostkey/hostkey_rsa.dart';
import 'package:dartssh2/src/message/msg_service.dart';
import 'package:dartssh2/src/message/msg_userauth.dart';
import 'package:dartssh2/src/ssh_hostkey.dart';
import 'package:test/test.dart';

import '../../test_utils.dart';
import 'oracle_peer.dart';

final _rng = Random.secure();
Uint8List _msg() => Uint8List.fromList(
  List.generate(_rng.nextInt(300), (_) => _rng.nextInt(256)),
);

SSHKeyPair _key(String path, [String? pass]) =>
    SSHKeyPair.fromPem(fixture(path), pass).single;

bool _verify(SSHKeyPair k, Uint8List m, SSHSignature s) =>
    switch (k.toPublicKey()) {
      SSHEd25519PublicKey p => p.verify(m, s as SSHEd25519Signature),
      SSHEcdsaPublicKey p => p.verify(m, s as SSHEcdsaSignature),
      SSHRsaPublicKey p => p.verify(m, s as SSHRsaSignature),
      _ => throw StateError('unexpected key'),
    };

SSHKeyPair _weakRsa() {
  final json = jsonDecode(
    File(
      'test/fixtures/wycheproof/testvectors_v1/rsa_pkcs1_1024_sig_gen_test.json',
    ).readAsStringSync(),
  );
  return SSHKeyPair.fromPem(
    json['testGroups'][0]['privateKeyPem'] as String,
  ).single;
}

/// Logs in to an oracle server that accepts only ed25519 keys and the
/// password 'pw'. Returns the error `authenticated` failed with (null on
/// success) and the auth requests the server saw ("method/algorithm").
Future<(Object?, List<String>)> _login(
  List<SSHKeyPair> identities, {
  String? password,
}) async {
  final seen = <String>[];
  late final OraclePeer peer;
  peer = OraclePeer(
    kex: SSHKexType.x25519,
    hostkey: SSHHostkeyType.ed25519,
    onPacket: (p) {
      if (p[0] == 5) {
        peer.server.sendPacket(
          SSH_Message_Service_Accept('ssh-userauth').encode(),
        );
      } else if (p[0] == 50) {
        final r = SSH_Message_Userauth_Request.decode(p);
        seen.add('${r.methodName}/${r.publicKeyAlgorithm ?? ''}');
        final ok =
            (r.methodName == 'publickey' &&
                r.publicKeyAlgorithm == 'ssh-ed25519' &&
                r.signature != null) ||
            (r.methodName == 'password' && r.password == 'pw');
        peer.server.sendPacket(
          ok
              ? SSH_Message_Userauth_Success().encode()
              : SSH_Message_Userauth_Failure(
                  methodsLeft: ['publickey', 'password'],
                ).encode(),
        );
      }
    },
  );
  final client = SSHClient(
    peer.clientSocket,
    username: 'u',
    identities: identities,
    onPasswordRequest: password == null ? null : () => password,
    algorithms: const SSHAlgorithms(
      kex: [SSHKexType.x25519],
      hostkey: [SSHHostkeyType.ed25519],
    ),
  );
  Object? error;
  try {
    await client.authenticated.timeout(const Duration(seconds: 10));
  } catch (e) {
    error = e;
  } finally {
    client.close();
    peer.server.close();
  }
  return (error, seen);
}

void main() {
  final keys = {
    'ed25519': _key('ssh-ed25519/id_ed25519'),
    'ecdsa256': _key('ecdsa-sha2-nistp256/id_ecdsa'),
    'ecdsa384': _key('ecdsa-sha2-nistp384/id_ecdsa'),
    'ecdsa521': _key('ecdsa-sha2-nistp521/id_ecdsa'),
    'rsa': _key('ssh-rsa/id_rsa'),
    'rsa-openssh': _key('ssh-rsa/id_rsa.openssh'),
    'rsa-passphrase': _key(
      'ssh-rsa-passphrase/id_rsa',
      fixture('ssh-rsa-passphrase/passphrase').trim(),
    ),
  };

  for (final MapEntry(key: name, value: k) in keys.entries) {
    test('$name: native sign() verifies with the Dart public key', () {
      for (var i = 0; i < 5; i++) {
        final m = _msg();
        expect(_verify(k, m, k.sign(m)), isTrue);
      }
    });
  }

  test('Ed25519 and RSA: native sign() == dartSign() over 50 messages', () {
    final ed = keys['ed25519'] as OpenSSHEd25519KeyPair;
    final rsa = keys['rsa'] as RsaPrivateKey;
    final rsaO = keys['rsa-openssh'] as OpenSSHRsaKeyPair;
    for (var i = 0; i < 50; i++) {
      final m = _msg();
      expect(ed.sign(m).encode(), ed.dartSign(m).encode());
      expect(rsa.sign(m).encode(), rsa.dartSign(m).encode());
      expect(rsaO.sign(m).encode(), rsaO.dartSign(m).encode());
    }
  });

  test('OpenSSH iqmp is q^-1 mod p (the value rsaPkcs8 recomputes)', () {
    final k = keys['rsa-openssh'] as OpenSSHRsaKeyPair;
    expect(k.iqmp, k.q.modInverse(k.p));
  });

  for (final (name, type) in [
    ('ecdsa256', SSHHostkeyType.ecdsa256),
    ('ecdsa384', SSHHostkeyType.ecdsa384),
    ('ecdsa521', SSHHostkeyType.ecdsa521),
  ]) {
    test('$name: native sig verifies in Dart, dartSign verifies natively', () {
      final k = keys[name] as OpenSSHEcdsaKeyPair;
      final pub = k.toPublicKey() as SSHEcdsaPublicKey;
      for (var i = 0; i < 10; i++) {
        final m = _msg();
        expect(pub.verify(m, k.sign(m)), isTrue);
        expect(
          nativeVerify(type, pub.encode(), k.dartSign(m).encode(), m),
          isTrue,
        );
      }
    });
  }

  group('PKCS#8 buffer is zero after nativeSign', () {
    test('after success', () {
      final k = keys['ed25519'] as OpenSSHEd25519KeyPair;
      final buf = ed25519Pkcs8(Uint8List.sublistView(k.privateKey, 0, 32));
      expect(buf.any((b) => b != 0), isTrue);
      nativeSign(hscSigEd25519, buf, _msg());
      expect(buf.every((b) => b == 0), isTrue);
    });

    test('after HSC_ERR_KEY', () {
      final k = keys['ed25519'] as OpenSSHEd25519KeyPair;
      final full = ed25519Pkcs8(Uint8List.sublistView(k.privateKey, 0, 32));
      final buf = Uint8List.fromList(full.sublist(0, full.length - 5));
      expect(
        () => nativeSign(hscSigEd25519, buf, _msg()),
        throwsA(
          isA<SSHKeyRejectedError>().having((e) => e.tooWeak, 'tooWeak', false),
        ),
      );
      expect(buf.every((b) => b == 0), isTrue);
    });
  });

  test('1024-bit RSA (Wycheproof) -> SSHKeyRejectedError(tooWeak: true)', () {
    final json = jsonDecode(
      File(
        'test/fixtures/wycheproof/testvectors_v1/rsa_pkcs1_1024_sig_gen_test.json',
      ).readAsStringSync(),
    );
    final pem = json['testGroups'][0]['privateKeyPem'] as String;
    final k = SSHKeyPair.fromPem(pem).single as RsaPrivateKey;
    expect(k.n.bitLength, 1024);
    expect(
      () => k.sign(_msg()),
      throwsA(
        isA<SSHKeyRejectedError>().having((e) => e.tooWeak, 'tooWeak', true),
      ),
    );
  });

  test('truncated RSA PKCS#8 -> SSHKeyRejectedError(tooWeak: false)', () {
    final k = keys['rsa'] as RsaPrivateKey;
    final full = rsaPkcs8(k.n, k.e, k.d, k.p, k.q);
    expect(
      () => nativeSign(hscSigRsaSha256, full.sublist(0, 100), _msg()),
      throwsA(
        isA<SSHKeyRejectedError>().having((e) => e.tooWeak, 'tooWeak', false),
      ),
    );
  });

  group('a weak RSA identity is skipped, never sent (F2)', () {
    test('[rsa1024, ed25519] -> logs in with ed25519', () async {
      final (error, seen) = await _login([_weakRsa(), keys['ed25519']!]);
      expect(error, isNull);
      expect(seen, ['publickey/ssh-ed25519']);
    });

    test('[rsa1024] then password -> logs in with the password', () async {
      final (error, seen) = await _login([_weakRsa()], password: 'pw');
      expect(error, isNull);
      expect(seen, ['password/']);
    });

    test('[rsa1024] alone -> authenticated fails with the rejection', () async {
      final (error, seen) = await _login([_weakRsa()]);
      expect(
        error,
        isA<SSHKeyRejectedError>().having((e) => e.tooWeak, 'tooWeak', true),
      );
      expect(seen, ['none/']);
    });
  });
}
