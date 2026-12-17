import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/crypto/ssh_crypto.dart';
import 'package:dartssh2/src/kex/kex_dh.dart';
import 'package:dartssh2/src/kex/kex_nist.dart';
import 'package:dartssh2/src/kex/kex_x25519.dart';
import 'package:dartssh2/src/kex/mlkem768.dart';
import 'package:dartssh2/src/hostkey/hostkey_ecdsa.dart';
import 'package:dartssh2/src/ssh_kex.dart';
import 'package:dartssh2/src/ssh_kex_utils.dart';
import 'package:dartssh2/src/ssh_message.dart';
import 'package:dartssh2/src/utils/bigint.dart';
import 'package:dartssh2/src/utils/list.dart';
import 'package:pinenacl/tweetnacl.dart';
import 'package:pointycastle/export.dart';
import 'package:test/test.dart';

final _ci = randomBytes(40), _si = randomBytes(40), _ks = randomBytes(51);

Uint8List _prefix(Uint8List clientPub, Uint8List serverPub) =>
    SSHKexUtils.exchangeHashPrefix(
      clientVersion: 'SSH-2.0-client',
      serverVersion: 'SSH-2.0-server',
      clientKexInit: _ci,
      serverKexInit: _si,
      hostKey: _ks,
      clientPublicKey: clientPub,
      serverPublicKey: serverPub,
    );

Uint8List _dartH(
  SSHKexType t,
  Uint8List clientPub,
  Uint8List serverPub,
  Uint8List k,
) => SSHKexUtils.computeExchangeHash(
  digest: t.createDigest(),
  clientVersion: 'SSH-2.0-client',
  serverVersion: 'SSH-2.0-server',
  clientKexInit: _ci,
  serverKexInit: _si,
  hostKey: _ks,
  clientPublicKey: clientPub,
  serverPublicKey: serverPub,
  sharedSecret: k,
);

/// Dart server side for an ECDH-shaped kex: (serverPub, K as hashed).
(Uint8List, Uint8List) _ecdhServer(SSHKexType t, Uint8List clientPub) {
  final SSHKexECDH server = switch (t) {
    SSHKexType.x25519 => SSHKexX25519(),
    SSHKexType.nistp256 => SSHKexNist.p256(),
    SSHKexType.nistp384 => SSHKexNist.p384(),
    _ => SSHKexNist.p521(),
  };
  return (
    server.publicKey,
    SSHKexUtils.encodeMpint(server.computeSecret(clientPub)),
  );
}

/// Hybrid server: ML-KEM encaps + X25519, K = string(SHA-256(K_pq || K_cl)).
(Uint8List, Uint8List) _hybridServer(Uint8List clientPub) {
  final ek = Uint8List.sublistView(
    clientPub,
    0,
    MlKem768.encapsulationKeyBytes,
  );
  final cx = Uint8List.sublistView(clientPub, MlKem768.encapsulationKeyBytes);
  final (ct, kPq) = const PqcryptoMlKem768().encapsInternal(
    ek,
    randomBytes(32),
  );
  final priv = randomBytes(32), pub = Uint8List(32), kCl = Uint8List(32);
  TweetNaCl.crypto_scalarmult_base(pub, priv);
  TweetNaCl.crypto_scalarmult(kCl, priv, cx);
  final d = SHA256Digest()
    ..update(kPq, 0, 32)
    ..update(kCl, 0, 32);
  final k = Uint8List(32);
  d.doFinal(k, 0);
  return (
    Uint8List.fromList([...ct, ...pub]),
    (SSHMessageWriter()..writeString(k)).takeBytes(),
  );
}

SSHKeyPair _hostKey(String dir, String file) => SSHKeyPair.fromPem(
  File('test/fixtures/$dir/$file').readAsStringSync(),
).single;

void main() {
  group('NativeKex finish matches the Dart exchange hash', () {
    for (final t in [
      SSHKexType.x25519,
      SSHKexType.nistp256,
      SSHKexType.nistp384,
      SSHKexType.nistp521,
      SSHKexType.mlkem768x25519Sha256,
    ]) {
      test(t.name, () {
        final kex = NativeKex(t);
        addTearDown(kex.free);
        final c = kex.clientPublic;
        final (s, k) = t == SSHKexType.mlkem768x25519Sha256
            ? _hybridServer(c)
            : _ecdhServer(t, c);
        expect(kex.finish(s, _prefix(c, s)), _dartH(t, c, s, k));
      });
    }

    test('dh14Sha256 (e minimal unsigned, hashed as mpint)', () {
      final kex = NativeKex(SSHKexType.dh14Sha256);
      addTearDown(kex.free);
      final e = decodeBigIntWithSign(1, kex.clientPublic);
      expect(kex.clientPublic.first, isNot(0));
      final server = SSHKexDH.group14();
      final k = SSHKexUtils.encodeMpint(server.computeSecret(e));
      final c = encodeBigInt(e), s = encodeBigInt(server.e);
      expect(
        kex.finish(encodeBigIntAsUnsigned(server.e), _prefix(c, s)),
        _dartH(SSHKexType.dh14Sha256, c, s, k),
      );
    });
  });

  group('NativeKex errors and lifetime', () {
    test('unsupported kex type', () {
      expect(
        () => NativeKex(SSHKexType.dh14Sha1),
        throwsA(isA<SSHAlgorithmUnsupportedError>()),
      );
    });

    test('X25519 all-zero server public', () {
      final kex = NativeKex(SSHKexType.x25519);
      addTearDown(kex.free);
      expect(
        () =>
            kex.finish(Uint8List(32), _prefix(kex.clientPublic, Uint8List(32))),
        throwsA(isA<SSHHandshakeError>()),
      );
    });

    test('short hybrid reply', () {
      final kex = NativeKex(SSHKexType.mlkem768x25519Sha256);
      addTearDown(kex.free);
      final s = randomBytes(32);
      expect(
        () => kex.finish(s, _prefix(kex.clientPublic, s)),
        throwsA(isA<SSHHandshakeError>()),
      );
    });

    test('second finish, derive, free, live-handle count', () {
      final start = SshNativeCrypto.debugLiveHandles;
      final kex = NativeKex(SSHKexType.x25519);
      expect(SshNativeCrypto.debugLiveHandles, start + 1);
      final c = kex.clientPublic;
      final (s, _) = _ecdhServer(SSHKexType.x25519, c);
      final h = kex.finish(s, _prefix(c, s));
      expect(() => kex.finish(s, _prefix(c, s)), throwsStateError);

      expect(
        () => kex.derive(
          h,
          SSHCipherType.aes128cbc,
          SSHMacType.hmacSha256,
          SSHCipherType.aes128ctr,
          SSHMacType.hmacSha256,
        ),
        throwsA(isA<SSHAlgorithmUnsupportedError>()),
      );
      expect(
        () => kex.derive(
          h,
          SSHCipherType.aes128ctr,
          SSHMacType.hmacSha1,
          SSHCipherType.aes128ctr,
          SSHMacType.hmacSha256,
        ),
        throwsA(isA<SSHAlgorithmUnsupportedError>()),
      );

      final (tx, rx) = kex.derive(
        h,
        SSHCipherType.aes128ctr,
        SSHMacType.hmacSha256,
        SSHCipherType.aes256ctr,
        SSHMacType.hmacSha512Etm,
      );
      expect(SshNativeCrypto.debugLiveHandles, start + 3);
      expect((tx.macLength, tx.isEtm), (32, false));
      expect((rx.macLength, rx.isEtm), (64, true));

      kex.free();
      kex.free();
      expect(() => kex.finish(s, _prefix(c, s)), throwsA(isA<SSHStateError>()));
      tx.free();
      rx.free();
      rx.free();
      expect(SshNativeCrypto.debugLiveHandles, start);
    });
  });

  group('ecdsaFixedRS', () {
    test('strips the sign byte and left-pads', () {
      final r = BigInt.parse('80${'00' * 31}', radix: 16); // mpint 00 80 ..
      final out = ecdsaFixedRS(r, BigInt.one, 32);
      expect(out.length, 64);
      expect(out.sublist(0, 32), encodeBigIntAsUnsigned(r));
      expect(out.sublist(32), [...List.filled(31, 0), 1]);
    });

    test('leading-zero r is left-padded', () {
      final out = ecdsaFixedRS(BigInt.from(0x1234), BigInt.two, 48);
      expect(out.length, 96);
      expect(out.sublist(0, 48), [...List.filled(46, 0), 0x12, 0x34]);
      expect(out[95], 2);
    });

    test('P-521 is 66 bytes per scalar', () {
      final r = (BigInt.one << 521) - BigInt.one;
      final out = ecdsaFixedRS(r, r, 66);
      expect(out.length, 132);
      expect(out[0], 0x01);
      expect(out[66], 0x01);
    });

    test('oversize or negative scalars are rejected', () {
      expect(
        () => ecdsaFixedRS(BigInt.one << 256, BigInt.one, 32),
        throwsArgumentError,
      );
      expect(
        () => ecdsaFixedRS(BigInt.one, -BigInt.one, 32),
        throwsArgumentError,
      );
    });
  });

  group('nativeVerify', () {
    final msg = randomBytes(32);
    for (final (t, dir, file) in [
      (SSHHostkeyType.ed25519, 'ssh-ed25519', 'ssh_host_ed25519_key'),
      (SSHHostkeyType.ecdsa256, 'ecdsa-sha2-nistp256', 'ssh_host_ecdsa_key'),
      (SSHHostkeyType.ecdsa384, 'ecdsa-sha2-nistp384', 'ssh_host_ecdsa_key'),
      (SSHHostkeyType.ecdsa521, 'ecdsa-sha2-nistp521', 'ssh_host_ecdsa_key'),
    ]) {
      test(t.name, () {
        final key = _hostKey(dir, file);
        final pub = key.toPublicKey().encode();
        final sig = key.sign(msg).encode();
        expect(nativeVerify(t, pub, sig, msg), isTrue);
        final bad = Uint8List.fromList(msg)..[0] ^= 1;
        expect(nativeVerify(t, pub, sig, bad), isFalse);
        final flipped = Uint8List.fromList(sig)..[sig.length - 1] ^= 1;
        expect(nativeVerify(t, pub, flipped, msg), isFalse);
      });
    }

    test('ECDSA scalar longer than the field is false', () {
      final key = _hostKey('ecdsa-sha2-nistp256', 'ssh_host_ecdsa_key');
      final pub = key.toPublicKey().encode();
      final sig = SSHEcdsaSignature(
        'ecdsa-sha2-nistp256',
        BigInt.one << 300,
        BigInt.one,
      ).encode();
      expect(nativeVerify(SSHHostkeyType.ecdsa256, pub, sig, msg), isFalse);
    });

    // m4: one category spelling everywhere, as _preflight and SSHAlgorithms.
    test('an RSA host key -> SSHAlgorithmUnsupportedError("hostkey")', () {
      expect(
        () => nativeVerify(
          SSHHostkeyType.rsaSha256,
          Uint8List(0),
          Uint8List(0),
          Uint8List(32),
        ),
        throwsA(
          isA<SSHAlgorithmUnsupportedError>().having(
            (e) => e.category,
            'category',
            'hostkey',
          ),
        ),
      );
    });
  });
}
