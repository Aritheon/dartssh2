// NIST ACVP and Wycheproof vectors through the native path (plan Task 5),
// on the test-vectors build of helix_ssh_crypto (plan D2).
//
// Not expressible through the frozen ABI, so not here: AES-CTR, HMAC and
// SSH-KDF vectors (no raw primitive is exported and keys A-F never leave
// native memory) and RSA SigGen (no private key in the file, and RSA is
// user-auth signing only). Lane 1's Rust tests own those.
//
// KAS-ECC-SSC and KAS-FFC-SSC vectors are not in test/fixtures; the ECDH
// shared-secret check rests on Wycheproof ecdh_secp*_ecpoint below. ACVP
// ECDSA SigVer has no P-384/SHA2-384 group; Wycheproof covers P-384.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:convert/convert.dart';
import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/ssh_kex_utils.dart';
import 'package:dartssh2/src/ssh_message.dart';
import 'package:dartssh2/src/utils/bigint.dart';
import 'package:pinenacl/tweetnacl.dart';
import 'package:pointycastle/export.dart';
import 'package:test/test.dart';

import 'hsc_test_vectors_lib.dart';

Uint8List _h(Object? s) => Uint8List.fromList(hex.decode(s as String));
Map<String, dynamic> _json(String path) =>
    jsonDecode(File('test/fixtures/$path').readAsStringSync())
        as Map<String, dynamic>;
List<Map<String, dynamic>> _groups(String path) =>
    (_json(path)['testGroups'] as List).cast<Map<String, dynamic>>();
List<Map<String, dynamic>> _tests(Map<String, dynamic> g) =>
    (g['tests'] as List).cast<Map<String, dynamic>>();

/// Big-endian [b] left-padded with zeros (or stripped of leading zeros) to n.
Uint8List _fix(Uint8List b, int n) {
  var s = 0;
  while (b.length - s > n && b[s] == 0) {
    s++;
  }
  final v = Uint8List.sublistView(b, s);
  return v.length >= n ? v : (Uint8List(n)..setAll(n - v.length, v));
}

/// mpint(x) per RFC 4251 §5: zero is the empty string. The fork's Dart
/// encodeBigInt writes zero as one 0x00 byte, so it cannot be the oracle
/// for Wycheproof's x = 0 shared secrets.
Uint8List _mpint(Uint8List x) => x.every((b) => b == 0)
    ? Uint8List(4)
    : SSHKexUtils.encodeMpint(decodeBigIntWithSign(1, x));

const _wy = 'wycheproof/testvectors_v1';
final _xs = Uint8List.fromList(List.generate(32, (i) => 7 * i + 1));

void main() {
  late Hsc hsc;
  setUpAll(() => hsc = Hsc.load());

  List<Map<String, dynamic>> mlkem(String mode, String function) {
    final g = _groups('acvp/ML-KEM-$mode-FIPS203/internalProjection.json')
        .where(
          (g) =>
              g['parameterSet'] == 'ML-KEM-768' &&
              (g['function'] ?? 'keyGen') == function,
        )
        .single;
    return _tests(g);
  }

  test('ML-KEM-768 decapsulation via the hybrid kex: H uses the vector k', () {
    final tests = mlkem('encapDecap', 'decapsulation');
    expect(tests, hasLength(10));
    const t = SSHKexType.mlkem768x25519Sha256;
    for (final v in tests) {
      final kex = hsc.kexNew(
        kexHybrid,
        Uint8List.fromList([..._h(v['dk']), ..._xs]),
      );
      final c = kex.clientPub;
      expect(hex.encode(c.sublist(0, 1184)), (v['ek'] as String).toLowerCase());
      final sx = Uint8List.fromList(List.generate(32, (i) => 255 - i));
      final spub = Uint8List(32), kCl = Uint8List(32);
      TweetNaCl.crypto_scalarmult_base(spub, sx);
      TweetNaCl.crypto_scalarmult(kCl, sx, c.sublist(1184));
      final s = Uint8List.fromList([..._h(v['c']), ...spub]);
      final kHash = SHA256Digest().process(
        Uint8List.fromList([..._h(v['k']), ...kCl]),
      );
      final k = (SSHMessageWriter()..writeString(kHash)).takeBytes();
      final (rc, h) = kex.finish(s, hPrefix(c, s));
      kex.free();
      expect(rc, hscOk, reason: 'tcId ${v['tcId']}');
      expect(h, dartH(t, c, s, k), reason: 'tcId ${v['tcId']}');
    }
  });

  test('ML-KEM-768 keyGen: the ek in client_pub is the vector ek', () {
    final tests = mlkem('keyGen', 'keyGen');
    expect(tests, hasLength(25));
    for (final v in tests) {
      final kex = hsc.kexNew(
        kexHybrid,
        Uint8List.fromList([..._h(v['dk']), ..._xs]),
      );
      expect(
        hex.encode(kex.clientPub.sublist(0, 1184)),
        (v['ek'] as String).toLowerCase(),
        reason: 'tcId ${v['tcId']}',
      );
      kex.free();
    }
  });

  test('ACVP EdDSA SigVer (Ed25519, pure)', () {
    final g = _groups(
      'acvp/EDDSA-SigVer-1.0/internalProjection.json',
    ).where((g) => g['curve'] == 'ED-25519' && g['preHash'] == false).single;
    final tests = _tests(g);
    expect(tests, hasLength(5));
    for (final v in tests) {
      final rc = hsc.verify(
        sigEd25519,
        _h(v['q']),
        _h(v['signature']),
        _h(v['message']),
      );
      expect(
        rc,
        v['testPassed'] == true ? hscOk : hscErrSig,
        reason: 'tcId ${v['tcId']}',
      );
    }
  });

  test('ACVP ECDSA SigVer (P-256/SHA2-256, P-521/SHA2-512)', () {
    const wanted = {
      'P-256/SHA2-256': (sigP256, 32),
      'P-521/SHA2-512': (sigP521, 66),
    };
    final groups =
        _groups('acvp/ECDSA-SigVer-FIPS186-5/internalProjection.json')
            .where((g) => wanted.containsKey('${g['curve']}/${g['hashAlg']}'))
            .toList();
    expect(groups, hasLength(2));
    for (final g in groups) {
      final (alg, n) = wanted['${g['curve']}/${g['hashAlg']}']!;
      final tests = _tests(g);
      expect(tests, hasLength(7));
      for (final v in tests) {
        final pub = [4, ..._fix(_h(v['qx']), n), ..._fix(_h(v['qy']), n)];
        final sig = [..._fix(_h(v['r']), n), ..._fix(_h(v['s']), n)];
        final rc = hsc.verify(alg, pub, sig, _h(v['message']));
        expect(
          rc,
          v['testPassed'] == true ? hscOk : hscErrSig,
          reason: '${g['curve']} tcId ${v['tcId']}',
        );
      }
    }
  });

  test('Wycheproof X25519: zero shared secret refused, else H over mpint', () {
    var n = 0;
    for (final g in _groups('$_wy/x25519_test.json')) {
      for (final v in _tests(g)) {
        n++;
        final kex = hsc.kexNew(kexX25519, _h(v['private']));
        final c = kex.clientPub, s = _h(v['public']);
        final (rc, h) = kex.finish(s, hPrefix(c, s));
        kex.free();
        final why = 'tcId ${v['tcId']} ${v['flags']}';
        if ((v['flags'] as List).contains('ZeroSharedSecret')) {
          expect(rc, hscErrPeerKey, reason: why);
          continue;
        }
        expect(rc, hscOk, reason: why);
        final k = _mpint(_h(v['shared']));
        expect(h, dartH(SSHKexType.x25519, c, s, k), reason: why);
      }
    }
    expect(n, 518);
  });

  for (final (file, alg, n, t) in [
    ('ecdh_secp256r1_ecpoint_test.json', kexP256, 32, SSHKexType.nistp256),
    ('ecdh_secp384r1_ecpoint_test.json', kexP384, 48, SSHKexType.nistp384),
    ('ecdh_secp521r1_ecpoint_test.json', kexP521, 66, SSHKexType.nistp521),
  ]) {
    test('Wycheproof $file: invalid point refused, valid H over mpint(x)', () {
      for (final g in _groups('$_wy/$file')) {
        for (final v in _tests(g)) {
          final kex = hsc.kexNew(alg, _fix(_h(v['private']), n));
          final c = kex.clientPub, s = _h(v['public']);
          final (rc, h) = kex.finish(s, hPrefix(c, s));
          kex.free();
          final why = 'tcId ${v['tcId']} ${v['comment']}';
          if (v['result'] == 'invalid' ||
              (v['result'] == 'acceptable' && rc != hscOk)) {
            expect(rc, hscErrPeerKey, reason: why);
            continue;
          }
          expect(rc, hscOk, reason: why);
          final k = _mpint(_h(v['shared']));
          expect(h, dartH(t, c, s, k), reason: why);
        }
      }
    });
  }

  for (final (file, alg) in [
    ('ecdsa_secp256r1_sha256_p1363_test.json', sigP256),
    ('ecdsa_secp384r1_sha384_p1363_test.json', sigP384),
    ('ecdsa_secp521r1_sha512_p1363_test.json', sigP521),
    ('ed25519_test.json', sigEd25519),
  ]) {
    test('Wycheproof $file: result matches hsc_verify', () {
      for (final g in _groups('$_wy/$file')) {
        final pk = g['publicKey'] as Map<String, dynamic>;
        final pub = _h(alg == sigEd25519 ? pk['pk'] : pk['uncompressed']);
        for (final v in _tests(g)) {
          final rc = hsc.verify(alg, pub, _h(v['sig']), _h(v['msg']));
          final why = 'tcId ${v['tcId']} ${v['comment']}';
          switch (v['result']) {
            case 'valid':
              expect(rc, hscOk, reason: why);
            case 'invalid':
              expect(rc, hscErrSig, reason: why);
            default:
              expect(rc, anyOf(hscOk, hscErrSig), reason: why);
          }
        }
      }
    });
  }
}
