// Fixed-key differential (plan Task 5, D2): the test-vectors build of
// helix_ssh_crypto against the fork's Dart crypto, byte for byte.
@Timeout(Duration(minutes: 5))
library;

import 'dart:math';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/kex/kex_dh.dart';
import 'package:dartssh2/src/kex/kex_nist.dart';
import 'package:dartssh2/src/kex/kex_x25519.dart';
import 'package:dartssh2/src/kex/mlkem768.dart';
import 'package:dartssh2/src/ssh_kex.dart';
import 'package:dartssh2/src/ssh_kex_utils.dart';
import 'package:dartssh2/src/ssh_message.dart';
import 'package:dartssh2/src/utils/bigint.dart';
import 'package:pinenacl/tweetnacl.dart';
import 'package:pointycastle/export.dart';
import 'package:test/test.dart';

import 'hsc_test_vectors_lib.dart';

/// Cases per (cipher, MAC) pair on the hybrid kex; the other kexes run
/// [_perPairOther] each (their KDF digest differs: SHA-384/512 for P-384/521).
const _perPairHybrid = 10000, _perPairOther = 100;

final _rnd = Random(20261213);
Uint8List _bytes(int n) =>
    Uint8List.fromList(List.generate(n, (_) => _rnd.nextInt(256)));
final _pool = _bytes(65536);

final _pairs = [
  for (final c in [SSHCipherType.aes128ctr, SSHCipherType.aes256ctr])
    for (final m in [
      SSHMacType.hmacSha256,
      SSHMacType.hmacSha512,
      SSHMacType.hmacSha256Etm,
      SSHMacType.hmacSha512Etm,
    ])
      (c, m),
];

const _edges = [
  1, 2, 3, 4, 10, 11, 12, 13, 14, 15, 16, 17, 26, 27, 28, 29, 30, 31, 32, 33, //
  255, 256, 4095, 4096, 32767, 32768,
];

int _size(int i) => i < _edges.length
    ? _edges[i]
    : min(32768, exp(_rnd.nextDouble() * log(32769)).floor()).clamp(1, 32768);

/// A fixed client private key in the library's format, and the client public
/// value Dart computes from it.
(Uint8List, Uint8List) _fixedClient(SSHKexType t) {
  Uint8List scalar(int n) => _bytes(n)..[0] = n == 66 ? 0x01 : 0x10;
  switch (t) {
    case SSHKexType.x25519:
      final d = _bytes(32), pub = Uint8List(32);
      TweetNaCl.crypto_scalarmult_base(pub, d);
      return (d, pub);
    case SSHKexType.dh14Sha256:
      final x = scalar(32), dh = SSHKexDH.group14();
      final e = dh.g.modPow(decodeBigIntWithSign(1, x), dh.p);
      return (x, encodeBigIntAsUnsigned(e));
    case SSHKexType.mlkem768x25519Sha256:
      final (ek, dk) = const PqcryptoMlKem768().keyGenInternal(
        _bytes(32),
        _bytes(32),
      );
      final x = _bytes(32), pub = Uint8List(32);
      TweetNaCl.crypto_scalarmult_base(pub, x);
      return (
        Uint8List.fromList([...dk, ...x]),
        Uint8List.fromList([...ek, ...pub]),
      );
    default:
      final (curve, n) = switch (t) {
        SSHKexType.nistp256 => ('secp256r1', 32),
        SSHKexType.nistp384 => ('secp384r1', 48),
        _ => ('secp521r1', 66),
      };
      final d = scalar(n);
      final q = ECDomainParameters(curve).G * decodeBigIntWithSign(1, d);
      return (d, q!.getEncoded(false));
  }
}

/// Dart server for [t]: (server value sent to native, Q_S/f as hashed, K).
(Uint8List, Uint8List, Uint8List) _server(SSHKexType t, Uint8List cPub) {
  switch (t) {
    case SSHKexType.dh14Sha256:
      final s = SSHKexDH.group14();
      final k = s.computeSecret(decodeBigIntWithSign(1, cPub));
      return (
        encodeBigIntAsUnsigned(s.e),
        encodeBigInt(s.e),
        SSHKexUtils.encodeMpint(k),
      );
    case SSHKexType.mlkem768x25519Sha256:
      final ek = Uint8List.sublistView(cPub, 0, 1184);
      final (ct, kPq) = const PqcryptoMlKem768().encapsInternal(ek, _bytes(32));
      final priv = _bytes(32), pub = Uint8List(32), kCl = Uint8List(32);
      TweetNaCl.crypto_scalarmult_base(pub, priv);
      TweetNaCl.crypto_scalarmult(kCl, priv, Uint8List.sublistView(cPub, 1184));
      final k = SHA256Digest().process(Uint8List.fromList([...kPq, ...kCl]));
      final s = Uint8List.fromList([...ct, ...pub]);
      return (s, s, (SSHMessageWriter()..writeString(k)).takeBytes());
    default:
      final SSHKexECDH s = switch (t) {
        SSHKexType.x25519 => SSHKexX25519(),
        SSHKexType.nistp256 => SSHKexNist.p256(),
        SSHKexType.nistp384 => SSHKexNist.p384(),
        _ => SSHKexNist.p521(),
      };
      final k = SSHKexUtils.encodeMpint(s.computeSecret(cPub));
      return (s.publicKey, s.publicKey, k);
  }
}

/// One fixed-key kex: asserts native client_pub and H against Dart, returns
/// (K, H, kex).
(Uint8List, Uint8List, TvKex) _kex(Hsc hsc, SSHKexType t) {
  final (priv, dartPub) = _fixedClient(t);
  final kex = hsc.kexNew(hscKexIds[t]!, priv);
  expect(kex.clientPub, dartPub, reason: '${t.name} client_pub');
  final (sWire, sHashed, k) = _server(t, kex.clientPub);
  final cHashed = t == SSHKexType.dh14Sha256
      ? encodeBigInt(decodeBigIntWithSign(1, kex.clientPub))
      : kex.clientPub;
  final (rc, h) = kex.finish(sWire, hPrefix(cHashed, sHashed));
  expect(rc, hscOk, reason: '${t.name} finish');
  expect(h, dartH(t, cHashed, sHashed, k), reason: '${t.name} H');
  return (k, h!, kex);
}

final class _RefDir {
  _RefDir(
    SSHKexType t,
    Uint8List k,
    Uint8List h,
    SSHCipherType c,
    SSHMacType m, {
    required bool c2s,
  }) : etm = m.isEtm,
       enc = c.createCipher(
         _key(
           t,
           k,
           h,
           c2s ? SSHDeriveKeyType.clientKey : SSHDeriveKeyType.serverKey,
           c.keySize,
         ),
         _key(
           t,
           k,
           h,
           c2s ? SSHDeriveKeyType.clientIV : SSHDeriveKeyType.serverIV,
           c.ivSize,
         ),
         forEncryption: true,
       ),
       mac = m.createMac(
         _key(
           t,
           k,
           h,
           c2s ? SSHDeriveKeyType.clientMacKey : SSHDeriveKeyType.serverMacKey,
           m.keySize,
         ),
       );

  static Uint8List _key(
    SSHKexType t,
    Uint8List k,
    Uint8List h,
    SSHDeriveKeyType type,
    int n,
  ) => SSHKexUtils.deriveKey(
    digest: t.createDigest(),
    sharedSecret: k,
    exchangeHash: h,
    keyType: type,
    sessionId: h,
    keySize: n,
  );

  final bool etm;
  final BlockCipher enc;
  final Mac mac;
  final _seq = Uint8List(4);

  void _ctr(Uint8List b, int from, int to) {
    for (var o = from; o < to; o += 16) {
      enc.processBlock(b, o, b, o);
    }
  }

  void _mac(int seq, Uint8List b, int to) {
    ByteData.sublistView(_seq).setUint32(0, seq);
    mac
      ..reset()
      ..update(_seq, 0, 4)
      ..update(b, 0, to)
      ..doFinal(b, to);
  }

  /// Reference packet: uint32 len || padlen || payload || pad x padlen || MAC.
  Uint8List seal(int seq, Uint8List payload, int padByte) {
    var pad = 16 - ((etm ? 1 : 5) + payload.length) % 16;
    if (pad < 4) pad += 16;
    final end = 4 + 1 + payload.length + pad;
    final out = Uint8List(end + mac.macSize);
    ByteData.sublistView(out).setUint32(0, end - 4);
    out[4] = pad;
    out.setAll(5, payload);
    out.fillRange(5 + payload.length, end, padByte);
    if (etm) {
      _ctr(out, 4, end);
      _mac(seq, out, end);
    } else {
      _mac(seq, out, end);
      _ctr(out, 0, end);
    }
    return out;
  }

  /// Decrypts and authenticates a native packet; returns the plaintext
  /// `padlen || payload || padding`.
  Uint8List open(int seq, Uint8List wire) {
    final b = Uint8List.fromList(wire);
    final len = etm
        ? ByteData.sublistView(b).getUint32(0)
        : (() {
            _ctr(b, 0, 16);
            return ByteData.sublistView(b).getUint32(0);
          })();
    final end = 4 + len;
    expect(etm ? len % 16 : end % 16, 0, reason: 'alignment');
    final tag = Uint8List.sublistView(wire, end);
    if (etm) {
      _mac(seq, b, end);
      _ctr(b, 4, end);
    } else {
      _ctr(b, 16, end);
      _mac(seq, b, end);
    }
    expect(Uint8List.sublistView(b, end), tag, reason: 'MAC');
    return Uint8List.sublistView(b, 4, end);
  }
}

bool _eq(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

double _consecutiveFraction(List<Uint8List> paddings) {
  var pairs = 0, consecutive = 0;
  for (final p in paddings) {
    for (var i = 0; i + 1 < p.length; i++) {
      pairs++;
      if (p[i + 1] == (p[i] + 1) & 0xff) consecutive++;
    }
  }
  return consecutive / pairs;
}

void main() {
  late Hsc hsc;
  setUpAll(() => hsc = Hsc.load());

  for (final t in hscKexIds.keys) {
    final n = t == SSHKexType.mlkem768x25519Sha256
        ? _perPairHybrid
        : _perPairOther;
    group('${t.name}: fixed key', () {
      test('client_pub and H equal the Dart construction', () {
        _kex(hsc, t).$3.free();
      });

      for (final (c, m) in _pairs) {
        test('${c.name} + ${m.name}: seal == Dart reference, Dart opens '
            'natively ($n cases, seq wraps)', () {
          final (k, h, kex) = _kex(hsc, t);
          final (tx, rx) = kex.derive(h, c, m);
          kex.free();
          addTearDown(() {
            tx.free();
            rx.free();
          });
          tx.setPadding(0x5a);
          final refTx = _RefDir(t, k, h, c, m, c2s: true);
          final refRx = _RefDir(t, k, h, c, m, c2s: false);
          var seq = 0xffffffff - 7;
          for (var i = 0; i < n; i++) {
            final size = _size(i);
            final off = _rnd.nextInt(_pool.length - size);
            final payload = Uint8List.sublistView(_pool, off, off + size);
            final got = tx.seal(seq, payload);
            final want = refTx.seal(seq, payload, 0x5a);
            if (!_eq(got, want)) fail('case $i size $size seq $seq: seal');
            final wire = refRx.seal(seq, payload, _rnd.nextInt(256));
            final (rc, p) = rx.open(seq, wire);
            if (rc != hscOk || !_eq(p!, payload)) {
              fail('case $i size $size seq $seq: open rc $rc');
            }
            seq = (seq + 1) & 0xffffffff;
          }
        });
      }
    });
  }

  test('native random padding: 4..19 bytes, aligned, not a counter', () {
    final paddings = <Uint8List>[];
    for (final m in [SSHMacType.hmacSha256Etm, SSHMacType.hmacSha256]) {
      const t = SSHKexType.mlkem768x25519Sha256;
      final (k, h, kex) = _kex(hsc, t);
      final (tx, rx) = kex.derive(h, SSHCipherType.aes128ctr, m);
      kex.free();
      final ref = _RefDir(t, k, h, SSHCipherType.aes128ctr, m, c2s: true);
      for (var seq = 0; seq < 128; seq++) {
        final payload = _bytes(1 + _rnd.nextInt(200));
        final pt = ref.open(seq, tx.seal(seq, payload));
        final pad = pt[0];
        expect(pad, inInclusiveRange(4, 19));
        expect(Uint8List.sublistView(pt, 1, 1 + payload.length), payload);
        expect(pt.length, 1 + payload.length + pad);
        paddings.add(Uint8List.sublistView(pt, pt.length - pad));
      }
      tx.free();
      rx.free();
    }
    expect(paddings, hasLength(256));
    expect(_consecutiveFraction(paddings), lessThan(0.05));
  });
}
