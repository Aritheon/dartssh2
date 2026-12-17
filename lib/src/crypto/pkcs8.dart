import 'dart:typed_data';

import 'package:dartssh2/src/utils/bigint.dart';

// Minimal DER writer for the three PKCS#8 shapes hsc_key_import takes. The
// result is one buffer, written once; every temporary holding private bytes
// (encoded integers, the padded EC scalar) is zero-filled before returning.
// An OCTET STRING wrapping DER is a node with children, so nothing is
// encoded twice.
// The caller owns the result and must zero it (nativeSign does).

const _int = 0x02, _bits = 0x03, _octets = 0x04, _null = 0x05, _oid = 0x06;
const _seq = 0x30, _ctx1 = 0xa1;

final _oidEd25519 = Uint8List.fromList([0x2b, 0x65, 0x70]);
final _oidEcPublicKey = Uint8List.fromList([
  0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, //
]);
final _oidRsa = Uint8List.fromList([
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, //
]);
final _curves = {
  'nistp256': (
    32,
    Uint8List.fromList([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
  ),
  'nistp384': (48, Uint8List.fromList([0x2b, 0x81, 0x04, 0x00, 0x22])),
  'nistp521': (66, Uint8List.fromList([0x2b, 0x81, 0x04, 0x00, 0x23])),
};

class _Der {
  final int tag;
  final Uint8List? bytes;
  final List<_Der> kids;
  late final int contentLength =
      bytes?.length ?? kids.fold(0, (a, k) => a + k.size);

  _Der(this.tag, this.kids) : bytes = null;
  _Der.leaf(this.tag, Uint8List this.bytes) : kids = const [];

  int get size => 1 + _lengthOfLength(contentLength) + contentLength;

  int write(Uint8List out, int o) {
    out[o++] = tag;
    final n = contentLength, ll = _lengthOfLength(n);
    if (ll == 1) {
      out[o++] = n;
    } else {
      out[o++] = 0x80 | (ll - 1);
      for (var i = ll - 2; i >= 0; i--) {
        out[o++] = (n >> (8 * i)) & 0xff;
      }
    }
    final b = bytes;
    if (b != null) {
      out.setRange(o, o + b.length, b);
      return o + b.length;
    }
    for (final k in kids) {
      o = k.write(out, o);
    }
    return o;
  }

  static int _lengthOfLength(int n) {
    if (n < 0x80) return 1;
    var ll = 1;
    for (var x = n; x > 0; x >>= 8) {
      ll++;
    }
    return ll;
  }
}

class _Writer {
  final _secrets = <Uint8List>[];

  _Der integer(BigInt v) => _Der.leaf(_int, _secret(encodeBigInt(v)));

  Uint8List _secret(Uint8List b) {
    _secrets.add(b);
    return b;
  }

  Uint8List finish(_Der root) {
    final out = Uint8List(root.size);
    root.write(out, 0);
    for (final s in _secrets) {
      s.fillRange(0, s.length, 0);
    }
    return out;
  }
}

_Der _algorithm(Uint8List oid, [_Der? param]) =>
    _Der(_seq, [_Der.leaf(_oid, oid), ?param]);

final _zero = Uint8List(1);

/// RFC 8410 OneAsymmetricKey for an Ed25519 [seed] (32 bytes).
Uint8List ed25519Pkcs8(Uint8List seed) {
  if (seed.length != 32) throw ArgumentError('Ed25519 seed must be 32 bytes');
  return _Writer().finish(
    _Der(_seq, [
      _Der.leaf(_int, _zero),
      _algorithm(_oidEd25519),
      _Der(_octets, [_Der.leaf(_octets, seed)]),
    ]),
  );
}

/// RFC 5208 / RFC 5915 PKCS#8 for an EC key on [curveId] (`nistp256`,
/// `nistp384`, `nistp521`) with scalar [d] and public point [q] (SEC1).
Uint8List ecPkcs8(String curveId, BigInt d, Uint8List q) {
  final (field, curveOid) =
      _curves[curveId] ?? (throw ArgumentError('Unsupported curve'));
  if (d.isNegative || d.bitLength > 8 * field) {
    throw ArgumentError('EC scalar out of range');
  }
  final w = _Writer();
  final raw = encodeBigIntAsUnsigned(d);
  final padded = Uint8List(field);
  final n = raw.length > field ? field : raw.length;
  padded.setRange(field - n, field, raw, raw.length - n);
  raw.fillRange(0, raw.length, 0);
  w._secret(padded);
  final point = Uint8List(q.length + 1)..setRange(1, q.length + 1, q);
  final ecPrivateKey = _Der(_seq, [
    _Der.leaf(_int, Uint8List.fromList([1])),
    _Der.leaf(_octets, padded),
    _Der(_ctx1, [_Der.leaf(_bits, point)]),
  ]);
  return w.finish(
    _Der(_seq, [
      _Der.leaf(_int, _zero),
      _algorithm(_oidEcPublicKey, _Der.leaf(_oid, curveOid)),
      _Der(_octets, [ecPrivateKey]),
    ]),
  );
}

/// RFC 8017 RSAPrivateKey wrapped in PKCS#8 (`rsaEncryption`). The CRT
/// values are recomputed from [d], [p] and [q], whatever the source file had.
Uint8List rsaPkcs8(BigInt n, BigInt e, BigInt d, BigInt p, BigInt q) {
  final w = _Writer();
  final one = BigInt.one;
  final rsaPrivateKey = _Der(_seq, [
    _Der.leaf(_int, _zero),
    for (final v in [
      n,
      e,
      d,
      p,
      q,
      d % (p - one),
      d % (q - one),
      q.modInverse(p),
    ])
      w.integer(v),
  ]);
  return w.finish(
    _Der(_seq, [
      _Der.leaf(_int, _zero),
      _algorithm(_oidRsa, _Der.leaf(_null, Uint8List(0))),
      _Der(_octets, [rsaPrivateKey]),
    ]),
  );
}
