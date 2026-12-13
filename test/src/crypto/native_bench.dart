// AOT speed bench for the native packet engine (Task 7 Gate 7; spec §3, R7).
// Not a test (no `_test.dart` suffix). Build and run:
//   heavy.sh fl.sh 3.47.9 dart build cli -t test/src/crypto/native_bench.dart -o build/bench
//   heavy.sh build/bench/bundle/bin/native_bench --mib 256
// Rows match the baseline's BULK format: N packets x 32768 B payload, MiB/s of
// payload. Keys come from a real in-process kex: NativeKex(x25519) on the
// client, the server side in Dart. Receive input is sealed by a Dart
// reference engine with keys B/D/F (outside the timing); send output is
// checked by Dart-opening a sample (outside the timing).
// ponytail: Dart "before" numbers are the spec §3 baseline file, not re-run.
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/crypto/hsc_ffi.dart';
import 'package:dartssh2/src/crypto/ssh_native_crypto.dart';
import 'package:dartssh2/src/kex/kex_x25519.dart';
import 'package:dartssh2/src/ssh_kex_utils.dart';
import 'package:dartssh2/src/utils/list.dart';
import 'package:pointycastle/export.dart';

const _payloadLen = 32768;

void main(List<String> args) {
  final i = args.indexOf('--mib');
  final mib = i >= 0 ? int.parse(args[i + 1]) : 256;
  final n = mib * 1024 * 1024 ~/ _payloadLen;
  final payload = randomBytes(_payloadLen);
  print(
    '# native_bench  dart ${Platform.version.split(' ').first}  '
    '${Platform.operatingSystem} cpus=${Platform.numberOfProcessors}  '
    'payload=$_payloadLen B  mib=$mib',
  );
  print(
    '# BULK: $n packets x $_payloadLen B payload = $mib MiB per row; '
    'MiB/s counts payload bytes; provider native (hsc_dir via NativeDir)',
  );
  const ciphers = [SSHCipherType.aes128ctr, SSHCipherType.aes256ctr];
  const macs = [
    SSHMacType.hmacSha256Etm,
    SSHMacType.hmacSha512Etm,
    SSHMacType.hmacSha256,
    SSHMacType.hmacSha512,
  ];
  for (final c in ciphers) {
    for (final m in macs) {
      _send(c, m, n, payload);
      _receive(c, m, n, payload);
    }
  }
  _r7(payload);
}

/// One client kex against a Dart server; returns the native dirs and K, H.
(NativeDir, NativeDir, Uint8List, Uint8List) _kex(
  SSHCipherType c,
  SSHMacType m,
) {
  final ci = randomBytes(40), si = randomBytes(40), ks = randomBytes(51);
  final kex = NativeKex(SSHKexType.x25519);
  final cPub = kex.clientPublic;
  final server = SSHKexX25519();
  final k = SSHKexUtils.encodeMpint(server.computeSecret(cPub));
  final h = kex.finish(
    server.publicKey,
    SSHKexUtils.exchangeHashPrefix(
      clientVersion: 'SSH-2.0-client',
      serverVersion: 'SSH-2.0-server',
      clientKexInit: ci,
      serverKexInit: si,
      hostKey: ks,
      clientPublicKey: cPub,
      serverPublicKey: server.publicKey,
    ),
  );
  final dartH = SSHKexUtils.computeExchangeHash(
    digest: SSHKexType.x25519.createDigest(),
    clientVersion: 'SSH-2.0-client',
    serverVersion: 'SSH-2.0-server',
    clientKexInit: ci,
    serverKexInit: si,
    hostKey: ks,
    clientPublicKey: cPub,
    serverPublicKey: server.publicKey,
    sharedSecret: k,
  );
  if (!_eq(h, dartH)) throw StateError('native H != Dart H');
  final (tx, rx) = kex.derive(h, c, m, c, m);
  kex.free();
  return (tx, rx, k, h);
}

void _send(SSHCipherType c, SSHMacType m, int n, Uint8List payload) {
  final (tx, rx, k, h) = _kex(c, m);
  // Check a sample with the Dart reference (keys A/C/E), outside the timing.
  final ref = _RefDir(k, h, c, m, c2s: true);
  const sample = 16;
  for (var s = 0; s < sample; s++) {
    if (!_eq(ref.open(s, tx.seal(s, payload)), payload)) {
      throw StateError('send ${c.name}+${m.name}: Dart open mismatch at $s');
    }
  }
  final sw = Stopwatch()..start();
  for (var s = sample; s < sample + n; s++) {
    tx.seal(s, payload);
  }
  sw.stop();
  _row(c, m, 'send', n, sw);
  tx.free();
  rx.free();
}

void _receive(SSHCipherType c, SSHMacType m, int n, Uint8List payload) {
  final (tx, rx, k, h) = _kex(c, m);
  final ref = _RefDir(k, h, c, m, c2s: false); // keys B/D/F
  final wires = [for (var s = 0; s < n; s++) ref.seal(s, payload)];
  final head = rx.isEtm ? 4 : 16;
  final sw = Stopwatch()..start();
  for (var s = 0; s < n; s++) {
    final w = wires[s];
    final len = rx.openLength(Uint8List.sublistView(w, 0, head))!;
    if (4 + len + rx.macLength != w.length) throw StateError('length');
    if (!_eq(rx.open(s, w), payload)) {
      throw StateError('receive ${c.name}+${m.name}: payload mismatch at $s');
    }
  }
  sw.stop();
  _row(c, m, 'receive', n, sw);
  tx.free();
  rx.free();
}

void _row(SSHCipherType c, SSHMacType m, String dir, int n, Stopwatch sw) {
  final mibs = n * _payloadLen / (1024 * 1024) / (sw.elapsedMicroseconds / 1e6);
  final name = '${c.name} + ${m.name}'.padRight(44);
  print(
    'BULK | $name | ${dir.padRight(7)} | '
    '${mibs.toStringAsFixed(1).padLeft(8)} MiB/s | ${sw.elapsedMilliseconds} ms',
  );
}

/// R7: how long one leaf seal call (and the facade around it) holds the
/// mutator, 32 KiB payload, aes128-ctr + hmac-sha2-256-etm.
void _r7(Uint8List payload) {
  const iters = 4096, warm = 256;
  final (tx, rx, _, _) = _kex(
    SSHCipherType.aes128ctr,
    SSHMacType.hmacSha256Etm,
  );
  final cap = hscDirSealedLen(tx.handle, payload.length);
  final out = Uint8List(cap), outLen = Uint64List(1);
  final leaf = <double>[], facade = <double>[];
  final sw = Stopwatch();
  final tick = 1e6 / Stopwatch().frequency;
  var seq = 0;
  for (var j = 0; j < warm + iters; j++) {
    sw
      ..reset()
      ..start();
    final rc = hscDirSeal(
      tx.handle,
      seq++,
      payload.address,
      payload.length,
      out.address,
      cap,
      outLen.address.cast<Size>(),
    );
    sw.stop();
    if (rc != 0) throw StateError('hsc_dir_seal rc=$rc');
    if (j >= warm) leaf.add(sw.elapsedTicks * tick);
    sw
      ..reset()
      ..start();
    tx.seal(seq++, payload);
    sw.stop();
    if (j >= warm) facade.add(sw.elapsedTicks * tick);
  }
  for (final (label, xs) in [
    ('hsc_dir_seal leaf call', leaf),
    ('NativeDir.seal (alloc + leaf)', facade),
  ]) {
    xs.sort();
    print(
      'R7   | ${label.padRight(30)} 32 KiB | median '
      '${xs[xs.length ~/ 2].toStringAsFixed(1)} us | p99 '
      '${xs[(xs.length * 99) ~/ 100].toStringAsFixed(1)} us | n=$iters',
    );
  }
  tx.free();
  rx.free();
}

bool _eq(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  for (var j = 0; j < a.length; j++) {
    if (a[j] != b[j]) return false;
  }
  return true;
}

/// Dart reference packet engine (same construction as the differential
/// test's oracle) for one direction.
final class _RefDir {
  _RefDir(
    Uint8List k,
    Uint8List h,
    SSHCipherType c,
    SSHMacType m, {
    required bool c2s,
  }) : etm = m.isEtm,
       enc = c.createCipher(
         _key(
           k,
           h,
           c2s ? SSHDeriveKeyType.clientKey : SSHDeriveKeyType.serverKey,
           c.keySize,
         ),
         _key(
           k,
           h,
           c2s ? SSHDeriveKeyType.clientIV : SSHDeriveKeyType.serverIV,
           c.ivSize,
         ),
         forEncryption: true,
       ),
       mac = m.createMac(
         _key(
           k,
           h,
           c2s ? SSHDeriveKeyType.clientMacKey : SSHDeriveKeyType.serverMacKey,
           m.keySize,
         ),
       );

  static Uint8List _key(Uint8List k, Uint8List h, SSHDeriveKeyType t, int n) =>
      SSHKexUtils.deriveKey(
        digest: SSHKexType.x25519.createDigest(),
        sharedSecret: k,
        exchangeHash: h,
        keyType: t,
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

  Uint8List seal(int seq, Uint8List payload) {
    var pad = 16 - ((etm ? 1 : 5) + payload.length) % 16;
    if (pad < 4) pad += 16;
    final end = 4 + 1 + payload.length + pad;
    final out = Uint8List(end + mac.macSize);
    ByteData.sublistView(out).setUint32(0, end - 4);
    out[4] = pad;
    out.setAll(5, payload);
    if (etm) {
      _ctr(out, 4, end);
      _mac(seq, out, end);
    } else {
      _mac(seq, out, end);
      _ctr(out, 0, end);
    }
    return out;
  }

  /// Decrypts and authenticates one packet; returns its payload.
  Uint8List open(int seq, Uint8List wire) {
    final b = Uint8List.fromList(wire);
    if (!etm) _ctr(b, 0, 16);
    final end = 4 + ByteData.sublistView(b).getUint32(0);
    if (etm) {
      _mac(seq, b, end);
      _ctr(b, 4, end);
    } else {
      _ctr(b, 16, end);
      _mac(seq, b, end);
    }
    if (!_eq(Uint8List.sublistView(b, end), Uint8List.sublistView(wire, end))) {
      throw StateError('MAC mismatch at seq $seq');
    }
    return Uint8List.sublistView(b, 5, end - b[4]);
  }
}
