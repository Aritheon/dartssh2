/// The `test-vectors` build of helix_ssh_crypto (plan D2): fixed kex keys and
/// fixed padding. Built by the tests, never by the hook (CONTRACT §7), into
/// `.dart_tool/hsc_test_vectors/` (debug profile) and opened with
/// [DynamicLibrary.open]. Every call of a fixed-key test goes to this one
/// library; it never mixes with the production `@Native` asset.
library;

import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/ssh_kex_utils.dart';
import 'package:ffi/ffi.dart';

import '../../../hook/rust_toolchain_env.dart';

const hscOk = 0, hscErrPeerKey = 4, hscErrSig = 5;
const kexHybrid = 1, kexX25519 = 2, kexP256 = 3, kexP384 = 4, kexP521 = 5;
const kexDh14 = 6;
const sigEd25519 = 1, sigP256 = 2, sigP384 = 3, sigP521 = 4;

/// `HSC_KEX_*` for each kex the library implements.
const hscKexIds = {
  SSHKexType.mlkem768x25519Sha256: kexHybrid,
  SSHKexType.x25519: kexX25519,
  SSHKexType.nistp256: kexP256,
  SSHKexType.nistp384: kexP384,
  SSHKexType.nistp521: kexP521,
  SSHKexType.dh14Sha256: kexDh14,
};

int hscCipherId(SSHCipherType c) => c == SSHCipherType.aes128ctr ? 1 : 2;
int hscMacId(SSHMacType m) => switch (m) {
  SSHMacType.hmacSha256 => 1,
  SSHMacType.hmacSha512 => 2,
  SSHMacType.hmacSha256Etm => 3,
  _ => 4,
};

/// Fixed transcript fields shared by the native prefix and the Dart H.
final hCi = Uint8List.fromList(List.generate(40, (i) => i));
final hSi = Uint8List.fromList(List.generate(40, (i) => 200 - i));
final hKs = Uint8List.fromList(List.generate(51, (i) => i * 3));

Uint8List hPrefix(Uint8List clientPub, Uint8List serverPub) =>
    SSHKexUtils.exchangeHashPrefix(
      clientVersion: 'SSH-2.0-client',
      serverVersion: 'SSH-2.0-server',
      clientKexInit: hCi,
      serverKexInit: hSi,
      hostKey: hKs,
      clientPublicKey: clientPub,
      serverPublicKey: serverPub,
    );

/// Dart H; [k] is K exactly as hashed (mpint, or string for the hybrid).
Uint8List dartH(SSHKexType t, Uint8List cPub, Uint8List sPub, Uint8List k) =>
    SSHKexUtils.computeExchangeHash(
      digest: t.createDigest(),
      clientVersion: 'SSH-2.0-client',
      serverVersion: 'SSH-2.0-server',
      clientKexInit: hCi,
      serverKexInit: hSi,
      hostKey: hKs,
      clientPublicKey: cPub,
      serverPublicKey: sPub,
      sharedSecret: k,
    );

typedef _P = Pointer<Uint8>;
typedef _H = Pointer<Void>;

/// Scratch buffers: one input, one output, both larger than any packet.
const _cap = 300000;

final class Hsc {
  Hsc._(DynamicLibrary l)
    : _init = l.lookupFunction<Int32 Function(), int Function()>('hsc_init'),
      _kexNew = l
          .lookupFunction<
            Int32 Function(
              Uint32,
              _P,
              Size,
              Pointer<_H>,
              _P,
              Size,
              Pointer<Size>,
            ),
            int Function(int, _P, int, Pointer<_H>, _P, int, Pointer<Size>)
          >('hsc_test_kex_new_with_keys'),
      _kexFinish = l
          .lookupFunction<
            Int32 Function(_H, _P, Size, _P, Size, _P, Size, Pointer<Size>),
            int Function(_H, _P, int, _P, int, _P, int, Pointer<Size>)
          >('hsc_kex_finish'),
      _kexDerive = l
          .lookupFunction<
            Int32 Function(
              _H,
              _P,
              Size,
              Uint32,
              Uint32,
              Uint32,
              Uint32,
              Pointer<_H>,
              Pointer<_H>,
            ),
            int Function(
              _H,
              _P,
              int,
              int,
              int,
              int,
              int,
              Pointer<_H>,
              Pointer<_H>,
            )
          >('hsc_kex_derive'),
      _kexFree = l.lookupFunction<Void Function(_H), void Function(_H)>(
        'hsc_kex_free',
      ),
      _seal = l
          .lookupFunction<
            Int32 Function(_H, Uint32, _P, Size, _P, Size, Pointer<Size>),
            int Function(_H, int, _P, int, _P, int, Pointer<Size>)
          >('hsc_dir_seal'),
      _openLen = l
          .lookupFunction<
            Int32 Function(_H, _P, Size, Pointer<Uint32>),
            int Function(_H, _P, int, Pointer<Uint32>)
          >('hsc_dir_open_len'),
      _open = l
          .lookupFunction<
            Int32 Function(_H, Uint32, _P, Size, _P, Size, Pointer<Size>),
            int Function(_H, int, _P, int, _P, int, Pointer<Size>)
          >('hsc_dir_open'),
      _dirFree = l.lookupFunction<Void Function(_H), void Function(_H)>(
        'hsc_dir_free',
      ),
      _setPadding = l
          .lookupFunction<Int32 Function(_H, Uint8), int Function(_H, int)>(
            'hsc_test_dir_set_padding',
          ),
      _verify = l
          .lookupFunction<
            Int32 Function(Uint32, _P, Size, _P, Size, _P, Size),
            int Function(int, _P, int, _P, int, _P, int)
          >('hsc_verify') {
    final rc = _init();
    if (rc != hscOk) throw StateError('hsc_init (test-vectors) = $rc');
  }

  static Hsc? _instance;

  /// Builds (incrementally) and opens the test-vectors library, once per
  /// isolate.
  static Hsc load() => _instance ??= Hsc._(DynamicLibrary.open(_build()));

  final int Function() _init;
  final int Function(int, _P, int, Pointer<_H>, _P, int, Pointer<Size>) _kexNew;
  final int Function(_H, _P, int, _P, int, _P, int, Pointer<Size>) _kexFinish;
  final int Function(_H, _P, int, int, int, int, int, Pointer<_H>, Pointer<_H>)
  _kexDerive;
  final void Function(_H) _kexFree, _dirFree;
  final int Function(_H, int, _P, int, _P, int, Pointer<Size>) _seal, _open;
  final int Function(_H, _P, int, Pointer<Uint32>) _openLen;
  final int Function(_H, int) _setPadding;
  final int Function(int, _P, int, _P, int, _P, int) _verify;

  // ponytail: process-lifetime scratch, never freed; a test isolate is short.
  final _in = malloc<Uint8>(_cap), _in2 = malloc<Uint8>(_cap);
  final _out = malloc<Uint8>(_cap), _len = malloc<Size>();
  final _h1 = malloc<_H>(), _h2 = malloc<_H>(), _u32 = malloc<Uint32>();

  _P _put(_P p, List<int> b) {
    p.asTypedList(b.length).setAll(0, b);
    return p;
  }

  Uint8List _take(int n) => Uint8List.fromList(_out.asTypedList(n));

  /// `hsc_test_kex_new_with_keys`; throws on a non-OK return.
  TvKex kexNew(int alg, Uint8List priv) {
    final rc = _kexNew(
      alg,
      _put(_in, priv),
      priv.length,
      _h1,
      _out,
      _cap,
      _len,
    );
    if (rc != hscOk) throw StateError('kex_new_with_keys($alg) = $rc');
    return TvKex._(this, _h1.value, _take(_len.value));
  }

  int verify(int alg, List<int> pub, List<int> sig, List<int> msg) {
    final m = malloc<Uint8>(msg.length + 1);
    try {
      return _verify(
        alg,
        _put(_in, pub),
        pub.length,
        _put(_in2, sig),
        sig.length,
        _put(m, msg),
        msg.length,
      );
    } finally {
      malloc.free(m);
    }
  }
}

final class TvKex {
  TvKex._(this._l, this._h, this.clientPub);
  final Hsc _l;
  final _H _h;
  final Uint8List clientPub;

  /// `hsc_kex_finish`: (rc, H or null).
  (int, Uint8List?) finish(Uint8List serverPub, Uint8List prefix) {
    final l = _l;
    final rc = l._kexFinish(
      _h,
      l._put(l._in, serverPub),
      serverPub.length,
      l._put(l._in2, prefix),
      prefix.length,
      l._out,
      _cap,
      l._len,
    );
    return (rc, rc == hscOk ? l._take(l._len.value) : null);
  }

  /// `hsc_kex_derive` with the same pair both ways: (tx, rx).
  (TvDir, TvDir) derive(Uint8List sid, SSHCipherType c, SSHMacType m) {
    final l = _l;
    final rc = l._kexDerive(
      _h,
      l._put(l._in, sid),
      sid.length,
      hscCipherId(c),
      hscMacId(m),
      hscCipherId(c),
      hscMacId(m),
      l._h1,
      l._h2,
    );
    if (rc != hscOk) throw StateError('kex_derive = $rc');
    return (TvDir._(l, l._h1.value), TvDir._(l, l._h2.value));
  }

  void free() => _l._kexFree(_h);
}

final class TvDir {
  TvDir._(this._l, this._h);
  final Hsc _l;
  final _H _h;

  void setPadding(int byte) {
    final rc = _l._setPadding(_h, byte);
    if (rc != hscOk) throw StateError('set_padding = $rc');
  }

  Uint8List seal(int seq, Uint8List payload) {
    final l = _l;
    final rc = l._seal(
      _h,
      seq,
      l._put(l._in, payload),
      payload.length,
      l._out,
      _cap,
      l._len,
    );
    if (rc != hscOk) throw StateError('dir_seal = $rc');
    return l._take(l._len.value);
  }

  /// `hsc_dir_open_len` then `hsc_dir_open`: (rc, payload or null).
  (int, Uint8List?) open(int seq, Uint8List wire) {
    final l = _l;
    final p = l._put(l._in, wire);
    var rc = l._openLen(_h, p, wire.length, l._u32);
    if (rc != hscOk) return (rc, null);
    rc = l._open(_h, seq, p, wire.length, l._out, _cap, l._len);
    return (rc, rc == hscOk ? l._take(l._len.value) : null);
  }

  void free() => _l._dirFree(_h);
}

String _build() {
  final root = Directory.current.path;
  final crate = '$root/native/helix_ssh_crypto';
  final channel = pinnedChannel(
    File('$crate/rust-toolchain.toml').readAsStringSync(),
  );
  final env = rustToolchainEnv(
    pathVar: Platform.environment['PATH'] ?? '',
    home: Platform.environment['HOME'],
    channel: channel,
    hostTriple: hostTripleFor(Abi.current().toString()),
    crateDir: crate,
    fileExists: (p) => File(p).existsSync(),
    dirExists: (p) => Directory(p).existsSync(),
    resolveLinks: (p) => File(p).resolveSymbolicLinksSync(),
  );
  final target = '$root/.dart_tool/hsc_test_vectors';
  final r = Process.runSync(
    '${env['CARGO_HOME']}/bin/cargo',
    [
      'build',
      '--features',
      'test-vectors',
      '--manifest-path',
      '$crate/Cargo.toml',
      '--target-dir',
      target,
    ],
    workingDirectory: crate,
    environment: {...env, 'RUSTUP_TOOLCHAIN': channel},
  );
  if (r.exitCode != 0) {
    throw StateError('cargo build --features test-vectors:\n${r.stderr}');
  }
  final ext = Platform.isMacOS
      ? 'dylib'
      : Platform.isWindows
      ? 'dll'
      : 'so';
  final name = Platform.isWindows ? 'helix_ssh_crypto' : 'libhelix_ssh_crypto';
  return '$target/debug/$name.$ext';
}
