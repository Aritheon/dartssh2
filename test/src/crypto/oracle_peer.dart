// Test helper: an in-memory SSH server built on the Dart crypto oracle, for
// driving a native-mode client SSHTransport end to end.
import 'dart:async';
import 'dart:io';
import 'dart:mirrors';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/kex/kex_dh.dart';
import 'package:dartssh2/src/kex/kex_nist.dart';
import 'package:dartssh2/src/kex/kex_x25519.dart';
import 'package:dartssh2/src/kex/mlkem768.dart';
import 'package:dartssh2/src/message/msg_kex_dh.dart'
    show SSH_Message_KexDH_Init;
import 'package:dartssh2/src/message/msg_kex_ecdh.dart'
    show SSH_Message_KexECDH_Init;
import 'package:dartssh2/src/ssh_kex.dart';
import 'package:dartssh2/src/ssh_kex_utils.dart';
import 'package:dartssh2/src/ssh_message.dart';
import 'package:dartssh2/src/utils/bigint.dart';
import 'package:dartssh2/src/utils/list.dart';
import 'package:pinenacl/tweetnacl.dart';
import 'package:pointycastle/export.dart';

/// One end of an in-memory socket pair. Records what it writes.
class PipeSocket implements SSHSocket {
  final _in = StreamController<Uint8List>();
  final _out = StreamController<List<int>>();
  final _done = Completer<void>();
  PipeSocket? _peer;

  /// Everything written to [sink], in order.
  final written = <Uint8List>[];
  var destroyed = false;

  /// Above 0, each write reaches the peer in chunks of at most this size.
  var chunkSize = 0;

  /// Rewrites each write before it is recorded and delivered.
  Uint8List Function(Uint8List bytes)? tamper;

  PipeSocket() {
    _out.stream.listen((data) {
      var bytes = Uint8List.fromList(data);
      bytes = tamper?.call(bytes) ?? bytes;
      written.add(bytes);
      final peer = _peer;
      if (peer == null) return;
      final step = chunkSize > 0 ? chunkSize : bytes.length;
      for (var i = 0; i < bytes.length && !peer._in.isClosed; i += step) {
        final end = i + step < bytes.length ? i + step : bytes.length;
        peer._in.add(Uint8List.sublistView(bytes, i, end));
      }
    });
  }

  /// A connected pair (client end, server end).
  static (PipeSocket, PipeSocket) pair() {
    final a = PipeSocket(), b = PipeSocket();
    a._peer = b;
    b._peer = a;
    return (a, b);
  }

  @override
  Stream<Uint8List> get stream => _in.stream;

  @override
  StreamSink<List<int>> get sink => _out.sink;

  @override
  Future<void> get done => _done.future;

  @override
  Future<void> close() async => destroy();

  @override
  void destroy() {
    destroyed = true;
    if (!_done.isCompleted) _done.complete();
    if (!_in.isClosed) unawaited(_in.close());
  }
}

final _lib = reflectClass(SSHTransport).owner as LibraryMirror;
Symbol _sym(String name) => MirrorSystem.getSymbol(name, _lib);

/// Reads a private field of [t] (test-only).
T transportField<T>(SSHTransport t, String name) =>
    reflect(t).getField(_sym(name)).reflectee as T;

void _set(SSHTransport t, String name, Object? value) =>
    reflect(t).setField(_sym(name), value);

/// Fixture host key for [type] (`test/fixtures/<alg>/ssh_host_*_key`).
SSHKeyPair fixtureHostKey(SSHHostkeyType type) {
  final path = switch (type) {
    SSHHostkeyType.ed25519 => 'ssh-ed25519/ssh_host_ed25519_key',
    SSHHostkeyType.ecdsa256 => 'ecdsa-sha2-nistp256/ssh_host_ecdsa_key',
    SSHHostkeyType.ecdsa384 => 'ecdsa-sha2-nistp384/ssh_host_ecdsa_key',
    SSHHostkeyType.ecdsa521 => 'ecdsa-sha2-nistp521/ssh_host_ecdsa_key',
    _ => throw ArgumentError('no fixture for $type'),
  };
  return SSHKeyPair.fromPem(
    File('test/fixtures/$path').readAsStringSync(),
  ).single;
}

/// A Dart-oracle SSH server ([server], `isServer: true, debugDartCrypto:
/// true`) on one end of a [PipeSocket] pair; connect a client transport to
/// [clientSocket]. The server offers exactly [kex], [hostkey], [cipher],
/// [mac]. It answers every KEXDH_INIT/ECDH_INIT (so a rekey round works too)
/// with Dart primitives, then sends NEWKEYS and applies its keys with the
/// transport's own Dart code.
class OraclePeer {
  final SSHKexType kex;
  final SSHHostkeyType hostkey;

  /// Test hooks for negative cases: rewrite the server's kex public value
  /// (for DH: f as minimal unsigned big-endian bytes) before it is sent, and
  /// flip the last byte of the host signature.
  final Uint8List Function(Uint8List serverPublic)? mutateServerPublic;
  final bool corruptSignature;

  /// DH only: the f to put on the wire instead of the real one (negative
  /// values, which [mutateServerPublic]'s unsigned bytes cannot express).
  final BigInt? overrideF;

  late final PipeSocket clientSocket;
  late final PipeSocket serverSocket;
  late final SSHTransport server;
  final SSHKeyPair _hostKey;

  /// H as the server computed it, for the latest kex round.
  Uint8List? serverExchangeHash;

  /// Number of key exchanges the server has answered.
  var kexRounds = 0;

  OraclePeer({
    required this.kex,
    required this.hostkey,
    SSHCipherType cipher = SSHCipherType.aes128ctr,
    SSHMacType mac = SSHMacType.hmacSha256,
    this.mutateServerPublic,
    this.corruptSignature = false,
    this.overrideF,
    void Function(Uint8List payload)? onPacket,
  }) : _hostKey = fixtureHostKey(hostkey) {
    final (c, s) = PipeSocket.pair();
    clientSocket = c;
    serverSocket = s;
    server = SSHTransport(
      serverSocket,
      isServer: true,
      debugDartCrypto: true,
      algorithms: SSHAlgorithms(
        kex: [kex],
        hostkey: [hostkey],
        cipher: [cipher],
        mac: [mac],
      ),
      onPacket: (payload) =>
          payload[0] == 30 ? _answerKex(payload) : onPacket?.call(payload),
    );
  }

  void _answerKex(Uint8List payload) {
    final Uint8List clientPub, clientHashed, serverPub, sharedSecret;
    if (kex == SSHKexType.dh14Sha256) {
      final e = SSH_Message_KexDH_Init.decode(payload).e;
      final dh = SSHKexDH.group14();
      clientPub = clientHashed = encodeBigInt(e);
      serverPub = encodeBigIntAsUnsigned(dh.e);
      sharedSecret = SSHKexUtils.encodeMpint(dh.computeSecret(e));
    } else {
      clientPub = clientHashed = SSH_Message_KexECDH_Init.decode(
        payload,
      ).ecdhPublicKey;
      (serverPub, sharedSecret) = kex == SSHKexType.mlkem768x25519Sha256
          ? _hybridServer(clientPub)
          : _ecdhServer(clientPub);
    }

    final sent = mutateServerPublic?.call(serverPub) ?? serverPub;
    final dh = kex == SSHKexType.dh14Sha256;
    final hostBlob = _hostKey.toPublicKey().encode();
    final h = SSHKexUtils.computeExchangeHash(
      digest: kex.createDigest(),
      clientVersion: transportField(server, '_remoteVersion'),
      serverVersion: transportField(server, '_localVersion'),
      clientKexInit: transportField(server, '_remoteKexInit'),
      serverKexInit: transportField(server, '_localKexInit'),
      hostKey: hostBlob,
      clientPublicKey: clientHashed,
      serverPublicKey: dh ? encodeBigInt(decodeBigIntWithSign(1, sent)) : sent,
      sharedSecret: sharedSecret,
    );
    final sig = _hostKey.sign(h).encode();
    if (corruptSignature) sig[sig.length - 1] ^= 1;

    // Built by hand: SSH_Message_KexECDH_Reply.encode writes Q_S before K_S.
    final w = SSHMessageWriter()
      ..writeUint8(31)
      ..writeString(hostBlob);
    dh
        ? w.writeMpint(overrideF ?? decodeBigIntWithSign(1, sent))
        : w.writeString(sent);
    final reply = (w..writeString(sig)).takeBytes();

    serverExchangeHash = h;
    kexRounds++;
    _set(server, '_sharedSecret', sharedSecret);
    _set(server, '_exchangeHash', h);
    _set(
      server,
      '_sessionId',
      transportField<Uint8List?>(server, '_sessionId') ?? h,
    );
    server.sendPacket(reply);
    reflect(server).invoke(_sym('_sendNewKeys'), []);
    reflect(server).invoke(_sym('_applyLocalKeys'), []);
  }

  (Uint8List, Uint8List) _ecdhServer(Uint8List clientPub) {
    final SSHKexECDH s = switch (kex) {
      SSHKexType.x25519 => SSHKexX25519(),
      SSHKexType.nistp256 => SSHKexNist.p256(),
      SSHKexType.nistp384 => SSHKexNist.p384(),
      _ => SSHKexNist.p521(),
    };
    return (s.publicKey, SSHKexUtils.encodeMpint(s.computeSecret(clientPub)));
  }

  /// ML-KEM-768 encaps + X25519, K = string(SHA-256(K_mlkem || K_x25519)).
  static (Uint8List, Uint8List) _hybridServer(Uint8List clientPub) {
    const ekLen = MlKem768.encapsulationKeyBytes;
    final ek = Uint8List.sublistView(clientPub, 0, ekLen);
    final cx = Uint8List.sublistView(clientPub, ekLen);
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
}
