import 'dart:async';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/crypto/hsc_ffi.dart';
import 'package:dartssh2/src/crypto/ssh_crypto.dart';
import 'package:dartssh2/src/kex/kex_dh.dart';
import 'package:dartssh2/src/message/msg_kex.dart';
import 'package:dartssh2/src/ssh_algorithm.dart';
import 'package:dartssh2/src/utils/bigint.dart';
import 'package:test/test.dart';

import 'oracle_peer.dart';

const _kexes = [
  SSHKexType.mlkem768x25519Sha256,
  SSHKexType.x25519,
  SSHKexType.nistp256,
  SSHKexType.nistp384,
  SSHKexType.nistp521,
  SSHKexType.dh14Sha256,
];
const _hostkeys = [
  SSHHostkeyType.ed25519,
  SSHHostkeyType.ecdsa256,
  SSHHostkeyType.ecdsa384,
  SSHHostkeyType.ecdsa521,
];
const _ciphers = [SSHCipherType.aes128ctr, SSHCipherType.aes256ctr];
const _macs = [
  SSHMacType.hmacSha256,
  SSHMacType.hmacSha512,
  SSHMacType.hmacSha256Etm,
  SSHMacType.hmacSha512Etm,
];

// Helix's offer (kHelixSshAlgorithms in hpc-copilot-flutter).
const _helix = SSHAlgorithms(
  kex: [
    SSHKexType.mlkem768x25519Sha256,
    SSHKexType.x25519,
    SSHKexType.nistp521,
    SSHKexType.nistp384,
    SSHKexType.nistp256,
    SSHKexType.dh14Sha256,
  ],
  hostkey: [
    SSHHostkeyType.ed25519,
    SSHHostkeyType.ecdsa521,
    SSHHostkeyType.ecdsa384,
    SSHHostkeyType.ecdsa256,
  ],
  cipher: [SSHCipherType.aes128ctr, SSHCipherType.aes256ctr],
  mac: [
    SSHMacType.hmacSha256Etm,
    SSHMacType.hmacSha512Etm,
    SSHMacType.hmacSha256,
    SSHMacType.hmacSha512,
  ],
);

/// Native client against [peer]: completes at onReady, errors with done's.
Future<SSHTransport> _handshake(OraclePeer peer) {
  // Offer what the peer offers, so the round really runs that pair.
  final algorithms = SSHAlgorithms(kex: [peer.kex], hostkey: [peer.hostkey]);
  final ready = Completer<SSHTransport>();
  late final SSHTransport client;
  client = SSHTransport(
    peer.clientSocket,
    algorithms: algorithms,
    onReady: () => ready.complete(client),
  );
  client.done.then(
    (_) {
      if (!ready.isCompleted) ready.completeError('closed without error');
    },
    onError: (Object e) {
      if (!ready.isCompleted) ready.completeError(e);
    },
  );
  return ready.future;
}

/// What a native client's done errors with against [peer].
Future<Object?> _failure(
  OraclePeer peer, {
  SSHHostkeyVerifyHandler? verify,
}) async {
  final client = SSHTransport(
    peer.clientSocket,
    algorithms: SSHAlgorithms(kex: [peer.kex], hostkey: [peer.hostkey]),
    onVerifyHostKey: verify,
  );
  try {
    await client.done;
    return 'closed without error';
  } catch (e) {
    return e;
  } finally {
    peer.server.close();
  }
}

/// The KEXINIT a transport wrote (second write, after the version line).
Future<SSH_Message_KexInit> _kexInitOf(PipeSocket socket) async {
  await pumpEventQueue();
  final p = socket.written[1];
  final len = ByteData.sublistView(p).getUint32(0);
  return SSH_Message_KexInit.decode(
    Uint8List.sublistView(p, 5, 4 + len - p[4]),
  );
}

List<List<String>> _lists(SSH_Message_KexInit m) => [
  m.kexAlgorithms,
  m.serverHostKeyAlgorithms,
  m.encryptionClientToServer,
  m.encryptionServerToClient,
  m.macClientToServer,
  m.macServerToClient,
];

void main() {
  late int handlesAtStart;
  setUp(() => handlesAtStart = SshNativeCrypto.debugLiveHandles);

  group('native client reaches onReady against the Dart oracle', () {
    for (final kex in _kexes) {
      for (final hostkey in _hostkeys) {
        test('${kex.name} / ${hostkey.name}', () async {
          final peer = OraclePeer(kex: kex, hostkey: hostkey);
          final client = await _handshake(peer);
          expect(transportField(client, '_exchangeHash'), isNotNull);
          expect(
            transportField(client, '_exchangeHash'),
            peer.serverExchangeHash,
          );
          // No K, no Dart kex or cipher state on the native path.
          expect(transportField(client, '_sharedSecret'), isNull);
          expect(transportField(client, '_encryptCipher'), isNull);
          expect(transportField(client, '_decryptCipher'), isNull);
          expect(transportField(client, '_localMac'), isNull);
          expect(transportField(client, '_kex'), isNull);
          client.close();
          peer.server.close();
          expect(SshNativeCrypto.debugLiveHandles, handlesAtStart);
        });
      }
    }
  });

  group('bad server kex values fail the handshake', () {
    Future<void> rejects(
      SSHKexType kex,
      Uint8List Function(Uint8List) mutate,
    ) async {
      final peer = OraclePeer(
        kex: kex,
        hostkey: SSHHostkeyType.ed25519,
        mutateServerPublic: mutate,
      );
      expect(await _failure(peer), isA<SSHHandshakeError>());
      expect(SshNativeCrypto.debugLiveHandles, handlesAtStart);
    }

    test('hybrid S_REPLY of 32 bytes', () {
      return rejects(
        SSHKexType.mlkem768x25519Sha256,
        (q) => q.sublist(q.length - 32),
      );
    });
    test('X25519 all-zero public', () {
      return rejects(SSHKexType.x25519, (_) => Uint8List(32));
    });
    test('P-256 point off the curve (x, y+1)', () {
      return rejects(SSHKexType.nistp256, (q) {
        final bad = Uint8List.fromList(q);
        for (var i = bad.length - 1; i > 32 && ++bad[i] == 0; i--) {}
        return bad;
      });
    });
    test('P-256 compressed point 0x02 || x', () {
      return rejects(
        SSHKexType.nistp256,
        (q) => Uint8List.fromList([2, ...q.sublist(1, 33)]),
      );
    });
    final p = SSHKexDH.group14().p;
    for (final (name, f) in [
      ('0', BigInt.zero),
      ('1', BigInt.one),
      ('p-1', p - BigInt.one),
      ('p', p),
    ]) {
      test('DH f = $name', () {
        return rejects(
          SSHKexType.dh14Sha256,
          (_) => f == BigInt.zero ? Uint8List(0) : encodeBigIntAsUnsigned(f),
        );
      });
    }
    test('DH f = -2 (negative mpint)', () async {
      final peer = OraclePeer(
        kex: SSHKexType.dh14Sha256,
        hostkey: SSHHostkeyType.ed25519,
        overrideF: BigInt.from(-2),
      );
      expect(await _failure(peer), isA<SSHHandshakeError>());
      expect(SshNativeCrypto.debugLiveHandles, handlesAtStart);
    });
  });

  // The rx direction switches when THEIR NEWKEYS is handled, never at ours:
  // at that moment our NEWKEYS is out (tx live, nothing pending) while the
  // old rx (none on the first kex) is still live and the new one pending.
  test('rx flips at their NEWKEYS, first kex and rekey', () async {
    final peer = OraclePeer(
      kex: SSHKexType.x25519,
      hostkey: SSHHostkeyType.ed25519,
    );
    final atTheirs = <List<NativeDir?>>[];
    final ready = Completer<void>();
    late final SSHTransport client;
    NativeDir? f(String name) => transportField<NativeDir?>(client, name);
    client = SSHTransport(
      peer.clientSocket,
      algorithms: const SSHAlgorithms(
        kex: [SSHKexType.x25519],
        hostkey: [SSHHostkeyType.ed25519],
      ),
      onReady: ready.complete,
      printDebug: (m) {
        if (m != 'SSHTransport._handleMessageNewKeys') return;
        atTheirs.add([
          f('_liveRx'),
          f('_pendingRx'),
          f('_liveTx'),
          f('_pendingTx'),
        ]);
      },
    );
    await ready.future;
    await pumpEventQueue();

    var [liveRx, pendingRx, liveTx, pendingTx] = atTheirs.single;
    expect(liveTx, isNotNull, reason: 'our NEWKEYS is out');
    expect(pendingTx, isNull);
    expect(liveRx, isNull, reason: 'no rx before the first NEWKEYS');
    expect(pendingRx, isNotNull);
    expect(f('_liveRx'), same(pendingRx));
    expect(f('_pendingRx'), isNull);

    final oldRx = f('_liveRx');
    client.rekey();
    final watch = Stopwatch()..start();
    while (atTheirs.length < 2 || f('_pendingRx') != null) {
      if (watch.elapsed > const Duration(seconds: 30)) fail('no rekey');
      await Future<void>.delayed(Duration.zero);
    }
    [liveRx, pendingRx, liveTx, pendingTx] = atTheirs[1];
    expect(liveTx, isNotNull);
    expect(pendingTx, isNull);
    expect(liveRx, same(oldRx), reason: 'old rx still live');
    expect(pendingRx, allOf(isNotNull, isNot(same(oldRx))));
    expect(f('_liveRx'), same(pendingRx));
    client.close();
    peer.server.close();
    expect(SshNativeCrypto.debugLiveHandles, handlesAtStart);
  });

  test('a flipped host-signature byte fails host-key verification', () async {
    final peer = OraclePeer(
      kex: SSHKexType.x25519,
      hostkey: SSHHostkeyType.ecdsa256,
      corruptSignature: true,
    );
    expect(
      await _failure(peer),
      isA<SSHHostkeyError>().having(
        (e) => e.message,
        'message',
        'Signature verification failed',
      ),
    );
    expect(SshNativeCrypto.debugLiveHandles, handlesAtStart);
  });

  test('TOFU reject frees the derived directions', () async {
    final peer = OraclePeer(
      kex: SSHKexType.mlkem768x25519Sha256,
      hostkey: SSHHostkeyType.ed25519,
    );
    int? handlesAtPrompt;
    final error = await _failure(
      peer,
      verify: (_, _) async {
        handlesAtPrompt = SshNativeCrypto.debugLiveHandles;
        return false;
      },
    );
    expect(error, isA<SSHHostkeyError>());
    // Derived before the prompt (tx + rx), the kex already freed.
    expect(handlesAtPrompt, handlesAtStart + 2);
    expect(SshNativeCrypto.debugLiveHandles, handlesAtStart);
  });

  group('construction (D3/D4/D5)', () {
    test('default SSHAlgorithms() offers the native subset in order', () async {
      final socket = PipeSocket();
      final t = SSHTransport(socket);
      final m = await _kexInitOf(socket);
      const d = SSHAlgorithms();
      List<String> sub<T extends SSHAlgorithm>(List<T> all, List<T> native) => [
        for (final a in all)
          if (native.contains(a)) a.name,
      ];
      expect(m.kexAlgorithms, sub(d.kex, _kexes));
      expect(m.serverHostKeyAlgorithms, sub(d.hostkey, _hostkeys));
      expect(m.encryptionClientToServer, sub(d.cipher, _ciphers));
      expect(m.encryptionServerToClient, sub(d.cipher, _ciphers));
      expect(m.macClientToServer, sub(d.mac, _macs));
      expect(m.macServerToClient, sub(d.mac, _macs));
      expect(m.kexAlgorithms, isNotEmpty);
      t.close();
    });

    test('Helix offer: byte-identical name-lists, oracle vs native', () async {
      final native = PipeSocket(), oracle = PipeSocket();
      final a = SSHTransport(native, algorithms: _helix);
      final b = SSHTransport(oracle, algorithms: _helix, debugDartCrypto: true);
      expect(
        _lists(await _kexInitOf(native)),
        _lists(await _kexInitOf(oracle)),
      );
      expect(_lists(await _kexInitOf(native)).first, [
        for (final k in _helix.kex) k.name,
      ]);
      a.close();
      b.close();
    });

    test('an all-CBC cipher list throws before anything is written', () async {
      final socket = PipeSocket();
      expect(
        () => SSHTransport(
          socket,
          algorithms: const SSHAlgorithms(
            cipher: [SSHCipherType.aes128cbc, SSHCipherType.aes256cbc],
          ),
        ),
        throwsA(
          isA<SSHAlgorithmUnsupportedError>().having(
            (e) => e.category,
            'category',
            'cipher',
          ),
        ),
      );
      await pumpEventQueue();
      expect(socket.written, isEmpty);
      expect(socket.destroyed, isTrue);
    });

    test('server mode without the oracle is unsupported', () {
      final socket = PipeSocket();
      expect(
        () => SSHTransport(socket, isServer: true),
        throwsA(isA<UnsupportedError>()),
      );
      expect(socket.destroyed, isTrue);
    });

    group('native library unavailable', () {
      tearDown(
        () => SshNativeCrypto.ensureReadyWith(
          abiVersion: hscAbiVersion,
          init: hscInit,
        ),
      );

      test('throws before the version line is written', () async {
        expect(
          () => SshNativeCrypto.ensureReadyWith(
            abiVersion: () => 2,
            init: () => 0,
          ),
          throwsA(isA<SSHCryptoUnavailableError>()),
        );
        final socket = PipeSocket();
        expect(
          () => SSHTransport(socket),
          throwsA(isA<SSHCryptoUnavailableError>()),
        );
        await pumpEventQueue();
        expect(socket.written, isEmpty);
        expect(socket.destroyed, isTrue);
      });
    });
  });
}
