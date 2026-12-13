// Independent review (phase 3) of the Dart side of the native SSH crypto:
// one hostile input or more per focus area. A failing test here is a finding
// (see the review report); a passing one is evidence for a property.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/crypto/hsc_ffi.dart';
import 'package:dartssh2/src/crypto/pkcs8.dart';
import 'package:dartssh2/src/crypto/ssh_crypto.dart';
import 'package:dartssh2/src/message/msg_service.dart';
import 'package:dartssh2/src/message/msg_userauth.dart';
import 'package:dartssh2/src/ssh_channel.dart';
import 'package:dartssh2/src/ssh_message.dart';
import 'package:test/test.dart';

import '../../../hook/rust_toolchain_env.dart';
import '../crypto/oracle_peer.dart';

/// A native client linked to a Dart-oracle server, x25519 / ed25519.
class _Link {
  final toClient = <Uint8List>[], toServer = <Uint8List>[];
  late final OraclePeer peer;
  late final SSHTransport client;
  final _ready = Completer<void>();

  _Link(SSHMacType mac) {
    peer = OraclePeer(
      kex: SSHKexType.x25519,
      hostkey: SSHHostkeyType.ed25519,
      mac: mac,
      onPacket: (p) => toServer.add(Uint8List.fromList(p)),
    );
    client = SSHTransport(
      peer.clientSocket,
      algorithms: SSHAlgorithms(
        kex: const [SSHKexType.x25519],
        hostkey: const [SSHHostkeyType.ed25519],
        cipher: const [SSHCipherType.aes128ctr],
        mac: [mac],
      ),
      onReady: () {
        if (!_ready.isCompleted) _ready.complete();
      },
      onPacket: (p) => toClient.add(Uint8List.fromList(p)),
    );
    client.done.then(
      (_) {},
      onError: (Object e) {
        if (!_ready.isCompleted) _ready.completeError(e);
      },
    );
  }

  Future<void> get ready => _ready.future;
  SSHTransport get server => peer.server;
}

Future<void> _poll(bool Function() ok) async {
  final watch = Stopwatch()..start();
  while (!ok()) {
    if (watch.elapsed > const Duration(seconds: 30)) fail('timed out');
    await Future<void>.delayed(Duration.zero);
  }
}

/// [n] bytes with message id 94 (CHANNEL_DATA), so onPacket gets them.
Uint8List _payload(int n) => Uint8List(n)
  ..fillRange(1, n, 0xa5)
  ..[0] = 94;

const _dartSecretFields = [
  '_sharedSecret',
  '_kex',
  '_encryptCipher',
  '_decryptCipher',
  '_localCipherKey',
  '_remoteCipherKey',
  '_localMac',
  '_remoteMac',
];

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

void main() {
  // ---- Fail closed ------------------------------------------------------
  group('fail closed (cached unavailable verdict)', () {
    tearDown(
      () => SshNativeCrypto.ensureReadyWith(
        abiVersion: hscAbiVersion,
        init: hscInit,
      ),
    );

    test(
      'SSHClient throws synchronously; no byte written; socket destroyed',
      () {
        expect(
          () => SshNativeCrypto.ensureReadyWith(
            abiVersion: () => throw ArgumentError('no asset'),
            init: hscInit,
          ),
          throwsA(isA<SSHCryptoUnavailableError>()),
        );
        final (c, _) = PipeSocket.pair();
        expect(
          () => SSHClient(c, username: 'u', onPasswordRequest: () => 'p'),
          throwsA(isA<SSHCryptoUnavailableError>()),
        );
        expect(c.destroyed, isTrue);
        expect(c.written, isEmpty);
      },
    );

    test('nativeSign while unavailable zero-fills the PKCS#8 buffer', () {
      expect(
        () => SshNativeCrypto.ensureReadyWith(
          abiVersion: hscAbiVersion,
          init: () => hscErrInternal,
        ),
        throwsA(isA<SSHCryptoUnavailableError>()),
      );
      final buf = Uint8List(48)..fillRange(0, 48, 0x5a);
      expect(
        () => nativeSign(hscSigEd25519, buf, Uint8List(1)),
        throwsA(isA<SSHCryptoUnavailableError>()),
      );
      expect(buf.every((b) => b == 0), isTrue);
    });
  });

  // ---- Kex --------------------------------------------------------------
  group('kex', () {
    test('an unsolicited KEX_REPLY after onReady closes with SSHStateError, '
        'nothing sent after', () async {
      final link = _Link(SSHMacType.hmacSha256Etm);
      await link.ready;
      final sent = link.peer.clientSocket.written.length;
      // A KEX_ECDH_REPLY shape with junk fields: no native kex is in flight.
      final w = SSHMessageWriter()
        ..writeUint8(31)
        ..writeString(Uint8List(51))
        ..writeString(Uint8List(32))
        ..writeString(Uint8List(83));
      link.server.sendPacket(w.takeBytes());
      await expectLater(
        link.client.done.timeout(const Duration(seconds: 5)),
        throwsA(isA<SSHStateError>()),
      );
      await pumpEventQueue();
      expect(link.peer.clientSocket.written, hasLength(sent));
      link.server.close();
    });

    // (A server-started rekey cannot be driven here: the oracle server stays
    // in its first kex state. The OpenSSH RekeyLimit servers of the e2e
    // cover it.)
    test('rekey with data in flight: both directions are replaced and no '
        'Dart kex/cipher state appears', () async {
      final link = _Link(SSHMacType.hmacSha512);
      await link.ready;
      final tx0 = transportField<Object?>(link.client, '_liveTx');
      final rx0 = transportField<Object?>(link.client, '_liveRx');
      link.client.rekey();
      // Queued on both sides while the rekey runs.
      link.client.sendPacket(_payload(100));
      link.server.sendPacket(_payload(200));
      await _poll(
        () =>
            link.peer.kexRounds == 2 &&
            link.toServer.isNotEmpty &&
            link.toClient.isNotEmpty,
      );
      link.client.sendPacket(_payload(300));
      link.server.sendPacket(_payload(400));
      await _poll(() => link.toServer.length == 2 && link.toClient.length == 2);
      expect(link.toServer.map((p) => p.length), [100, 300]);
      expect(link.toClient.map((p) => p.length), [200, 400]);
      expect(transportField<Object?>(link.client, '_liveTx'), isNot(same(tx0)));
      expect(transportField<Object?>(link.client, '_liveRx'), isNot(same(rx0)));
      expect(transportField<Object?>(link.client, '_nativeKex'), isNull);
      for (final f in _dartSecretFields) {
        expect(transportField<Object?>(link.client, f), isNull, reason: f);
      }
      link.client.close();
      link.server.close();
    });
  });

  // ---- Packet engine ----------------------------------------------------
  group('packet caps', () {
    // packet_len <= HSC_SEND_PACKET_MAX with minimum padding 4 and 16-byte
    // alignment: EtM aligns packet_len, plain aligns 4 + packet_len.
    for (final (mac, maxPayload) in [
      (SSHMacType.hmacSha256Etm, 262139),
      (SSHMacType.hmacSha256, 262135),
    ]) {
      test('send: ${mac.name} seals $maxPayload B, refuses one more', () async {
        final link = _Link(mac);
        await link.ready;
        // Only the client is under test: the oracle server (receive cap
        // 35000) never sees these bytes.
        link.peer.clientSocket.tamper = (b) => Uint8List(0);
        final before = link.peer.clientSocket.written.length;
        link.client.sendPacket(_payload(maxPayload));
        await pumpEventQueue();
        expect(link.peer.clientSocket.written, hasLength(before + 1));
        expect(
          () => link.client.sendPacket(_payload(maxPayload + 1)),
          throwsA(
            isA<SSHPacketError>().having(
              (e) => e.message,
              'message',
              'Packet too large',
            ),
          ),
        );
        await expectLater(link.client.done, throwsA(isA<SSHPacketError>()));
        link.server.close();
      });
    }

    test('receive: EtM payload 34987 (packet_len 34992) is delivered; 34988 '
        '(packet_len 35008) closes with SSHPacketError', () async {
      final link = _Link(SSHMacType.hmacSha256Etm);
      await link.ready;
      link.server.sendPacket(_payload(34987));
      await _poll(() => link.toClient.isNotEmpty);
      expect(link.toClient.single.length, 34987);
      link.server.sendPacket(_payload(34988));
      await expectLater(
        link.client.done.timeout(const Duration(seconds: 5)),
        throwsA(isA<SSHPacketError>()),
      );
      expect(link.toClient, hasLength(1));
      link.server.close();
    });

    test(
      'a hostile 2^31-1 remote max packet is clamped below the seal cap',
      () {
        final controller = SSHChannelController(
          localId: 0,
          localMaximumPacketSize: 32768,
          localInitialWindowSize: 1 << 21,
          remoteId: 0,
          remoteInitialWindowSize: 0,
          remoteMaximumPacketSize: 0x7fffffff,
          sendMessage: (_) {},
        );
        // EXTENDED_DATA = 13 header bytes + data; plain mode's cap is 262135.
        expect(
          controller.remoteMaximumPacketSize + 13,
          lessThanOrEqualTo(262135),
        );
      },
    );
  });

  // ---- Secrets ----------------------------------------------------------
  test(
    'secrets: KEY_WEAK (1024-bit RSA) still zero-fills the PKCS#8 buffer',
    () {
      final k = _weakRsa() as RsaPrivateKey;
      final buf = rsaPkcs8(k.n, k.e, k.d, k.p, k.q);
      expect(buf.any((b) => b != 0), isTrue);
      expect(
        () => nativeSign(hscSigRsaSha256, buf, Uint8List(1)),
        throwsA(isA<SSHKeyRejectedError>()),
      );
      expect(buf.every((b) => b == 0), isTrue);
    },
  );

  // ---- Open item M5 -----------------------------------------------------
  test('M5: a weak RSA identity is skipped and the next key logs in', () async {
    final good = SSHKeyPair.fromPem(
      File('test/fixtures/ssh-ed25519/id_ed25519').readAsStringSync(),
    ).single;

    late final OraclePeer peer;
    void serve(Uint8List p) {
      switch (p[0]) {
        case 5: // SERVICE_REQUEST
          peer.server.sendPacket(
            SSH_Message_Service_Accept('ssh-userauth').encode(),
          );
        case 50: // USERAUTH_REQUEST
          final r = SSH_Message_Userauth_Request.decode(p);
          final ok =
              r.methodName == 'publickey' &&
              r.publicKeyAlgorithm == 'ssh-ed25519' &&
              r.signature != null;
          peer.server.sendPacket(
            ok
                ? SSH_Message_Userauth_Success().encode()
                : SSH_Message_Userauth_Failure(
                    methodsLeft: ['publickey'],
                  ).encode(),
          );
      }
    }

    peer = OraclePeer(
      kex: SSHKexType.x25519,
      hostkey: SSHHostkeyType.ed25519,
      onPacket: serve,
    );
    final client = SSHClient(
      peer.clientSocket,
      username: 'u',
      identities: [_weakRsa(), good],
      algorithms: const SSHAlgorithms(
        kex: [SSHKexType.x25519],
        hostkey: [SSHHostkeyType.ed25519],
      ),
    );
    try {
      await client.authenticated.timeout(const Duration(seconds: 10));
    } catch (e) {
      Object? why;
      try {
        await client.done;
      } catch (x) {
        why = x;
      }
      fail('login aborted ($e); the connection closed with: $why');
    } finally {
      client.close();
      peer.server.close();
    }
  });

  // ---- Hook -------------------------------------------------------------
  group('hook toolchain lookup under a scratch HOME (fl.sh)', () {
    const real = '/r/.cargo/bin/rustup';
    const scratch = '/scratch';
    Map<String, String> env({
      required String path,
      required Set<String> files,
      required Set<String> dirs,
    }) => rustToolchainEnv(
      pathVar: path,
      home: scratch,
      channel: '1.100.1',
      hostTriple: 'aarch64-apple-darwin',
      crateDir: '/c',
      fileExists: files.contains,
      dirExists: dirs.contains,
      resolveLinks: (p) => p,
    );

    test('a rustup-init install in the scratch HOME never wins over PATH', () {
      final e = env(
        path: '/usr/bin:/r/.cargo/bin',
        files: {real, '$scratch/.cargo/bin/rustup'},
        dirs: {'/r/.rustup/toolchains/1.100.1-aarch64-apple-darwin'},
      );
      expect(e, {
        'RUSTUP_HOME': '/r/.rustup',
        'CARGO_HOME': '/r/.cargo',
        'RUSTUP_AUTO_INSTALL': '0',
      });
    });

    test('scratch HOME rustup without the toolchain: refuses and names the '
        'install command instead of yielding a scratch RUSTUP_HOME', () {
      expect(
        () => env(
          path: '/usr/bin',
          files: {'$scratch/.cargo/bin/rustup'},
          dirs: {},
        ),
        throwsA(
          isA<StateError>().having(
            (e) => e.message,
            'message',
            allOf(
              contains('will not install'),
              contains('rustup toolchain install'),
            ),
          ),
        ),
      );
    });
  });

  // ---- Helix-facing API -------------------------------------------------
  test('an RSA-only host-key offer is refused at construction with a typed '
      'error, before a byte is written', () {
    final (c, _) = PipeSocket.pair();
    expect(
      () => SSHClient(
        c,
        username: 'u',
        algorithms: const SSHAlgorithms(hostkey: [SSHHostkeyType.rsaSha256]),
      ),
      throwsA(
        isA<SSHAlgorithmUnsupportedError>().having(
          (e) => e.category,
          'category',
          'hostkey',
        ),
      ),
    );
    expect(c.written, isEmpty);
    expect(c.destroyed, isTrue);
  });
}
