// Native packet engine (Task 3): a native client transport against the
// Dart oracle server over every cipher x MAC pair.
import 'dart:async';
import 'dart:convert';
import 'dart:isolate';
import 'dart:math';
import 'dart:mirrors';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/crypto/hsc_ffi.dart' show hscSendPacketMax;
import 'package:dartssh2/src/crypto/ssh_native_crypto.dart';
import 'package:dartssh2/src/message/msg_channel.dart';
import 'package:dartssh2/src/ssh_channel.dart';
import 'package:dartssh2/src/ssh_packet.dart';
import 'package:dartssh2/src/utils/cipher_ext.dart';
import 'package:pointycastle/export.dart' show BlockCipher;
import 'package:test/test.dart';

import 'oracle_peer.dart';

const _ciphers = [SSHCipherType.aes128ctr, SSHCipherType.aes256ctr];
const _macs = [
  SSHMacType.hmacSha256,
  SSHMacType.hmacSha512,
  SSHMacType.hmacSha256Etm,
  SSHMacType.hmacSha512Etm,
];

/// A native client and an oracle server, each collecting what it receives.
class _Link {
  final toClient = <Uint8List>[], toServer = <Uint8List>[];
  late final OraclePeer peer;
  late final SSHTransport client;
  final _ready = Completer<void>();

  _Link(SSHCipherType cipher, SSHMacType mac) {
    peer = OraclePeer(
      kex: SSHKexType.x25519,
      hostkey: SSHHostkeyType.ed25519,
      cipher: cipher,
      mac: mac,
      onPacket: (p) => toServer.add(Uint8List.fromList(p)),
    );
    client = SSHTransport(
      peer.clientSocket,
      algorithms: SSHAlgorithms(
        kex: const [SSHKexType.x25519],
        hostkey: const [SSHHostkeyType.ed25519],
        cipher: [cipher],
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

  SSHTransport get server => peer.server;
  Future<void> get ready => _ready.future;

  void close() {
    client.close();
    server.close();
  }
}

/// Polls [ok] until true (60 s cap).
Future<void> _poll(bool Function() ok) async {
  final watch = Stopwatch()..start();
  while (!ok()) {
    if (watch.elapsed > const Duration(seconds: 60)) fail('timed out');
    await Future<void>.delayed(Duration.zero);
  }
}

Future<void> _until(_Link link, bool Function() ok) async {
  final watch = Stopwatch()..start();
  while (!ok()) {
    if (link.client.isClosed || link.server.isClosed) fail('link closed');
    if (watch.elapsed > const Duration(seconds: 60)) fail('timed out');
    await Future<void>.delayed(Duration.zero);
  }
}

/// [n] random bytes led by message id 94 (CHANNEL_DATA), which the transport
/// hands to onPacket.
Uint8List _payload(Random rng, int n) {
  final p = Uint8List(n);
  for (var i = 1; i < n; i++) {
    p[i] = rng.nextInt(256);
  }
  if (n > 0) p[0] = 94;
  return p;
}

// ponytail: 0 is left out: SSHTransport rejects an empty payload in either
// mode (no message id; see the empty-payload test), so the minimum is 1.
const _edges = [1, 15, 16, 17, 32767, 32768];

List<int> _sizes(Random rng, int count) => [
  ..._edges,
  for (var i = _edges.length; i < count; i++)
    max(1, exp(rng.nextDouble() * log(32769)).floor() - 1),
];

/// Sends each size both ways; returns (sent, delivered) for each direction.
Future<List<List<Uint8List>>> _deliver(
  _Link link,
  Random rng,
  List<int> sizes,
) async {
  final c0 = link.toClient.length, s0 = link.toServer.length;
  final toServer = [for (final n in sizes) _payload(rng, n)];
  final toClient = [for (final n in sizes) _payload(rng, n)];
  toServer.forEach(link.client.sendPacket);
  toClient.forEach(link.server.sendPacket);
  await _until(
    link,
    () =>
        link.toClient.length == c0 + sizes.length &&
        link.toServer.length == s0 + sizes.length,
  );
  return [
    toServer,
    link.toServer.sublist(s0),
    toClient,
    link.toClient.sublist(c0),
  ];
}

/// [_deliver], expecting byte-identical delivery.
Future<void> _exchange(_Link link, Random rng, List<int> sizes) async {
  final [toServer, atServer, toClient, atClient] = await _deliver(
    link,
    rng,
    sizes,
  );
  expect(atServer, toServer);
  expect(atClient, toClient);
}

final _lib = reflectClass(SSHTransport).owner as LibraryMirror;
final _packetLib = reflectClass(SSHPacketSN).owner as LibraryMirror;

void _setSequence(SSHTransport t, int value) {
  for (final field in ['_localPacketSN', '_remotePacketSN']) {
    final sn = reflect(
      t,
    ).getField(MirrorSystem.getSymbol(field, _lib)).reflectee;
    reflect(sn).setField(MirrorSystem.getSymbol('_value', _packetLib), value);
  }
}

Matcher _packetError(String message) =>
    isA<SSHPacketError>().having((e) => e.message, 'message', message);

/// Handshake and 10 packets each way (matchers do not work off the test
/// isolate, so [_deliver]'s lists come back for checking).
Future<List<List<Uint8List>>> _isolateLoopback() async {
  final link = _Link(SSHCipherType.aes256ctr, SSHMacType.hmacSha512Etm);
  await link.ready;
  final lists = await _deliver(
    link,
    Random(7),
    List.generate(10, (i) => 1 + i * 500),
  );
  link.close();
  return lists;
}

void main() {
  late int liveAtStart;
  setUp(() => liveAtStart = SshNativeCrypto.debugLiveHandles);

  for (final cipher in _ciphers) {
    for (final mac in _macs) {
      group('${cipher.name} + ${mac.name}', () {
        test('200 random payloads each way, byte-identical', () async {
          final link = _Link(cipher, mac);
          await link.ready;
          await _exchange(link, Random(1), _sizes(Random(2), 200));
          link.close();
          expect(SshNativeCrypto.debugLiveHandles, liveAtStart);
        });

        test('stream fed one byte per chunk', () async {
          final link = _Link(cipher, mac);
          // Native receive sees every split: inside the 4/16 head bytes, the
          // body and the MAC. ponytail: sizes stay small, as ChunkBuffer
          // copies on every add (quadratic in the packet size per byte).
          // Set after the handshake: the version exchange throws on a version
          // line split across chunks (pre-existing, not this engine).
          await link.ready;
          link.peer.serverSocket.chunkSize = 1;
          await _exchange(link, Random(3), [1, 15, 16, 17, 100, 1000, 4000]);
          link.close();
        });

        test('client rekey with packets queued both ways', () async {
          final link = _Link(cipher, mac);
          await link.ready;
          final rng = Random(4);
          final toServer = <Uint8List>[], toClient = <Uint8List>[];
          void burst(int n) {
            for (var i = 0; i < n; i++) {
              final a = _payload(rng, 1 + rng.nextInt(2000));
              final b = _payload(rng, 1 + rng.nextInt(2000));
              toServer.add(a);
              toClient.add(b);
              link.client.sendPacket(a);
              link.server.sendPacket(b);
            }
          }

          List<Object?> queue(SSHTransport t) =>
              transportField<List<Object?>>(t, '_rekeyPendingPackets');
          var clientQueued = 0, serverQueued = 0;
          link.client.rekey();
          for (var i = 0; i < 20; i++) {
            burst(2);
            clientQueued = max(clientQueued, queue(link.client).length);
            serverQueued = max(serverQueued, queue(link.server).length);
            await Future<void>.delayed(Duration.zero);
          }
          await _until(
            link,
            () =>
                link.peer.kexRounds == 2 &&
                link.toServer.length == toServer.length &&
                link.toClient.length == toClient.length,
          );
          expect(clientQueued, greaterThan(0));
          expect(serverQueued, greaterThan(0));
          expect(link.toServer, toServer);
          expect(link.toClient, toClient);
          await _exchange(link, rng, List.generate(20, (i) => 1 + i * 97));
          link.close();
          expect(SshNativeCrypto.debugLiveHandles, liveAtStart);
        });

        test('sequence numbers wrap at 2^32', () async {
          final link = _Link(cipher, mac);
          await link.ready;
          // One round trip first: the client's NEWKEYS may still be in flight
          // at onReady, and the server counts it.
          await _exchange(link, Random(5), [1]);
          _setSequence(link.client, 0x100000000 - 3);
          _setSequence(link.server, 0x100000000 - 3);
          await _exchange(link, Random(5), [1, 2, 3, 4, 5, 6]);
          link.close();
        });
      });
    }
  }

  for (final mac in [SSHMacType.hmacSha256, SSHMacType.hmacSha256Etm]) {
    test('flipped ciphertext byte -> MAC mismatch (${mac.name})', () async {
      final link = _Link(SSHCipherType.aes128ctr, mac);
      await link.ready;
      link.peer.serverSocket.tamper = (b) => b..[20] ^= 1;
      link.server.sendPacket(_payload(Random(6), 100));
      await expectLater(
        link.client.done,
        throwsA(_packetError('MAC mismatch')),
      );
      link.server.close();
      expect(SshNativeCrypto.debugLiveHandles, liveAtStart);
    });
  }

  // A MAC-valid packet with no payload opens natively as length 0; the
  // transport must reject it before reading the message id.
  for (final mac in [SSHMacType.hmacSha256, SSHMacType.hmacSha256Etm]) {
    test(
      'empty payload -> SSHPacketError, nothing dispatched (${mac.name})',
      () async {
        final link = _Link(SSHCipherType.aes128ctr, mac);
        await link.ready;
        final before = link.toClient.length;
        link.server.sendPacket(Uint8List(0));
        link.server.sendPacket(_payload(Random(11), 10));
        await expectLater(
          link.client.done,
          throwsA(_packetError('Empty packet payload')),
        );
        expect(link.toClient.length, before);
        link.server.close();
        expect(SshNativeCrypto.debugLiveHandles, liveAtStart);
      },
    );
  }

  // CONTRACT.md "Packet lengths": <= 35000, aligned to 16 (EtM: packet_len,
  // plain: 4 + packet_len), at least one block.
  const badLengths = {
    SSHMacType.hmacSha256Etm: [35001, 35008, 17, 8, 0],
    SSHMacType.hmacSha256: [35001, 35004, 17, 8],
  };
  for (final MapEntry(key: mac, value: lengths) in badLengths.entries) {
    for (final len in lengths) {
      test('crafted packet_len $len -> SSHPacketError (${mac.name})', () async {
        final link = _Link(SSHCipherType.aes128ctr, mac);
        await link.ready;
        var head = Uint8List(16)..buffer.asByteData().setUint32(0, len);
        if (!mac.isEtm) {
          // Plain mode reads the length from the first encrypted block.
          head = transportField<BlockCipher>(
            link.server,
            '_encryptCipher',
          ).processAll(head);
        }
        link.peer.serverSocket.sink.add(head);
        // HSC_ERR_PACKET's text, not the guard's 'Malformed packet (Type)'.
        await expectLater(
          link.client.done,
          throwsA(_packetError('Malformed packet')),
        );
        link.server.close();
      });
    }
  }

  test(
    'sendPacket after close is SSHStateError; close twice is a no-op',
    () async {
      final link = _Link(SSHCipherType.aes128ctr, SSHMacType.hmacSha256Etm);
      await link.ready;
      link.client.close();
      expect(SshNativeCrypto.debugLiveHandles, liveAtStart);
      expect(
        () => link.client.sendPacket(Uint8List.fromList([94])),
        throwsA(isA<SSHStateError>()),
      );
      link.client.close();
      expect(SshNativeCrypto.debugLiveHandles, liveAtStart);
      link.server.close();
    },
  );

  // I1: in native mode a NEWKEYS with no derived direction must close the
  // connection; it must never drop either direction to cleartext.
  group('NEWKEYS without a derived direction', () {
    test(
      'injected before any kex reply: SSHStateError, nothing sent after',
      () async {
        final (c, s) = PipeSocket.pair();
        final client = SSHTransport(
          c,
          algorithms: const SSHAlgorithms(
            kex: [SSHKexType.x25519],
            hostkey: [SSHHostkeyType.ed25519],
          ),
        );
        await pumpEventQueue();
        final sent = c.written.length;
        s.sink.add(utf8.encode('SSH-2.0-OpenSSH_9.9\r\n'));
        // NEWKEYS in the clear: packet_len 12, padding 10, payload [21].
        s.sink.add([0, 0, 0, 12, 10, 21, ...List.filled(10, 0)]);
        await expectLater(
          client.done.timeout(const Duration(seconds: 5)),
          throwsA(isA<SSHStateError>()),
        );
        await pumpEventQueue();
        expect(c.written, hasLength(sent));
        expect(SshNativeCrypto.debugLiveHandles, liveAtStart);
      },
    );

    test(
      'a second NEWKEYS after onReady: SSHStateError, nothing sent after',
      () async {
        final link = _Link(SSHCipherType.aes128ctr, SSHMacType.hmacSha256Etm);
        await link.ready;
        await _exchange(link, Random(8), [1]);
        final sent = link.peer.clientSocket.written.length;
        link.server.sendPacket(Uint8List.fromList([21]));
        await expectLater(
          link.client.done.timeout(const Duration(seconds: 5)),
          throwsA(isA<SSHStateError>()),
        );
        await pumpEventQueue();
        expect(link.peer.clientSocket.written, hasLength(sent));
        link.server.close();
        expect(SshNativeCrypto.debugLiveHandles, liveAtStart);
      },
    );

    test(
      'our NEWKEYS with no pending tx: SSHStateError, live tx kept',
      () async {
        final link = _Link(SSHCipherType.aes128ctr, SSHMacType.hmacSha256);
        await link.ready;
        final tx = transportField<NativeDir?>(link.client, '_liveTx');
        expect(tx, isNotNull);
        expect(
          () => reflect(
            link.client,
          ).invoke(MirrorSystem.getSymbol('_applyLocalKeys', _lib), []),
          throwsA(isA<SSHStateError>()),
        );
        expect(transportField<NativeDir?>(link.client, '_liveTx'), same(tx));
        link.close();
      },
    );

    test(
      'host-key prompt pending: packets queue, then go out encrypted',
      () async {
        final toServer = <Uint8List>[];
        final peer = OraclePeer(
          kex: SSHKexType.x25519,
          hostkey: SSHHostkeyType.ed25519,
          onPacket: (p) => toServer.add(Uint8List.fromList(p)),
        );
        final prompt = Completer<bool>();
        final client = SSHTransport(
          peer.clientSocket,
          algorithms: const SSHAlgorithms(
            kex: [SSHKexType.x25519],
            hostkey: [SSHHostkeyType.ed25519],
          ),
          onVerifyHostKey: (_, _) => prompt.future,
        );
        // The server's NEWKEYS is handled while our prompt is still open.
        await _poll(
          () => transportField<NativeDir?>(client, '_liveRx') != null,
        );
        final payload = _payload(Random(9), 50);
        final before = peer.clientSocket.written.length;
        client.sendPacket(payload);
        await pumpEventQueue();
        expect(peer.clientSocket.written, hasLength(before));
        prompt.complete(true);
        await _poll(() => toServer.isNotEmpty);
        expect(toServer.single, payload);
        client.close();
        peer.server.close();
        expect(SshNativeCrypto.debugLiveHandles, liveAtStart);
      },
    );
  });

  // I2: a native seal failure closes the transport; the channel never builds
  // a packet larger than HSC_SEND_PACKET_MAX allows.
  group('send-side failures', () {
    test('seal on a freed tx: throws and closes with SSHStateError', () async {
      final link = _Link(SSHCipherType.aes128ctr, SSHMacType.hmacSha256Etm);
      await link.ready;
      transportField<NativeDir>(link.client, '_liveTx').free();
      expect(
        () => link.client.sendPacket(_payload(Random(10), 10)),
        throwsA(isA<SSHStateError>()),
      );
      await expectLater(
        link.client.done.timeout(const Duration(seconds: 5)),
        throwsA(isA<SSHStateError>()),
      );
      link.server.close();
      expect(SshNativeCrypto.debugLiveHandles, liveAtStart);
    });

    test(
      'payload over the send cap: SSHPacketError, transport closed',
      () async {
        final link = _Link(SSHCipherType.aes128ctr, SSHMacType.hmacSha256);
        await link.ready;
        expect(
          () => link.client.sendPacket(Uint8List(hscSendPacketMax)),
          throwsA(_packetError('Packet too large')),
        );
        await expectLater(
          link.client.done.timeout(const Duration(seconds: 5)),
          throwsA(_packetError('Packet too large')),
        );
        link.server.close();
        expect(SshNativeCrypto.debugLiveHandles, liveAtStart);
      },
    );

    for (final mac in [SSHMacType.hmacSha512, SSHMacType.hmacSha512Etm]) {
      test('a 1 MiB-max-packet channel uploads 1 MiB (${mac.name})', () async {
        final link = _Link(SSHCipherType.aes256ctr, mac);
        await link.ready;
        final tx = transportField<NativeDir>(link.client, '_liveTx');
        // Sealed out of band on a copy of the live tx's sequence space; the
        // link is not used afterwards.
        var seq = 0, uploaded = 0;
        final controller = SSHChannelController(
          localId: 0,
          localMaximumPacketSize: 32768,
          localInitialWindowSize: 1 << 21,
          remoteId: 0,
          remoteInitialWindowSize: 4 << 20,
          remoteMaximumPacketSize: 1 << 20,
          sendMessage: (m) {
            final sealed = tx.seal(seq++, m.encode());
            expect(sealed.length, lessThanOrEqualTo(4 + hscSendPacketMax + 64));
            uploaded += (m as SSH_Message_Channel_Data).data.length;
          },
        );
        controller.channel.sink.add(SSHChannelData(Uint8List(1 << 20)));
        await _poll(() => uploaded == 1 << 20);
        expect(seq, greaterThan(1));
        link.close();
      });
    }
  });

  // Earlier re-review R1: close drops the packets held during a key exchange.
  test('held packets are cleared on close', () async {
    final link = _Link(_ciphers.first, _macs.first);
    await link.ready;
    link.client.rekey();
    link.client.sendPacket(_payload(Random(6), 100));
    final held = transportField<List<Object?>>(
      link.client,
      '_rekeyPendingPackets',
    );
    expect(held, hasLength(1));
    link.close();
    expect(held, isEmpty);
  });

  test('loopback handshake + 10 packets each way inside Isolate.run', () async {
    final [toServer, atServer, toClient, atClient] = await Isolate.run(
      _isolateLoopback,
    );
    expect(toServer, hasLength(10));
    expect(atServer, toServer);
    expect(atClient, toClient);
  });
}
