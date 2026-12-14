// Fast-track security checks on the Dart transport (Helix spec §1).
import 'dart:async';
import 'dart:mirrors';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/kex/kex_nist.dart';
import 'package:dartssh2/src/kex/kex_x25519.dart';
import 'package:dartssh2/src/ssh_message.dart';
import 'package:dartssh2/src/ssh_packet.dart';
import 'package:dartssh2/src/utils/cipher_ext.dart';
import 'package:test/test.dart';

final _transportLibrary = reflectClass(SSHTransport).owner as LibraryMirror;
final _packetLibrary = reflectClass(SSHPacketSN).owner as LibraryMirror;

void _set(SSHTransport t, String field, Object? value) => reflect(t)
    .setField(MirrorSystem.getSymbol(field, _transportLibrary), value);

void _setSequence(SSHTransport t, String field, int value) {
  final sn = reflect(t)
      .getField(MirrorSystem.getSymbol(field, _transportLibrary))
      .reflectee;
  reflect(sn).setField(MirrorSystem.getSymbol('_value', _packetLibrary), value);
}

Uint8List _bytes(int length, int seed) =>
    Uint8List.fromList(List<int>.generate(length, (i) => (seed + i) & 0xff));

final _ctrKey = _bytes(16, 1);
final _ctrIv = _bytes(16, 40);
final _macKey = _bytes(32, 90);

/// A client transport that encrypts with aes128-ctr + hmac-sha2-256-etm.
SSHTransport _etmSender(_CaptureSSHSocket socket) {
  final t = SSHTransport(socket);
  _set(t, '_clientCipherType', SSHCipherType.aes128ctr);
  _set(t, '_clientMacType', SSHMacType.hmacSha256Etm);
  _set(
      t,
      '_encryptCipher',
      SSHCipherType.aes128ctr
          .createCipher(_ctrKey, _ctrIv, forEncryption: true));
  _set(t, '_localMac', SSHMacType.hmacSha256Etm.createMac(_macKey));
  _set(t, '_kexInProgress', false);
  // The constructor's KEXINIT used sequence 0; restart so a receiver at 0
  // computes the same MAC.
  _setSequence(t, '_localPacketSN', 0);
  return t;
}

/// Sends [count] one-byte payloads and returns only their packets: the
/// constructor has already written the version line and KEXINIT.
List<Uint8List> _sendOneByteEach(
    SSHTransport t, _CaptureSSHSocket socket, int count) {
  final before = socket.packets.length;
  for (var n = 0; n < count; n++) {
    t.sendPacket(Uint8List.fromList([n]));
  }
  expect(socket.packets.length - before, count);
  return socket.packets.sublist(before);
}

/// Fraction of adjacent padding bytes that count up by one. The old
/// clock-derived padding gives close to 1.0; random padding about 1/256.
double _consecutiveFraction(List<Uint8List> paddings) {
  var pairs = 0;
  var consecutive = 0;
  for (final p in paddings) {
    for (var i = 0; i + 1 < p.length; i++) {
      pairs++;
      if (p[i + 1] == (p[i] + 1) & 0xff) consecutive++;
    }
  }
  return consecutive / pairs;
}

void _checkPadding(int padding, int span, int align, String where) {
  expect(padding, inInclusiveRange(4, 255), reason: '$where padding');
  expect(span % align, 0, reason: '$where span $span not aligned to $align');
}

/// Feeds [bytes] to a fresh client transport (after [setUp]) and returns what
/// `done` delivered, or 'hang' after 2 s. Errors that escape `_onSocketData`
/// are collected in [uncaught].
/// The socket of the last [_deliver] call.
late _CaptureSSHSocket _lastSocket;

/// A KEX_ECDH_REPLY in RFC 5656 §4 wire order (msg_kex_ecdh.dart's encode()
/// writes Q_S before K_S, so it cannot build a client-bound reply).
Uint8List _kexReply(List<int> hostKey, List<int> serverKey) => SSHPacket.pack(
    (SSHMessageWriter()
          ..writeUint8(31)
          ..writeString(Uint8List.fromList(hostKey))
          ..writeString(Uint8List.fromList(serverKey))
          ..writeString(Uint8List(0)))
        .takeBytes(),
    align: 8);

Future<Object?> _deliver(List<int> bytes, List<Object> uncaught,
    {void Function(SSHTransport t)? setUp,
    SSHTransport Function(SSHSocket socket)? create}) {
  final outcome = Completer<Object?>();
  runZonedGuarded(() {
    final socket = _lastSocket = _CaptureSSHSocket();
    final t = create?.call(socket) ?? SSHTransport(socket);
    setUp?.call(t);
    t.done.then((_) => outcome.complete('closed without error'),
        onError: (Object e) => outcome.complete(e));
    socket.addIncomingBytes(Uint8List.fromList(bytes));
  }, (e, _) => uncaught.add(e));
  return outcome.future
      .timeout(const Duration(seconds: 2), onTimeout: () => 'hang');
}

void main() {
  group('FT2 padding', () {
    test('EtM padding is random', () {
      final socket = _CaptureSSHSocket();
      final sender = _etmSender(socket);
      final sent = _sendOneByteEach(sender, socket, 256);

      final decrypt = SSHCipherType.aes128ctr
          .createCipher(_ctrKey, _ctrIv, forEncryption: false);
      final paddings = <Uint8List>[];
      for (final packet in sent) {
        final length = ByteData.sublistView(packet).getUint32(0);
        final plain = decrypt.processAll(packet.sublist(4, 4 + length));
        final padLength = plain[0];
        expect(plain.length, 1 + 1 + padLength);
        paddings.add(plain.sublist(2));
      }
      expect(_consecutiveFraction(paddings), lessThan(0.05));
      sender.close();
    });

    test('AEAD padding is random', () {
      final key = _bytes(16, 3);
      final iv = _bytes(12, 60);
      final socket = _CaptureSSHSocket();
      final sender = SSHTransport(socket);
      _set(sender, '_clientCipherType', SSHCipherType.aes128gcm);
      _set(sender, '_localCipherKey', key);
      _set(sender, '_localIV', iv);
      _set(sender, '_kexInProgress', false);
      final sent = _sendOneByteEach(sender, socket, 256);

      final paddings = <Uint8List>[];
      for (var seq = 0; seq < sent.length; seq++) {
        final packet = sent[seq];
        final plain = reflect(sender).invoke(
          MirrorSystem.getSymbol('_processAead', _transportLibrary),
          [],
          {
            #key: key,
            #iv: iv,
            #sequence: seq,
            #aad: packet.sublist(0, 4),
            #input: packet.sublist(4),
            #forEncryption: false,
          },
        ).reflectee as Uint8List;
        paddings.add(plain.sublist(2, 2 + plain[0]));
      }
      expect(_consecutiveFraction(paddings), lessThan(0.05));
      sender.close();
    });
  });

  test('FT3 non-EtM padding is random', () {
    final padding = <int>[];
    for (var n = 0; n < 64; n++) {
      final packet = SSHPacket.pack(Uint8List(5), align: 16);
      final length = SSHPacket.readPaddingLength(packet);
      padding.addAll(packet.sublist(packet.length - length));
    }
    final zeros = padding.where((b) => b == 0).length;
    // Random padding gives about 1/256 zero bytes; the old padding was all zero.
    expect(zeros / padding.length, lessThan(0.05));
  });

  // M6 (review lane review-ssh-fasttrack, 80f15ad): padding COUNT
  // invariants; the FT2/FT3 tests above check randomness only.
  group('RFC 4253 §6 padding invariants', () {
    test('plain path (SSHPacket.pack), align 8 and 16', () {
      for (final align in [8, 16]) {
        for (var n = 0; n <= 600; n++) {
          final packet = SSHPacket.pack(Uint8List(n), align: align);
          final padding = SSHPacket.readPaddingLength(packet);
          expect(SSHPacket.readPacketLength(packet), 1 + n + padding);
          // The length field counts here: the whole packet is encrypted.
          _checkPadding(padding, packet.length, align, 'plain n=$n');
        }
      }
    });

    test('EtM path (aes128-ctr + hmac-sha2-256-etm)', () {
      final socket = _CaptureSSHSocket();
      final t = SSHTransport(socket);
      _set(t, '_clientCipherType', SSHCipherType.aes128ctr);
      _set(t, '_clientMacType', SSHMacType.hmacSha256Etm);
      _set(
          t,
          '_encryptCipher',
          SSHCipherType.aes128ctr
              .createCipher(_ctrKey, _ctrIv, forEncryption: true));
      _set(t, '_localMac', SSHMacType.hmacSha256Etm.createMac(_macKey));
      _set(t, '_kexInProgress', false);
      final decrypt = SSHCipherType.aes128ctr
          .createCipher(_ctrKey, _ctrIv, forEncryption: false);
      for (var n = 0; n <= 600; n++) {
        final before = socket.packets.length;
        t.sendPacket(Uint8List(n));
        final packet = socket.packets[before];
        final length = ByteData.sublistView(packet).getUint32(0);
        expect(packet.length, 4 + length + 32);
        final plain = decrypt.processAll(packet.sublist(4, 4 + length));
        final padding = plain[0];
        expect(length, 1 + n + padding);
        // EtM: the length field is in the clear and left out of the span.
        _checkPadding(padding, length, 16, 'etm n=$n');
      }
      t.close();
    });

    test('AEAD path (aes128-gcm)', () {
      final socket = _CaptureSSHSocket();
      final t = SSHTransport(socket);
      _set(t, '_clientCipherType', SSHCipherType.aes128gcm);
      _set(t, '_localCipherKey', _ctrKey);
      _set(t, '_localIV', _bytes(12, 60));
      _set(t, '_kexInProgress', false);
      for (var n = 0; n <= 600; n++) {
        final before = socket.packets.length;
        t.sendPacket(Uint8List(n));
        final packet = socket.packets[before];
        final length = ByteData.sublistView(packet).getUint32(0);
        expect(packet.length, 4 + length + 16);
        final plain = reflect(t).invoke(
          MirrorSystem.getSymbol('_processAead', _transportLibrary),
          [],
          {
            #key: _ctrKey,
            #iv: _bytes(12, 60),
            #sequence: n,
            #aad: packet.sublist(0, 4),
            #input: packet.sublist(4),
            #forEncryption: false,
          },
        ).reflectee as Uint8List;
        final padding = plain[0];
        expect(length, 1 + n + padding);
        // RFC 5647 §7.2: the length field is AAD, outside the span.
        _checkPadding(padding, length, 16, 'aead n=$n');
      }
      t.close();
    });
  });

  group('FT14 malformed input ends in an SSHError on done', () {
    final version = 'SSH-2.0-OpenSSH_9.9\r\n'.codeUnits;
    // Review repros (lane review-ssh-fasttrack, 80f15ad): cleartext bytes
    // anyone on the path can send before NEWKEYS.
    final cases = <String, List<int>>{
      'packet_length 0': [0, 0, 0, 0],
      'padding_length > packet_length': [0, 0, 0, 8, 200, 1, 2, 3, 4, 5, 6, 7],
    };
    for (final entry in cases.entries) {
      test(entry.key, () async {
        final uncaught = <Object>[];
        final result = await _deliver([...version, ...entry.value], uncaught);
        expect(uncaught, isEmpty,
            reason: 'escaped _onSocketData: $uncaught; done: $result');
        expect(result, isA<SSHPacketError>());
        expect(_lastSocket.destroyed, isTrue);
      });
    }

    test('malformed ECDSA host key in the KEX reply', () async {
      // RFC 5656 §4 wire order (msg_kex_ecdh.dart's encode() writes Q_S
      // before K_S, so it cannot build a client-bound reply).
      final reply = (SSHMessageWriter()
            ..writeUint8(31)
            ..writeString(Uint8List.fromList([0, 0, 0, 1, 0x41]))
            ..writeString(SSHKexX25519().publicKey)
            ..writeString(Uint8List(0)))
          .takeBytes();
      final uncaught = <Object>[];
      final result = await _deliver(
        [...version, ...SSHPacket.pack(reply, align: 8)],
        uncaught,
        setUp: (t) {
          _set(t, '_remoteKexInit', Uint8List(0));
          _set(t, '_kexType', SSHKexType.x25519);
          _set(t, '_kex', SSHKexX25519());
          _set(t, '_hostkeyType', SSHHostkeyType.ecdsa256);
        },
      );
      expect(uncaught, isEmpty,
          reason: 'escaped _onSocketData: $uncaught; done: $result');
      expect(result, isA<SSHError>());
      expect(_lastSocket.destroyed, isTrue);
    });

    test('ECDH reply that pointycastle cannot decode (ArgumentError path)',
        () async {
      final uncaught = <Object>[];
      final result = await _deliver(
        [
          ...version,
          ..._kexReply([0, 0, 0, 1, 0x41], [0x04, 1, 2, 3])
        ],
        uncaught,
        setUp: (t) {
          _set(t, '_remoteKexInit', Uint8List(0));
          _set(t, '_kexType', SSHKexType.nistp256);
          _set(t, '_kex', SSHKexNist.p256());
          _set(t, '_hostkeyType', SSHHostkeyType.ecdsa256);
        },
      );
      expect(uncaught, isEmpty, reason: 'escaped: $uncaught; done: $result');
      expect(result, isA<SSHHandshakeError>());
      expect(_lastSocket.destroyed, isTrue);
    });
  });

  group('FT16 a throwing onVerifyHostKey ends in an error on done', () {
    final verifiers = <String, FutureOr<bool> Function(String, Uint8List)>{
      'sync throw': (_, __) => throw Exception('verifier broke'),
      'async error': (_, __) => Future<bool>.error(Exception('verifier broke')),
    };
    for (final entry in verifiers.entries) {
      test(entry.key, () async {
        final uncaught = <Object>[];
        final result = await _deliver(
          [
            ...'SSH-2.0-OpenSSH_9.9\r\n'.codeUnits,
            ..._kexReply([0, 0, 0, 1, 0x41], SSHKexX25519().publicKey),
          ],
          uncaught,
          create: (socket) => SSHTransport(socket,
              disableHostkeyVerification: true, onVerifyHostKey: entry.value),
          setUp: (t) {
            _set(t, '_remoteKexInit', Uint8List(0));
            _set(t, '_kexType', SSHKexType.x25519);
            _set(t, '_kex', SSHKexX25519());
            _set(t, '_hostkeyType', SSHHostkeyType.ed25519);
          },
        );
        expect(uncaught, isEmpty, reason: 'escaped: $uncaught; done: $result');
        expect(result, isA<SSHError>());
        expect(result.toString(), isNot(contains('verifier broke')));
        expect(_lastSocket.destroyed, isTrue);
      });
    }
  });

  test('M3 a wrong-size AEAD IV error carries no IV bytes', () {
    final transport = SSHTransport(_CaptureSSHSocket());
    expect(
      () => reflect(transport).invoke(
          MirrorSystem.getSymbol('_nonceForSequence', _transportLibrary),
          [_bytes(8, 5), 0]),
      throwsA(isA<ArgumentError>()
          .having((e) => e.invalidValue, 'invalidValue', isNull)
          .having(
              (e) => e.message, 'message', 'AEAD IV must be 12 bytes long')),
    );
    transport.close();
  });

  test('FT7b a wrong-size MAC is a packet error with no MAC bytes', () {
    final transport = SSHTransport(_CaptureSSHSocket());
    _set(transport, '_remoteMac', SSHMacType.hmacSha256Etm.createMac(_macKey));
    final shortMac = _bytes(31, 7);
    // ArgumentError.value(actualMac, ...) carried the bytes as invalidValue,
    // and an ArgumentError escapes the socket listener.
    expect(
      () => reflect(transport).invoke(
          MirrorSystem.getSymbol('_verifyPacketMac', _transportLibrary),
          [Uint8List(16), shortMac],
          {#isEncrypted: true}),
      throwsA(isA<SSHPacketError>()
          .having((e) => e.message, 'message', 'Invalid MAC size')),
    );
    transport.close();
  });

  test('FT7 MAC-mismatch error carries no MAC bytes', () async {
    final senderSocket = _CaptureSSHSocket();
    final sender = _etmSender(senderSocket);
    final packet = _sendOneByteEach(sender, senderSocket, 1).single;
    final tampered = Uint8List.fromList(packet)..[packet.length - 1] ^= 0x01;
    final sentMac = packet.sublist(packet.length - 32);
    final tamperedMac = tampered.sublist(tampered.length - 32);

    final receiverSocket = _CaptureSSHSocket();
    final receiver = SSHTransport(receiverSocket);
    _set(receiver, '_remoteVersion', 'SSH-2.0-test');
    _set(receiver, '_serverCipherType', SSHCipherType.aes128ctr);
    _set(receiver, '_serverMacType', SSHMacType.hmacSha256Etm);
    _set(
        receiver,
        '_decryptCipher',
        SSHCipherType.aes128ctr
            .createCipher(_ctrKey, _ctrIv, forEncryption: false));
    _set(receiver, '_remoteMac', SSHMacType.hmacSha256Etm.createMac(_macKey));
    _setSequence(receiver, '_remotePacketSN', 0);
    receiverSocket.addIncomingBytes(tampered);

    await expectLater(
      receiver.done,
      throwsA(isA<SSHPacketError>()
          .having((e) => e.toString(), 'text', contains('MAC mismatch'))
          .having(
              (e) => e.toString(), 'text', isNot(contains(sentMac.toString())))
          .having((e) => e.toString(), 'text',
              isNot(contains(tamperedMac.toString())))),
    );
    sender.close();
  });
}

class _CaptureSSHSocket implements SSHSocket {
  final _inputController = StreamController<Uint8List>();
  final _doneCompleter = Completer<void>();
  final packets = <Uint8List>[];

  @override
  Stream<Uint8List> get stream => _inputController.stream;

  @override
  StreamSink<List<int>> get sink => _CaptureSink(packets);

  @override
  Future<void> get done => _doneCompleter.future;

  void addIncomingBytes(Uint8List data) {
    _inputController.add(Uint8List.fromList(data));
  }

  @override
  Future<void> close() async {
    if (!_doneCompleter.isCompleted) _doneCompleter.complete();
    await _inputController.close();
  }

  var destroyed = false;

  @override
  void destroy() {
    destroyed = true;
    if (!_doneCompleter.isCompleted) _doneCompleter.complete();
    unawaited(_inputController.close());
  }
}

class _CaptureSink implements StreamSink<List<int>> {
  _CaptureSink(this._packets);

  final List<Uint8List> _packets;

  @override
  void add(List<int> data) => _packets.add(Uint8List.fromList(data));

  @override
  Future<void> addStream(Stream<List<int>> stream) async {
    await for (final chunk in stream) {
      add(chunk);
    }
  }

  @override
  void addError(Object error, [StackTrace? stackTrace]) {}

  @override
  Future<void> close() async {}

  @override
  Future<void> get done async {}
}
