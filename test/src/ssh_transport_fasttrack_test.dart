// Fast-track security checks on the Dart transport (Helix spec §1).
import 'dart:async';
import 'dart:mirrors';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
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

  @override
  void destroy() {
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
