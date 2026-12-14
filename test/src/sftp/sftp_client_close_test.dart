// I2: when the channel ends (done or error) or the client is closed, every
// pending SFTP request and an incomplete handshake must fail promptly instead
// of waiting forever, and later requests must fail without leaving a waiter.
import 'dart:async';
import 'dart:typed_data';

import 'package:dartssh2/src/sftp/sftp_client.dart';
import 'package:dartssh2/src/sftp/sftp_errors.dart';
import 'package:dartssh2/src/sftp/sftp_packet.dart';
import 'package:dartssh2/src/ssh_channel.dart';
import 'package:dartssh2/src/ssh_message.dart';
import 'package:test/test.dart';

const _guard = Duration(milliseconds: 500);
const _prompt = Duration(milliseconds: 100);

void main() {
  group('SftpClient channel end', () {
    test(
      'pending request fails with SftpAbortError when the channel is done',
      () async {
        final ch = _FakeChannel();
        final client = await _ready(ch);
        final stat = client.stat('/x');
        await _pump();
        final sw = Stopwatch()..start();
        await ch.incoming.close();
        await expectLater(stat.timeout(_guard), throwsA(_isConnectionClosed));
        expect(sw.elapsed, lessThan(_prompt));
      },
    );

    test('pending request fails with the channel error', () async {
      final ch = _FakeChannel();
      final client = await _ready(ch);
      final stat = client.stat('/x');
      await _pump();
      final sw = Stopwatch()..start();
      final boom = StateError('transport died');
      ch.incoming.addError(boom);
      await expectLater(stat.timeout(_guard), throwsA(same(boom)));
      expect(sw.elapsed, lessThan(_prompt));
    });

    test('incomplete handshake fails when the channel is done', () async {
      final ch = _FakeChannel();
      final client = SftpClient(ch);
      final sw = Stopwatch()..start();
      await ch.incoming.close();
      await expectLater(
        client.handshake.timeout(_guard),
        throwsA(_isConnectionClosed),
      );
      expect(sw.elapsed, lessThan(_prompt));
    });

    test('incomplete handshake fails on close()', () async {
      final ch = _FakeChannel();
      final client = SftpClient(ch);
      client.close();
      await expectLater(
        client.handshake.timeout(_guard),
        throwsA(_isConnectionClosed),
      );
    });

    test(
      'request after the channel is done fails at once and sends nothing',
      () async {
        final ch = _FakeChannel();
        final client = await _ready(ch);
        await ch.incoming.close();
        await _pump();
        final sent = ch.sent.length;
        final sw = Stopwatch()..start();
        await expectLater(
          client.stat('/x').timeout(_guard),
          throwsA(_isConnectionClosed),
        );
        expect(sw.elapsed, lessThan(_prompt));
        expect(ch.sent.length, sent, reason: 'no request may go out');
      },
    );

    test('request after close() fails at once', () async {
      final ch = _FakeChannel();
      final client = await _ready(ch);
      client.close();
      await expectLater(
        client.stat('/x').timeout(_guard),
        throwsA(_isConnectionClosed),
      );
    });

    test(
      'close, channel error, done, close again: no throw, nothing unhandled',
      () async {
        final uncaught = <Object>[];
        final finished = Completer<void>();
        runZonedGuarded(
          () async {
            final ch = _FakeChannel();
            final client = SftpClient(ch); // nobody listens to handshake
            client.close();
            ch.incoming.addError(StateError('late'));
            await _pump();
            await ch.incoming.close();
            await _pump();
            client.close();
            await _pump();
            finished.complete();
          },
          (e, _) {
            uncaught.add(e);
            if (!finished.isCompleted) finished.complete();
          },
        );
        await finished.future.timeout(_guard);
        await _pump();
        expect(uncaught, isEmpty);
      },
    );
  });
}

final _isConnectionClosed = isA<SftpAbortError>().having(
  (e) => e.message,
  'message',
  'Connection closed',
);

Future<void> _pump() => Future<void>.delayed(Duration.zero);

Future<SftpClient> _ready(_FakeChannel ch) async {
  final client = SftpClient(ch);
  ch.deliver(SftpVersionPacket(3));
  await client.handshake;
  return client;
}

class _FakeChannel implements SSHChannel {
  final incoming = StreamController<SSHChannelData>();

  final sent = <Uint8List>[];

  @override
  Stream<SSHChannelData> get stream => incoming.stream;

  @override
  void addData(Uint8List data, {int? type}) => sent.add(data);

  @override
  void destroy() {
    if (!incoming.isClosed) incoming.close();
  }

  void deliver(SftpPacket packet) {
    final payload = packet.encode();
    incoming.add(
      SSHChannelData(
        (SSHMessageWriter()
              ..writeUint32(payload.length)
              ..writeBytes(payload))
            .takeBytes(),
      ),
    );
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
