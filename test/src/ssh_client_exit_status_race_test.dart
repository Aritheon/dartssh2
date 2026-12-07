// A fast remote command's reply often arrives in ONE read: CHANNEL_SUCCESS for
// the exec/shell request, then exit-status, EOF and CLOSE. The client must
// already be listening for exit-status when that batch is dispatched; if the
// SSHSession (which owns the exit-status handler) is only built after the
// awaited CHANNEL_SUCCESS, the exit status is dropped and exitCode stays null.
import 'dart:async';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/message/msg_channel.dart';
import 'package:dartssh2/src/message/msg_userauth.dart';
import 'package:dartssh2/src/ssh_message.dart';
import 'package:test/test.dart';

const _burst = 50;

void main() {
  late SSHClient client;

  setUp(() {
    client = SSHClient(_FakeSSHSocket(), username: 'demo');
    client.handlePacket(SSH_Message_Userauth_Success().encode());
  });

  tearDown(() => client.close());

  /// Opens channel [id], lets [start] send its request, then delivers the
  /// whole reply of a command that exits at once with [code], synchronously.
  Future<SSHSession> fastExit(
    int id,
    int code,
    Future<SSHSession> Function() start,
  ) async {
    final session = start();
    await pumpEventQueue();
    client.handlePacket(
      SSH_Message_Channel_Confirmation(
        recipientChannel: id,
        senderChannel: 100 + id,
        initialWindowSize: 1 << 20,
        maximumPacketSize: 1 << 15,
        data: Uint8List(0),
      ).encode(),
    );
    await pumpEventQueue(); // the client sends exec/shell and awaits the reply
    for (final message in <SSHMessage>[
      SSH_Message_Channel_Success(recipientChannel: id),
      SSH_Message_Channel_Request.exitStatus(
        recipientChannel: id,
        exitStatus: code,
      ),
      SSH_Message_Channel_EOF(recipientChannel: id),
      SSH_Message_Channel_Close(recipientChannel: id),
    ]) {
      client.handlePacket(message.encode());
    }
    return session;
  }

  test('execute keeps the exit status of a burst of fast commands', () async {
    final lost = <int>[];
    for (var i = 0; i < _burst; i++) {
      final session = await fastExit(i, i % 7, () => client.execute('true'));
      await session.done;
      if (session.exitCode != i % 7) lost.add(i);
    }
    expect(lost, isEmpty, reason: 'exit statuses lost: $lost');
  });

  test('shell keeps the exit status of a shell that exits at once', () async {
    final session = await fastExit(0, 3, () => client.shell(pty: null));
    await session.done;
    expect(session.exitCode, 3);
  });
}

class _FakeSSHSocket implements SSHSocket {
  final _input = StreamController<Uint8List>();
  final _done = Completer<void>();

  @override
  Stream<Uint8List> get stream => _input.stream;

  @override
  StreamSink<List<int>> get sink => _NoopSink();

  @override
  Future<void> get done => _done.future;

  @override
  Future<void> close() async {
    if (!_done.isCompleted) _done.complete();
    await _input.close();
  }

  @override
  void destroy() {
    if (!_done.isCompleted) _done.complete();
    unawaited(_input.close());
  }
}

class _NoopSink implements StreamSink<List<int>> {
  @override
  void add(List<int> data) {}

  @override
  void addError(Object error, [StackTrace? stackTrace]) {}

  @override
  Future<void> addStream(Stream<List<int>> stream) async {
    await for (final _ in stream) {}
  }

  @override
  Future<void> close() async {}

  @override
  Future<void> get done => Future<void>.value();
}
