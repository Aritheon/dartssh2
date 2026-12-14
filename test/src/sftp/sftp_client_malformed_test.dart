// FT15: malformed SFTP packets from the server must fail the pending request
// with an SftpError, not escape the channel listener as an uncaught error.
import 'dart:async';
import 'dart:typed_data';

import 'package:dartssh2/src/message/msg_channel.dart';
import 'package:dartssh2/src/sftp/sftp_client.dart';
import 'package:dartssh2/src/sftp/sftp_errors.dart';
import 'package:dartssh2/src/sftp/sftp_packet.dart';
import 'package:dartssh2/src/ssh_channel.dart';
import 'package:dartssh2/src/ssh_message.dart';
import 'package:test/test.dart';

void main() {
  final cases = <String, List<int>>{
    'zero-length packet': [0, 0, 0, 0],
    // SSH_FXP_STATUS (101) for request 1, cut off before its status code.
    'truncated status packet': [0, 0, 0, 5, 101, 0, 0, 0, 1],
  };
  for (final entry in cases.entries) {
    test('FT15 ${entry.key} fails the pending request', () async {
      final uncaught = <Object>[];
      final outcome = Completer<Object?>();
      runZonedGuarded(() async {
        late SSHChannelController controller;
        controller = SSHChannelController(
          localId: 1,
          localMaximumPacketSize: 1 << 20,
          localInitialWindowSize: 1 << 20,
          remoteId: 2,
          remoteMaximumPacketSize: 1 << 20,
          remoteInitialWindowSize: 1 << 20,
          sendMessage: (_) {},
        );
        void deliver(List<int> bytes) =>
            controller.handleMessage(SSH_Message_Channel_Data(
                recipientChannel: 1, data: Uint8List.fromList(bytes)));

        final client = SftpClient(controller.channel);
        final version = SftpVersionPacket(3).encode();
        deliver((SSHMessageWriter()
              ..writeUint32(version.length)
              ..writeBytes(version))
            .takeBytes());
        await client.handshake;

        client.stat('/x').then((_) => outcome.complete('stat succeeded'),
            onError: (Object e) => outcome.complete(e));
        await Future<void>.delayed(Duration.zero);
        deliver(entry.value);
      }, (e, _) => uncaught.add(e));

      final result = await outcome.future
          .timeout(const Duration(seconds: 2), onTimeout: () => 'hang');
      expect(uncaught, isEmpty, reason: 'escaped: $uncaught; stat: $result');
      expect(result, isA<SftpError>());
      expect(
          (result as SftpError).message, startsWith('Malformed SFTP packet'));
    });
  }
}
