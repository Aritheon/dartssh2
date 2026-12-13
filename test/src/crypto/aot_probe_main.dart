// Built AOT by aot_fail_closed_test.dart; prints one line per check.
// args[0], optional: an OpenSSH private key file for the signing check.
import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/crypto/ssh_native_crypto.dart';

class _NullSocket implements SSHSocket {
  final _in = StreamController<Uint8List>();
  final _out = StreamController<List<int>>();
  final _done = Completer<void>();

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
    if (!_done.isCompleted) _done.complete();
  }
}

void main(List<String> args) {
  try {
    SshNativeCrypto.ensureReady();
    print('ready');
  } catch (e) {
    print('unavailable ${e.runtimeType}');
  }

  try {
    SSHTransport(_NullSocket(), debugDartCrypto: true).close();
    print('oracle-ACCEPTED');
  } on StateError {
    print('oracle-refused');
  }

  print('define=${const bool.fromEnvironment('DARTSSH2_DART_CRYPTO')}');

  try {
    SSHTransport(_NullSocket()).close();
    print('transport-ACCEPTED');
  } catch (e) {
    print('transport ${e.runtimeType}');
  }

  try {
    SSHTransport(_NullSocket(), isServer: true).close();
    print('server-ACCEPTED');
  } catch (e) {
    print('server ${e.runtimeType}');
  }

  if (args.isNotEmpty) {
    final key = SSHKeyPair.fromPem(File(args[0]).readAsStringSync()).single;
    try {
      key.sign(Uint8List(32));
      print('sign-ACCEPTED');
    } catch (e) {
      print('sign ${e.runtimeType}');
    }
  }
}
