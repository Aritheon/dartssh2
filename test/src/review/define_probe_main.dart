// Review repro (F1): built AOT by define_aot_test.dart with
// -DDARTSSH2_DART_CRYPTO=true. Prints one line per check. Every line should
// say "refused" if no AOT path can reach the Dart crypto.
import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';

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
  var asserts = false;
  assert(asserts = true);
  print('asserts=$asserts');
  print('define=${const bool.fromEnvironment('DARTSSH2_DART_CRYPTO')}');

  for (final server in [false, true]) {
    final name = server ? 'server' : 'client';
    try {
      SSHTransport(_NullSocket(), isServer: server).close();
      print('$name-transport-ACCEPTED');
    } catch (e) {
      print('$name-transport-refused ${e.runtimeType}');
    }
  }

  // args[0]: an OpenSSH ed25519 private key file.
  final key = SSHKeyPair.fromPem(File(args[0]).readAsStringSync()).single;
  try {
    key.sign(Uint8List(32));
    print('sign-ACCEPTED');
  } catch (e) {
    print('sign-refused ${e.runtimeType}');
  }
}
