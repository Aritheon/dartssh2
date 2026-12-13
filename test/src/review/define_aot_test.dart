// Review repro (F1): a release (AOT, asserts off) build compiled with
// -DDARTSSH2_DART_CRYPTO=true must still refuse the Dart crypto: client
// transport, server mode and user-key signing. `dart compile exe` bundles no
// native library, so "refused" here means the define alone opened no path.
@TestOn('mac-os')
@Timeout(Duration(minutes: 10))
library;

import 'dart:io';

import 'package:test/test.dart';

void main() {
  late Directory tmp;
  setUpAll(() async {
    tmp = await Directory.systemTemp.createTemp('define_aot_');
  });
  tearDownAll(() => tmp.delete(recursive: true));

  Future<List<String>> probe(List<String> defines) async {
    final exe = '${tmp.path}/probe${defines.length}';
    final c = await Process.run(Platform.resolvedExecutable, [
      'compile',
      'exe',
      ...defines,
      'test/src/review/define_probe_main.dart',
      '-o',
      exe,
    ]);
    expect(c.exitCode, 0, reason: '${c.stdout}\n${c.stderr}');
    final r = await Process.run(exe, ['test/fixtures/ssh-ed25519/id_ed25519']);
    expect(r.exitCode, 0, reason: '${r.stdout}\n${r.stderr}');
    return (r.stdout as String).trim().split('\n');
  }

  test('control: no define -> every path refused', () async {
    final out = await probe([]);
    expect(out, contains('asserts=false'));
    expect(out.where((l) => l.contains('ACCEPTED')), isEmpty, reason: '$out');
  });

  test('-DDARTSSH2_DART_CRYPTO=true -> every path still refused', () async {
    final out = await probe(['-DDARTSSH2_DART_CRYPTO=true']);
    expect(out, containsAll(['asserts=false', 'define=true']));
    expect(out.where((l) => l.contains('ACCEPTED')), isEmpty, reason: '$out');
  });
}
