// Task 6: an AOT bundle (asserts off, no -D define) fails closed when the
// bundled helix_ssh_crypto library is missing or corrupt. Builds the probe
// with `dart build cli` (runs the build hook), so it is slow.
// F1: an AOT build WITH -DDARTSSH2_DART_CRYPTO=true refuses the oracle too.
// `dart build cli` takes no define, so that probe is `dart compile exe`.
// ponytail: no `aot` tag; registering one needs dart_test.yaml (outside this row).
@TestOn('mac-os')
@Timeout(Duration(minutes: 10))
library;

import 'dart:io';

import 'package:test/test.dart';

void main() {
  late Directory tmp;
  late Directory bundle;
  const lib = 'lib/libhelix_ssh_crypto.dylib';
  const key = 'test/fixtures/ssh-ed25519/id_ed25519';

  setUpAll(() async {
    tmp = await Directory.systemTemp.createTemp('aot_fail_closed_');
    final r = await Process.run(Platform.resolvedExecutable, [
      'build',
      'cli',
      '-t',
      'test/src/crypto/aot_probe_main.dart',
      '-o',
      '${tmp.path}/out',
    ]);
    expect(r.exitCode, 0, reason: '${r.stdout}\n${r.stderr}');
    bundle = Directory('${tmp.path}/out/bundle');
  });

  tearDownAll(() => tmp.delete(recursive: true));

  // Copies the bundle so each case mutates its own library.
  Future<Directory> copy(String name) async {
    final dst = Directory('${tmp.path}/$name');
    final r = await Process.run('cp', ['-R', bundle.path, dst.path]);
    expect(r.exitCode, 0, reason: '${r.stderr}');
    return dst;
  }

  Future<List<String>> probe(Directory b) async {
    final r = await Process.run('${b.path}/bin/aot_probe_main', [key]);
    expect(r.exitCode, 0, reason: '${r.stdout}\n${r.stderr}');
    return (r.stdout as String).trim().split('\n');
  }

  test('intact bundle: ready, oracle refused, define off', () async {
    final out = await probe(await copy('intact'));
    expect(
      out,
      containsAll([
        'ready',
        'oracle-refused',
        'define=false',
        'transport-ACCEPTED',
        'server UnsupportedError',
        'sign-ACCEPTED',
      ]),
    );
  });

  for (final c in {
    'missing': (File f) => f.delete(),
    'truncated': (File f) async {
      final head = (await f.readAsBytes()).sublist(0, 4096);
      await f.writeAsBytes(head);
    },
  }.entries) {
    test('${c.key} library: unavailable, transport refuses', () async {
      final b = await copy(c.key);
      await c.value(File('${b.path}/$lib'));
      final out = await probe(b);
      expect(
        out,
        containsAll([
          'unavailable SSHCryptoUnavailableError',
          'transport SSHCryptoUnavailableError',
          'server UnsupportedError',
          'sign SSHCryptoUnavailableError',
        ]),
      );
    });
  }

  List<String> lines(ProcessResult r) {
    expect(r.exitCode, 0, reason: '${r.stdout}\n${r.stderr}');
    return (r.stdout as String).trim().split('\n');
  }

  test(
    '-DDARTSSH2_DART_CRYPTO=true AOT: client, server, signing refused',
    () async {
      final exe = '${tmp.path}/define_probe';
      lines(
        await Process.run(Platform.resolvedExecutable, [
          'compile',
          'exe',
          '-DDARTSSH2_DART_CRYPTO=true',
          'test/src/crypto/aot_probe_main.dart',
          '-o',
          exe,
        ]),
      );
      final out = lines(await Process.run(exe, [key]));
      expect(
        out,
        containsAll([
          'define=true',
          'oracle-refused',
          'transport StateError',
          'server StateError',
          'sign StateError',
        ]),
      );
      expect(out.where((l) => l.contains('ACCEPTED')), isEmpty);
    },
  );

  test('-DDARTSSH2_DART_CRYPTO=true JIT, asserts on: oracle works', () async {
    final out = lines(
      await Process.run(Platform.resolvedExecutable, [
        'run',
        '--enable-asserts',
        '-DDARTSSH2_DART_CRYPTO=true',
        'test/src/crypto/aot_probe_main.dart',
        key,
      ]),
    );
    expect(
      out,
      containsAll([
        'define=true',
        'oracle-ACCEPTED',
        'transport-ACCEPTED',
        'server-ACCEPTED',
        'sign-ACCEPTED',
      ]),
    );
  });

  test(
    'bundled library exports the 15 hsc_ symbols, no test vectors',
    () async {
      final r = await Process.run('nm', ['-gU', '${bundle.path}/$lib']);
      expect(r.exitCode, 0, reason: '${r.stderr}');
      final syms = (r.stdout as String)
          .split('\n')
          .map((l) => l.split(' ').last)
          .where((s) => s.startsWith('_hsc_'))
          .toList();
      expect(syms, hasLength(15), reason: syms.join(' '));
      expect(syms.where((s) => s.startsWith('_hsc_test_')), isEmpty);
    },
  );
}
