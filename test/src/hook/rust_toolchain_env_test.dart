// D1: the build hook finds the pinned Rust toolchain without the variables the
// hook runner strips (RUSTUP_HOME, CARGO_HOME), and never lets rustup install.
import 'dart:io';

import 'package:test/test.dart';

import '../../../hook/build.dart' as hook;
import '../../../hook/rust_toolchain_env.dart';

void main() {
  const channel = '1.100.1';
  const host = 'aarch64-apple-darwin';

  Map<String, String> resolve({
    required String pathVar,
    String? home,
    Set<String> files = const {},
    Set<String> dirs = const {},
    Map<String, String> links = const {},
  }) => rustToolchainEnv(
    pathVar: pathVar,
    home: home,
    channel: channel,
    hostTriple: host,
    crateDir: '/repo/native/helix_ssh_crypto',
    fileExists: files.contains,
    dirExists: dirs.contains,
    resolveLinks: (p) => links[p] ?? p,
  );

  test('rustup on PATH: homes are derived from it', () {
    final env = resolve(
      pathVar: '/usr/bin:/x/.cargo/bin:/bin',
      files: {'/x/.cargo/bin/rustup'},
      dirs: {'/x/.rustup/toolchains/1.100.1-aarch64-apple-darwin'},
    );
    expect(env, {
      'RUSTUP_HOME': '/x/.rustup',
      'CARGO_HOME': '/x/.cargo',
      'RUSTUP_AUTO_INSTALL': '0',
    });
  });

  test('no rustup on PATH: falls back to \$HOME/.cargo/bin/rustup', () {
    final env = resolve(
      pathVar: '/usr/bin:/bin',
      home: '/Users/o',
      files: {'/Users/o/.cargo/bin/rustup'},
      dirs: {'/Users/o/.rustup/toolchains/1.100.1-aarch64-apple-darwin'},
    );
    expect(env['RUSTUP_HOME'], '/Users/o/.rustup');
    expect(env['CARGO_HOME'], '/Users/o/.cargo');
  });

  test('symlinked rustup: homes come from the link target', () {
    final env = resolve(
      pathVar: '/usr/local/bin',
      files: {'/usr/local/bin/rustup'},
      links: {'/usr/local/bin/rustup': '/x/.cargo/bin/rustup'},
      dirs: {'/x/.rustup/toolchains/1.100.1-aarch64-apple-darwin'},
    );
    expect(env['RUSTUP_HOME'], '/x/.rustup');
    expect(env['CARGO_HOME'], '/x/.cargo');
  });

  test('Homebrew rustup: error says the layout is wrong and the fix', () {
    expect(
      () => resolve(
        pathVar: '/opt/homebrew/bin',
        files: {'/opt/homebrew/bin/rustup'},
        links: {
          '/opt/homebrew/bin/rustup':
              '/opt/homebrew/Cellar/rustup/1.28.2/bin/rustup',
        },
      ),
      throwsA(
        isA<StateError>().having(
          (e) => e.message,
          'message',
          allOf(
            contains('/opt/homebrew/bin/rustup'),
            contains('not a rustup-init install'),
            contains('https://rustup.rs'),
            isNot(contains('toolchain install')),
          ),
        ),
      ),
    );
  });

  test('pinned toolchain missing: error names the path and the fix', () {
    expect(
      () => resolve(pathVar: '/x/.cargo/bin', files: {'/x/.cargo/bin/rustup'}),
      throwsA(
        isA<StateError>().having(
          (e) => e.message,
          'message',
          allOf(
            contains('/x/.rustup/toolchains/1.100.1-aarch64-apple-darwin'),
            contains('will not install'),
            contains(
              'cd /repo/native/helix_ssh_crypto && rustup toolchain install',
            ),
          ),
        ),
      ),
    );
  });

  // m3: rustup < 1.28 ignores RUSTUP_AUTO_INSTALL and would fetch a missing
  // target, so the hook requires the build target's rustlib dir itself.
  group('requireRustTarget', () {
    const tc = '/x/.rustup/toolchains/1.100.1-aarch64-apple-darwin';
    void check(Set<String> dirs) => requireRustTarget(
      rustupHome: '/x/.rustup',
      channel: channel,
      hostTriple: host,
      targetTriple: 'aarch64-apple-ios',
      dirExists: dirs.contains,
    );

    test('target installed: passes', () {
      check({'$tc/lib/rustlib/aarch64-apple-ios'});
    });

    test('target missing: error names the path and rustup target add', () {
      expect(
        () => check({tc, '$tc/lib/rustlib/aarch64-apple-darwin'}),
        throwsA(
          isA<StateError>().having(
            (e) => e.message,
            'message',
            allOf(
              contains('$tc/lib/rustlib/aarch64-apple-ios'),
              contains('will not install'),
              contains(
                'rustup target add aarch64-apple-ios --toolchain 1.100.1',
              ),
            ),
          ),
        ),
      );
    });
  });

  // m2: a Cargo.toml edited without its lock fails instead of re-resolving.
  test('cargo build runs with --locked', () {
    // ignore: experimental_member_use (pinned 1.1.2; see hook/build.dart)
    expect(hook.helixRustBuilder.extraCargoBuildArgs, contains('--locked'));
  });

  test('no rustup anywhere: error says how to install it', () {
    expect(
      () => resolve(pathVar: '/usr/bin', home: '/h'),
      throwsA(
        isA<StateError>().having(
          (e) => e.message,
          'message',
          contains('rustup'),
        ),
      ),
    );
  });

  test('channel and host come from the crate and the running machine', () {
    final toml = File('native/helix_ssh_crypto/rust-toolchain.toml');
    expect(pinnedChannel(toml.readAsStringSync()), '1.100.1');
    expect(hostTripleFor('macos_arm64'), 'aarch64-apple-darwin');
    expect(hostTripleFor('windows_x64'), 'x86_64-pc-windows-msvc');
    expect(hostTripleFor('linux_x64'), 'x86_64-unknown-linux-gnu');
  });

  // Without the deployment target, cc builds C objects for the SDK version
  // while rustc links for iOS 10.0, and the link fails on ___chkstk_darwin.
  group('appleDeploymentEnv', () {
    test('macOS 10.15 keeps its minor version', () {
      expect(
        appleDeploymentEnv(targetOS: 'macos', macOSTargetVersion: '10.15'),
        {'MACOSX_DEPLOYMENT_TARGET': '10.15'},
      );
    });
    test('iOS 15.0', () {
      expect(appleDeploymentEnv(targetOS: 'ios', iOSTargetVersion: '15.0'), {
        'IPHONEOS_DEPLOYMENT_TARGET': '15.0',
      });
    });
    test('android: nothing', () {
      expect(appleDeploymentEnv(targetOS: 'android'), isEmpty);
    });
    test('Apple without a version throws', () {
      expect(() => appleDeploymentEnv(targetOS: 'macos'), throwsStateError);
      expect(() => appleDeploymentEnv(targetOS: 'ios'), throwsStateError);
    });
  });

  // The injected RUSTUP_AUTO_INSTALL=0 is what stops a download: with an empty
  // rustup home, real rustup refuses instead of fetching the pinned toolchain.
  test('rustup with the injected env refuses to install', () async {
    final rustup = '${Platform.environment['HOME']}/.cargo/bin/rustup';
    final real = File('/Users/shailsharaff/.cargo/bin/rustup');
    final exe = File(rustup).existsSync() ? rustup : real.path;
    if (!File(exe).existsSync()) {
      markTestSkipped('rustup not installed');
      return;
    }
    final empty = Directory.systemTemp.createTempSync('rustup-empty');
    addTearDown(() => empty.deleteSync(recursive: true));
    final r = await Process.run(
      exe,
      ['show', 'active-toolchain'],
      workingDirectory: 'native/helix_ssh_crypto',
      environment: {
        'RUSTUP_HOME': empty.path,
        'CARGO_HOME': File(exe).parent.parent.path,
        'RUSTUP_AUTO_INSTALL': '0',
        // Belt and braces: any download attempt fails at once.
        'RUSTUP_DIST_SERVER': 'http://127.0.0.1:9',
      },
    );
    expect(r.exitCode, isNot(0));
    expect('${r.stderr}', contains('not installed'));
    expect(Directory('${empty.path}/toolchains').existsSync(), isFalse);
  });

  // Q1: rustup older than 1.28 ignores RUSTUP_AUTO_INSTALL=0, so the hook
  // refuses it before anything else invokes rustup.
  group('checkRustupVersion', () {
    test('1.29.3 passes', () {
      checkRustupVersion('rustup 1.29.3 (edbc831ce 2026-11-02)\n');
    });
    test('1.28.0 passes', () {
      checkRustupVersion('rustup 1.28.0 (a8e4f5c64 2025-03-04)');
    });
    test('1.27.1: error names the version, the minimum and the fix', () {
      expect(
        () => checkRustupVersion('rustup 1.27.1 (54dd3d00f 2024-04-24)'),
        throwsA(
          isA<StateError>().having(
            (e) => e.message,
            'message',
            allOf(
              contains('1.27.1'),
              contains('1.28.0'),
              contains('rustup self update'),
            ),
          ),
        ),
      );
    });
    test('unparsable output is refused', () {
      expect(
        () => checkRustupVersion('error: something else'),
        throwsA(
          isA<StateError>().having(
            (e) => e.message,
            'message',
            contains('rustup self update'),
          ),
        ),
      );
    });
    test('the real rustup on this machine passes', () async {
      final rustup = '${Platform.environment['HOME']}/.cargo/bin/rustup';
      final real = File('/Users/shailsharaff/.cargo/bin/rustup');
      final exe = File(rustup).existsSync() ? rustup : real.path;
      if (!File(exe).existsSync()) {
        markTestSkipped('rustup not installed');
        return;
      }
      final cargoHome = File(exe).parent.parent.path;
      final r = await Process.run(
        exe,
        ['--version'],
        workingDirectory: Directory.systemTemp.path,
        environment: {
          'RUSTUP_HOME': '${Directory(cargoHome).parent.path}/.rustup',
          'CARGO_HOME': cargoHome,
          'RUSTUP_AUTO_INSTALL': '0',
        },
      );
      expect(r.exitCode, 0);
      checkRustupVersion('${r.stdout}');
    });
  });
}
