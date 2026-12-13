import 'dart:ffi';
import 'dart:io';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/crypto/hsc_ffi.dart';
import 'package:dartssh2/src/crypto/ssh_crypto.dart';
import 'package:test/test.dart';

// The "asset not bundled" failure: an asset id nobody builds. The symbol is
// one no library exports: all test files share one VM process, and once any
// of them has loaded the real library the VM's fallback (dlsym(RTLD_DEFAULT))
// would resolve 'hsc_abi_version' even for an unknown asset id.
@Native<Uint32 Function()>(
  symbol: 'hsc_abi_version_not_bundled',
  assetId: 'package:dartssh2/no_such_asset.dart',
  isLeaf: true,
)
external int _missingAbi();

void main() {
  // ensureReadyWith replaces the isolate cache; put the real verdict back.
  tearDown(
    () => SshNativeCrypto.ensureReadyWith(
      abiVersion: hscAbiVersion,
      init: hscInit,
    ),
  );

  // Throws ArgumentError("Couldn't resolve native function ... No asset
  // with id ...") whatever ran before it.
  test('a missing native asset is unavailable', () {
    expect(
      () => SshNativeCrypto.ensureReadyWith(
        abiVersion: _missingAbi,
        init: () => 0,
      ),
      throwsA(isA<SSHCryptoUnavailableError>()),
    );
  });

  test('ensureReady succeeds against the hook-built library', () {
    SshNativeCrypto.ensureReady();
    SshNativeCrypto.ensureReady();
  });

  test('wrong ABI version is unavailable, and the verdict is cached', () {
    var inits = 0;
    expect(
      () => SshNativeCrypto.ensureReadyWith(
        abiVersion: () => 2,
        init: () => inits++,
      ),
      throwsA(isA<SSHCryptoUnavailableError>()),
    );
    expect(inits, 0);
    // The cached failure is thrown again without probing the library.
    expect(
      SshNativeCrypto.ensureReady,
      throwsA(isA<SSHCryptoUnavailableError>()),
    );
    expect(
      SshNativeCrypto.ensureReady,
      throwsA(isA<SSHCryptoUnavailableError>()),
    );
  });

  test('a failing hsc_init is unavailable', () {
    expect(
      () => SshNativeCrypto.ensureReadyWith(abiVersion: () => 1, init: () => 6),
      throwsA(isA<SSHCryptoUnavailableError>()),
    );
  });

  test('a corrupt library is unavailable', () {
    final built = Directory('.dart_tool/hooks_runner')
        .listSync(recursive: true)
        .whereType<File>()
        .firstWhere(
          (f) => RegExp(r'helix_ssh_crypto\.(dylib|so|dll)$').hasMatch(f.path),
        );
    final tmp = Directory.systemTemp.createTempSync('hsc_corrupt');
    addTearDown(() => tmp.deleteSync(recursive: true));
    final corrupt = File('${tmp.path}/${built.uri.pathSegments.last}')
      ..writeAsBytesSync(built.readAsBytesSync().sublist(0, 4096));
    expect(
      () => SshNativeCrypto.ensureReadyWith(
        abiVersion: () => DynamicLibrary.open(corrupt.path)
            .lookupFunction<Uint32 Function(), int Function()>(
              'hsc_abi_version',
            )(),
        init: () => 0,
      ),
      throwsA(isA<SSHCryptoUnavailableError>()),
    );
  });

  test('checkHsc maps every CONTRACT §4 code', () {
    checkHsc(0);
    final expected = <int, Matcher>{
      1: isA<StateError>(),
      2: isA<SSHPacketError>().having(
        (e) => e.message,
        'message',
        'Malformed packet',
      ),
      3: isA<SSHPacketError>().having(
        (e) => e.message,
        'message',
        'MAC mismatch',
      ),
      4: isA<SSHHandshakeError>().having(
        (e) => e.message,
        'message',
        'Invalid server key exchange value',
      ),
      5: isA<SSHHostkeyError>().having(
        (e) => e.message,
        'message',
        'Signature verification failed',
      ),
      6: isA<SSHStateError>().having(
        (e) => e.message,
        'message',
        'Native crypto failure',
      ),
      7: isA<SSHStateError>().having(
        (e) => e.message,
        'message',
        'Native crypto failure',
      ),
      8: isA<SSHCryptoUnavailableError>(),
      9: isA<SSHKeyRejectedError>().having((e) => e.tooWeak, 'tooWeak', false),
      10: isA<SSHKeyRejectedError>().having((e) => e.tooWeak, 'tooWeak', true),
      11: isA<StateError>(),
      -1: isA<StateError>(),
    };
    expected.forEach((code, matcher) {
      expect(() => checkHsc(code), throwsA(matcher), reason: 'code $code');
    });
  });

  test('typed errors are SSHErrors with fixed messages', () {
    final errors = <SSHMessageError>[
      SSHCryptoUnavailableError('x'),
      SSHKeyRejectedError(tooWeak: true),
      SSHAlgorithmUnsupportedError('cipher'),
    ];
    for (final e in errors) {
      expect(e, isA<SSHError>());
      expect(e.message, isNotEmpty);
    }
  });
}
