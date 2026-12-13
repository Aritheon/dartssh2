import 'package:dartssh2/src/crypto/hsc_ffi.dart';
import 'package:dartssh2/src/ssh_errors.dart';
import 'package:meta/meta.dart';

class SshNativeCrypto {
  // Per isolate (Dart statics are): null = not probed yet, true = ready, or the
  // cached failure, thrown again on every later call.
  static Object? _verdict;

  /// Throws [SSHCryptoUnavailableError] unless the native library loads,
  /// speaks ABI v1 and passes `hsc_init`. Fail closed: no Dart fallback.
  static void ensureReady() {
    final verdict = _verdict ??= _probe(hscAbiVersion, hscInit);
    if (verdict is SSHCryptoUnavailableError) throw verdict;
  }

  /// Replaces this isolate's cached verdict with a fresh probe of the given
  /// functions; later [ensureReady] calls see that verdict.
  @visibleForTesting
  static void ensureReadyWith({
    required int Function() abiVersion,
    required int Function() init,
  }) {
    _verdict = _probe(abiVersion, init);
    ensureReady();
  }

  static Object _probe(int Function() abiVersion, int Function() init) {
    try {
      if (abiVersion() != hscAbiVersionExpected) {
        return SSHCryptoUnavailableError('Native SSH crypto ABI mismatch');
      }
      if (init() != hscOk) {
        return SSHCryptoUnavailableError('Native SSH crypto self-test failed');
      }
      return true;
    } catch (_) {
      // A missing asset, unloadable library or absent symbol throws from the
      // first call (ArgumentError today); any throw means unavailable.
      return SSHCryptoUnavailableError(
        'Native SSH crypto library could not be loaded',
      );
    }
  }
}
