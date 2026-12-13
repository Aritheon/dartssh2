import 'package:dartssh2/src/ssh_errors.dart';
import 'package:meta/meta.dart';

/// Platforms without `dart:ffi` (web) have no native SSH crypto, so every
/// connection fails closed.
class SshNativeCrypto {
  static void ensureReady() => throw _unavailable();

  @visibleForTesting
  static void ensureReadyWith({
    required int Function() abiVersion,
    required int Function() init,
  }) => throw _unavailable();

  static SSHCryptoUnavailableError _unavailable() =>
      SSHCryptoUnavailableError('Native SSH crypto is not available here');
}
