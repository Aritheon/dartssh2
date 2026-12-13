import 'package:dartssh2/src/ssh_errors.dart';

export 'ssh_native_crypto_stub.dart'
    if (dart.library.ffi) 'ssh_native_crypto.dart';

/// Maps a helix_ssh_crypto result code to the fork's errors (CONTRACT.md §4).
/// No error text carries key, MAC or packet bytes.
void checkHsc(int code) {
  switch (code) {
    case 0:
      return;
    case 1:
      throw StateError('Native crypto rejected an argument');
    case 2:
      throw SSHPacketError('Malformed packet');
    case 3:
      throw SSHPacketError('MAC mismatch');
    case 4:
      throw SSHHandshakeError('Invalid server key exchange value');
    case 5:
      throw SSHHostkeyError('Signature verification failed');
    case 6:
    case 7:
      throw SSHStateError('Native crypto failure');
    case 8:
      throw SSHCryptoUnavailableError('Native SSH crypto is not initialised');
    case 9:
      throw SSHKeyRejectedError(tooWeak: false);
    case 10:
      throw SSHKeyRejectedError(tooWeak: true);
    default:
      throw StateError('Unknown native crypto result');
  }
}
