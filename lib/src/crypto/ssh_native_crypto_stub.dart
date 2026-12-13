import 'dart:typed_data';

import 'package:dartssh2/src/algorithm/ssh_cipher_type.dart';
import 'package:dartssh2/src/algorithm/ssh_hostkey_type.dart';
import 'package:dartssh2/src/algorithm/ssh_kex_type.dart';
import 'package:dartssh2/src/algorithm/ssh_mac_type.dart';
import 'package:dartssh2/src/ssh_errors.dart';
import 'package:meta/meta.dart';

/// Platforms without `dart:ffi` (web) have no native SSH crypto, so every
/// connection fails closed.
class SshNativeCrypto {
  @visibleForTesting
  static int debugLiveHandles = 0;

  static void ensureReady() => throw _unavailable();

  @visibleForTesting
  static void ensureReadyWith({
    required int Function() abiVersion,
    required int Function() init,
  }) => throw _unavailable();
}

SSHCryptoUnavailableError _unavailable() =>
    SSHCryptoUnavailableError('Native SSH crypto is not available here');

class NativeKex {
  factory NativeKex(SSHKexType type) => throw _unavailable();

  Uint8List get clientPublic => throw _unavailable();

  Uint8List finish(Uint8List serverPub, Uint8List hPrefix) =>
      throw _unavailable();

  (NativeDir, NativeDir) derive(
    Uint8List sessionId,
    SSHCipherType c2s,
    SSHMacType c2sMac,
    SSHCipherType s2c,
    SSHMacType s2cMac,
  ) => throw _unavailable();

  void free() {}
}

class NativeDir {
  NativeDir._();

  int get macLength => throw _unavailable();

  bool get isEtm => throw _unavailable();

  Uint8List seal(int seq, Uint8List payload) => throw _unavailable();

  int? openLength(Uint8List head) => throw _unavailable();

  Uint8List open(int seq, Uint8List wire) => throw _unavailable();

  void free() {}
}

Uint8List nativeSign(int alg, Uint8List pkcs8, Uint8List msg) {
  pkcs8.fillRange(0, pkcs8.length, 0);
  throw _unavailable();
}

bool nativeVerify(
  SSHHostkeyType type,
  Uint8List pub,
  Uint8List sig,
  Uint8List msg,
) => throw _unavailable();
