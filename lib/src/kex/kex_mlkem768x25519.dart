// @dart=3.10
import 'dart:typed_data';

import 'package:dartssh2/src/kex/mlkem768.dart';
import 'package:dartssh2/src/ssh_errors.dart';
import 'package:dartssh2/src/ssh_kex.dart';
import 'package:dartssh2/src/utils/list.dart';
import 'package:meta/meta.dart';
import 'package:pinenacl/tweetnacl.dart';
import 'package:pointycastle/export.dart';

/// Client side of `mlkem768x25519-sha256` (draft-ietf-sshm-mlkem-hybrid-kex,
/// OpenSSH `kexmlkem768x25519.c`):
///
/// - C_INIT  = ek_mlkem768 (1184) || pk_x25519 (32)
/// - S_REPLY = ct_mlkem768 (1088) || pk_x25519 (32)
/// - K       = string(SHA-256(K_mlkem || K_x25519))
class SSHKexMlKem768X25519 implements SSHKexHybrid {
  static const _x25519Bytes = 32;
  static const _replyBytes = MlKem768.ciphertextBytes + _x25519Bytes;

  final MlKem768 _kem;
  final Uint8List _x25519PrivateKey;
  late final Uint8List _decapsulationKey;

  @override
  late final Uint8List publicKey;

  SSHKexMlKem768X25519({
    MlKem768 kem = const PqcryptoMlKem768(),
    @visibleForTesting Uint8List? x25519PrivateKey,
  }) : _kem = kem,
       _x25519PrivateKey = x25519PrivateKey ?? randomBytes(_x25519Bytes) {
    final (ek, dk) = _kem.keyGen();
    _decapsulationKey = dk;
    final x25519Public = Uint8List(_x25519Bytes);
    TweetNaCl.crypto_scalarmult_base(x25519Public, _x25519PrivateKey);
    publicKey = Uint8List.fromList([...ek, ...x25519Public]);
  }

  @override
  Uint8List computeSharedSecret(Uint8List serverReply) {
    if (serverReply.length != _replyBytes) {
      throw SSHHandshakeError(
        'mlkem768x25519 reply must be $_replyBytes bytes, '
        'got ${serverReply.length}',
      );
    }
    final ct = Uint8List.sublistView(serverReply, 0, MlKem768.ciphertextBytes);
    final serverX25519 = Uint8List.sublistView(
      serverReply,
      MlKem768.ciphertextBytes,
    );

    final x25519Secret = Uint8List(_x25519Bytes);
    TweetNaCl.crypto_scalarmult(x25519Secret, _x25519PrivateKey, serverX25519);
    if (x25519Secret.fold<int>(0, (acc, b) => acc | b) == 0) {
      throw SSHHandshakeError('mlkem768x25519: invalid X25519 public key');
    }
    final mlkemSecret = _kem.decaps(_decapsulationKey, ct);

    final digest = SHA256Digest();
    final k = Uint8List(digest.digestSize);
    digest
      ..update(mlkemSecret, 0, mlkemSecret.length)
      ..update(x25519Secret, 0, x25519Secret.length)
      ..doFinal(k, 0);
    mlkemSecret.fillRange(0, mlkemSecret.length, 0);
    x25519Secret.fillRange(0, x25519Secret.length, 0);

    // string(K): uint32 length || K.
    final encoded = Uint8List(4 + k.length);
    ByteData.sublistView(encoded).setUint32(0, k.length);
    encoded.setAll(4, k);
    return encoded;
  }
}
