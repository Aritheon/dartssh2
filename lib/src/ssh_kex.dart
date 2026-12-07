import 'dart:typed_data';

/// Interface for a class that implements key exchange logic.
abstract class SSHKex {}

/// Interface for a class that implements ECDH key exchange.
abstract class SSHKexECDH implements SSHKex {
  /// Public key computed from the private key.
  Uint8List get publicKey;

  BigInt computeSecret(Uint8List remotePublicKey);
}

/// Interface for a hybrid KEM key exchange (draft-ietf-sshm-mlkem-hybrid-kex).
/// Uses the same INIT/REPLY messages as ECDH.
abstract class SSHKexHybrid implements SSHKex {
  /// The client's init blob (C_INIT).
  Uint8List get publicKey;

  /// The shared secret K from the server's reply blob (S_REPLY), already
  /// encoded as it enters the exchange hash and key derivation.
  Uint8List computeSharedSecret(Uint8List serverReply);
}
