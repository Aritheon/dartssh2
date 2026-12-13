/// Bindings to helix_ssh_crypto, frozen C ABI v1
/// (`native/helix_ssh_crypto/include/helix_ssh_crypto.h`). The asset id is the
/// one `hook/build.dart` registers.
@DefaultAsset('package:dartssh2/src/crypto/hsc_ffi.dart')
library;

import 'dart:ffi';

const hscAbiVersionExpected = 1;

const hscOk = 0;
const hscErrArg = 1;
const hscErrPacket = 2;
const hscErrMac = 3;
const hscErrPeerKey = 4;
const hscErrSig = 5;
const hscErrInternal = 6;
const hscErrPoisoned = 7;
const hscErrNotReady = 8;
const hscErrKey = 9;
const hscErrKeyWeak = 10;

const hscKexMlkem768X25519Sha256 = 1;
const hscKexCurve25519Sha256 = 2;
const hscKexEcdhP256 = 3;
const hscKexEcdhP384 = 4;
const hscKexEcdhP521 = 5;
const hscKexDhG14Sha256 = 6;

const hscCipherAes128Ctr = 1;
const hscCipherAes256Ctr = 2;

const hscMacHmacSha256 = 1;
const hscMacHmacSha512 = 2;
const hscMacHmacSha256Etm = 3;
const hscMacHmacSha512Etm = 4;

const hscSigEd25519 = 1;
const hscSigEcdsaP256 = 2;
const hscSigEcdsaP384 = 3;
const hscSigEcdsaP521 = 4;
const hscSigRsaSha256 = 5;

const hscKexPubMax = 1216;
const hscHashMax = 64;
const hscSigMax = 1024;
const hscRecvPacketMax = 35000;
const hscSendPacketMax = 262144;

final class HscKex extends Opaque {}

final class HscDir extends Opaque {}

final class HscKey extends Opaque {}

@Native<Int32 Function()>(symbol: 'hsc_init', isLeaf: true)
external int hscInit();

@Native<Uint32 Function()>(symbol: 'hsc_abi_version', isLeaf: true)
external int hscAbiVersion();

@Native<
  Int32 Function(
    Uint32,
    Pointer<Pointer<HscKex>>,
    Pointer<Uint8>,
    Size,
    Pointer<Size>,
  )
>(symbol: 'hsc_kex_new', isLeaf: true)
external int hscKexNew(
  int alg,
  Pointer<Pointer<HscKex>> out,
  Pointer<Uint8> clientPub,
  int cap,
  Pointer<Size> len,
);

@Native<
  Int32 Function(
    Pointer<HscKex>,
    Pointer<Uint8>,
    Size,
    Pointer<Uint8>,
    Size,
    Pointer<Uint8>,
    Size,
    Pointer<Size>,
  )
>(symbol: 'hsc_kex_finish', isLeaf: true)
external int hscKexFinish(
  Pointer<HscKex> k,
  Pointer<Uint8> serverPub,
  int len,
  Pointer<Uint8> hPrefix,
  int prefixLen,
  Pointer<Uint8> hOut,
  int cap,
  Pointer<Size> hLen,
);

@Native<
  Int32 Function(
    Pointer<HscKex>,
    Pointer<Uint8>,
    Size,
    Uint32,
    Uint32,
    Uint32,
    Uint32,
    Pointer<Pointer<HscDir>>,
    Pointer<Pointer<HscDir>>,
  )
>(symbol: 'hsc_kex_derive', isLeaf: true)
external int hscKexDerive(
  Pointer<HscKex> k,
  Pointer<Uint8> sessionId,
  int sidLen,
  int c2sCipher,
  int c2sMac,
  int s2cCipher,
  int s2cMac,
  Pointer<Pointer<HscDir>> tx,
  Pointer<Pointer<HscDir>> rx,
);

@Native<Void Function(Pointer<HscKex>)>(symbol: 'hsc_kex_free', isLeaf: true)
external void hscKexFree(Pointer<HscKex> k);

@Native<Size Function(Pointer<HscDir>, Size)>(
  symbol: 'hsc_dir_sealed_len',
  isLeaf: true,
)
external int hscDirSealedLen(Pointer<HscDir> d, int payloadLen);

@Native<
  Int32 Function(
    Pointer<HscDir>,
    Uint32,
    Pointer<Uint8>,
    Size,
    Pointer<Uint8>,
    Size,
    Pointer<Size>,
  )
>(symbol: 'hsc_dir_seal', isLeaf: true)
external int hscDirSeal(
  Pointer<HscDir> d,
  int seq,
  Pointer<Uint8> payload,
  int len,
  Pointer<Uint8> out,
  int cap,
  Pointer<Size> outLen,
);

@Native<Int32 Function(Pointer<HscDir>, Pointer<Uint8>, Size, Pointer<Uint32>)>(
  symbol: 'hsc_dir_open_len',
  isLeaf: true,
)
external int hscDirOpenLen(
  Pointer<HscDir> d,
  Pointer<Uint8> head,
  int len,
  Pointer<Uint32> packetLen,
);

@Native<
  Int32 Function(
    Pointer<HscDir>,
    Uint32,
    Pointer<Uint8>,
    Size,
    Pointer<Uint8>,
    Size,
    Pointer<Size>,
  )
>(symbol: 'hsc_dir_open', isLeaf: true)
external int hscDirOpen(
  Pointer<HscDir> d,
  int seq,
  Pointer<Uint8> wire,
  int len,
  Pointer<Uint8> payload,
  int cap,
  Pointer<Size> payloadLen,
);

@Native<Void Function(Pointer<HscDir>)>(symbol: 'hsc_dir_free', isLeaf: true)
external void hscDirFree(Pointer<HscDir> d);

@Native<
  Int32 Function(
    Uint32,
    Pointer<Uint8>,
    Size,
    Pointer<Uint8>,
    Size,
    Pointer<Uint8>,
    Size,
  )
>(symbol: 'hsc_verify', isLeaf: true)
external int hscVerify(
  int alg,
  Pointer<Uint8> pub,
  int pubLen,
  Pointer<Uint8> sig,
  int sigLen,
  Pointer<Uint8> msg,
  int msgLen,
);

@Native<Int32 Function(Uint32, Pointer<Uint8>, Size, Pointer<Pointer<HscKey>>)>(
  symbol: 'hsc_key_import',
  isLeaf: true,
)
external int hscKeyImport(
  int alg,
  Pointer<Uint8> pkcs8,
  int len,
  Pointer<Pointer<HscKey>> out,
);

@Native<
  Int32 Function(
    Pointer<HscKey>,
    Pointer<Uint8>,
    Size,
    Pointer<Uint8>,
    Size,
    Pointer<Size>,
  )
>(symbol: 'hsc_key_sign', isLeaf: true)
external int hscKeySign(
  Pointer<HscKey> key,
  Pointer<Uint8> msg,
  int len,
  Pointer<Uint8> sig,
  int cap,
  Pointer<Size> sigLen,
);

@Native<Void Function(Pointer<HscKey>)>(symbol: 'hsc_key_free', isLeaf: true)
external void hscKeyFree(Pointer<HscKey> key);
