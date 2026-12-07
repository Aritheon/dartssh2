// @dart=3.10
// mlkem768x25519-sha256 (draft-ietf-sshm-mlkem-hybrid-kex). Expected values
// come from test/fixtures/mlkem768x25519/reference.py, an independent
// hashlib-only computation over published vectors: ACVP ML-KEM-768 tcId 88
// and the RFC 7748 §6.1 X25519 vectors.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:mirrors';
import 'dart:typed_data';

import 'package:convert/convert.dart';
import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/kex/kex_dh.dart';
import 'package:dartssh2/src/kex/kex_mlkem768x25519.dart';
import 'package:dartssh2/src/kex/mlkem768.dart';
import 'package:dartssh2/src/message/msg_kex.dart';
import 'package:dartssh2/src/message/msg_kex_ecdh.dart';
import 'package:dartssh2/src/ssh_kex_utils.dart';
import 'package:dartssh2/src/ssh_message.dart';
import 'package:test/test.dart';

Uint8List _h(String s) => Uint8List.fromList(hex.decode(s));
Uint8List _fill(int n, int v) => Uint8List.fromList(List.filled(n, v));

// RFC 7748 §6.1.
final _alicePriv = _h(
  '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a',
);
final _alicePub = _h(
  '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a',
);
final _bobPub = _h(
  'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f',
);

// From reference.py.
const _kEnc =
    '0000002088601bacd1f52066c2027da571c2897ad35fbc57e1236c153ff77c1cbd5e464b';
const _hybridH =
    'd3fa063825e58aff24cc77946a1199109948544267c4bc0f8fd73ead705b8aa0';
const _hybridKeys = {
  SSHDeriveKeyType.clientIV:
      '063e95551ece7d65fb7c0bba937107b7120507df3dfd5c4c59cc3d328a676abb'
      '1723c01cf498dc65f9c2e33b1c044604872b4b058b8f6b73b7c8dabe031ebde7',
  SSHDeriveKeyType.serverIV:
      '97fc002a03e67a83c4ddad95bcbd934e80f1a90ce87d891fb81cde988477829c'
      '956bc8cdce6b7073ecca4555cad583b25682338a4c16921e501c5b7af864adcf',
  SSHDeriveKeyType.clientKey:
      '231b3a21f7f1963bc705b4035cb7ab03157df5b9be80b527c820df3abd8c066f'
      '48ab1bbf3d677e75538ddcf8f42b15b9568d338bf13fcbadb208307e1231e88a',
  SSHDeriveKeyType.serverKey:
      'c69f738be50c249324d0bff64877fc97e12d891ecdf4ccf5e458f2a04f046ad8'
      '1e91d1072ad86077dd53d70624c209a09e8379bfb1d44ac2f42e44982843a2fe',
  SSHDeriveKeyType.clientMacKey:
      '94b4188f7293632ba51b7d9121a16f01c90999785527d908a0dbcf3fe3f6a6cb'
      'b6cd5b97b177c28a24b6f6e2d3b5ad1ac3ac7c239c7296c9dac4cc76613c2e05',
  SSHDeriveKeyType.serverMacKey:
      '1e2e3c3095a02a949cac1ffccb196da565ab5aebf05a31b737cfcb18213c6e3f'
      'f81c15287b84477e8f6e4ac6ca9b0b1b13dd9fe490c21ea2e0c3338a304efb05',
};

/// ACVP ML-KEM-768 decapsulation tcId 88 (a valid decapsulation). Its K
/// starts with 0x88, so string(K) and mpint(K) differ: the vector tells them
/// apart.
Map<String, Uint8List> _acvp88() {
  final json =
      jsonDecode(
            File(
              'test/fixtures/acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json',
            ).readAsStringSync(),
          )
          as Map<String, dynamic>;
  for (final g in (json['testGroups'] as List).cast<Map<String, dynamic>>()) {
    for (final t in (g['tests'] as List).cast<Map<String, dynamic>>()) {
      if (t['tcId'] == 88) {
        return {
          for (final k in ['ek', 'dk', 'c', 'k']) k: _h(t[k] as String),
        };
      }
    }
  }
  throw StateError('tcId 88 missing');
}

/// The real KEM with a fixed key pair, so the client is deterministic.
class _FixedKeyKem implements MlKem768 {
  _FixedKeyKem(this.ek, this.dk);
  final Uint8List ek, dk;
  @override
  (Uint8List, Uint8List) keyGen() => (ek, dk);
  @override
  Uint8List decaps(Uint8List dk, Uint8List ct) =>
      const PqcryptoMlKem768().decaps(dk, ct);
}

Uint8List _hash(Uint8List encodedSecret) => SSHKexUtils.computeExchangeHash(
  digest: SSHKexType.mlkem768x25519Sha256.createDigest(),
  clientVersion: 'SSH-2.0-client',
  serverVersion: 'SSH-2.0-server',
  clientKexInit: _fill(20, 1),
  serverKexInit: _fill(21, 2),
  hostKey: _fill(51, 3),
  clientPublicKey: _fill(32, 4),
  serverPublicKey: _fill(32, 5),
  sharedSecret: encodedSecret,
);

Uint8List _mpint(BigInt v) => (SSHMessageWriter()..writeMpint(v)).takeBytes();

void main() {
  late Map<String, Uint8List> v;
  late SSHKexMlKem768X25519 kex;

  setUp(() {
    v = _acvp88();
    kex = SSHKexMlKem768X25519(
      kem: _FixedKeyKem(v['ek']!, v['dk']!),
      x25519PrivateKey: _alicePriv,
    );
  });

  test('kex type: name and SHA-256', () {
    expect(SSHKexType.mlkem768x25519Sha256.name, 'mlkem768x25519-sha256');
    expect(
      SSHKexType.mlkem768x25519Sha256.createDigest().algorithmName,
      'SHA-256',
    );
    expect(SSHKexType.mlkem768x25519Sha256.isGroupExchange, isFalse);
  });

  test('C_INIT = ek_mlkem(1184) || pk_x25519(32)', () {
    expect(kex.publicKey, hasLength(1216));
    expect(kex.publicKey, [...v['ek']!, ..._alicePub]);
  });

  test('K = string(SHA-256(K_mlkem || K_x25519)), not an mpint', () {
    final secret = kex.computeSharedSecret(
      Uint8List.fromList([...v['c']!, ..._bobPub]),
    );
    expect(hex.encode(secret), _kEnc);
  });

  test('exchange hash H and derived keys match the reference', () {
    final secret = kex.computeSharedSecret(
      Uint8List.fromList([...v['c']!, ..._bobPub]),
    );
    final h = SSHKexUtils.computeExchangeHash(
      digest: SSHKexType.mlkem768x25519Sha256.createDigest(),
      clientVersion: 'SSH-2.0-client',
      serverVersion: 'SSH-2.0-server',
      clientKexInit: _fill(20, 1),
      serverKexInit: _fill(21, 2),
      hostKey: _fill(51, 3),
      clientPublicKey: kex.publicKey,
      serverPublicKey: Uint8List.fromList([...v['c']!, ..._bobPub]),
      sharedSecret: secret,
    );
    expect(hex.encode(h), _hybridH);
    _hybridKeys.forEach((type, expected) {
      final key = SSHKexUtils.deriveKey(
        digest: SSHKexType.mlkem768x25519Sha256.createDigest(),
        sharedSecret: secret,
        exchangeHash: h,
        keyType: type,
        sessionId: _fill(32, 7),
        keySize: 64,
      );
      expect(hex.encode(key), expected, reason: '$type');
    });
  });

  test('S_REPLY of the wrong length is refused', () {
    for (final n in [0, 32, 1088, 1119, 1121, 2000]) {
      expect(
        () => kex.computeSharedSecret(Uint8List(n)),
        throwsA(isA<SSHHandshakeError>()),
        reason: 'length $n',
      );
    }
  });

  test('an all-zero X25519 result is refused', () {
    // The zero point is low-order: every scalar maps it to zero.
    final reply = Uint8List.fromList([...v['c']!, ...Uint8List(32)]);
    expect(
      () => kex.computeSharedSecret(reply),
      throwsA(isA<SSHHandshakeError>()),
    );
  });

  test('default constructor: fresh keys each time', () {
    final a = SSHKexMlKem768X25519();
    final b = SSHKexMlKem768X25519();
    expect(a.publicKey, hasLength(1216));
    expect(a.publicKey, isNot(b.publicKey));
  });

  group('classical kex keeps its exact bytes (captured before the change)', () {
    const secrets = {
      'highbit':
          'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
      'leadzero':
          '0001010101010101010101010101010101010101010101010101010101010101',
      'small': '05',
    };
    const hashes = {
      'highbit': {
        'x25519':
            '82f32ab2f469dae5975f6049ba117e83feae5cb2f3a5cc85e415af2928c10fd5',
        'dh14Sha1': 'e7b79da5f6fac68df111f050e82853544a787c45',
        'nistp521':
            '03ab0f4070ea47e71fbeae928f33dd84f2db99a81f5d41f3123c381e2b00e785'
            '741ce7584bca398ef00740961d5b2d3e347c665c51510ec2c7c08ca1e7812550',
        'gex':
            '1847dcf65d6fb6059f7814a43a12d3532ae7d68e239c49e909795eb67ee58216',
        'key':
            'f3642b90f0f8a551e41489d0c80b99477c37215f3deec82a8583fd2a1a46a985'
            '93c1ba7961fcde07fb0de2002d1709a1becc0c4d3455f7308111eef659798ee8',
      },
      'leadzero': {
        'x25519':
            '7f7ef7cfcf427838bfcda9302196aa12c54dd6ca702b25ef941f6d9330e75f51',
        'dh14Sha1': '5e759de41a923047680551a15a4d0a662c3e75b8',
        'nistp521':
            '6d6379072ae2c6ad00ad85c99d056ac3a068e8d30067019b2017896320c9f2fd'
            '7756febd4910ee03c9b3b62dae7fcf1b109807afb38e0987529618a53fa88f65',
        'gex':
            '85676ccb1f68e4ab8fbd5952cbf381a63d3ec96c724fad7f0d500fcc4d5b85d0',
        'key':
            '2b1c419cb661d870d74b9624a1c03ad15b3a0adcfc7a09eb32932c0795957135'
            '8fe9f7ef3ba20fe62b163234079aa14968b42cd5693e9d171b3569cb27348a4e',
      },
      'small': {
        'x25519':
            '4d1b80865d94cd078cc1ba87d292e332b3b3eb4ee690e35224a1525d1e2902de',
        'dh14Sha1': '61b68b05c6ef7d307f6d1d4b54136a7e32a018e2',
        'nistp521':
            'ef525904bdef5a6b3929f794a2802a081f86c443b521e66a3e23b358b4feed0c'
            'fe52d74e719ce966da96d0fc93658c4a1590146a6f6b908f510dce8a6dec9c75',
        'gex':
            '3e9a51d2e10116d443634f00ad70f24340d369c2a1fcc640b0e6daff7a9e1013',
        'key':
            'd3c972fb9716c0454759b631315cfbe92f33f8834d47560f2774437b04ed1af8'
            '654ce1466f74a383f738c6d8b11ad250659519933fd03f93f564bfe18f08150f',
      },
    };
    const types = {
      'x25519': SSHKexType.x25519,
      'dh14Sha1': SSHKexType.dh14Sha1,
      'nistp521': SSHKexType.nistp521,
    };

    for (final s in secrets.entries) {
      test(s.key, () {
        final secret = SSHKexUtils.encodeMpint(
          BigInt.parse(s.value, radix: 16),
        );
        expect(secret, _mpint(BigInt.parse(s.value, radix: 16)));
        for (final t in types.entries) {
          final h = SSHKexUtils.computeExchangeHash(
            digest: t.value.createDigest(),
            clientVersion: 'SSH-2.0-client',
            serverVersion: 'SSH-2.0-server',
            clientKexInit: _fill(20, 1),
            serverKexInit: _fill(21, 2),
            hostKey: _fill(51, 3),
            clientPublicKey: _fill(32, 4),
            serverPublicKey: _fill(32, 5),
            sharedSecret: secret,
          );
          expect(hex.encode(h), hashes[s.key]![t.key], reason: t.key);
        }
        final gex = SSHKexUtils.computeExchangeHash(
          digest: SSHKexType.dhGexSha256.createDigest(),
          groupExchange: SSHKexDH(
            p: BigInt.from(23),
            g: BigInt.from(5),
            secretBits: 8,
          ),
          clientVersion: 'SSH-2.0-client',
          serverVersion: 'SSH-2.0-server',
          clientKexInit: _fill(20, 1),
          serverKexInit: _fill(21, 2),
          hostKey: _fill(51, 3),
          clientPublicKey: _fill(32, 4),
          serverPublicKey: _fill(32, 5),
          sharedSecret: secret,
        );
        expect(hex.encode(gex), hashes[s.key]!['gex'], reason: 'gex');
        final key = SSHKexUtils.deriveKey(
          digest: SSHKexType.x25519.createDigest(),
          sharedSecret: secret,
          exchangeHash: _fill(32, 6),
          keyType: SSHDeriveKeyType.clientKey,
          sessionId: _fill(32, 7),
          keySize: 64,
        );
        expect(hex.encode(key), hashes[s.key]!['key'], reason: 'deriveKey');
      });
    }

    test('the hybrid vector distinguishes string(K) from mpint(K)', () {
      final k = BigInt.parse(_kEnc.substring(8), radix: 16);
      expect(_kEnc.substring(8, 10), '88');
      expect(SSHKexUtils.encodeMpint(k), isNot(_h(_kEnc)));
      expect(_hash(SSHKexUtils.encodeMpint(k)), isNot(_hash(_h(_kEnc))));
    });
  });

  group('transport', () {
    InstanceMirror m(SSHTransport t) => reflect(t);
    Symbol sym(String n) => MirrorSystem.getSymbol(
      n,
      reflectClass(SSHTransport).owner as LibraryMirror,
    );

    SSHTransport newTransport(_Socket socket) {
      final t = SSHTransport(
        socket,
        algorithms: const SSHAlgorithms(
          kex: [SSHKexType.mlkem768x25519Sha256, SSHKexType.x25519],
        ),
      );
      m(t).setField(sym('_kexInProgress'), true);
      m(t).setField(sym('_sentKexInit'), true);
      m(t).setField(sym('_remoteVersion'), 'SSH-2.0-server');
      m(t).setField(sym('_localKexInit'), _fill(20, 1));
      return t;
    }

    Uint8List kexInit(List<String> kex) => SSH_Message_KexInit(
      kexAlgorithms: kex,
      serverHostKeyAlgorithms: [SSHHostkeyType.ed25519.name],
      encryptionClientToServer: [SSHCipherType.aes128ctr.name],
      encryptionServerToClient: [SSHCipherType.aes128ctr.name],
      macClientToServer: [SSHMacType.hmacSha256.name],
      macServerToClient: [SSHMacType.hmacSha256.name],
      compressionClientToServer: const ['none'],
      compressionServerToClient: const ['none'],
      firstKexPacketFollows: false,
    ).encode();

    Uint8List lastPayload(_Socket s) {
      final p = s.packets.last;
      final len = ByteData.sublistView(p).getUint32(0);
      final pad = p[4];
      return Uint8List.sublistView(p, 5, 4 + len - pad);
    }

    test(
      'negotiates mlkem768x25519-sha256 and sends C_INIT as KEX_ECDH_INIT',
      () {
        final socket = _Socket();
        final t = newTransport(socket);
        m(t).invoke(sym('_handleMessageKexInit'), [
          kexInit(['mlkem768x25519-sha256', 'curve25519-sha256@libssh.org']),
        ]);
        final init = SSH_Message_KexECDH_Init.decode(lastPayload(socket));
        expect(lastPayload(socket)[0], SSH_Message_KexECDH_Init.messageId);
        expect(init.ecdhPublicKey, hasLength(1216));
        t.close();
      },
    );

    test('a short S_REPLY fails the handshake', () {
      final socket = _Socket();
      final t = newTransport(socket);
      m(t).invoke(sym('_handleMessageKexInit'), [
        kexInit(['mlkem768x25519-sha256']),
      ]);
      final reply = SSH_Message_KexECDH_Reply(
        hostPublicKey: _fill(51, 3),
        ecdhPublicKey: Uint8List(32),
        signature: _fill(10, 1),
      );
      // encode() of the upstream reply writes Q_S first; build it in wire order.
      final w = SSHMessageWriter()
        ..writeUint8(SSH_Message_KexECDH_Reply.messageId)
        ..writeString(reply.hostPublicKey)
        ..writeString(reply.ecdhPublicKey)
        ..writeString(reply.signature);
      expect(
        () => m(t).invoke(sym('_handleMessageKexReply'), [w.takeBytes()]),
        throwsA(isA<SSHHandshakeError>()),
      );
      t.close();
    });
  });
}

class _Socket implements SSHSocket {
  final packets = <Uint8List>[];
  final _in = StreamController<Uint8List>();
  final _done = Completer<void>();
  @override
  Stream<Uint8List> get stream => _in.stream;
  @override
  StreamSink<List<int>> get sink => _Sink(packets);
  @override
  Future<void> get done => _done.future;
  @override
  Future<void> close() async {
    if (!_done.isCompleted) _done.complete();
    await _in.close();
  }

  @override
  void destroy() {
    if (!_done.isCompleted) _done.complete();
    _in.close();
  }
}

class _Sink implements StreamSink<List<int>> {
  _Sink(this.packets);
  final List<Uint8List> packets;
  @override
  void add(List<int> data) => packets.add(Uint8List.fromList(data));
  @override
  void addError(Object error, [StackTrace? stackTrace]) {}
  @override
  Future addStream(Stream<List<int>> stream) => stream.forEach(add);
  @override
  Future close() async {}
  @override
  Future get done async {}
}
