// @dart=3.10
// The ML-KEM-768 gate: every NIST ACVP ML-KEM-768 case (FIPS 203) must match
// byte for byte before anything is built on the KEM. Vectors and their
// provenance: test/fixtures/acvp/README.md.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:convert/convert.dart';
import 'package:dartssh2/src/kex/mlkem768.dart';
import 'package:test/test.dart';

const _dir = 'test/fixtures/acvp';

List<Map<String, dynamic>> _groups(String mode, String function) {
  final file = File('$_dir/ML-KEM-$mode-FIPS203/internalProjection.json');
  final json = jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
  return (json['testGroups'] as List)
      .cast<Map<String, dynamic>>()
      .where(
        (g) =>
            g['parameterSet'] == 'ML-KEM-768' &&
            (g['function'] ?? 'keyGen') == function,
      )
      .toList();
}

List<Map<String, dynamic>> _tests(String mode, String function) {
  final groups = _groups(mode, function);
  expect(groups, hasLength(1), reason: '$mode/$function group');
  return (groups.single['tests'] as List).cast<Map<String, dynamic>>();
}

Uint8List _b(Map<String, dynamic> t, String key) =>
    Uint8List.fromList(hex.decode(t[key] as String));

void main() {
  const kem = PqcryptoMlKem768();

  test('sizes match FIPS 203 ML-KEM-768', () {
    expect(MlKem768.encapsulationKeyBytes, 1184);
    expect(MlKem768.decapsulationKeyBytes, 2400);
    expect(MlKem768.ciphertextBytes, 1088);
    expect(MlKem768.sharedSecretBytes, 32);
  });

  test('keyGen: every ACVP ML-KEM-768 case', () {
    final tests = _tests('keyGen', 'keyGen');
    expect(tests, hasLength(25));
    for (final t in tests) {
      final (ek, dk) = kem.keyGenInternal(_b(t, 'd'), _b(t, 'z'));
      expect(
        hex.encode(ek),
        (t['ek'] as String).toLowerCase(),
        reason: 'tcId ${t['tcId']} ek',
      );
      expect(
        hex.encode(dk),
        (t['dk'] as String).toLowerCase(),
        reason: 'tcId ${t['tcId']} dk',
      );
    }
  });

  test('encapsulation: every ACVP ML-KEM-768 case', () {
    final tests = _tests('encapDecap', 'encapsulation');
    expect(tests, hasLength(25));
    for (final t in tests) {
      final (c, k) = kem.encapsInternal(_b(t, 'ek'), _b(t, 'm'));
      expect(
        hex.encode(c),
        (t['c'] as String).toLowerCase(),
        reason: 'tcId ${t['tcId']} c',
      );
      expect(
        hex.encode(k),
        (t['k'] as String).toLowerCase(),
        reason: 'tcId ${t['tcId']} k',
      );
    }
  });

  test(
    'decapsulation: every ACVP ML-KEM-768 case, incl. implicit rejection',
    () {
      final tests = _tests('encapDecap', 'decapsulation');
      expect(tests, hasLength(10));
      final rejections = tests
          .where((t) => t['reason'] == 'modified ciphertext')
          .length;
      expect(
        rejections,
        greaterThanOrEqualTo(1),
        reason: 'the vector set must exercise implicit rejection',
      );
      for (final t in tests) {
        final k = kem.decaps(_b(t, 'dk'), _b(t, 'c'));
        expect(
          hex.encode(k),
          (t['k'] as String).toLowerCase(),
          reason: 'tcId ${t['tcId']} (${t['reason']})',
        );
      }
    },
  );

  test('decapsulation key check: invalid dk is refused (FIPS 203 §7.3)', () {
    final tests = _tests('encapDecap', 'decapsulationKeyCheck');
    expect(tests, hasLength(10));
    final validCt = Uint8List(MlKem768.ciphertextBytes);
    for (final t in tests) {
      final dk = _b(t, 'dk');
      if (t['testPassed'] == true) {
        expect(
          kem.decaps(dk, validCt),
          hasLength(32),
          reason: 'tcId ${t['tcId']}',
        );
      } else {
        expect(
          () => kem.decaps(dk, validCt),
          throwsArgumentError,
          reason: 'tcId ${t['tcId']}',
        );
      }
    }
  });

  test('encapsulation key check: invalid ek is refused (FIPS 203 §7.2)', () {
    final tests = _tests('encapDecap', 'encapsulationKeyCheck');
    expect(tests, hasLength(10));
    final m = Uint8List(32);
    for (final t in tests) {
      final ek = _b(t, 'ek');
      if (t['testPassed'] == true) {
        expect(
          kem.encapsInternal(ek, m).$1,
          hasLength(1088),
          reason: 'tcId ${t['tcId']}',
        );
      } else {
        expect(
          () => kem.encapsInternal(ek, m),
          throwsArgumentError,
          reason: 'tcId ${t['tcId']}',
        );
      }
    }
  });

  test('random keyGen round-trips through decaps', () {
    final (ek, dk) = kem.keyGen();
    expect(ek, hasLength(1184));
    expect(dk, hasLength(2400));
    final (c, k) = kem.encapsInternal(ek, Uint8List(32)..fillRange(0, 32, 7));
    expect(kem.decaps(dk, c), k);
  });

  test('wrong-length ciphertext is refused, not rejected implicitly', () {
    final (_, dk) = kem.keyGen();
    expect(() => kem.decaps(dk, Uint8List(1087)), throwsArgumentError);
    expect(() => kem.decaps(dk, Uint8List(1089)), throwsArgumentError);
  });
}
