import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/src/utils/list.dart';
import 'package:test/test.dart';

void main() {
  group('constantTimeEquals', () {
    final mac = Uint8List.fromList(List<int>.generate(32, (i) => i * 7));

    test('equal input', () {
      expect(constantTimeEquals(mac, Uint8List.fromList(mac)), isTrue);
      expect(constantTimeEquals(Uint8List(0), Uint8List(0)), isTrue);
    });

    test('one differing byte at the start, middle or end', () {
      for (final i in [0, 15, 31]) {
        final other = Uint8List.fromList(mac)..[i] ^= 0x01;
        expect(constantTimeEquals(mac, other), isFalse, reason: 'byte $i');
      }
    });

    test('different lengths are unequal, not an error', () {
      expect(constantTimeEquals(mac, mac.sublist(0, 31)), isFalse);
      expect(constantTimeEquals(Uint8List(0), Uint8List(1)), isFalse);
    });
  });

  test('_verifyPacketMac compares the MAC in constant time', () {
    // A timing test would be flaky in CI; this pins the call site instead.
    final source = File('lib/src/ssh_transport.dart').readAsStringSync();
    final start = source.indexOf('void _verifyPacketMac(');
    expect(start, isNot(-1));
    final end = source.indexOf('\n  }\n', start);
    final body = source.substring(start, end);
    expect(body, contains('constantTimeEquals('));
    expect(RegExp(r'\.equals\(').hasMatch(body), isFalse,
        reason: 'ListX.equals returns at the first differing byte');
  });
}
