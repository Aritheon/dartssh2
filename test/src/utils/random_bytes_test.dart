import 'package:dartssh2/src/utils/list.dart';
import 'package:test/test.dart';

void main() {
  // Every kex private key and the KEXINIT cookie come from randomBytes.
  test('randomBytes covers the full byte range', () {
    final seen = <int>{};
    for (var i = 0; i < 64 && seen.length < 256; i++) {
      seen.addAll(randomBytes(4096));
    }
    expect(seen, hasLength(256), reason: '0xff must be possible');
  });

  test('randomBytes returns the requested length', () {
    expect(randomBytes(0), isEmpty);
    expect(randomBytes(32), hasLength(32));
  });
}
