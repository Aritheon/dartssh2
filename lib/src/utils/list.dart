import 'dart:math';

import 'dart:typed_data';

final _secureRandom = Random.secure();

/// Cryptographically secure random bytes: kex private keys and the KEXINIT
/// cookie come from here, and the cookie is sent in the clear.
Uint8List randomBytes(int length) {
  final bytes = Uint8List(length);
  for (var i = 0; i < length; i++) {
    bytes[i] = _secureRandom.nextInt(256);
  }
  return bytes;
}

/// Compares two MACs without returning early at the first differing byte, so
/// the time taken does not reveal where they differ. The lengths are public
/// (fixed by the negotiated MAC), so a length mismatch may return at once.
bool constantTimeEquals(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

extension ListX<T> on List<T> {
  bool equals(List<T> other) {
    if (other.length != length) return false;
    for (int i = 0; i < length; i++) {
      if (this[i] != other[i]) return false;
    }
    return true;
  }
}
