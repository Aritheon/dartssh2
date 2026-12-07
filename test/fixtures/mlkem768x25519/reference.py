# Independent reference for mlkem768x25519-sha256 (draft-ietf-sshm-mlkem-hybrid-kex):
# only hashlib + published vectors (ACVP ML-KEM-768 decapsulation tcId 88 (K's top bit is set, so string(K) != mpint(K)), RFC 7748 6.1).
import hashlib, json, struct, sys
p = json.load(open(sys.argv[1]))
t = next(t for g in p['testGroups'] for t in g['tests'] if t['tcId'] == 88)
ek, dk, c, k = (bytes.fromhex(t[x]) for x in ('ek', 'dk', 'c', 'k'))
alice_pub = bytes.fromhex('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a')
bob_pub = bytes.fromhex('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f')
shared = bytes.fromhex('4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742')
s = lambda b: struct.pack('>I', len(b)) + b
c_init = ek + alice_pub
s_reply = c + bob_pub
k_raw = hashlib.sha256(k + shared).digest()
k_enc = s(k_raw)
H = hashlib.sha256(s(b'SSH-2.0-client') + s(b'SSH-2.0-server') + s(b'\x01' * 20) + s(b'\x02' * 21)
                   + s(b'\x03' * 51) + s(c_init) + s(s_reply) + k_enc).digest()
sid = b'\x07' * 32
def derive(letter, size):
    out = hashlib.sha256(k_enc + H + letter + sid).digest()
    while len(out) < size:
        out += hashlib.sha256(k_enc + H + out).digest()
    return out[:size]
print('K_ENC', k_enc.hex()); print('H', H.hex())
for L in b'ABCDEF':
    print('KEY', chr(L), derive(bytes([L]), 64).hex())
