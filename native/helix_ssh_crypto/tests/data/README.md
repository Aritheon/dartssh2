# RSA edge keys (test only, never used anywhere else)

Throwaway PKCS#8 keys for the D7 size edges, generated on 2026-12-13 with
`openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:<bits> -outform DER` then
`openssl pkcs8 -topk8 -nocrypt -inform DER -outform DER` (OpenSSL 3.6.2; genpkey alone writes PKCS#1).

| file | modulus | expected from `hsc_key_import(HSC_SIG_RSA_SHA256, …)` |
|---|---|---|
| `rsa_2047.pk8.der` | 2047 bits | `HSC_ERR_KEY_WEAK` |
| `rsa_8192.pk8.der` | 8192 bits | `HSC_OK` |
| `rsa_8194.pk8.der` | 8194 bits | `HSC_ERR_KEY` (OpenSSL's 8193-bit request came out at 8192 bits) |

The 2048-bit edge and the 1024-bit case use Wycheproof's `rsa_pkcs1_{1024,2048}_sig_gen_test.json` keys.
