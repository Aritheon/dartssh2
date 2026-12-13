# Wycheproof test vectors

Copied unmodified from `C2SP/wycheproof@c0cfeee0654850a5f407628a00381e6e685227cd` (`testvectors_v1/`, Apache-2.0,
the upstream licence travels with the files). Before recording each sha256, the file's git blob SHA was checked against
the GitHub tree API at that commit. Used by `native/helix_ssh_crypto/tests/*.rs` (negative cases: X25519 low-order points,
invalid ECDH points, ECDSA edge cases, Ed25519 malleability; RSA PKCS#1 v1.5 signature generation, including the
1024-bit file that must be refused as too weak).

| File | git blob | sha256 |
|---|---|---|
| `testvectors_v1/x25519_test.json` | `1ffa8e68f2c11a321376cda748a48ed0d85f5beb` | `35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d` |
| `testvectors_v1/ecdh_secp256r1_ecpoint_test.json` | `e4a2458f3e1825a7d0dd3e5c838c1bc1535e9227` | `648f16d077caf2400d02331ca51f44744c72c799830c8d0595d0b18b6dd9f886` |
| `testvectors_v1/ecdh_secp384r1_ecpoint_test.json` | `737e3b4f705b6d600c36aecfc7a5b9712f5095b4` | `ffa7835fe1de359dff762c8f1272b98acebd5578e2f855d969051ff956c6dca3` |
| `testvectors_v1/ecdh_secp521r1_ecpoint_test.json` | `8c82dd4c2a5abb58a3b79629f5ea2e389122d5b0` | `87aba8739c96de2bde8c75b60ffea09d0493192c4d9543d1d969e5e998931f35` |
| `testvectors_v1/ecdsa_secp256r1_sha256_p1363_test.json` | `d5c41c1d498a69f81e9ddf49bc217217e1ccc2b8` | `c60de693930e386c3a5472d08081623ef8504decc54b38ac01ec6b2a2575c986` |
| `testvectors_v1/ecdsa_secp384r1_sha384_p1363_test.json` | `be2d9c2856075274ce58b795a917304c706f79fb` | `e27344bf6daae75fa19663620883809f91c79fc4b4420eff9eae8036b34476be` |
| `testvectors_v1/ecdsa_secp521r1_sha512_p1363_test.json` | `f0494e9f6cac4cfcb0a84da0357312b68952e00d` | `d294cbe0485dff0a2c53f6b363103ddb81c444e7e5ee44df56549ea92b873840` |
| `testvectors_v1/ed25519_test.json` | `3f991dd56496129e3a99b6b486408ef8f3df6945` | `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3` |
| `testvectors_v1/hmac_sha256_test.json` | `19181195d1bfa01ded2ca5620f0aedd0e50dc31f` | `2d201cfa61d1bf95e6f5d07d96634b4a348b31e8eaa277ad7c8d09677b7a743f` |
| `testvectors_v1/hmac_sha512_test.json` | `a56fe183738b5bb19d09eb8c36c5f3f7c6218fc7` | `b6c90477bdb4a6fc8ee3d1f7b2c0b69a8dfffab34718abaa6cabd71cc2ba1207` |
| `testvectors_v1/mlkem_768_semi_expanded_decaps_test.json` | `ef487115e2e78d0520ca0fbe9949eef05a76ec26` | `e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a` |
| `testvectors_v1/rsa_pkcs1_1024_sig_gen_test.json` | `dcec02d60aaefeb6d9b3fb0be605c7caf77175f1` | `d29bb1d43016e8932937554291e997dc509455373b0d3cfe89ebffaee80ec9cd` |
| `testvectors_v1/rsa_pkcs1_2048_sig_gen_test.json` | `7938e14df9ff717abe07dbbc46e09433ae16e04e` | `587b3d27d3429f2118cb02818da4d08eb3f36f50c747939eb550fae4337ccbf0` |
| `testvectors_v1/rsa_pkcs1_3072_sig_gen_test.json` | `7336bc6ff70d4abaf83980c64288ba9e071397ea` | `45153219d486fd135d35aa968a957a0c015c7829e8dc59bea5f87e6c30912677` |
| `testvectors_v1/rsa_pkcs1_4096_sig_gen_test.json` | `834474ca18b9040ff6d81ad5a813654fa84e4a26` | `f13eadbec6c45291cb33e6b2fa0a0c2b862d0bd2eaec29f930d3b78067cd48c7` |
