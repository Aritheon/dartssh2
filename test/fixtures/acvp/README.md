# NIST ACVP ML-KEM vectors (FIPS 203)

Copied unmodified from
`usnistgov/ACVP-Server@c719d09ba78c58c8a2083f0967c23fafb2e088bc`
`gen-val/json-files/<dir>/internalProjection.json` (inputs, expected outputs
and the reason for each case in one file). Used by
`test/src/kex/mlkem768_acvp_test.dart`, which runs every ML-KEM-768 group.

| File | sha256 |
|---|---|
| `ML-KEM-keyGen-FIPS203/internalProjection.json` | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` |
| `ML-KEM-encapDecap-FIPS203/internalProjection.json` | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |

## Native crate vectors (lane ssh-native-core, 2026-12-13)

Same commit, same rule: copied unmodified from `usnistgov/ACVP-Server@c719d09ba78c58c8a2083f0967c23fafb2e088bc`
`gen-val/json-files/<dir>/internalProjection.json`. Before recording each sha256, the file's git blob SHA was checked
against the GitHub tree API at that commit. Used by `native/helix_ssh_crypto/tests/acvp_*.rs`.

| File | git blob | sha256 |
|---|---|---|
| `ACVP-AES-CTR-1.0/internalProjection.json` | `aee5de83e6600ade601a973c005f730a10ab8820` | `22cd3bb1666cc14231e5435a2f0c163e83c70a65ba353284828975a983a46a59` |
| `HMAC-SHA2-256-2.0/internalProjection.json` | `f5dc5d6f1ab958d04810d8ba02cb2aa0d24ddd4e` | `a9d0734b93aee71bc6f30b47daab782fd96b39688afe4fbddb009e99402ec989` |
| `HMAC-SHA2-512-2.0/internalProjection.json` | `85323cd7693c628b4b3ba1e2b79572ecb46334fb` | `ea6e03f012d5237b95421b7d50c504f8ab010c4f7f18cd46fe61d8912d3442a0` |
| `ECDSA-SigVer-FIPS186-5/internalProjection.json` | `7521f54eb13af746153abdfbc3665d9f69255ba1` | `45f9e9425e68b099d9c029e0e75ec04e9cc5943b60fa24cdb4d5af778f350b63` |
| `ECDSA-SigGen-FIPS186-5/internalProjection.json` | `cb75d48da63a3d464704d46b6f21a7a93e190309` | `025a8ae9906d49e387d7c12fc8b721661797faf8ab39cef16ec8809d788a8a3d` |
| `EDDSA-SigVer-1.0/internalProjection.json` | `f68f86e0f65c7fbfa92de795a616ebf9135eec4a` | `8556b9c48ef7ff209a9f866ed83e3c3881cfdd3c4c1ee1abe2602da69c1e97b0` |
| `kdf-components-ssh-1.0/internalProjection.json` | `2fffad61bb9ce569d5e83c0c80bfea03ece0788b` | `f928607b3cc055acaf7d770a236636898d8c3d0e97a94f44adf5f8f536136a55` |

Not included: `KAS-ECC-SSC-Sp800-56Ar3` and `KAS-FFC-SSC-Sp800-56Ar3` at this commit hold only Koblitz curves
(K-233/283/409) and ffdhe2048/FB groups, none of which SSH negotiates here. ECDH correctness rests on Wycheproof's
`ecdh_secp*_ecpoint_test.json` (valid cases carry the expected shared secret); DH group 14 on independent KATs.
`RSA-SigGen-FIPS186-5` is not included either: its projection carries only n and e (no private key), so it
cannot check a signer. RSA signing is checked against Wycheproof's `rsa_pkcs1_{2048,3072,4096}_sig_gen_test.json`,
which carry the PKCS#8 key and the expected deterministic signature.
