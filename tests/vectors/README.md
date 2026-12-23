# Test vectors

`patronus_v1.json` is a byte-for-byte copy of `packages/contracts/vectors/v1.json`
from [computenet-cloud](https://github.com/lehelkovach/computenet-cloud) at commit
`7f56f3ec12534bf663bb5c3056219093ac5b5e83` (sha256 of the file:
`f8ec8c06f7ad6e59c193c187e39d3aa967bed121b4a8c6343799902f4d7e2649`).
Do not edit it here: regenerate it upstream and copy it again.

The signing key in it is **RFC 8032 test key 1** (seed
`9d61b19d...7f60`). It is published in the RFC, so it is public and
**test-only**: never trust its key id for anything real.

`tests/test_patronus.py` checks every record's canonical text, digest, signing
bytes and signature against `keychain/patronus.py` (rung KC-2).

`civic_lab_v0_1.json` is the shared civic-lab/0.1 action-digest fixture
(sha256 of the file:
`6d7a49a7103f0d7b8a9e3c4810cd825895eb2967306f8bb1efd3f90a18b87585`). The same
file is consumed by GovernChain and HumanKey, so the digest definition in it
must not change: `actionDigest = base64url(SHA-256("civic-lab/0.1/action\n" +
JCS(action)))`, unpadded. `tests/test_civic_lab.py` reproduces every vector
through `keychain/civic_lab.py`.

## humankey_controller_receipt_example.json

A ControllerReceipt produced by the TypeScript HumanKey package
(`human-key-core`, `test/vectors/controller_receipt_example.json`) from a fixed
test seed. `tests/test_humankey_vector.py` verifies it here unchanged, issues a
Grant from it, and refuses a tampered copy. Keep the two files identical.
