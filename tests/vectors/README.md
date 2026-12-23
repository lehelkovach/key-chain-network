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
