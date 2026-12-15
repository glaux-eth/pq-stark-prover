# Pure SLH-DSA-SHA2-128s

This crate implements [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)
with SHA-256, 16-byte nodes, a 32-byte public key and 7,856-byte signatures.
The scheme-1 functions take a 32-byte message and apply the empty-context
Pure framing. The context helpers also accept variable-length messages and
contexts of up to 255 bytes for interoperability testing.

Supply three independent 16-byte seeds to `keygen_internal`. The caller
provides signing randomness when using the randomized variant. Passing
`None` selects deterministic signing. The implementation uses allocation
and makes no constant-time or secret-erasure guarantee.

## Known-answer tests

The offline fixtures come from the NIST ACVP-Server FIPS 205 sample
vectors. Each line contains comma-separated fields from one SHA2-128s
test. Binary fields are hexadecimal.

| File | NIST source and selection | Fields |
| --- | --- | --- |
| keyGen.txt | [Key generation](https://github.com/usnistgov/ACVP-Server/blob/master/gen-val/json-files/SLH-DSA-keyGen-FIPS205/internalProjection.json), all 10 cases | skSeed, skPrf, pkSeed, sk, pk |
| sigGen.txt | [Signature generation](https://github.com/usnistgov/ACVP-Server/blob/master/gen-val/json-files/SLH-DSA-sigGen-FIPS205/internalProjection.json), both external Pure cases with empty context | sk, message, additionalRandomness or empty, signature |
| sigVer.txt | [Signature verification](https://github.com/usnistgov/ACVP-Server/blob/master/gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json), all 14 external Pure cases | pk, message, context, signature, testPassed |

The fixtures contain public test material. Never use these seeds for live keys.
