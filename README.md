# ML-KEM-768 for Makoto

This Kamotsu library implements the FIPS 203 ML-KEM-768 operations used in the Iroha 3 peer handshake. The native implementation uses checked Makoto for the number-theoretic transform, polynomial arithmetic, rejection sampling and centered binomial sampling. Its dependencies are the Makoto SHA-3 and module-lattice libraries. [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)

## Interface

| Operation in `mlkem768` | Inputs | Output |
| --- | --- | --- |
| `public_key` | 64-byte secret seed `d ∥ z` | 1,184-byte encapsulation key |
| `encapsulate` | Encapsulation key and 32 bytes of fresh uniform randomness | 1,088-byte ciphertext and 32-byte shared secret |
| `decapsulate` | Secret seed and ciphertext | 32-byte shared secret |

Keep the seed secret and generate it with a cryptographic random source. Each encapsulation requires independent randomness. The caller supplies exact-size arrays and receives a Boolean success status. Encapsulation rejects keys containing encoded coefficients greater than 3328. For every correctly sized ciphertext, decapsulation recomputes an encryption, compares all ciphertext bytes and selects either the shared secret or the FIPS 203 implicit-rejection secret.

## Verification

Place the `module_lattice` and `sha3` libraries and their dependencies in the same parent directory. With the Makoto toolchain, Cargo and Python 3 installed, run the following commands.

```sh
kamotsu test --native
python3 conformance/compare.py --kamotsu "$(command -v kamotsu)"
```

The conformance driver compares full public keys, ciphertexts and shared secrets with RustCrypto `ml-kem` 0.3.3. It checks corruption in different parts of the ciphertext, canonical coefficient rejection, and decapsulation with two rejection secrets for the same public key. Its offline vectors include NIST ACVP ML-KEM-768 key generation, encapsulation and encapsulation-key checks, plus the count-zero PQClean NISTKAT response pinned by Iroha. The SHA-256 digest of the complete PQClean response is `5352539586b6c3df58be6158a6250aeff402bd73060b0a3de68850ac074c17c3`. Test identifiers appear in `conformance/known_answers.json`. [NIST key generation vectors](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-keyGen-FIPS203) · [NIST encapsulation vectors](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203)

## License

Apache License 2.0.
