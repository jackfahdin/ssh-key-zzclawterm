# NyaTerm SSH key fork

- Upstream: https://github.com/RustCrypto/SSH
- Base: `9a7a73baf33d83dd3d8b8b862c417a04c1e613eb` (published ssh-key 0.7.0-rc.12).
- Fork: https://github.com/nyakang/ssh-key, branch `nyaterm`.

## 2026-11-29: openEuler SSH-2.0 SM2 keys

Optional `sm2` support adds validated public points, canonical private mpints,
OpenSSH private containers (including existing bcrypt/AES encryption), and
DER SM2 signatures with ASCII signing identity `1234567812345678`. Private
scalars are zeroized and Debug omits them. Reject mismatched keypairs, invalid
points/scalars, the non-signing scalar n - 1, malformed DER, and SM2 certificates
as subjects or signing authorities. Existing key/container formats are unchanged.
`sm2/pkcs8` enables its DER signature machinery; this fork does not implement
SM2 PKCS#8 import. Dependencies remain pure Rust.

Validation on Linux x86_64: `cargo test -p ssh-key --all-features` and SM2
integration tests cover OpenSSH round trips, encrypted public extraction,
wrong password, ciphertext corruption, signature/message/identity mismatch,
invalid points/scalars/mpints, mismatched pairs and unsupported certificates.
Library Clippy checked. Application interop successfully authenticated against
openEuler openssh 9.3p2-11.oe2403 using plaintext and encrypted SM2 keys.
Windows/macOS and other GM profiles were not exercised.
