# Changelog

## 1.0.0

- First release: key generation, signing and strict verification with Ed25519, built from RustCrypto `ed25519-dalek` 3 and compiled to WebAssembly.
- Malleable signatures and weak public keys are refused.
- Secret keys are wiped from WebAssembly memory after every call.
- Tested against the RFC 8032 test vectors.
