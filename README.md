# Ed25519-JS

Ed25519 signatures for browsers, Bun, Deno and Node.js, compiled to WebAssembly from the RustCrypto [`ed25519-dalek`](https://crates.io/crates/ed25519-dalek) crate.

```bash
npm i @rabbit-company/ed25519
```

## Usage

```js
import Ed25519 from "@rabbit-company/ed25519";

const { publicKey, secretKey } = await Ed25519.generateKeyPair();
const signature = await Ed25519.sign("4d7f2a9c1e8b", secretKey);
const valid = await Ed25519.verify(signature, "4d7f2a9c1e8b", publicKey);
```

- Secret keys and public keys are 32 bytes, signatures 64 bytes. Text messages are encoded as UTF-8.
- `generateKeyPair()` uses the platform's cryptographic random generator.
- `verify` is strict: it refuses malleable signatures and weak public keys, so a valid signature has exactly one form. It returns `false` instead of throwing for anything that is not a valid signature.
- Secret keys are wiped from WebAssembly memory after every call. The WebAssembly module is embedded and loads on first use.
- Tested against the [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032#section-7.1) test vectors.

## Building

```bash
bun run build-rust   # test the Rust code, compile it to WebAssembly and embed it
bun run build        # bundle the module
bun test
```

`build-rust` needs the `wasm32-unknown-unknown` Rust target.
