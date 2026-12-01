/**
 * Ed25519 signatures, compiled to WebAssembly from the RustCrypto `ed25519-dalek` crate.
 *
 * Signatures are verified strictly: malleable signatures and weak public keys are refused, so a valid signature has
 * exactly one form. Secret keys are wiped from WebAssembly memory after every call.
 *
 * @example
 * ```ts
 * import Ed25519 from "@rabbit-company/ed25519";
 *
 * const { publicKey, secretKey } = await Ed25519.generateKeyPair();
 * const signature = await Ed25519.sign("4d7f2a9c1e8b", secretKey);
 * const valid = await Ed25519.verify(signature, "4d7f2a9c1e8b", publicKey);
 * ```
 *
 * @module
 */
import init, { ed25519_public_key, ed25519_sign, ed25519_verify } from "./ed25519_wasm.js";
import wasm from "./ed25519_wasm_base64.ts";

/** Ed25519 key generation, signing and strict verification. */
export namespace Ed25519 {
	/** Secret key length in bytes. */
	export const SECRET_KEY_LENGTH = 32;
	/** Public key length in bytes. */
	export const PUBLIC_KEY_LENGTH = 32;
	/** Signature length in bytes. */
	export const SIGNATURE_LENGTH = 64;

	/** A secret key and the public key that belongs to it. */
	export interface KeyPair {
		/** The 32 byte public key to share. */
		publicKey: Uint8Array;
		/** The 32 byte secret key to keep private. */
		secretKey: Uint8Array;
	}

	const encoder = new TextEncoder();
	let loading: Promise<unknown> | null = null;

	function load(): Promise<unknown> {
		loading ??= init({ module_or_path: fromBase64(wasm) }).catch((error) => {
			loading = null;
			throw error;
		});
		return loading;
	}

	function bytes(message: string | Uint8Array): Uint8Array {
		return typeof message === "string" ? encoder.encode(message) : message;
	}

	function failure(error: unknown): Error {
		return new Error(typeof error === "string" ? error : "signing failed");
	}

	/**
	 * Creates a random secret key with the platform's cryptographic random generator, and its public key.
	 *
	 * @returns {Promise<KeyPair>} The new key pair.
	 *
	 * @example
	 * ```ts
	 * const { publicKey, secretKey } = await Ed25519.generateKeyPair();
	 * ```
	 */
	export async function generateKeyPair(): Promise<KeyPair> {
		const secretKey = crypto.getRandomValues(new Uint8Array(SECRET_KEY_LENGTH));
		return { publicKey: await publicKey(secretKey), secretKey };
	}

	/**
	 * Computes the public key of a secret key.
	 *
	 * @param {Uint8Array} secretKey - A 32 byte secret key.
	 * @returns {Promise<Uint8Array>} The 32 byte public key. Rejects with `secret key must be 32 bytes` for other lengths.
	 *
	 * @example
	 * ```ts
	 * const { secretKey } = await Ed25519.generateKeyPair();
	 * const publicKey = await Ed25519.publicKey(secretKey);
	 * ```
	 */
	export async function publicKey(secretKey: Uint8Array): Promise<Uint8Array> {
		await load();
		try {
			return ed25519_public_key(secretKey);
		} catch (error) {
			throw failure(error);
		}
	}

	/**
	 * Signs a message.
	 *
	 * @param {string | Uint8Array} message - The message. Text is encoded as UTF-8.
	 * @param {Uint8Array} secretKey - The 32 byte secret key.
	 * @returns {Promise<Uint8Array>} The 64 byte signature. Rejects with `secret key must be 32 bytes` for other lengths.
	 *
	 * @example
	 * ```ts
	 * const { secretKey } = await Ed25519.generateKeyPair();
	 * const signature = await Ed25519.sign("4d7f2a9c1e8b", secretKey);
	 * ```
	 */
	export async function sign(message: string | Uint8Array, secretKey: Uint8Array): Promise<Uint8Array> {
		await load();
		try {
			return ed25519_sign(secretKey, bytes(message));
		} catch (error) {
			throw failure(error);
		}
	}

	/**
	 * Checks a signature strictly. Malleable signatures, weak public keys and wrong lengths are refused.
	 *
	 * @param {Uint8Array} signature - The 64 byte signature.
	 * @param {string | Uint8Array} message - The signed message. Text is encoded as UTF-8.
	 * @param {Uint8Array} publicKey - The 32 byte public key of the signer.
	 * @returns {Promise<boolean>} `true` only when the signature is valid.
	 *
	 * @example
	 * ```ts
	 * const { publicKey, secretKey } = await Ed25519.generateKeyPair();
	 * const signature = await Ed25519.sign("4d7f2a9c1e8b", secretKey);
	 * await Ed25519.verify(signature, "4d7f2a9c1e8b", publicKey); // true
	 * await Ed25519.verify(signature, "4d7f2a9c1e8c", publicKey); // false
	 * ```
	 */
	export async function verify(signature: Uint8Array, message: string | Uint8Array, publicKey: Uint8Array): Promise<boolean> {
		await load();
		return ed25519_verify(publicKey, bytes(message), signature);
	}

	function fromBase64(text: string): Uint8Array {
		return Uint8Array.from(atob(text), (character) => character.charCodeAt(0));
	}
}

export default Ed25519;
