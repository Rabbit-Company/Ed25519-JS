/** Ed25519 key generation, signing and strict verification. */
export declare namespace Ed25519 {
	/** Secret key length in bytes. */
	const SECRET_KEY_LENGTH = 32;
	/** Public key length in bytes. */
	const PUBLIC_KEY_LENGTH = 32;
	/** Signature length in bytes. */
	const SIGNATURE_LENGTH = 64;
	/** A secret key and the public key that belongs to it. */
	interface KeyPair {
		/** The 32 byte public key to share. */
		publicKey: Uint8Array;
		/** The 32 byte secret key to keep private. */
		secretKey: Uint8Array;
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
	function generateKeyPair(): Promise<KeyPair>;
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
	function publicKey(secretKey: Uint8Array): Promise<Uint8Array>;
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
	function sign(message: string | Uint8Array, secretKey: Uint8Array): Promise<Uint8Array>;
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
	function verify(signature: Uint8Array, message: string | Uint8Array, publicKey: Uint8Array): Promise<boolean>;
}

export {
	Ed25519 as default,
};

export {};
