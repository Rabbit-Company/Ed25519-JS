import { describe, expect, test } from "bun:test";

import Ed25519 from "../src/ed25519.ts";

const hex = (value: string) => Uint8Array.from(value.match(/../g) ?? [], (byte) => parseInt(byte, 16));
const toHex = (bytes: Uint8Array) => [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");

const vectors = [
	{
		secret: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
		public: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
		message: "",
		signature: "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
	},
	{
		secret: "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
		public: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
		message: "72",
		signature: "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
	},
	{
		secret: "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
		public: "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
		message: "af82",
		signature: "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
	},
];

describe("Ed25519", () => {
	test.each(vectors)("matches RFC 8032 test vector $public", async (vector) => {
		expect(toHex(await Ed25519.publicKey(hex(vector.secret)))).toBe(vector.public);
		expect(toHex(await Ed25519.sign(hex(vector.message), hex(vector.secret)))).toBe(vector.signature);
		expect(await Ed25519.verify(hex(vector.signature), hex(vector.message), hex(vector.public))).toBe(true);
	});

	test("generates new key pairs that sign and verify", async () => {
		const first = await Ed25519.generateKeyPair();
		const second = await Ed25519.generateKeyPair();

		expect(first.secretKey).toHaveLength(32);
		expect(first.publicKey).toHaveLength(32);
		expect(toHex(first.secretKey)).not.toBe(toHex(second.secretKey));
		expect(await Ed25519.publicKey(first.secretKey)).toEqual(first.publicKey);

		const signature = await Ed25519.sign("4d7f2a9c1e8b", first.secretKey);
		expect(signature).toHaveLength(64);
		expect(await Ed25519.verify(signature, "4d7f2a9c1e8b", first.publicKey)).toBe(true);
		expect(await Ed25519.verify(signature, "4d7f2a9c1e8b", second.publicKey)).toBe(false);
	});

	test("treats text as UTF-8", async () => {
		const { publicKey, secretKey } = await Ed25519.generateKeyPair();
		const signature = await Ed25519.sign("Čestitke 🎉", secretKey);

		expect(await Ed25519.verify(signature, new TextEncoder().encode("Čestitke 🎉"), publicKey)).toBe(true);
	});

	test("refuses every changed byte of the signature and the message", async () => {
		const { publicKey, secretKey } = await Ed25519.generateKeyPair();
		const message = new TextEncoder().encode("4d7f2a9c1e8b");
		const signature = await Ed25519.sign(message, secretKey);

		for (let index = 0; index < signature.length; index += 1) {
			const changed = signature.slice();
			changed[index]! ^= 1;
			expect(await Ed25519.verify(changed, message, publicKey)).toBe(false);
		}
		for (let index = 0; index < message.length; index += 1) {
			const changed = message.slice();
			changed[index]! ^= 1;
			expect(await Ed25519.verify(signature, changed, publicKey)).toBe(false);
		}
	});

	test("refuses a signature whose second half was moved by the group order", async () => {
		const vector = vectors[1]!;
		const signature = hex(vector.signature);
		const order = hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
		let carry = 0;
		for (let index = 0; index < 32; index += 1) {
			const sum = signature[32 + index]! + order[index]! + carry;
			signature[32 + index] = sum & 0xff;
			carry = sum >> 8;
		}

		expect(await Ed25519.verify(signature, hex(vector.message), hex(vector.public))).toBe(false);
	});

	test("refuses weak public keys", async () => {
		const identity = new Uint8Array(32);
		identity[0] = 1;
		const signature = new Uint8Array(64);
		signature[0] = 1;

		expect(await Ed25519.verify(signature, "", identity)).toBe(false);
		expect(await Ed25519.verify(signature, "4d7f2a9c1e8b", identity)).toBe(false);
	});

	test("refuses wrong lengths", async () => {
		const { publicKey, secretKey } = await Ed25519.generateKeyPair();
		const signature = await Ed25519.sign("x", secretKey);

		await expect(Ed25519.sign("x", new Uint8Array(31))).rejects.toThrow("secret key must be 32 bytes");
		await expect(Ed25519.publicKey(new Uint8Array(33))).rejects.toThrow("secret key must be 32 bytes");
		expect(await Ed25519.verify(signature.slice(0, 63), "x", publicKey)).toBe(false);
		expect(await Ed25519.verify(signature, "x", publicKey.slice(0, 31))).toBe(false);
	});

	test("leaves the caller's secret key unchanged", async () => {
		const { secretKey } = await Ed25519.generateKeyPair();
		const copy = secretKey.slice();
		await Ed25519.sign("4d7f2a9c1e8b", secretKey);

		expect(secretKey).toEqual(copy);
	});
});
