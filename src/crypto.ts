// Primitives cryptographiques de qbtc.
//
// Signatures : ML-DSA-65 (NIST FIPS 204, ex-Dilithium), niveau de securite 3.
// Shor casse ECDSA/secp256k1 (Bitcoin) mais pas les reseaux euclidiens.
// Hash : SHA3-256. Grover ramene la securite de 256 a 128 bits, ce qui reste sur.
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, hexToBytes, utf8ToBytes, randomBytes } from '@noble/hashes/utils.js';

export { bytesToHex, hexToBytes, utf8ToBytes };

// Separation de domaine : une signature qbtc ne peut pas etre rejouee
// dans un autre protocole qui utiliserait la meme cle ML-DSA.
const SIG_CONTEXT = utf8ToBytes('qbtc-v1-tx');
const ADDR_PREFIX = utf8ToBytes('qbtc-v1-addr');

export const PUBLIC_KEY_BYTES = ml_dsa65.lengths.publicKey as number;
export const SIGNATURE_BYTES = ml_dsa65.lengths.signature as number;

export interface KeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export function hash(data: Uint8Array): Uint8Array {
  return sha3_256(data);
}

export function hashHex(data: Uint8Array): string {
  return bytesToHex(sha3_256(data));
}

/** Seed de 32 octets optionnelle : meme seed, memes cles (portefeuille deterministe). */
export function generateKeyPair(seed?: Uint8Array): KeyPair {
  const s = seed ?? randomBytes(32);
  if (s.length !== 32) throw new Error('la seed doit faire 32 octets');
  const { publicKey, secretKey } = ml_dsa65.keygen(s);
  return { publicKey, secretKey };
}

export function sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
  return ml_dsa65.sign(message, secretKey, { context: SIG_CONTEXT });
}

/** Ne leve jamais : une entree malformee est simplement une signature invalide. */
export function verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
  if (signature.length !== SIGNATURE_BYTES || publicKey.length !== PUBLIC_KEY_BYTES) return false;
  try {
    return ml_dsa65.verify(signature, message, publicKey, { context: SIG_CONTEXT });
  } catch {
    return false;
  }
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

/**
 * Adresse = "qb" + 64 hex de SHA3-256(prefixe || cle publique).
 * La cle publique (1952 octets) n'est revelee qu'a la premiere depense.
 */
export function addressFromPublicKey(publicKey: Uint8Array): string {
  if (publicKey.length !== PUBLIC_KEY_BYTES) throw new Error('cle publique de taille invalide');
  return 'qb' + bytesToHex(sha3_256(concat(ADDR_PREFIX, publicKey)));
}

export function isValidAddress(addr: string): boolean {
  return /^qb[0-9a-f]{64}$/.test(addr);
}
