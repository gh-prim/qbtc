import { describe, it, expect } from 'vitest';
import {
  generateKeyPair, sign, verify, hashHex, addressFromPublicKey, isValidAddress,
  utf8ToBytes, PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
} from '../src/crypto.js';

const msg = utf8ToBytes('envoie 5 qbtc a alice');

describe('crypto', () => {
  it('SHA3-256 correspond au vecteur NIST', () => {
    expect(hashHex(utf8ToBytes('abc'))).toBe(
      '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532',
    );
  });

  it('signe et verifie', () => {
    const k = generateKeyPair();
    const sig = sign(msg, k.secretKey);
    expect(sig.length).toBe(SIGNATURE_BYTES);
    expect(k.publicKey.length).toBe(PUBLIC_KEY_BYTES);
    expect(verify(sig, msg, k.publicKey)).toBe(true);
  });

  it('rejette un message modifie, une autre cle, une signature alteree', () => {
    const a = generateKeyPair();
    const b = generateKeyPair();
    const sig = sign(msg, a.secretKey);
    expect(verify(sig, utf8ToBytes('envoie 500 qbtc a alice'), a.publicKey)).toBe(false);
    expect(verify(sig, msg, b.publicKey)).toBe(false);
    const bad = sig.slice();
    bad[10]! ^= 1;
    expect(verify(bad, msg, a.publicKey)).toBe(false);
  });

  it('ne leve pas sur des entrees malformees', () => {
    const k = generateKeyPair();
    expect(verify(new Uint8Array(5), msg, k.publicKey)).toBe(false);
    expect(verify(sign(msg, k.secretKey), msg, new Uint8Array(5))).toBe(false);
  });

  it('cles deterministes depuis une seed', () => {
    const seed = new Uint8Array(32).fill(7);
    const a = generateKeyPair(seed);
    const b = generateKeyPair(seed);
    expect(addressFromPublicKey(a.publicKey)).toBe(addressFromPublicKey(b.publicKey));
    expect(() => generateKeyPair(new Uint8Array(16))).toThrow();
  });

  it('adresses', () => {
    const addr = addressFromPublicKey(generateKeyPair().publicKey);
    expect(isValidAddress(addr)).toBe(true);
    expect(isValidAddress('qbXYZ')).toBe(false);
    expect(addr).not.toBe(addressFromPublicKey(generateKeyPair().publicKey));
  });
});
