/**
 * webcrypto-envelope — a tiny, dependency-free wrapper over the Web Crypto API.
 *
 * Two patterns, one primitive (AES-256-GCM in a compact `iv:tag:ciphertext`
 * base64 envelope):
 *
 *  1. Password vault   — derive a key from a password (PBKDF2-SHA-256) and
 *                        encrypt/decrypt locally. Good for offline-first apps
 *                        that sync ciphertext the server can't read.
 *  2. Sealed share     — `seal()` encrypts under a fresh random key and hands
 *                        the key back to you. Store the ciphertext anywhere
 *                        (the server only ever holds ciphertext); deliver the
 *                        key out-of-band — e.g. in a URL fragment, which
 *                        browsers never send to the server — and the recipient
 *                        `open()`s it. This is the zero-knowledge shareable-link
 *                        primitive.
 *
 * Runs in browsers and Node 18+ (uses `globalThis.crypto.subtle`).
 * Extracted from production use in CreightonTracker.
 */

const aesGcmName = 'AES-GCM';
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function webCrypto(): Crypto {
  const c = (globalThis as { crypto?: Crypto }).crypto;
  if (!c?.subtle) throw new Error('Web Crypto API is not available in this environment');
  return c;
}

function subtle(): SubtleCrypto {
  return webCrypto().subtle;
}

function toB64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

function fromB64(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

// Private Envelope key implementation owns creation, transfer, and validation.
const envelopeKey = (() => {
  const bitLength = 256;
  const byteLength = bitLength / 8;
  const derivedKeyAlgorithm = { name: aesGcmName, length: bitLength };
  const keyUsages: KeyUsage[] = ['encrypt', 'decrypt'];
  const defaultIterations = 600_000;
  const invalidKeyMessage = 'Invalid key (expected a 256-bit AES-GCM key)';

  function requireRaw(raw: Uint8Array): void {
    if (raw.length !== byteLength) throw new Error(invalidKeyMessage);
  }

  function requireCryptoKey(key: CryptoKey): void {
    if (key.type !== 'secret' || key.algorithm.name !== aesGcmName
      || !('length' in key.algorithm) || key.algorithm.length !== bitLength) {
      throw new Error(invalidKeyMessage);
    }
  }

  function generateRaw(): Uint8Array {
    return randomBytes(byteLength);
  }

  function importRaw(raw: Uint8Array): Promise<CryptoKey> {
    requireRaw(raw);
    return subtle().importKey('raw', raw as BufferSource, aesGcmName, false, keyUsages);
  }

  function randomBase64(): string {
    return toB64(generateRaw());
  }

  async function derive(password: string, saltB64: string, opts: DeriveOptions): Promise<CryptoKey> {
    const material = await subtle().importKey(
      'raw', textEncoder.encode(password) as BufferSource, 'PBKDF2', false, ['deriveKey'],
    );
    return subtle().deriveKey(
      {
        name: 'PBKDF2',
        salt: fromB64(saltB64) as BufferSource,
        iterations: opts.iterations ?? defaultIterations,
        hash: 'SHA-256',
      },
      material,
      derivedKeyAlgorithm,
      opts.extractable === true,
      keyUsages,
    );
  }

  function importBase64(rawB64: string): Promise<CryptoKey> {
    return importRaw(fromB64(rawB64));
  }

  async function exportBase64(key: CryptoKey): Promise<string> {
    requireCryptoKey(key);
    const raw = new Uint8Array(await subtle().exportKey('raw', key));
    requireRaw(raw);
    return toB64(raw);
  }

  async function createForSeal(): Promise<{ keyB64: string; cryptoKey: CryptoKey }> {
    const raw = generateRaw();
    const keyB64 = toB64(raw);
    const cryptoKey = await importRaw(raw);
    return { keyB64, cryptoKey };
  }

  return { randomBase64, derive, importBase64, exportBase64, createForSeal, requireCryptoKey };
})();

// Private Envelope implementation owns validation order and wire framing.
const envelopeImpl = (() => {
  const ivBytes = 12;
  const tagBytes = 16;

  type Parts = { iv: Uint8Array; tag: Uint8Array; ciphertext: Uint8Array };

  function decode(envelope: string): Parts {
    const parts = envelope.split(':');
    if (parts.length !== 3) throw new Error('Invalid envelope format (expected iv:tag:ciphertext)');
    const iv = fromB64(parts[0]);
    const tag = fromB64(parts[1]);
    const ciphertext = fromB64(parts[2]);
    if (tag.length !== tagBytes) throw new Error('Invalid envelope format (expected a 16-byte tag)');
    return { iv, tag, ciphertext };
  }

  async function encryptPayload(plaintext: string, key: CryptoKey): Promise<string> {
    const iv = randomBytes(ivBytes);
    const combined = new Uint8Array(await subtle().encrypt({ name: aesGcmName, iv: iv as BufferSource }, key, textEncoder.encode(plaintext) as BufferSource));
    const ciphertext = combined.slice(0, -tagBytes);
    const tag = combined.slice(-tagBytes);
    return `${toB64(iv)}:${toB64(tag)}:${toB64(ciphertext)}`;
  }

  async function decryptPayload(parts: Parts, key: CryptoKey): Promise<string> {
    const combined = new Uint8Array(parts.ciphertext.length + parts.tag.length);
    combined.set(parts.ciphertext);
    combined.set(parts.tag, parts.ciphertext.length);
    const plain = await subtle().decrypt({ name: aesGcmName, iv: parts.iv as BufferSource }, key, combined as BufferSource);
    return textDecoder.decode(plain);
  }

  function encrypt(plaintext: string, key: CryptoKey): Promise<string> {
    envelopeKey.requireCryptoKey(key);
    return encryptPayload(plaintext, key);
  }

  function decrypt(envelope: string, key: CryptoKey): Promise<string> {
    const parts = decode(envelope);
    envelopeKey.requireCryptoKey(key);
    return decryptPayload(parts, key);
  }

  async function seal(plaintext: string): Promise<{ key: string; envelope: string }> {
    const { keyB64: key, cryptoKey } = await envelopeKey.createForSeal();
    const envelope = await encryptPayload(plaintext, cryptoKey);
    return { key, envelope };
  }

  async function open(envelope: string, keyB64: string): Promise<string> {
    const key = await envelopeKey.importBase64(keyB64);
    const parts = decode(envelope);
    return decryptPayload(parts, key);
  }

  return { encrypt, decrypt, seal, open };
})();

function randomBytes(n: number): Uint8Array {
  return webCrypto().getRandomValues(new Uint8Array(n));
}

/** Random base64 salt for password derivation (default 16 bytes). */
export function randomSalt(bytes = 16): string {
  return toB64(randomBytes(bytes));
}

/** Random base64 256-bit key — e.g. for a sealed, shareable payload. */
export function randomKey(): string {
  return envelopeKey.randomBase64();
}

export interface DeriveOptions {
  /** PBKDF2 iterations (default 600,000). */
  iterations?: number;
  /**
   * When true, the derived key can be exported with {@link exportRawKey}
   * (e.g. to persist across reloads or wrap for device pairing). Default
   * false — prefer non-extractable keys unless you have a concrete export need.
   */
  extractable?: boolean;
}

/** Derive an AES-256-GCM key from a password + base64 salt (PBKDF2-SHA-256). */
export async function deriveKey(
  password: string,
  saltB64: string,
  opts: DeriveOptions = {},
): Promise<CryptoKey> {
  return envelopeKey.derive(password, saltB64, opts);
}

/** Import base64 encoding of exactly 32 raw bytes as an AES-256-GCM CryptoKey. */
export async function importKey(rawB64: string): Promise<CryptoKey> {
  return envelopeKey.importBase64(rawB64);
}

/**
 * Export an Envelope key's raw 256-bit material as padded base64. The key must have been
 * created with `extractable: true` (see {@link deriveKey}); otherwise Web
 * Crypto throws.
 */
export async function exportRawKey(key: CryptoKey): Promise<string> {
  return envelopeKey.exportBase64(key);
}

/** Encrypt a UTF-8 string. Returns a compact `iv:tag:ciphertext` base64 envelope. */
export async function encrypt(plaintext: string, key: CryptoKey): Promise<string> {
  return envelopeImpl.encrypt(plaintext, key);
}

/** Decrypt an `iv:tag:ciphertext` envelope. Throws if the key is wrong or the data was tampered with. */
export async function decrypt(envelope: string, key: CryptoKey): Promise<string> {
  return envelopeImpl.decrypt(envelope, key);
}

/**
 * Seal plaintext under a fresh random key. Returns `{ key, envelope }`.
 *
 * Store `envelope` wherever you like — it is opaque ciphertext, so the storage
 * service can't read it. Deliver `key` out-of-band (a URL fragment is ideal:
 * browsers never send the fragment to the server). The recipient calls
 * `open(envelope, key)`. The storage service is therefore zero-knowledge with
 * respect to the content.
 */
export async function seal(plaintext: string): Promise<{ key: string; envelope: string }> {
  return envelopeImpl.seal(plaintext);
}

/** Open a sealed payload with its base64 key. */
export async function open(envelope: string, keyB64: string): Promise<string> {
  return envelopeImpl.open(envelope, keyB64);
}
