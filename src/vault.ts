/**
 * Credential vault — §6.10 / §7.13 / D6.
 *
 * Contract: the UI and the store only ever see a `tokenRef`. Plaintext exists
 * transiently in memory while a connector call is made. Sealing is AES-256-GCM
 * with either a passphrase-derived key (PBKDF2-SHA256, 310k iterations) or a
 * device key that the desktop shell keeps in the OS keychain via safeStorage.
 */

export interface SealedSecret {
  v: 1;
  alg: 'AES-GCM';
  kdf: 'PBKDF2-SHA256' | 'device';
  iterations: number;
  salt: string;
  iv: string;
  ciphertext: string;
  createdAt: number;
}

const ITERATIONS = 310_000;

const enc = new TextEncoder();
const dec = new TextDecoder();

function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i] as number);
  return btoa(binary);
}

function fromBase64(value: string): Uint8Array {
  const binary = atob(value);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

function subtle(): SubtleCrypto {
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj?.subtle) throw new Error('VAULT_CRYPTO_UNAVAILABLE');
  return cryptoObj.subtle;
}

export async function deriveKey(passphrase: string, salt: Uint8Array, iterations = ITERATIONS): Promise<CryptoKey> {
  const base = await subtle().importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  return subtle().deriveKey(
    { name: 'PBKDF2', salt: salt as unknown as BufferSource, iterations, hash: 'SHA-256' },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function generateDeviceKey(): Promise<CryptoKey> {
  return subtle().generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

export async function sealSecret(
  plaintext: string,
  options: { passphrase?: string; deviceKey?: CryptoKey },
): Promise<SealedSecret> {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const saltBytes = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const usePassphrase = Boolean(options.passphrase);
  const key = usePassphrase
    ? await deriveKey(options.passphrase as string, saltBytes)
    : options.deviceKey ?? (await generateDeviceKey());
  const ciphertext = await subtle().encrypt(
    { name: 'AES-GCM', iv: iv as unknown as BufferSource },
    key,
    enc.encode(plaintext),
  );
  return {
    v: 1,
    alg: 'AES-GCM',
    kdf: usePassphrase ? 'PBKDF2-SHA256' : 'device',
    iterations: usePassphrase ? ITERATIONS : 0,
    salt: toBase64(saltBytes),
    iv: toBase64(iv),
    ciphertext: toBase64(new Uint8Array(ciphertext)),
    createdAt: Date.now(),
  };
}

export async function openSecret(
  sealed: SealedSecret,
  options: { passphrase?: string; deviceKey?: CryptoKey },
): Promise<string> {
  const iv = fromBase64(sealed.iv);
  const saltBytes = fromBase64(sealed.salt);
  const key =
    sealed.kdf === 'PBKDF2-SHA256'
      ? await deriveKey(options.passphrase ?? '', saltBytes, sealed.iterations || ITERATIONS)
      : options.deviceKey;
  if (!key) throw new Error('VAULT_KEY_MISSING');
  const plaintext = await subtle().decrypt(
    { name: 'AES-GCM', iv: iv as unknown as BufferSource },
    key,
    fromBase64(sealed.ciphertext) as unknown as BufferSource,
  );
  return dec.decode(plaintext);
}

/**
 * Rotating a token re-seals with a fresh IV/salt. Rotation failure must surface
 * as an alert (§6.10 "轮换失败告警") rather than silently keeping the old secret.
 */
export async function rotateSecret(
  sealed: SealedSecret,
  options: { passphrase?: string; deviceKey?: CryptoKey },
): Promise<SealedSecret> {
  const plaintext = await openSecret(sealed, options);
  return sealSecret(plaintext, options);
}

/** Never render a full token; this is the only representation the UI receives. */
export function maskToken(token: string): string {
  if (!token) return '—';
  if (token.length <= 8) return '•'.repeat(token.length);
  return `${token.slice(0, 4)}${'•'.repeat(Math.max(6, Math.min(18, token.length - 8)))}${token.slice(-4)}`;
}
