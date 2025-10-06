/**
 * @module cryptoCurtain (AES-GCM Variant)
 * @description The peak-performance version of the secure encryption library. Uses the native
 * Web Crypto API for authenticated encryption and features in-memory key caching for maximum speed.
 * Relies on a common utility module.
 * @author divortio
 * @version 4.0.0
 */

//===========================================================================
// ADDED: Common Utilities Block
//===========================================================================
const _strToBytes = (s) => new TextEncoder().encode(s);
const _bytesToStr = (b) => new TextDecoder().decode(b);

const B64_URL_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64_URL_LOOKUP = new Uint8Array(256);
for (let i = 0; i < B64_URL_CHARS.length; i++) {
    B64_URL_LOOKUP[B64_URL_CHARS.charCodeAt(i)] = i;
}

const bytesToB64Url = (aBytes) => {
    const len = aBytes.length;
    let s = '';
    const rem = len % 3;
    for (let i = 0; i < len - rem; i += 3) {
        const int = (aBytes[i] << 16) | (aBytes[i + 1] << 8) | (aBytes[i + 2]);
        s += B64_URL_CHARS.charAt(int >>> 18 & 63) + B64_URL_CHARS.charAt(int >>> 12 & 63) + B64_URL_CHARS.charAt(int >>> 6 & 63) + B64_URL_CHARS.charAt(int & 63);
    }
    if (rem === 1) {
        const int = aBytes[len - 1] << 16;
        s += B64_URL_CHARS.charAt(int >>> 18 & 63) + B64_URL_CHARS.charAt(int >>> 12 & 63);
    } else if (rem === 2) {
        const int = (aBytes[len - 2] << 16) | (aBytes[len - 1] << 8);
        s += B64_URL_CHARS.charAt(int >>> 18 & 63) + B64_URL_CHARS.charAt(int >>> 12 & 63) + B64_URL_CHARS.charAt(int >>> 6 & 63);
    }
    return s;
};

const b64UrlToBytes = (s) => {
    let b64 = s;
    switch (s.length % 4) {
        case 1: throw new Error("Invalid Base64URL string length.");
        case 2: b64 += 'AA'; break;
        case 3: b64 += 'A'; break;
    }
    const len = b64.length;
    const p = s.length % 4 === 2 ? 2 : s.length % 4 === 3 ? 1 : 0;
    const arr = new Uint8Array(len * 3 / 4 - p);
    let j = 0;
    for (let i = 0; i < len; i += 4) {
        const int = B64_URL_LOOKUP[b64.charCodeAt(i)] << 18 | B64_URL_LOOKUP[b64.charCodeAt(i + 1)] << 12 | B64_URL_LOOKUP[b64.charCodeAt(i + 2)] << 6 | B64_URL_LOOKUP[b64.charCodeAt(i + 3)];
        arr[j++] = (int >>> 16) & 255;
        if (j < arr.length) arr[j++] = (int >>> 8) & 255;
        if (j < arr.length) arr[j++] = int & 255;
    }
    return arr;
};

const isStr = (s) => typeof s === 'string' && s.length > 0;
const stringify = (v) => {
    if (typeof v === 'string') return v;
    if (v === undefined) return undefined;
    try { return JSON.stringify(v); } catch (e) { return undefined; }
};
const parse = (s) => {
    try { return JSON.parse(s); } catch (e) { return s; }
};

class CryptoCurtainError extends Error {
    constructor(message) {
        super(message);
        this.name = 'CryptoCurtainError';
    }
}
//===========================================================================


//===========================================================================
// AES-GCM Cipher Factory with Key Caching
//===========================================================================
const cryptoCurtainAES = (key = '', seed = '') => {
    const KEY_DERIVATION_ITERATIONS = 100000;
    const SALT_LENGTH_BYTES = 16;
    const IV_LENGTH_BYTES = 12;

    const getSeed = (typeof seed === 'function') ? () => stringify(seed()) || '' : () => seed;

    let baseKeyPromise = null;

    const getBaseKey = () => {
        if (baseKeyPromise) {
            return baseKeyPromise;
        }
        baseKeyPromise = crypto.subtle.importKey(
            'raw', _strToBytes(key), { name: 'PBKDF2' }, false, ['deriveKey'] // FIXED: Called _strToBytes
        );
        return baseKeyPromise;
    };

    const getDerivedKey = async (salt) => {
        const baseKey = await getBaseKey();
        return crypto.subtle.deriveKey(
            { name: 'PBKDF2', salt, iterations: KEY_DERIVATION_ITERATIONS, hash: 'SHA-256' },
            baseKey, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']
        );
    };

    return {
        encrypt: async (data) => {
            const valueStr = stringify(data);
            if (valueStr === undefined) return undefined;

            try {
                const saltSource = _strToBytes(getSeed()); // FIXED: Called _strToBytes
                if (saltSource.length === 0) throw new CryptoCurtainError("A non-empty seed is required to generate the salt.");

                const salt = new Uint8Array(SALT_LENGTH_BYTES);
                // NOTE: A randomly generated salt is generally preferred over a deterministic one.
                salt.set(saltSource.slice(0, SALT_LENGTH_BYTES));

                const derivedKey = await getDerivedKey(salt);

                const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH_BYTES));
                const encryptedContent = await crypto.subtle.encrypt(
                    { name: 'AES-GCM', iv }, derivedKey, _strToBytes(valueStr) // FIXED: Called _strToBytes
                );

                const finalOutput = new Uint8Array(salt.length + iv.length + encryptedContent.byteLength);
                finalOutput.set(salt, 0);
                finalOutput.set(iv, salt.length);
                finalOutput.set(new Uint8Array(encryptedContent), salt.length + iv.length);

                return bytesToB64Url(finalOutput);
            } catch (e) {
                throw new CryptoCurtainError(`Encryption failed: ${e.message}`);
            }
        },

        decrypt: async (s = '') => {
            if (!isStr(s)) { throw new CryptoCurtainError('Input for decryption must be a non-empty string.'); }
            try {
                const receivedBytes = b64UrlToBytes(s);
                if (receivedBytes.length < SALT_LENGTH_BYTES + IV_LENGTH_BYTES) {
                    throw new Error("Invalid payload: too short.");
                }

                const salt = receivedBytes.slice(0, SALT_LENGTH_BYTES);
                const iv = receivedBytes.slice(SALT_LENGTH_BYTES, SALT_LENGTH_BYTES + IV_LENGTH_BYTES);
                const ciphertext = receivedBytes.slice(SALT_LENGTH_BYTES + IV_LENGTH_BYTES);

                const derivedKey = await getDerivedKey(salt);

                const decryptedContent = await crypto.subtle.decrypt(
                    { name: 'AES-GCM', iv }, derivedKey, ciphertext
                );

                const jsonStr = _bytesToStr(new Uint8Array(decryptedContent)); // FIXED: Called _bytesToStr
                return parse(jsonStr);
            } catch (e) {
                throw new CryptoCurtainError(`Decryption failed. The data may be corrupt, tampered, or the key is incorrect. Original error: ${e.message}`);
            }
        },
    };
};

export default cryptoCurtainAES;