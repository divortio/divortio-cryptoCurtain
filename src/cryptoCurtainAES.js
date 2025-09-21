/**
 * @module cryptoCurtainAES
 * @description A modern, secure encryption module using the native Web Crypto API (AES-256-GCM).
 * This module provides a simple API for strong, authenticated encryption.
 * @author divortio
 * @version 2.1.3
 */

//===========================================================================
// Custom Error
//===========================================================================
/**
 * Custom error class for failures within the cryptoCurtainAES module.
 * This version uses composition to avoid conflicts with polluted global Error types.
 */
class CryptoCurtainError {
    constructor(message) {
        const internalError = new Error(message);
        this.name = 'CryptoCurtainError';
        this.message = internalError.message;
        this.stack = internalError.stack;
        Object.setPrototypeOf(this, CryptoCurtainError.prototype);
    }
}


//===========================================================================
// Helper Utilities (Aligned with the stable divortio-cryptoCurtain.js)
//===========================================================================
const sTypes = new Set(['string', 'boolean', 'number']);
const isStr = (s) => typeof s === 'string' && s.length > 0;
const toStr = (v, n) => {
    const t = typeof v;
    if (t === 'string') return v;
    if (t === 'boolean') return v.toString();
    if (t === 'number' && !Number.isNaN(v)) {
        const num = (n !== undefined) ? parseFloat(v.toFixed(n)) : v;
        return String(num);
    }
    return undefined;
};
const serialize = (v) => {
    if (typeof v === 'undefined') return undefined;
    try {
        return JSON.stringify(v);
    } catch (e) {
        try {
            if (v.hasOwnProperty('toString') && typeof v.toString === 'function') {
                return v.toString();
            }
        } catch (e2) { /* ignore */
        }
    }
    return undefined;
};

const stringify = (v, n) => {
    if (v === '') return ''; // Explicitly handle empty string
    return sTypes.has(typeof v) ? toStr(v, n) : serialize(v);
};

const parse = (v) => {
    const s = toStr(v);
    if (s === '') return '';
    if (!isStr(s)) return s;
    try {
        return JSON.parse(s);
    } catch (e) {
        return s;
    }
};
const strToBytes = (s) => new TextEncoder().encode(typeof s === 'string' ? s : '');
const b64BytesToStr = (b) => new TextDecoder().decode(b);

const uIntToB64 = (n) => n < 26 ? n + 65 : n < 52 ? n + 71 : n < 62 ? n - 4 : n === 62 ? 43 : n === 63 ? 47 : 65;
const b64ToInt = (n) => n > 64 && n < 91 ? n - 65 : n > 96 && n < 123 ? n - 71 : n > 47 && n < 58 ? n + 4 : n === 43 ? 62 : n === 47 ? 63 : 0;
const strBytesToB64 = (aBytes) => {
    const len = aBytes.length;
    const chunks = new Array(Math.ceil(len / 3));
    for (let i = 0, c = 0; i < len; i += 3, c++) {
        const b1 = aBytes[i], b2 = aBytes[i + 1], b3 = aBytes[i + 2];
        const hasB2 = i + 1 < len, hasB3 = i + 2 < len;
        const int = b1 << 16 | (hasB2 ? b2 << 8 : 0) | (hasB3 ? b3 : 0);
        chunks[c] = String.fromCharCode(uIntToB64(int >>> 18 & 63), uIntToB64(int >>> 12 & 63), hasB2 ? uIntToB64(int >>> 6 & 63) : 61, hasB3 ? uIntToB64(int & 63) : 61);
    }
    return chunks.join('');
};
const b64ToBytes = (s) => {
    const b64 = String(s).replace(/[^A-Za-z0-9+/=]/g, '');
    const len = b64.length;
    const p = b64.endsWith('==') ? 2 : b64.endsWith('=') ? 1 : 0;
    const arr = new Uint8Array(len * 3 / 4 - p);
    for (let i = 0, j = 0; i < len; i += 4) {
        const int = b64ToInt(b64.charCodeAt(i)) << 18 | b64ToInt(b64.charCodeAt(i + 1)) << 12 | b64ToInt(b64.charCodeAt(i + 2)) << 6 | b64ToInt(b64.charCodeAt(i + 3));
        arr[j++] = int >>> 16 & 255;
        if (j < arr.length) arr[j++] = int >>> 8 & 255;
        if (j < arr.length) arr[j++] = int & 255;
    }
    return arr;
};


//===========================================================================
// AES-GCM Cipher Factory
//===========================================================================
const cryptoCurtainAES = (key = '', seed = '') => {
    const KEY_DERIVATION_ITERATIONS = 100000;
    const SALT_LENGTH_BYTES = 16;
    const IV_LENGTH_BYTES = 12;

    const getSeed = ((s) => {
        const t = typeof s;
        if (t === 'function') return () => stringify(s()) || '';
        if (t === 'string') return () => s;
        return () => '';
    })(seed);

    const getDerivedKey = async (salt) => {
        const baseKey = await window.crypto.subtle.importKey(
            'raw', strToBytes(key), {name: 'PBKDF2'}, false, ['deriveKey']
        );
        return window.crypto.subtle.deriveKey(
            {name: 'PBKDF2', salt, iterations: KEY_DERIVATION_ITERATIONS, hash: 'SHA-256'},
            baseKey, {name: 'AES-GCM', length: 256}, true, ['encrypt', 'decrypt']
        );
    };

    return {
        encrypt: async (data) => {
            const valueStr = stringify(data);
            if (valueStr === undefined) return undefined;

            try {
                const saltSource = strToBytes(getSeed());
                if (saltSource.length === 0) throw new CryptoCurtainError("A non-empty seed is required to generate the salt.");

                const salt = new Uint8Array(SALT_LENGTH_BYTES);
                salt.set(saltSource.slice(0, SALT_LENGTH_BYTES));

                const iv = window.crypto.getRandomValues(new Uint8Array(IV_LENGTH_BYTES));
                const derivedKey = await getDerivedKey(salt);

                const encryptedContent = await window.crypto.subtle.encrypt(
                    {name: 'AES-GCM', iv}, derivedKey, strToBytes(valueStr)
                );

                const encryptedBytes = new Uint8Array(salt.length + iv.length + encryptedContent.byteLength);
                encryptedBytes.set(salt, 0);
                encryptedBytes.set(iv, salt.length);
                encryptedBytes.set(new Uint8Array(encryptedContent), salt.length + iv.length);

                return strBytesToB64(encryptedBytes);
            } catch (e) {
                throw new CryptoCurtainError(`Encryption failed: ${e.message}`);
            }
        },

        decrypt: async (s = '') => {
            if (!isStr(s)) {
                throw new CryptoCurtainError('Input for decryption must be a non-empty string.');
            }
            try {
                const encryptedBytes = b64ToBytes(s);

                const salt = encryptedBytes.slice(0, SALT_LENGTH_BYTES);
                const iv = encryptedBytes.slice(SALT_LENGTH_BYTES, SALT_LENGTH_BYTES + IV_LENGTH_BYTES);
                const ciphertext = encryptedBytes.slice(SALT_LENGTH_BYTES + IV_LENGTH_BYTES);

                const derivedKey = await getDerivedKey(salt);

                const decryptedContent = await window.crypto.subtle.decrypt(
                    {name: 'AES-GCM', iv}, derivedKey, ciphertext
                );

                const jsonStr = b64BytesToStr(new Uint8Array(decryptedContent));
                return parse(jsonStr);

            } catch (e) {
                throw new CryptoCurtainError(`Decryption failed. The data may be corrupt, tampered, or the key is incorrect. Original error: ${e.message}`);
            }
        },
    };
};

export default cryptoCurtainAES;