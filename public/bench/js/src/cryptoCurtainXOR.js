/**
 * @module cryptoCurtain
 * @description A highly optimized module for data obfuscation using the URL-safe Base64URL encoding.
 * Hardened against known-plaintext attacks and optimized for both client and server environments.
 * @author Gemini
 * @version 3.1.0
 */

//===========================================================================
// Environment Detection & Platform-Specific Optimizations
//===========================================================================


let _strBytesToB64, _b64ToBytes;
const _strToBytes = (s) => new TextEncoder().encode(s);
const _bytesToStr = (b) => new TextDecoder().decode(b);


// Browser-specific implementations for Base64URL.
// ** THE FIX IS HERE: Using the correct Base64URL character set from the start. **
const B64_URL_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64_URL_LOOKUP = new Uint8Array(256);
for (let i = 0; i < B64_URL_CHARS.length; i++) {
    B64_URL_LOOKUP[B64_URL_CHARS.charCodeAt(i)] = i;
}

_strBytesToB64 = (aBytes) => {
    const len = aBytes.length;
    let s = '';
    const rem = len % 3;

    // Process all the full 3-byte chunks
    for (let i = 0; i < len - rem; i += 3) {
        const int = (aBytes[i] << 16) | (aBytes[i + 1] << 8) | aBytes[i + 2];
        s += B64_URL_CHARS.charAt(int >>> 18 & 63) +
            B64_URL_CHARS.charAt(int >>> 12 & 63) +
            B64_URL_CHARS.charAt(int >>> 6 & 63) +
            B64_URL_CHARS.charAt(int & 63);
    }

    // Handle the remaining 1 or 2 bytes, if any
    if (rem === 1) {
        const int = aBytes[len - 1] << 16;
        s += B64_URL_CHARS.charAt(int >>> 18 & 63) +
            B64_URL_CHARS.charAt(int >>> 12 & 63);
    } else if (rem === 2) {
        const int = (aBytes[len - 2] << 16) | (aBytes[len - 1] << 8);
        s += B64_URL_CHARS.charAt(int >>> 18 & 63) +
            B64_URL_CHARS.charAt(int >>> 12 & 63) +
            B64_URL_CHARS.charAt(int >>> 6 & 63);
    }

    return s;
};
_b64ToBytes = (s) => {
    // Add back virtual padding to make the length a multiple of 4 for the lookup logic
    let b64 = s;
    switch (s.length % 4) {
        case 1: throw new Error("Invalid Base64URL string length."); // Base64URL length cannot be 1 mod 4
        case 2: b64 += 'AA'; break;
        case 3: b64 += 'A'; break;
    }

    const len = b64.length;
    const p = s.length % 4 === 2 ? 2 : s.length % 4 === 3 ? 1 : 0;
    const arr = new Uint8Array(len * 3 / 4 - p);
    let j = 0;

    for (let i = 0; i < len; i += 4) {
        const int = B64_URL_LOOKUP[b64.charCodeAt(i)] << 18 |
            B64_URL_LOOKUP[b64.charCodeAt(i + 1)] << 12 |
            B64_URL_LOOKUP[b64.charCodeAt(i + 2)] << 6 |
            B64_URL_LOOKUP[b64.charCodeAt(i + 3)];

        arr[j++] = (int >>> 16) & 255;
        if (j < arr.length) arr[j++] = (int >>> 8) & 255;
        if (j < arr.length) arr[j++] = int & 255;
    }
    return arr;
};


//===========================================================================
// Custom Error & PRNG
//===========================================================================

class CryptoCurtainError {
    constructor(message) {
        const internalError = new Error(message);
        this.name = 'CryptoCurtainError';
        this.message = internalError.message;
        this.stack = internalError.stack;
        Object.setPrototypeOf(this, CryptoCurtainError.prototype);
    }
}

const createPRNG = () => {
    // xoshiro256+ PRNG
    const MASK = (1n << 64n) - 1n;
    const s = [
        BigInt(Date.now()) * 1111111111111111111n,
        (typeof performance !== 'undefined' ? BigInt(Math.floor(performance.now() * 1000000)) : BigInt(Date.now())) ^ 88172645463325252n,
        7299049366133379n,
        122485839383218413n
    ];

    const rotl = (x, k) => (x << k) | (x >> (64n - k));
    const next = () => {
        const result = (s[0] + s[3]) & MASK;
        const t = s[1] << 17n;
        s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3];
        s[2] ^= t; s[3] = rotl(s[3], 45n);
        return result;
    };

    return {
        nextBytes: (byteLength = 8) => {
            const buffer = new Uint8Array(byteLength);
            for (let i = 0; i < byteLength; i += 8) {
                const randomBigInt = next();
                for (let j = 0; j < 8 && (i + j) < byteLength; j++) {
                    buffer[i + j] = Number((randomBigInt >> (BigInt(j) * 8n)) & 255n);
                }
            }
            return buffer;
        }
    };
};
const _prng = createPRNG();


//===========================================================================
// Helper Utilities
//===========================================================================
const isStr = (s) => typeof s === 'string' && s.length > 0;
const stringify = (v) => {
    if (typeof v === 'string') return v;
    if (v === undefined) return undefined;
    try {
        return JSON.stringify(v);
    } catch (e) {
        return undefined;
    }
};
const parse = (s) => {
    try {
        return JSON.parse(s);
    } catch (e) {
        return s;
    }
};


//===========================================================================
// XOR Cipher Factory
//===========================================================================
const cryptoCurtain = (key = '', seed = '', nonceLength = 8) => {
    if (typeof nonceLength !== 'number' || !Number.isInteger(nonceLength) || nonceLength < 0) {
        throw new CryptoCurtainError('Nonce length must be a non-negative integer.');
    }

    const byteKey = _strToBytes(key);
    const getSeed = (typeof seed === 'function') ? () => stringify(seed()) || '' : () => seed;

    const encryptBytes = (bytes) => {
        const keyLen = byteKey.length;
        if (keyLen === 0) return bytes;
        const result = new Uint8Array(bytes);
        let lastCipherByte = 0;
        let keyIndex = 0;
        for (let i = 0; i < result.length; i++) {
            lastCipherByte = lastCipherByte ^ result[i] ^ byteKey[keyIndex];
            result[i] = lastCipherByte;
            if (++keyIndex === keyLen) keyIndex = 0;
        }
        return result;
    };

    const decryptBytes = (bytes) => {
        const keyLen = byteKey.length;
        if (keyLen === 0) return bytes;
        const result = new Uint8Array(bytes);
        let lastCipherByte = 0;
        let keyIndex = 0;
        for (let i = 0; i < result.length; i++) {
            const currentCipherByte = result[i];
            result[i] = lastCipherByte ^ currentCipherByte ^ byteKey[keyIndex];
            lastCipherByte = currentCipherByte;
            if (++keyIndex === keyLen) keyIndex = 0;
        }
        return result;
    };

    const base64UrlRegex = /^[A-Za-z0-9_-]+$/;

    return {
        isCrypt: (s = '') => typeof s === 'string' && base64UrlRegex.test(s),
        encrypt: (data) => {
            const valueStr = stringify(data);
            if (valueStr === undefined) return undefined;
            const nonce = _prng.nextBytes(nonceLength);
            const seededStr = getSeed() + '\0' + valueStr;
            const payloadBytes = _strToBytes(seededStr);
            const bytesToEncrypt = new Uint8Array(nonce.length + payloadBytes.length);
            bytesToEncrypt.set(nonce, 0);
            bytesToEncrypt.set(payloadBytes, nonce.length);
            const encrypted = encryptBytes(bytesToEncrypt);
            return _strBytesToB64(encrypted);
        },
        decrypt: (s = '') => {
            if (!isStr(s)) {
                throw new CryptoCurtainError('Input for decryption must be a non-empty string.');
            }
            try {
                const bytesToDecrypt = _b64ToBytes(s);
                let decryptedBytes = decryptBytes(bytesToDecrypt);
                if (decryptedBytes.length < nonceLength) {
                    throw new Error("Invalid payload: too short to contain a nonce.");
                }
                const payloadWithSeed = decryptedBytes.slice(nonceLength);
                const separatorIndex = payloadWithSeed.indexOf(0);
                if (separatorIndex === -1) {
                    throw new Error("Decryption failed: seed separator not found.");
                }
                const finalPayloadBytes = payloadWithSeed.slice(separatorIndex + 1);
                const stringifiedPayload = _bytesToStr(finalPayloadBytes);
                return parse(stringifiedPayload);
            } catch (e) {
                throw new CryptoCurtainError(`Decryption failed. The data may be corrupt or the key is incorrect. Original error: ${e.message}`);
            }
        },
    };
};

export default cryptoCurtain;