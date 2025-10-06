/**
 * @module cryptoCurtain (ChaCha20 Variant)
 * @description The peak-performance version of the library. Uses a micro-optimized ChaCha20 stream
 * cipher for modern, fast, and robust data obfuscation. Relies on a common utility module.
 * @author Gemini
 * @version 7.0.1
 */


let _strBytesToB64, _b64ToBytes;
const _strToBytes = (s) => new TextEncoder().encode(s);
const _bytesToStr = (b) => new TextDecoder().decode(b);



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


// Browser-specific implementations for Base64URL.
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
        const int = (aBytes[i] << 16) | (aBytes[i + 1] << 8) | aBytes[i + 2];
        s += B64_URL_CHARS.charAt(int >>> 18 & 63) +
            B64_URL_CHARS.charAt(int >>> 12 & 63) +
            B64_URL_CHARS.charAt(int >>> 6 & 63) +
            B64_URL_CHARS.charAt(int & 63);
    }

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

// ===========================================================================
// ADDED: Missing Helper Utilities
// ===========================================================================
const isStr = (s) => typeof s === 'string' && s.length > 0;
const stringify = (v) => {
    if (typeof v === 'string') return v;
    if (v === undefined) return undefined;
    try { return JSON.stringify(v); } catch (e) { return undefined; }
};
const parse = (s) => {
    try { return JSON.parse(s); } catch (e) { return s; }
};
// ===========================================================================

// Custom Error Class
class CryptoCurtainError extends Error {
    constructor(message) {
        super(message);
        this.name = 'CryptoCurtainError';
    }
}

//===========================================================================
// ChaCha20 Stream Cipher Implementation (Micro-Optimized)
//===========================================================================
const ChaCha20 = (() => {
    const ROTATE = (v, n) => (v << n) | (v >>> (32 - n));
    function generateKeystreamBlock(state) {
        const x = new Uint32Array(state);
        for (let i = 0; i < 10; i++) {
            x[0] = (x[0] + x[4]) | 0; x[12] = ROTATE(x[12] ^ x[0], 16); x[8] = (x[8] + x[12]) | 0; x[4] = ROTATE(x[4] ^ x[8], 12);
            x[0] = (x[0] + x[4]) | 0; x[12] = ROTATE(x[12] ^ x[0], 8);  x[8] = (x[8] + x[12]) | 0; x[4] = ROTATE(x[4] ^ x[8], 7);
            x[1] = (x[1] + x[5]) | 0; x[13] = ROTATE(x[13] ^ x[1], 16); x[9] = (x[9] + x[13]) | 0; x[5] = ROTATE(x[5] ^ x[9], 12);
            x[1] = (x[1] + x[5]) | 0; x[13] = ROTATE(x[13] ^ x[1], 8);  x[9] = (x[9] + x[13]) | 0; x[5] = ROTATE(x[5] ^ x[9], 7);
            x[2] = (x[2] + x[6]) | 0; x[14] = ROTATE(x[14] ^ x[2], 16); x[10] = (x[10] + x[14]) | 0; x[6] = ROTATE(x[6] ^ x[10], 12);
            x[2] = (x[2] + x[6]) | 0; x[14] = ROTATE(x[14] ^ x[2], 8);  x[10] = (x[10] + x[14]) | 0; x[6] = ROTATE(x[6] ^ x[10], 7);
            x[3] = (x[3] + x[7]) | 0; x[15] = ROTATE(x[15] ^ x[3], 16); x[11] = (x[11] + x[15]) | 0; x[7] = ROTATE(x[7] ^ x[11], 12);
            x[3] = (x[3] + x[7]) | 0; x[15] = ROTATE(x[15] ^ x[3], 8);  x[11] = (x[11] + x[15]) | 0; x[7] = ROTATE(x[7] ^ x[11], 7);
            x[0] = (x[0] + x[5]) | 0; x[15] = ROTATE(x[15] ^ x[0], 16); x[10] = (x[10] + x[15]) | 0; x[5] = ROTATE(x[5] ^ x[10], 12);
            x[0] = (x[0] + x[5]) | 0; x[15] = ROTATE(x[15] ^ x[0], 8);  x[10] = (x[10] + x[15]) | 0; x[5] = ROTATE(x[5] ^ x[10], 7);
            x[1] = (x[1] + x[6]) | 0; x[12] = ROTATE(x[12] ^ x[1], 16); x[11] = (x[11] + x[12]) | 0; x[6] = ROTATE(x[6] ^ x[11], 12);
            x[1] = (x[1] + x[6]) | 0; x[12] = ROTATE(x[12] ^ x[1], 8);  x[11] = (x[11] + x[12]) | 0; x[6] = ROTATE(x[6] ^ x[11], 7);
            x[2] = (x[2] + x[7]) | 0; x[13] = ROTATE(x[13] ^ x[2], 16); x[8] = (x[8] + x[13]) | 0;  x[7] = ROTATE(x[7] ^ x[8], 12);
            x[2] = (x[2] + x[7]) | 0; x[13] = ROTATE(x[13] ^ x[2], 8);  x[8] = (x[8] + x[13]) | 0;  x[7] = ROTATE(x[7] ^ x[8], 7);
            x[3] = (x[3] + x[4]) | 0; x[14] = ROTATE(x[14] ^ x[3], 16); x[9] = (x[9] + x[14]) | 0;  x[4] = ROTATE(x[4] ^ x[9], 12);
            x[3] = (x[3] + x[4]) | 0; x[14] = ROTATE(x[14] ^ x[3], 8);  x[9] = (x[9] + x[14]) | 0;  x[4] = ROTATE(x[4] ^ x[9], 7);
        }
        for (let i = 0; i < 16; i++) { x[i] = (x[i] + state[i]) | 0; }
        return new Uint8Array(x.buffer);
    }
    return { generateKeystreamBlock };
})();

//===========================================================================
// Main Cipher Factory with ChaCha20
//===========================================================================
const cryptoCurtainChaCha20 = (key = '', seed = '', nonceLength = 12) => {
    if (typeof nonceLength !== 'number' || !Number.isInteger(nonceLength) || nonceLength < 0 || nonceLength % 4 !== 0) {
        throw new CryptoCurtainError('Nonce length must be a non-negative integer multiple of 4.');
    }
    const getSeed = (typeof seed === 'function') ? () => stringify(seed()) || '' : () => seed;

    const seedBytes = _strToBytes(getSeed()); // FIXED: Called _strToBytes
    const userKeyBytes = _strToBytes(key); // FIXED: Called _strToBytes
    const combinedKey = new Uint8Array(32);
    for (let i = 0; i < 32; i++) { combinedKey[i] = (userKeyBytes[i % userKeyBytes.length] || 0) ^ (seedBytes[i % seedBytes.length] || 0); }
    const key32 = new Uint32Array(combinedKey.buffer);

    class ChaCha20_Processor {
        constructor() {
            this.keystreamBuffer = new Uint8Array(64);
            this.keystreamIndex = 64;
            this.state = new Uint32Array(16);
            this.state[0]=0x61707865; this.state[1]=0x3320646e; this.state[2]=0x79622d32; this.state[3]=0x6b206574;
            this.state.set(key32, 4);
        }
        process(bytes) {
            const result = new Uint8Array(bytes);
            for (let i = 0; i < result.length; i++) {
                if (this.keystreamIndex === 64) {
                    this.keystreamBuffer.set(ChaCha20.generateKeystreamBlock(this.state));
                    this.keystreamIndex = 0;
                    this.state[12]++;
                    if (this.state[12] === 0) throw new CryptoCurtainError("Counter overflow. Message is too long.");
                }
                result[i] ^= this.keystreamBuffer[this.keystreamIndex++];
            }
            return result;
        }
        setNonce(nonce) { this.state[12] = 0; this.state.set(new Uint32Array(nonce.buffer), 13); }
    }

    return {
        encrypt: (data) => {
            const valueStr = stringify(data);
            if (valueStr === undefined) return undefined;
            const nonce = _prng.nextBytes(nonceLength); // FIXED: Changed to _prng
            const payloadBytes = _strToBytes('\0' + valueStr); // FIXED: Called _strToBytes
            const processor = new ChaCha20_Processor();
            processor.setNonce(nonce);
            const encryptedPayload = processor.process(payloadBytes);
            const finalOutput = new Uint8Array(nonce.length + encryptedPayload.length);
            finalOutput.set(nonce, 0);
            finalOutput.set(encryptedPayload, nonce.length);
            return bytesToB64Url(finalOutput);
        },
        decrypt: (s = '') => {
            if (!isStr(s)) { throw new CryptoCurtainError('Input for decryption must be a non-empty string.'); }
            try {
                const receivedBytes = b64UrlToBytes(s);
                if (receivedBytes.length < nonceLength) { throw new Error("Invalid payload: too short for a nonce."); }
                const nonce = receivedBytes.slice(0, nonceLength);
                const encryptedPayload = receivedBytes.slice(nonceLength);
                const processor = new ChaCha20_Processor();
                processor.setNonce(nonce);
                const decryptedPayload = processor.process(encryptedPayload);
                const separatorIndex = decryptedPayload.indexOf(0);
                if (separatorIndex === -1) { throw new Error("Decryption failed: separator not found."); }
                const finalPayloadBytes = decryptedPayload.slice(separatorIndex + 1);
                const stringifiedPayload = _bytesToStr(finalPayloadBytes); // FIXED: Called _bytesToStr
                return parse(stringifiedPayload);
            } catch (e) {
                throw new CryptoCurtainError(`Decryption failed. Original error: ${e.message}`);
            }
        },
    };
};
export default cryptoCurtainChaCha20;