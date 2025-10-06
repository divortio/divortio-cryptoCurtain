/**
 * @module cryptoCurtain (SPECK-CTR Variant)
 * @description A robust stream cipher for obfuscation with CRC32 data integrity.
 * Relies on a common utility module and uses a peak-performance SPECK-CTR core.
 * @author divortio
 * @version 7.0.0
 */

//===========================================================================
// ADDED: Common Utilities Block
//===========================================================================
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
// CRC32 Checksum Implementation for Data Integrity
//===========================================================================
const CRC32 = (() => {
    const table = new Uint32Array(256);
    for (let i = 0; i < 256; i++) {
        let c = i;
        for (let j = 0; j < 8; j++) {
            c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
        }
        table[i] = c;
    }
    return {
        calculate: (bytes) => {
            let crc = -1;
            for (let i = 0; i < bytes.length; i++) {
                crc = (crc >>> 8) ^ table[(crc ^ bytes[i]) & 0xFF];
            }
            return (crc ^ -1) >>> 0;
        }
    };
})();

//===========================================================================
// SPECK Block Cipher Implementation (Loop Unrolled)
//===========================================================================
const SPECK = (() => {
    const ROR = (x, r) => (x >>> r) | (x << (32 - r));
    const ROL = (x, r) => (x << r) | (x >>> (32 - r));
    function encryptBlock(pt, k) {
        let [x, y] = pt;
        x = (ROL(x, 8) + y) & 0xFFFFFFFF; x ^= k[0]; y = ROR(y, 3) ^ x; x = (ROL(x, 8) + y) & 0xFFFFFFFF; x ^= k[1]; y = ROR(y, 3) ^ x;
        x = (ROL(x, 8) + y) & 0xFFFFFFFF; x ^= k[2]; y = ROR(y, 3) ^ x; x = (ROL(x, 8) + y) & 0xFFFFFFFF; x ^= k[3]; y = ROR(y, 3) ^ x;
        x = (ROL(x, 8) + y) & 0xFFFFFFFF; x ^= k[4]; y = ROR(y, 3) ^ x; x = (ROL(x, 8) + y) & 0xFFFFFFFF; x ^= k[5]; y = ROR(y, 3) ^ x;
        x = (ROL(x, 8) + y) & 0xFFFFFFFF; x ^= k[6]; y = ROR(y, 3) ^ x; x = (ROL(x, 8) + y) & 0xFFFFFFFF; x ^= k[7]; y = ROR(y, 3) ^ x;
        x = (ROL(x, 8) + y) & 0xFFFFFFFF; x ^= k[8]; y = ROR(y, 3) ^ x; x = (ROL(x, 8) + y) & 0xFFFFFFFF; x ^= k[9]; y = ROR(y, 3) ^ x;
        x = (ROL(x, 8) + y) & 0xFFFFFFFF; x ^= k[10]; y = ROR(y, 3) ^ x; x = (ROL(x, 8) + y) & 0xFFFFFFFF; x ^= k[11]; y = ROR(y, 3) ^ x;
        x = (ROL(x, 8) + y) & 0xFFFFFFFF; x ^= k[12]; y = ROR(y, 3) ^ x; x = (ROL(x, 8) + y) & 0xFFFFFFFF; x ^= k[13]; y = ROR(y, 3) ^ x;
        x = (ROL(x, 8) + y) & 0xFFFFFFFF; x ^= k[14]; y = ROR(y, 3) ^ x; x = (ROL(x, 8) + y) & 0xFFFFFFFF; x ^= k[15]; y = ROR(y, 3) ^ x;
        x = (ROL(x, 8) + y) & 0xFFFFFFFF; x ^= k[16]; y = ROR(y, 3) ^ x; x = (ROL(x, 8) + y) & 0xFFFFFFFF; x ^= k[17]; y = ROR(y, 3) ^ x;
        x = (ROL(x, 8) + y) & 0xFFFFFFFF; x ^= k[18]; y = ROR(y, 3) ^ x; x = (ROL(x, 8) + y) & 0xFFFFFFFF; x ^= k[19]; y = ROR(y, 3) ^ x;
        x = (ROL(x, 8) + y) & 0xFFFFFFFF; x ^= k[20]; y = ROR(y, 3) ^ x; x = (ROL(x, 8) + y) & 0xFFFFFFFF; x ^= k[21]; y = ROR(y, 3) ^ x;
        return [x, y];
    }
    function expandKey(key) {
        const r=22, k=new Uint32Array(r); k[0]=key[0]; const l=new Uint32Array(r+key.length-2);
        for(let i=0;i<key.length-1;i++){l[i]=key[i+1]}
        for(let i=0;i<r-1;i++){const t=(ROL(l[i],8)+k[i])&0xFFFFFFFF;l[i+key.length-1]=t^i;k[i+1]=ROR(k[i],3)^l[i+key.length-1]}
        return k;
    }
    return { expandKey, encryptBlock };
})();

//===========================================================================
// Main Cipher Factory with SPECK-CTR and CRC32 Integrity
//===========================================================================
const cryptoCurtainSPECK = (key = '', seed = '', nonceLength = 8) => {
    if (typeof nonceLength !== 'number' || !Number.isInteger(nonceLength) || nonceLength < 0 || nonceLength % 4 !== 0) {
        throw new CryptoCurtainError('Nonce length must be a non-negative integer multiple of 4.');
    }

    const CHECKSUM_LENGTH_BYTES = 4;
    const getSeed = (typeof seed === 'function') ? () => stringify(seed()) || '' : () => seed;

    const seedBytes = _strToBytes(getSeed()); // FIXED: Called the correct function with an underscore
    const userKeyBytes = _strToBytes(key); // FIXED: Called the correct function with an underscore
    const combinedKeyBytes = new Uint8Array(userKeyBytes.length + seedBytes.length);
    combinedKeyBytes.set(userKeyBytes);
    combinedKeyBytes.set(seedBytes, userKeyBytes.length);

    if (combinedKeyBytes.length < 8) {
        throw new CryptoCurtainError("Key and seed combination is too short (min 8 bytes / 64 bits).");
    }

    const paddedByteLength = Math.ceil(combinedKeyBytes.length / 4) * 4;
    const paddedKeyBytes = new Uint8Array(paddedByteLength);
    paddedKeyBytes.set(combinedKeyBytes);
    const key32 = new Uint32Array(paddedKeyBytes.buffer);
    const expandedKey = SPECK.expandKey(key32);

    class SpeckCTR_Processor {
        constructor() {
            this.keystreamBuffer = new Uint8Array(8);
            this.keystreamIndex = 8;
            this.counter = new Uint32Array(2);
        }
        process(bytes) {
            const result = new Uint8Array(bytes);
            for (let i = 0; i < result.length; i++) {
                if (this.keystreamIndex === 8) {
                    const [ct0, ct1] = SPECK.encryptBlock(this.counter, expandedKey);
                    this.keystreamBuffer.set(new Uint8Array(new Uint32Array([ct0, ct1]).buffer));
                    this.keystreamIndex = 0;
                    this.counter[0]++;
                    if (this.counter[0] === 0) this.counter[1]++;
                }
                result[i] ^= this.keystreamBuffer[this.keystreamIndex++];
            }
            return result;
        }
        setNonce(nonce) { this.counter.set(new Uint32Array(nonce.buffer)); }
    }

    return {
        encrypt: (data) => {
            const valueStr = stringify(data);
            if (valueStr === undefined) return undefined;
            const nonce = _prng.nextBytes(nonceLength); // FIXED: Called the correct PRNG object
            const payloadBytes = _strToBytes('\0' + valueStr); // FIXED: Called the correct function with an underscore
            const checksum = CRC32.calculate(payloadBytes);
            const checksumBytes = new Uint8Array(new Uint32Array([checksum]).buffer);
            const bytesToEncrypt = new Uint8Array(checksumBytes.length + payloadBytes.length);
            bytesToEncrypt.set(checksumBytes);
            bytesToEncrypt.set(payloadBytes, checksumBytes.length);
            const processor = new SpeckCTR_Processor();
            processor.setNonce(nonce);
            const encryptedPayload = processor.process(bytesToEncrypt);
            const finalOutput = new Uint8Array(nonce.length + encryptedPayload.length);
            finalOutput.set(nonce);
            finalOutput.set(encryptedPayload, nonce.length);
            return bytesToB64Url(finalOutput);
        },
        decrypt: (s = '') => {
            if (!isStr(s)) { throw new CryptoCurtainError('Input for decryption must be a non-empty string.'); }
            try {
                const receivedBytes = b64UrlToBytes(s);
                if (receivedBytes.length < nonceLength + CHECKSUM_LENGTH_BYTES) {
                    throw new Error("Invalid payload: too short.");
                }
                const nonce = receivedBytes.slice(0, nonceLength);
                const encryptedPayload = receivedBytes.slice(nonceLength);
                const processor = new SpeckCTR_Processor();
                processor.setNonce(nonce);
                const decryptedPayload = processor.process(encryptedPayload);
                const receivedChecksumBytes = decryptedPayload.slice(0, CHECKSUM_LENGTH_BYTES);
                const payloadBytes = decryptedPayload.slice(CHECKSUM_LENGTH_BYTES);
                const receivedChecksum = new Uint32Array(receivedChecksumBytes.buffer)[0];
                const calculatedChecksum = CRC32.calculate(payloadBytes);

                if (receivedChecksum !== calculatedChecksum) {
                    throw new Error("Integrity check failed. Data may be corrupt or key/seed is incorrect.");
                }
                const separatorIndex = payloadBytes.indexOf(0);
                if (separatorIndex === -1) { throw new Error("Decryption failed: separator not found."); }
                const finalPayloadBytes = payloadBytes.slice(separatorIndex + 1);
                const stringifiedPayload = _bytesToStr(finalPayloadBytes); // FIXED: Called the correct function with an underscore
                return parse(stringifiedPayload);
            } catch (e) {
                throw new CryptoCurtainError(`Decryption failed. Original error: ${e.message}`);
            }
        },
    };
};
export default cryptoCurtainSPECK;