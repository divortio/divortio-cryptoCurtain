

//===========================================================================
// Helper Utilities & Core Logic
//===========================================================================
const sTypes = new Set(['string', 'boolean', 'number']);
const isStr = (s) => typeof s === 'string' && s.length > 0;
const base64Regex = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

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
    if (v === '') return '';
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
const b64BytesToStr = (b) => new TextDecoder().decode(b).replace(/\u0000/g, '');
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
    if (!base64Regex.test(b64) || b64.length % 4 !== 0) {
        throw new Error("Invalid Base64 string");
    }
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
