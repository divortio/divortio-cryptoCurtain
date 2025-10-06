# `cryptoCurtainXOR.js` - Hyper-Optimized Obfuscation

`cryptoCurtainXOR` is a zero-dependency JavaScript module for the fastest possible data obfuscation. It uses a hardened, chained XOR cipher to transform any JSON-serializable data into a URL-safe Base64URL string.

> **Note:** This is an **obfuscation** tool, not an encryption tool. It is designed for maximum speed in non-sensitive contexts. It should not be used to protect passwords or secrets.

---

### Characteristics

| Feature | Profile | Description |
| :--- | :--- | :--- |
| **Performance** | **Blazing Fast (~6-7ms)** | The core logic uses a simple, bitwise XOR operation, making it the fastest variant. Its speed is primarily limited by data handling (I/O), not computation. |
| **Security** | **Low (Hardened Obfuscation)** | The chained XOR with a nonce mitigates common attacks, but the algorithm is fundamentally simple and lacks the integrity checks of true encryption. |
| **Use Case** | **Non-critical, high-speed tasks.** Perfect for hiding UI state, theme preferences, or other non-sensitive data where performance is the highest priority. |

---

### API

The API is **synchronous**.

#### `cryptoCurtain(key, seed, nonceLength)`
Creates a new cipher instance.

* `key` (string, optional)
* `seed` (string | function, optional)
* `nonceLength` (number, optional, default: `8`)

#### `encrypt(data)`
Returns a Base64URL string or `undefined`.

#### `decrypt(encryptedString)`
Returns the original data or throws a `CryptoCurtainError`.