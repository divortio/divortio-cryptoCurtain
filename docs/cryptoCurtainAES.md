# `cryptoCurtainAES.js` - Secure Authenticated Encryption

`cryptoCurtainAES` is a cryptographically secure module for protecting sensitive data. It uses the native Web Crypto API to perform **Authenticated Encryption with Associated Data (AEAD)** using the industry-standard AES-GCM algorithm.

> **Note:** This is a **true encryption** tool, not an obfuscation tool. It should be used whenever you need to guarantee the **confidentiality and integrity** of data.

---

### Characteristics

| Feature | Profile | Description |
| :--- | :--- | :--- |
| **Performance** | **Intentionally Slow (Key Derivation) / Blazing Fast (Encryption)** | It uses PBKDF2 to securely derive a key from a password, which is a slow, one-time operation (~1200ms). The actual AES-GCM encryption and decryption are performed by the native C++ engine and are **sub-millisecond fast**. |
| **Security** | **High (Authenticated Encryption)** | This is the gold standard. It guarantees not only that the data is secret (confidentiality) but also that it has **not been tampered with** (integrity and authenticity). |
| **Use Case** | **Protecting sensitive data.** Use this for user secrets, personal information, or any data that must be cryptographically verified as trustworthy and unaltered. |

---

### API

The API is **asynchronous** and returns a `Promise`.

#### `cryptoCurtainAES(key, seed)`
Creates a new cipher instance.

* `key` (string, optional): The user's password, used for the slow PBKDF2 key derivation.
* `seed` (string | function, optional): The salt for the key derivation. Must be a non-empty string.

#### `async encrypt(data)`
Returns a `Promise<string>` or `undefined`.

#### `async decrypt(encryptedString)`
Returns a `Promise<any>` or throws a `CryptoCurtainError`.