# `cryptoCurtainChaCha20.js` - High-Performance Stream Cipher

`cryptoCurtainChaCha20` is a peak-performance stream cipher for modern, fast, and robust data obfuscation. It uses a micro-optimized ChaCha20 core, a state-of-the-art cipher known for its exceptional speed in software.

> **Note:** This is the recommended **obfuscation** tool for most new development. It offers a fantastic balance of speed and modern security architecture, but it is not a substitute for the authenticated encryption provided by the AES variant.

---

### Characteristics

| Feature | Profile | Description |
| :--- | :--- | :--- |
| **Performance** | **Extremely Fast (~8-12ms)** | The ChaCha20 core uses only hyper-fast Add-Rotate-XOR (ARX) operations, making it significantly faster than the SPECK variant and highly competitive with RC4. |
| **Security** | **Moderate (Modern Stream Cipher)** | ChaCha20 is a widely respected, modern cipher designed to be secure and fast. Its architecture is free from the known vulnerabilities of older stream ciphers like RC4. |
| **Use Case** | **The default choice for robust obfuscation.** It's the perfect "rotary engine," offering a best-in-class combination of speed and a strong, modern design. |

---

### API

The API is **synchronous**.

#### `cryptoCurtain(key, seed, nonceLength)`
Creates a new cipher instance.

* `key` (string, optional)
* `seed` (string | function, optional)
* `nonceLength` (number, optional, default: `12`) - *Must be a multiple of 4.*

#### `encrypt(data)`
Returns a Base64URL string or `undefined`.

#### `decrypt(encryptedString)`
Returns the original data or throws a `CryptoCurtainError`.