# cryptoCurtain

`cryptoCurtain` is a zero-dependency JavaScript module for simple data obfuscation. It uses a seeded, chained XOR cipher
to transform any JSON-serializable data into a Base64 string and back.

> **Note:** This library is intended for **obfuscation**, not for strong, secure encryption. It is perfect for hiding configuration data or application state in a client-side environment but should not be used to protect sensitive information like passwords or personal data.

---

## Features

* **Zero-Dependency:** Runs in any modern browser without external libraries.
* **Handles any JSON-Serializable Data:** Works with strings, numbers, booleans, objects, and arrays.
* **Synchronous API:** A straightforward, blocking API (`encrypt`, `decrypt`) for simple integration.
* **Configurable Seeding:** Supports static seeds for deterministic output and function-based seeds for dynamic,
  non-deterministic results.

---

## Security & Hardening Features

While based on a simple XOR operation, `cryptoCurtain` includes several modern hardening features to mitigate common
attacks and make it a robust tool for obfuscation.

### Mitigation: Known-Plaintext Attack

A simple XOR cipher is vulnerable to the **Known-Plaintext Attack**, where an attacker who knows both the original data
and the encrypted output can easily recover the key.

`cryptoCurtain` mitigates this vulnerability by prepending a **nonce** (a random number used once) to every message
before encryption. This random data makes the initial state of the cipher unpredictable, thwarting the attack. The size
of this nonce is configurable via the `nonceLength` parameter.

### Seed as a Salt

The `seed` parameter acts as a **salt**. Its primary purpose is to ensure that the same input data, encrypted with the
same key but for different contexts (e.g., for different users), will produce a different final output. This prevents an
attacker from correlating encrypted data across a system.

### Encoding: URL & Cookie Safe by Default

The library uses **Base64URL** encoding by default. The output is a string containing only URL-safe characters (`A-Z`
, `a-z`, `0-9`, `-`, `_`), making it safe to use directly in URL parameters, HTTP cookies, and web tokens without
requiring any additional encoding.


## Installation

Since `cryptoCurtain` is a client-side ES module, import it directly into your project.

```html
<script type="module">
    import cryptoCurtain from './src/cryptoCurtain.js';

    // Your code here...
</script>
```

## Usage Example

The following example demonstrates creating a cipher instance and using it to obfuscate a user settings object.

```javascript
import cryptoCurtain from './src/cryptoCurtain.js';

// 1. Create a cipher instance with a secret key and a static seed.
const myCipher = cryptoCurtain('my-super-secret-key', 'static-salt-123');

// 2. Define the data to hide.
const userSettings = {
  id: 'user-abc-789',
  theme: 'dark',
  notifications: {
    email: true,
    push: false
  },
  lastLogin: 1726909413000
};

// 3. Encrypt the data.
const encryptedSettings = myCipher.encrypt(userSettings);
console.log('Encrypted:', encryptedSettings);
// Example Output: "GxsNERoQFVwNBA0eEQ0IGAsaFQoBHhwd..."

// 4. Decrypt the data to restore the original object.
const decryptedSettings = myCipher.decrypt(encryptedSettings);
console.log('Decrypted:', decryptedSettings);
// Output: { id: 'user-abc-789', theme: 'dark', ... }

```

### Dynamic Seed Example

To ensure that encrypting the same data produces a different result every time, provide a function as the seed.

```javascript
const dynamicCipher = cryptoCurtain('another-key', () => Date.now().toString());

const encrypted1 = dynamicCipher.encrypt('hello world');
const encrypted2 = dynamicCipher.encrypt('hello world');

console.log(encrypted1 === encrypted2);
// OUTPUT: false
```


## API Documentation

### `cryptoCurtain(key, seed)`

The main factory function that creates and returns a new cipher instance.

* `key` (string, optional): The secret key used for the XOR operation. Defaults to `''`.
* `seed` (string | function, optional): A value used to add variability.
    * If a **string**, the output will be deterministic.
    * If a **function**, it will be called on every `encrypt` operation to generate a dynamic seed. Defaults to `''`.
* **Returns:** A `CryptoCurtainInstance` object.

---

### Instance Methods

An instance created by `cryptoCurtain()` has the following methods:

#### `encrypt(data)`

Obfuscates the input data.

* `data` (any): The data to be encrypted. Can be any JSON-serializable type.
* **Returns:** A Base64-encoded `string` representing the obfuscated data, or `undefined` if the input could not be
  serialized.

#### `decrypt(encryptedString)`

Reveals the original data from an obfuscated string.

* `encryptedString` (string, required): The Base64 string produced by the `encrypt` method.
* **Returns:** The original data in its original type.
* **Throws:** A `CryptoCurtainError` if the input is malformed, has been tampered with, or if the key/seed combination
  is incorrect.

#### `isCrypt(string)`

A utility function to perform a basic check if a string appears to be a valid output from this library.

* `string` (string): The string to check.
* **Returns:** A `boolean` (`true` if the string has valid Base64 characters and a valid length).

## Overhead and Performance Analysis

The final length of an encrypted string is determined by three factors: the length of your original data, the size of
the hardening components (nonce and salt), and a ~33% size increase from the Base64URL encoding. The following charts
illustrate these trade-offs.

### 1. Configuration Impact on a Short String

This chart shows the final encrypted length for a common short input, a **17-byte string** like `"user@example.com"`. It
clearly demonstrates the cost of enabling the nonce and adding a salt.

```mermaid
---
config:
    xyChart:
        chartOrientation: horizontal
        width: 800
        height: 500
        showDataLabel: true
---
xychart
    title "Final String Length for a 17-byte Input"
    x-axis "Configuration" [ "Unencrypted", "Nonce=0", "Nonce=4", "Nonce=8", "Salt(4B) + Nonce=0", "Salt(4B) + Nonce=4", "Salt(4B) + Nonce=8" ]
    y-axis "Final Length (characters)"
    bar [ 17, 24, 32, 36, 32, 36, 40 ]
```

### 2. Overhead by Input Size

This chart shows how the **percentage increase** in size changes as the original data gets larger. While the overhead is
significant for very short strings, it quickly becomes more efficient, converging toward the ~33% baseline of Base64URL
encoding.

```mermaid
---
config:
    xyChart:
        width: 800
        height: 500
        showDataLabel: true
---
xychart
    title "Overhead % vs. Original String Size"
    x-axis "Original String Size (bytes)" [ "5", "17", "50", "100", "500" ]
    y-axis "Increase in Size (%)"
    bar "Nonce=0 (No Hardening)" [ 60, 41, 36, 36, 34 ]
    bar "Nonce=4 (Minimal)" [ 220, 88, 52, 40, 35 ]
    bar "Nonce=8 (Recommended)" [ 300, 112, 60, 48, 36 ]
```

