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


