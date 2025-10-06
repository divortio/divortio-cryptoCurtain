/**
 * @file Test suite for the cryptoCurtainXOR.js library.
 * @version 1.0.0
 * @description This suite runs a comprehensive set of unit tests against the XOR variant
 * of the cryptoCurtain library to ensure its correctness and robustness.
 */

import { describe, it, logOperation, summary } from './test-runner.mjs';
import assert from 'node:assert';
// The path assumes the test is run from the project root directory.
import cryptoCurtainXOR from '../public/bench/js/src/cryptoCurtainXOR.js';

/**
 * A structured object for defining a data type test case.
 * @typedef {object} DataTypeTestCase
 * @property {string} type - A descriptive name for the data type being tested.
 * @property {*} data - The actual data to be used as input for the test.
 */

/**
 * The main async function that orchestrates the execution of all test suites for the XOR variant.
 * @async
 * @function runXORTests
 */
async function runXORTests() {
    await describe('cryptoCurtainXOR: Core Functionality', async () => {
        const defaultCipher = cryptoCurtainXOR('my-secret-key', 'a-static-salt');

        await it('should encrypt a string and decrypt it back to the original value', () => {
            const input = 'Hello, CryptoCurtain!';
            const encrypted = defaultCipher.encrypt(input);
            const decrypted = defaultCipher.decrypt(encrypted);

            logOperation({ name: 'String Roundtrip', input, output: decrypted, expected: input });

            assert.notStrictEqual(encrypted, input, 'Encrypted text should not match original');
            assert.strictEqual(decrypted, input, 'Decrypted text should match original');
        });

        await it('isCrypt() should correctly identify potentially encrypted strings', () => {
            const encrypted = defaultCipher.encrypt('test');
            const notEncrypted = 'a normal string';

            logOperation({ name: 'isCrypt (Positive)', input: encrypted, output: defaultCipher.isCrypt(encrypted), expected: true });
            assert.strictEqual(defaultCipher.isCrypt(encrypted), true);

            logOperation({ name: 'isCrypt (Negative)', input: notEncrypted, output: defaultCipher.isCrypt(notEncrypted), expected: false });
            assert.strictEqual(defaultCipher.isCrypt(notEncrypted), false);
        });
    });

    await describe('cryptoCurtainXOR: Data Type Handling', async () => {
        const cipher = cryptoCurtainXOR('data-type-key', 'salt');

        /** @type {DataTypeTestCase[]} */
        const testCases = [
            { type: 'Object', data: { id: 123, active: true, nested: { value: 'test' } } },
            { type: 'Array', data: [1, 'two', { three: true }, null] },
            { type: 'Number (Float)', data: 42.195 },
            { type: 'Number (Integer)', data: 100 },
            { type: 'Boolean (true)', data: true },
            { type: 'Boolean (false)', data: false },
            { type: 'Null', data: null },
            { type: 'Empty String', data: '' },
        ];

        for (const tc of testCases) {
            await it(`should correctly handle data type: ${tc.type}`, () => {
                const encrypted = cipher.encrypt(tc.data);
                const decrypted = cipher.decrypt(encrypted);
                logOperation({ name: `${tc.type} Roundtrip`, input: tc.data, output: decrypted, expected: tc.data });
                assert.deepStrictEqual(decrypted, tc.data);
            });
        }

        await it('should return undefined when encrypting undefined', () => {
            const encrypted = cipher.encrypt(undefined);
            logOperation({ name: 'Undefined Encryption', input: undefined, output: encrypted, expected: undefined });
            assert.strictEqual(encrypted, undefined);
        });
    });

    await describe('cryptoCurtainXOR: Error Handling and Edge Cases', async () => {
        const cipher = cryptoCurtainXOR('correct-key', 'salt');

        await it('should throw a CryptoCurtainError when decrypting with the wrong key', () => {
            const wrongCipher = cryptoCurtainXOR('wrong-key', 'salt');
            const encrypted = cipher.encrypt('secret data');

            logOperation({ name: 'Wrong Key Decryption', input: encrypted, output: 'Expect Error', expected: 'CryptoCurtainError' });

            assert.throws(
                () => wrongCipher.decrypt(encrypted),
                (err) => err.name === 'CryptoCurtainError'
            );
        });

        await it('should throw a CryptoCurtainError when decrypting malformed data', () => {
            const malformed = 'this-is-not-valid-base64url';
            logOperation({ name: 'Malformed Data Decryption', input: malformed, output: 'Expect Error', expected: 'CryptoCurtainError' });

            assert.throws(
                () => cipher.decrypt(malformed),
                (err) => err.name === 'CryptoCurtainError'
            );
        });
    });

    // Final summary of all tests run for this file.
    summary();
}

// Execute the test suite.
runXORTests();