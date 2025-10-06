/**
 * @file Test suite for the cryptoCurtainChaCha20.js library.
 * @version 1.0.0
 * @description This suite runs a comprehensive set of unit tests against the ChaCha20 variant
 * of the cryptoCurtain library to ensure its correctness and robustness.
 */

import { describe, it, logOperation, summary } from './test-runner.mjs';
import assert from 'node:assert';
// The path assumes the test is run from the project root directory.
import cryptoCurtainChaCha20 from '../public/bench/js/src/cryptoCurtainChaCha20.js';

/**
 * A structured object for defining a data type test case.
 * @typedef {object} DataTypeTestCase
 * @property {string} type - A descriptive name for the data type being tested.
 * @property {*} data - The actual data to be used as input for the test.
 */

/**
 * The main async function that orchestrates the execution of all test suites for the ChaCha20 variant.
 * @async
 * @function runChaCha20Tests
 */
async function runChaCha20Tests() {
    await describe('cryptoCurtainChaCha20: Core Functionality', async () => {
        const defaultCipher = cryptoCurtainChaCha20('my-secret-key-chacha', 'a-static-salt');

        await it('should encrypt a string and decrypt it back to the original value', () => {
            const input = 'Hello, CryptoCurtain with ChaCha20!';
            const encrypted = defaultCipher.encrypt(input);
            const decrypted = defaultCipher.decrypt(encrypted);

            logOperation({ name: 'String Roundtrip', input, output: decrypted, expected: input });

            assert.notStrictEqual(encrypted, input, 'Encrypted text should not match original');
            assert.strictEqual(decrypted, input, 'Decrypted text should match original');
        });
    });

    await describe('cryptoCurtainChaCha20: Data Type Handling', async () => {
        const cipher = cryptoCurtainChaCha20('data-type-key-chacha', 'a-different-salt');

        /** @type {DataTypeTestCase[]} */
        const testCases = [
            { type: 'Object', data: { id: 456, active: false, data: [1, 2, 3] } },
            { type: 'Array', data: ['a', 'b', { c: true }] },
            { type: 'Number (Float)', data: 3.14159 },
            { type: 'Number (Integer)', data: 2024 },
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

    await describe('cryptoCurtainChaCha20: Security & Behavior', async () => {
        await it('should produce non-deterministic output even with a static key and seed', () => {
            const cipher = cryptoCurtainChaCha20('static-key-chacha', 'static-salt');
            const input = 'This should not repeat';
            const encrypted1 = cipher.encrypt(input);
            const encrypted2 = cipher.encrypt(input);

            logOperation({ name: 'Non-Deterministic Output', input, output: `encrypted1 === encrypted2 is ${encrypted1 === encrypted2}`, expected: false });
            assert.notStrictEqual(encrypted1, encrypted2, 'Two encryptions of the same data should not be identical due to the nonce.');
        });
    });

    await describe('cryptoCurtainChaCha20: Error Handling and Edge Cases', async () => {
        const cipher = cryptoCurtainChaCha20('correct-key-chacha', 'correct-salt');

        await it('should throw a CryptoCurtainError when decrypting with the wrong key', () => {
            const wrongCipher = cryptoCurtainChaCha20('wrong-key-chacha', 'correct-salt');
            const encrypted = cipher.encrypt('secret data');

            logOperation({ name: 'Wrong Key Decryption', input: encrypted, output: 'Expect Error', expected: 'CryptoCurtainError' });

            assert.throws(
                () => wrongCipher.decrypt(encrypted),
                (err) => err.name === 'CryptoCurtainError'
            );
        });

        await it('should throw a CryptoCurtainError when decrypting with the wrong seed', () => {
            const wrongCipher = cryptoCurtainChaCha20('correct-key-chacha', 'wrong-salt');
            const encrypted = cipher.encrypt('secret data');

            logOperation({ name: 'Wrong Seed Decryption', input: encrypted, output: 'Expect Error', expected: 'CryptoCurtainError' });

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
runChaCha20Tests();