/**
 * @file Test suite for the cryptoCurtainSPECK.js library.
 * @version 1.1.0
 * @description This suite runs a comprehensive set of unit tests against the SPECK variant
 * of the cryptoCurtain library, including new tests for CRC32 data integrity.
 */

import { describe, it, logOperation, summary } from './test-runner.mjs';
import assert from 'node:assert';
// The path assumes the test is run from the project root directory.
import cryptoCurtainSPECK from '../public/bench/js/src/cryptoCurtainSPECK.js';

/**
 * A structured object for defining a data type test case.
 * @typedef {object} DataTypeTestCase
 * @property {string} type - A descriptive name for the data type being tested.
 * @property {*} data - The actual data to be used as input for the test.
 */

/**
 * The main async function that orchestrates the execution of all test suites for the SPECK variant.
 * @async
 * @function runSPECKTests
 */
async function runSPECKTests() {
    await describe('cryptoCurtainSPECK: Core Functionality', async () => {
        // A long enough key/seed is required for the 128-bit key schedule
        const defaultCipher = cryptoCurtainSPECK('my-secret-key-speck', 'a-static-salt');

        await it('should encrypt a string and decrypt it back to the original value', () => {
            const input = 'Hello, CryptoCurtain with SPECK!';
            const encrypted = defaultCipher.encrypt(input);
            const decrypted = defaultCipher.decrypt(encrypted);

            logOperation({ name: 'String Roundtrip', input, output: decrypted, expected: input });

            assert.notStrictEqual(encrypted, input, 'Encrypted text should not match original');
            assert.strictEqual(decrypted, input, 'Decrypted text should match original');
        });
    });

    await describe('cryptoCurtainSPECK: Data Type Handling', async () => {
        const cipher = cryptoCurtainSPECK('data-type-key-speck', 'a-long-enough-salt');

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

    await describe('cryptoCurtainSPECK: Error Handling and Integrity', async () => {
        const cipher = cryptoCurtainSPECK('correct-key-speck', 'a-very-long-salt-for-testing');

        await it('should throw a CryptoCurtainError when decrypting with the wrong key', () => {
            const wrongCipher = cryptoCurtainSPECK('wrong-key-speck', 'a-very-long-salt-for-testing');
            const encrypted = cipher.encrypt('secret data');

            logOperation({ name: 'Wrong Key Decryption', input: encrypted, output: 'Expect Error', expected: 'CryptoCurtainError' });

            assert.throws(
                () => wrongCipher.decrypt(encrypted),
                (err) => err.name === 'CryptoCurtainError' && err.message.includes('Integrity check failed')
            );
        });

        await it('should throw a CryptoCurtainError when decrypting with the wrong seed', () => {
            const wrongCipher = cryptoCurtainSPECK('correct-key-speck', 'a-different-long-salt-for-testing');
            const encrypted = cipher.encrypt('secret data');

            logOperation({ name: 'Wrong Seed Decryption', input: encrypted, output: 'Expect Error', expected: 'CryptoCurtainError' });

            assert.throws(
                () => wrongCipher.decrypt(encrypted),
                (err) => err.name === 'CryptoCurtainError' && err.message.includes('Integrity check failed')
            );
        });

        await it('should throw a CryptoCurtainError when decrypting tampered data', () => {
            const encrypted = cipher.encrypt('secret data');
            // Flip a character in the middle to tamper with the data
            const tampered = encrypted.slice(0, 10) + 'A' + encrypted.slice(11);

            logOperation({ name: 'Tampered Data Decryption', input: tampered, output: 'Expect Error', expected: 'CryptoCurtainError' });

            assert.throws(
                () => cipher.decrypt(tampered),
                (err) => err.name === 'CryptoCurtainError' // The underlying error might be about Base64 or Integrity
            );
        });

        await it('should throw an error if the key and seed are too short', () => {
            logOperation({ name: 'Short Key/Seed Init', input: 'key="a", seed="b"', output: 'Expect Error', expected: 'CryptoCurtainError' });
            assert.throws(
                () => cryptoCurtainSPECK('a', 'b'),
                (err) => err.name === 'CryptoCurtainError' && err.message.includes('too short')
            );
        });
    });

    // Final summary of all tests run for this file.
    summary();
}

// Execute the test suite.
runSPECKTests();