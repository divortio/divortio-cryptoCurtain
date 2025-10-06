/**
 * @file Test suite for the cryptoCurtainAES.js library.
 * @version 1.0.0
 * @description This suite runs a comprehensive set of unit tests against the AES variant
 * of the cryptoCurtain library to ensure its correctness and robustness.
 */

import { describe, it, logOperation, summary } from './test-runner.mjs';
import assert from 'node:assert';
// The path assumes the test is run from the project root directory.
import cryptoCurtainAES from '../public/bench/js/src/cryptoCurtainAES.js';

/**
 * A structured object for defining a data type test case.
 * @typedef {object} DataTypeTestCase
 * @property {string} type - A descriptive name for the data type being tested.
 * @property {*} data - The actual data to be used as input for the test.
 */

/**
 * A custom assertion for checking if a promise rejects with a specific error type.
 * @param {Function} asyncFn - An async function that is expected to reject.
 * @param {function(Error): boolean} errorPredicate - A function to validate the thrown error.
 * @param {string} [message] - An optional message for the assertion.
 */
assert.rejects = async (asyncFn, errorPredicate, message = 'Promise rejected with an unexpected error.') => {
    try {
        await asyncFn();
        assert.fail('Expected promise to reject, but it resolved instead.');
    } catch (error) {
        // Use Node's built-in assert.ok for a clearer failure message.
        // This will now correctly report the actual error type if the predicate fails.
        assert.ok(errorPredicate(error), `${message} Got ${error.name} instead.`);
    }
};

/**
 * The main async function that orchestrates the execution of all test suites for the AES variant.
 * @async
 * @function runAESTests
 */
async function runAESTests() {
    await describe('cryptoCurtainAES: Core Functionality', async () => {
        // A non-empty seed is required for salt generation in AES.
        const defaultCipher = cryptoCurtainAES('my-secret-password', 'a-static-salt');

        await it('should encrypt a string and decrypt it back to the original value', async () => {
            const input = 'Hello, CryptoCurtain with AES!';
            const encrypted = await defaultCipher.encrypt(input);
            const decrypted = await defaultCipher.decrypt(encrypted);

            logOperation({ name: 'String Roundtrip', input, output: decrypted, expected: input });

            assert.notStrictEqual(encrypted, input, 'Encrypted text should not match original');
            assert.strictEqual(decrypted, input, 'Decrypted text should match original');
        });
    });

    await describe('cryptoCurtainAES: Data Type Handling', async () => {
        const cipher = cryptoCurtainAES('data-type-password', 'a-different-salt');

        /** @type {DataTypeTestCase[]} */
        const testCases = [
            { type: 'Object', data: { id: 789, secure: true, log: ['init', 'run'] } },
            { type: 'Array', data: [9, 8, 7, { nested: 'object' }] },
            { type: 'Number (Float)', data: 2.71828 },
            { type: 'Number (Integer)', data: -500 },
            { type: 'Boolean (true)', data: true },
            { type: 'Boolean (false)', data: false },
            { type: 'Null', data: null },
            { type: 'Empty String', data: '' },
        ];

        for (const tc of testCases) {
            await it(`should correctly handle data type: ${tc.type}`, async () => {
                const encrypted = await cipher.encrypt(tc.data);
                const decrypted = await cipher.decrypt(encrypted);
                logOperation({ name: `${tc.type} Roundtrip`, input: tc.data, output: decrypted, expected: tc.data });
                assert.deepStrictEqual(decrypted, tc.data);
            });
        }

        await it('should return undefined when encrypting undefined', async () => {
            const encrypted = await cipher.encrypt(undefined);
            logOperation({ name: 'Undefined Encryption', input: undefined, output: encrypted, expected: undefined });
            assert.strictEqual(encrypted, undefined);
        });
    });

    await describe('cryptoCurtainAES: Security & Behavior', async () => {
        await it('should produce non-deterministic output due to random IV', async () => {
            const cipher = cryptoCurtainAES('static-password', 'static-salt');
            const input = 'This should not repeat';
            const encrypted1 = await cipher.encrypt(input);
            const encrypted2 = await cipher.encrypt(input);

            logOperation({ name: 'Non-Deterministic Output', input, output: `encrypted1 === encrypted2 is ${encrypted1 === encrypted2}`, expected: false });
            assert.notStrictEqual(encrypted1, encrypted2, 'Two encryptions of the same data should not be identical.');
        });
    });

    await describe('cryptoCurtainAES: Error Handling and Edge Cases', async () => {
        const cipher = cryptoCurtainAES('correct-password', 'correct-salt');

        await it('should throw a CryptoCurtainError when decrypting with the wrong key', async () => {
            const wrongCipher = cryptoCurtainAES('wrong-password', 'correct-salt');
            const encrypted = await cipher.encrypt('secret data');

            logOperation({ name: 'Wrong Key Decryption', input: encrypted, output: 'Expect Error', expected: 'CryptoCurtainError' });

            await assert.rejects(
                async () => wrongCipher.decrypt(encrypted),
                (err) => err.name === 'CryptoCurtainError'
            );
        });


        await it('should throw a CryptoCurtainError when decrypting tampered data', async () => {
            const encrypted = await cipher.encrypt('secret data');
            // Flip a character at the end to break the authentication tag
            const tampered = encrypted.slice(0, -1) + 'A';
            logOperation({ name: 'Tampered Data Decryption', input: tampered, output: 'Expect Error', expected: 'CryptoCurtainError' });

            await assert.rejects(
                async () => cipher.decrypt(tampered),
                (err) => err.name === 'CryptoCurtainError'
            );
        });


    });

    // Final summary of all tests run for this file.
    summary();
}

// Execute the test suite.
runAESTests();