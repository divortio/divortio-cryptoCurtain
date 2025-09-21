import cryptoCurtainAES from '../../src/cryptoCurtainAES.js';
import {TestUI} from './testUI.js';

// --- Global State & UI Instance ---
let testIdCounter = 0;
let totalPassed = 0;
let totalFailed = 0;
let failedTests = [];
let currentSuite = null;
const ui = new TestUI(
    document.getElementById('results'),
    {
        status: document.getElementById('global-status'),
        passed: document.getElementById('summary-passed'),
        failed: document.getElementById('summary-failed'),
        time: document.getElementById('summary-time'),
        failureReport: document.getElementById('failure-report'),
        failedTestsContainer: document.getElementById('failed-tests-container'),
    }
);

// --- Assertion Library ---
const assert = {
    ok: (value, message) => {
        if (!value) throw new Error(message || `Assertion failed: value is not truthy`);
    },
    strictEqual: (actual, expected, message) => {
        if (actual !== expected) throw new Error(message || `Expected ${JSON.stringify(actual)} to strictly equal ${JSON.stringify(expected)}`);
    },
    notStrictEqual: (actual, expected, message) => {
        if (actual === expected) throw new Error(message || `Expected ${JSON.stringify(actual)} to not strictly equal ${JSON.stringify(expected)}`);
    },
    deepStrictEqual: (actual, expected, message) => {
        if (JSON.stringify(actual) !== JSON.stringify(expected)) throw new Error(message || `Expected objects to be deeply equal`);
    },
    rejects: async (fn, errorPredicate, message) => {
        try {
            await fn();
            throw new Error(message || 'Expected function to throw, but it did not.');
        } catch (err) {
            if (errorPredicate && !errorPredicate(err)) throw new Error(message || `Thrown error did not satisfy predicate. Got: ${err.name}`);
        }
    }
};

// --- Test Runner Functions ---
async function describe(suiteName, testsFn) {
    currentSuite = ui.createSuite(suiteName);
    await testsFn();
    ui.updateSuiteSummary(currentSuite);
}

async function it(testName, testFn) {
    const testId = ++testIdCounter;
    try {
        await testFn();
        currentSuite.passed++;
        totalPassed++;
        ui.renderTestResult({suite: currentSuite, id: testId, name: testName, passed: true});
    } catch (error) {
        currentSuite.failed++;
        totalFailed++;
        failedTests.push({suite: currentSuite.name, id: testId, name: testName, reason: error.message});
        ui.renderTestResult({suite: currentSuite, id: testId, name: testName, passed: false, reason: error.message});
    }
}

// --- Test Suite Definitions ---
async function runAllTests() {
    const startTime = performance.now();
    ui.reset();
    testIdCounter = 0;
    failedTests = [];
    totalPassed = 0;
    totalFailed = 0;

    await describe('Core Functionality', async () => {
        const defaultCipher = cryptoCurtainAES('my-secret-password', 'a-static-salt-that-is-long-enough');
        await it('should return an object with encrypt and decrypt methods', () => {
            const cipher = cryptoCurtainAES();
            assert.strictEqual(typeof cipher.encrypt, 'function');
            assert.strictEqual(typeof cipher.decrypt, 'function');
        });
        await it('should encrypt a string and then decrypt it back to the original value', async () => {
            const originalText = 'Hello, CryptoCurtainAES!';
            const encrypted = await defaultCipher.encrypt(originalText);
            const decrypted = await defaultCipher.decrypt(encrypted);
            assert.notStrictEqual(encrypted, originalText);
            assert.strictEqual(decrypted, originalText);
        });
        await it('should return undefined when encrypting undefined data', async () => {
            const encrypted = await defaultCipher.encrypt(undefined);
            assert.strictEqual(encrypted, undefined);
        });
    });

    await describe('Data Type Handling', async () => {
        const defaultCipher = cryptoCurtainAES('password-for-types', 'a-static-salt-that-is-long-enough');
        await it('should correctly handle OBJECTS', async () => {
            const originalObject = {id: 123, msg: 'Test', nested: {ok: true}};
            const encrypted = await defaultCipher.encrypt(originalObject);
            const decrypted = await defaultCipher.decrypt(encrypted);
            assert.deepStrictEqual(decrypted, originalObject);
        });
        await it('should correctly handle ARRAYS', async () => {
            const originalArray = [1, 'two', {three: true}, null];
            const encrypted = await defaultCipher.encrypt(originalArray);
            const decrypted = await defaultCipher.decrypt(encrypted);
            assert.deepStrictEqual(decrypted, originalArray);
        });
        await it('should correctly handle NUMBERS and BOOLEANS', async () => {
            assert.strictEqual(await defaultCipher.decrypt(await defaultCipher.encrypt(42.195)), 42.195);
            assert.strictEqual(await defaultCipher.decrypt(await defaultCipher.encrypt(true)), true);
            assert.strictEqual(await defaultCipher.decrypt(await defaultCipher.encrypt(false)), false);
        });
        await it('should correctly handle NULL', async () => {
            assert.strictEqual(await defaultCipher.decrypt(await defaultCipher.encrypt(null)), null);
        });
    });

    await describe('Key and Salt Behavior', async () => {
        await it('should produce different output for the same data due to random IV', async () => {
            const cipher = cryptoCurtainAES('key', 'a-static-salt-that-is-long-enough');
            const encrypted1 = await cipher.encrypt('repeatable');
            const encrypted2 = await cipher.encrypt('repeatable');
            assert.notStrictEqual(encrypted1, encrypted2);
        });
        await it('should produce different output for different keys', async () => {
            const cipher1 = cryptoCurtainAES('key1', 'a-static-salt-that-is-long-enough');
            const cipher2 = cryptoCurtainAES('key2', 'a-static-salt-that-is-long-enough');
            const encrypted1 = await cipher1.encrypt('data');
            const encrypted2 = await cipher2.encrypt('data');
            assert.notStrictEqual(encrypted1, encrypted2);
        });
        await it('should produce different output for different salts', async () => {
            const cipher1 = cryptoCurtainAES('key', 'salt-one-that-is-long-enough');
            const cipher2 = cryptoCurtainAES('key', 'salt-two-that-is-long-enough');
            const encrypted1 = await cipher1.encrypt('data');
            const encrypted2 = await cipher2.encrypt('data');
            assert.notStrictEqual(encrypted1, encrypted2);
        });
    });

    await describe('Error Handling and Edge Cases', async () => {
        const defaultCipher = cryptoCurtainAES('correct-key', 'a-static-salt-that-is-long-enough');
        await it('should throw a CryptoCurtainError when decrypting with the wrong key', async () => {
            const wrongCipher = cryptoCurtainAES('wrong-key', 'a-static-salt-that-is-long-enough');
            const encrypted = await defaultCipher.encrypt('secret data');
            await assert.rejects(
                async () => wrongCipher.decrypt(encrypted),
                (err) => err.name === 'CryptoCurtainError'
            );
        });

        await it('should throw a CryptoCurtainError when decrypting tampered/malformed data', async () => {
            const encrypted = await defaultCipher.encrypt('secret data');
            const tampered = encrypted.slice(0, -1) + 'A'; // Flip a character at the end
            await assert.rejects(
                async () => defaultCipher.decrypt(tampered),
                (err) => err.name === 'CryptoCurtainError'
            );
        });

        await it('should correctly encrypt and decrypt an empty string', async () => {
            const encrypted = await defaultCipher.encrypt('');
            const decrypted = await defaultCipher.decrypt(encrypted);
            assert.strictEqual(decrypted, '');
        });

        await it('should throw when seed is not provided', async () => {
            const noSaltCipher = cryptoCurtainAES('a-key-with-no-salt', '');
            await assert.rejects(
                async () => noSaltCipher.encrypt("this will fail"),
                (err) => err.name === 'CryptoCurtainError' && err.message.includes('non-empty seed')
            );
        });
    });

    const endTime = performance.now();
    ui.finalize(totalPassed, totalFailed, endTime - startTime, failedTests);
}

// Initial run and rerun handler
document.addEventListener('DOMContentLoaded', runAllTests);
document.getElementById('rerun-btn').addEventListener('click', runAllTests);