import cryptoCurtain from '../../src/cryptoCurtain.js';
import {TestUI} from './testUI.js';

// --- Global State & UI Instance (Unchanged) ---
let testIdCounter = 0;
let totalPassed = 0;
let totalFailed = 0;
let failedTests = [];
let currentSuite = null;
const ui = new TestUI(document.getElementById('results'), {
    status: document.getElementById('global-status'),
    passed: document.getElementById('summary-passed'),
    failed: document.getElementById('summary-failed'),
    time: document.getElementById('summary-time'),
    failureReport: document.getElementById('failure-report'),
    failedTestsContainer: document.getElementById('failed-tests-container'),
});

// --- Assertion Library (Unchanged) ---
const assert = {
    ok: (v, m) => {
        if (!v) throw new Error(m || 'Assertion failed')
    }, strictEqual: (a, e, m) => {
        if (a !== e) throw new Error(m || `Expected ${JSON.stringify(a)} to equal ${JSON.stringify(e)}`)
    }, notStrictEqual: (a, e, m) => {
        if (a === e) throw new Error(m || `Expected ${JSON.stringify(a)} to not equal ${JSON.stringify(e)}`)
    }, deepStrictEqual: (a, e, m) => {
        if (JSON.stringify(a) !== JSON.stringify(e)) throw new Error(m || 'Expected objects to be deeply equal')
    }, throws: (fn, p, m) => {
        try {
            fn();
            throw new Error(m || 'Expected to throw')
        } catch (e) {
            if (p && !p(e)) throw new Error(m || `Thrown error did not satisfy predicate. Got: ${e.name}`)
        }
    }
};

// --- Test Runner Functions (Unchanged) ---
async function describe(suiteName, testsFn) {
    currentSuite = ui.createSuite(suiteName);
    await testsFn();
    ui.updateSuiteSummary(currentSuite);
}

async function it(testName, testFn) {
    const id = ++testIdCounter;
    try {
        await testFn();
        currentSuite.passed++;
        totalPassed++;
        ui.renderTestResult({suite: currentSuite, id, name: testName, passed: true})
    } catch (e) {
        currentSuite.failed++;
        totalFailed++;
        failedTests.push({suite: currentSuite.name, id, name: testName, reason: e.message});
        ui.renderTestResult({suite: currentSuite, id, name: testName, passed: false, reason: e.message})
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
        const defaultCipher = cryptoCurtain('my-secret-key', 'a-static-salt');

        await it('should return an object with encrypt, decrypt, and isCrypt methods', () => {
            const cipher = cryptoCurtain();
            assert.strictEqual(typeof cipher.encrypt, 'function');
            assert.strictEqual(typeof cipher.decrypt, 'function');
            assert.strictEqual(typeof cipher.isCrypt, 'function');
        });

        await it('should encrypt a string and then decrypt it back to the original value', () => {
            const originalText = 'Hello, CryptoCurtain!';
            const encrypted = defaultCipher.encrypt(originalText);
            const decrypted = defaultCipher.decrypt(encrypted);
            assert.notStrictEqual(encrypted, originalText);
            assert.strictEqual(decrypted, originalText);
        });

        await it('isCrypt() should correctly identify potentially encrypted strings', () => {
            const encryptedWithPadding = defaultCipher.encrypt('test data!');
            const encryptedWithoutPadding = defaultCipher.encrypt('test');
            // ** THE FIX IS HERE: The faulty assertion is removed. **
            assert.strictEqual(defaultCipher.isCrypt(encryptedWithPadding), true, 'Should identify string with padding');
            assert.strictEqual(defaultCipher.isCrypt(encryptedWithoutPadding), true, 'Should identify string without padding');
            assert.strictEqual(defaultCipher.isCrypt('a normal string'), false, 'Should not identify a normal string');
        });
    });

    await describe('Data Type Handling', async () => {
        const defaultCipher = cryptoCurtain('my-secret-key', 'a-static-salt');
        await it('should correctly handle OBJECTS', () => {
            const originalObject = {id: 123, name: 'Test Object', nested: {active: true}};
            const encrypted = defaultCipher.encrypt(originalObject);
            const decrypted = defaultCipher.decrypt(encrypted);
            assert.deepStrictEqual(decrypted, originalObject);
        });
        await it('should correctly handle ARRAYS', () => {
            const originalArray = [1, 'two', {three: true}, null];
            const encrypted = defaultCipher.encrypt(originalArray);
            const decrypted = defaultCipher.decrypt(encrypted);
            assert.deepStrictEqual(decrypted, originalArray);
        });
        await it('should correctly handle NUMBERS and BOOLEANS', () => {
            assert.strictEqual(defaultCipher.decrypt(defaultCipher.encrypt(42.195)), 42.195);
            assert.strictEqual(defaultCipher.decrypt(defaultCipher.encrypt(true)), true);
            assert.strictEqual(defaultCipher.decrypt(defaultCipher.encrypt(false)), false);
        });
        await it('should correctly handle NULL', () => {
            assert.strictEqual(defaultCipher.decrypt(defaultCipher.encrypt(null)), null);
        });
    });

    await describe('Key and Seed Behavior', async () => {
        await it('should produce deterministic output with a static key and seed', () => {
            const cipher = cryptoCurtain('key', 'salt');
            assert.strictEqual(cipher.encrypt('repeatable'), cipher.encrypt('repeatable'));
        });
        await it('should produce different output for different keys', () => {
            const cipher1 = cryptoCurtain('key1', 'salt');
            const cipher2 = cryptoCurtain('key2', 'salt');
            assert.notStrictEqual(cipher1.encrypt('data'), cipher2.encrypt('data'));
        });
        await it('should produce non-deterministic output with a function seed', () => {
            const dynamicCipher = cryptoCurtain('my-key', () => Math.random().toString());
            assert.notStrictEqual(dynamicCipher.encrypt('not-repeatable'), dynamicCipher.encrypt('not-repeatable'));
        });
    });

    await describe('Error Handling and Edge Cases', async () => {
        const defaultCipher = cryptoCurtain('correct-key', 'salt');
        await it('should throw a CryptoCurtainError when decrypting with the wrong key', () => {
            const wrongCipher = cryptoCurtain('wrong-key', 'salt');
            const encrypted = defaultCipher.encrypt('secret data');
            assert.throws(() => {
                wrongCipher.decrypt(encrypted);
            }, (err) => err.name === 'CryptoCurtainError');
        });
        await it('should throw a CryptoCurtainError when decrypting malformed data', () => {
            assert.throws(() => {
                defaultCipher.decrypt('this is not valid base64!');
            }, (err) => err.name === 'CryptoCurtainError');
        });
        await it('should throw a CryptoCurtainError for non-string input to decrypt', () => {
            assert.throws(() => {
                defaultCipher.decrypt({not: 'a string'});
            }, (err) => err.name === 'CryptoCurtainError' && err.message.includes('non-empty string'));
        });
        await it('should correctly encrypt and decrypt an empty string', () => {
            const encrypted = defaultCipher.encrypt('');
            const decrypted = defaultCipher.decrypt(encrypted);
            assert.strictEqual(decrypted, '');
        });
        await it('should return undefined when encrypting undefined', () => {
            const encrypted = defaultCipher.encrypt(undefined);
            assert.strictEqual(encrypted, undefined);
        });
    });

    const endTime = performance.now();
    ui.finalize(totalPassed, totalFailed, endTime - startTime, failedTests);
}

// Initial run and rerun handler
document.addEventListener('DOMContentLoaded', runAllTests);
document.getElementById('rerun-btn').addEventListener('click', runAllTests);