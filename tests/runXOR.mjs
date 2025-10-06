/**
 * @file Main entry point for running all CryptoCurtain test suites.
 * @version 1.0.0
 * @description This script programmatically executes each test file sequentially.
 * It will stop immediately if any test suite fails, and exit with a non-zero
 * status code to signal failure to CI/CD environments.
 */

import { execSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// --- Configuration ---
const __dirname = path.dirname(fileURLToPath(import.meta.url));

// List of test files to run in order.
const testFiles = [
    'xor.test.mjs',
    // 'speck.test.mjs',
    // 'chacha20.test.mjs',
    // 'aes.test.mjs'
];

// --- ANSI Colors for Console Output ---
const colors = {
    reset: "\x1b[0m",
    pass: "\x1b[32m", // Green
    fail: "\x1b[31m", // Red
    info: "\x1b[36m", // Cyan
};

/**
 * The main function to orchestrate the test runs.
 * @async
 * @function runAllTests
 */
async function runAllTests() {
    console.log(`${colors.info}Starting CryptoCurtain Test Runner...${colors.reset}`);
    console.log('='.repeat(50));

    try {
        for (const file of testFiles) {
            const filePath = path.join(__dirname, file);
            console.log(`\n${colors.info}▶ Running suite: ${file}${colors.reset}`);

            // Execute the test file as a child process.
            // 'stdio: inherit' pipes the child's console output directly to ours.
            execSync(`node "${filePath}"`, { stdio: 'inherit' });
        }

        console.log('\n' + '='.repeat(50));
        console.log(`${colors.pass}✅ SUCCESS: All test suites passed!${colors.reset}`);
        process.exit(0);

    } catch (error) {
        // execSync throws an error if the child process exits with a non-zero code.
        // Our test files are designed to do this on failure.
        console.log('\n' + '='.repeat(50));
        console.log(`${colors.fail}❌ FAILURE: A test suite has failed. Halting execution.${colors.reset}`);
        process.exit(1);
    }
}

runAllTests();