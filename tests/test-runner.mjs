/**
 * @file A simple, dependency-free test runner for Node.js with verbose logging.
 * @version 1.0.0
 */

// --- ANSI Colors for Console Output ---
const colors = {
    reset: "\x1b[0m",
    pass: "\x1b[32m", // Green
    fail: "\x1b[31m", // Red
    suite: "\x1b[36m", // Cyan
    info: "\x1b[90m",  // Grey
};

let totalPassed = 0;
let totalFailed = 0;
let testCounter = 0;

/**
 * Truncates a string for clean console logging.
 * @param {string} str - The string to truncate.
 * @param {number} [length=50] - The max length.
 * @returns {string} The truncated string.
 */
const truncate = (str, length = 50) => {
    if (typeof str !== 'string') str = String(str);
    if (str.length <= length) return str;
    return str.substring(0, length) + '...';
};

/**
 * Formats data for logging, handling different types.
 * @param {*} data - The data to format.
 * @returns {string} The formatted string representation.
 */
const formatData = (data) => {
    if (typeof data === 'string') return `"${truncate(data)}"`;
    if (typeof data === 'object' && data !== null) return truncate(JSON.stringify(data));
    return String(data);
};

/**
 * Defines a test suite, which is a collection of test cases.
 * @param {string} suiteName - The name of the test suite.
 * @param {Function} testsFn - An async function containing the tests (`it` blocks).
 * @returns {Promise<void>}
 */
export async function describe(suiteName, testsFn) {
    console.log(`\n${colors.suite}● ${suiteName}${colors.reset}`);
    await testsFn();
}

/**
 * Defines a single test case. It executes the test function and logs the result.
 * @param {string} testName - The name of the test case.
 * @param {Function} testFn - An async function that performs the test and assertions.
 * @returns {Promise<void>}
 */
export async function it(testName, testFn) {
    testCounter++;
    try {
        await testFn();
        totalPassed++;
        console.log(`  ${colors.pass}✓ PASS:${colors.reset} ${testName}`);
    } catch (error) {
        totalFailed++;
        console.log(`  ${colors.fail}✗ FAIL:${colors.reset} ${testName}`);
        // Indent the reason for better readability.
        const reason = error.stack.split('\n').map(line => `    ${line}`).join('\n');
        console.log(`    ${colors.fail}Reason: ${reason}${colors.reset}`);
    }
}

/**
 * A logger for providing verbose, structured output for a test operation.
 * @typedef {object} OperationLog
 * @property {string} name - A descriptive name for the operation being logged.
 * @property {*} input - The input data for the operation.
 * @property {*} output - The actual result of the operation.
 * @property {*} expected - The expected result of the operation.
 */

/**
 * Logs the details of a test operation in a structured, easy-to-read format.
 * @param {OperationLog} params - The details of the operation to log.
 */
export function logOperation({ name, input, output, expected }) {
    console.log(`    ${colors.info}┌─ Operation: ${name}`);
    console.log(`    ${colors.info}├─ Input Type:   ${typeof input}`);
    console.log(`    ${colors.info}├─ Input Value:  ${formatData(input)}`);
    console.log(`    ${colors.info}├─ Output:       ${formatData(output)}`);
    console.log(`    ${colors.info}└─ Expected:     ${formatData(expected)}${colors.reset}`);
}

/**
 * Logs the final summary of all test runs and exits with an appropriate status code.
 */
export function summary() {
    console.log('\n' + '═'.repeat(40));
    console.log('Test Execution Summary:');
    console.log(`  ${colors.pass}✓ Passed: ${totalPassed}${colors.reset}`);
    console.log(`  ${colors.fail}✗ Failed: ${totalFailed}${colors.reset}`);
    console.log(`  Total Tests: ${testCounter}`);
    console.log('═'.repeat(40));
    // Exit with a non-zero code if any tests failed, for CI/CD environments.
    if (totalFailed > 0) {
        process.exit(1);
    }
}