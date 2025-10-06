/**
 * @file Core benchmarking engine for the CryptoCurtain library variants.
 * @typedef {import('./ui.js').UIManager} UIManager
 * @typedef {import('./ui.js').BenchmarkConfig} BenchmarkConfig
 */

/**
 * The final calculated result for a single benchmark run.
 * @typedef {object} BenchmarkResult
 * @property {string} name - The name of the cipher variant.
 * @property {number} avgTime - The average execution time in milliseconds.
 * @property {number} stdDev - The standard deviation of the execution times.
 * @property {number} opsPerSec - The calculated operations per second.
 */

/**
 * A custom error for handling benchmark cancellations.
 */
class BenchmarkCancellation extends Error {
    constructor(message) {
        super(message);
        this.name = 'BenchmarkCancellation';
    }
}

/**
 * The main benchmark runner class.
 */
export class BenchmarkRunner {
    /**
     * @param {BenchmarkConfig} config
     * @param {UIManager} ui
     * @param {Object<string, function>} cipherFactories - A map of pre-imported cipher factory functions.
     */
    constructor(config, ui, cipherFactories) {
        this.config = config;
        this.ui = ui;
        this.cipherFactories = cipherFactories;
        /** @type {BenchmarkResult[]} */
        this.results = [];
        this._running = false;
        this._shouldStop = false;
        this.ciphers = {}; // This will hold the *instances* of the ciphers.
    }

    /**
     * Checks if the benchmark is currently running.
     * @returns {boolean}
     */
    isRunning() {
        return this._running;
    }

    /**
     * Signals the benchmark to stop gracefully.
     */
    stop() {
        this._shouldStop = true;
    }

    /**
     * Returns the results gathered so far.
     * @returns {BenchmarkResult[]}
     */
    getResults() {
        return this.results;
    }

    /**
     * Runs the initial showcase, encrypting the data once with each cipher.
     */
    async runShowcase() {
        const { key, seed, selectedCiphers } = this.config;
        for (const variantName of selectedCiphers) {
            const factory = this.cipherFactories[variantName];
            if (!factory) {
                throw new Error(`Cipher factory for "${variantName}" not found. Check main.js imports.`);
            }

            // Create and store the cipher instance for this run.
            const cipher = factory(key, seed);
            this.ciphers[variantName] = cipher;

            let encryptedString, error;
            try {
                if (variantName === 'cryptoCurtainAES') {
                    encryptedString = await cipher.encrypt(this.config.data);
                } else {
                    encryptedString = cipher.encrypt(this.config.data);
                }

                if (encryptedString === undefined && variantName !== 'cryptoCurtainAES') {
                    throw new Error("Encryption returned undefined.");
                }
            } catch (e) {
                console.error(`Showcase encryption failed for ${variantName}:`, e);
                error = e;
                encryptedString = undefined;
            }
            this.ui.renderShowcaseCard(variantName, encryptedString, error);
        }
    }

    /**
     * Runs the main benchmark loops for all selected ciphers.
     */
    async runBenchmarks() {
        this._running = true;
        this.results = [];

        for (const variantName of this.config.selectedCiphers) {
            if (this._shouldStop) break;

            const cipher = this.ciphers[variantName];
            const isAsync = variantName === 'cryptoCurtainAES';

            const result = await this._runSingleBenchmark(variantName, cipher, isAsync);
            if (result) { // Might be null if stopped early
                this.results.push(result);
                this.ui.renderResultRow(result);
            }
        }

        if (this._shouldStop) {
            throw new BenchmarkCancellation('Benchmark stopped by user.');
        }

        this._running = false;
    }

    /**
     * Executes the timing loop for a single cipher variant.
     * @param {string} name - The name of the cipher.
     * @param {object} cipher - The cipher instance.
     * @param {boolean} isAsync - Whether the cipher's methods are async.
     * @returns {Promise<BenchmarkResult|null>}
     */
    async _runSingleBenchmark(name, cipher, isAsync) {
        const timings = [];
        const { samples, data } = this.config;

        // One-time encryption to get a payload for the decryption benchmark loop.
        const encrypted = isAsync ? await cipher.encrypt(data) : cipher.encrypt(data);
        if(encrypted === undefined) {
            throw new Error(`Failed to encrypt data for benchmark run of "${name}".`);
        }

        for (let i = 0; i < samples; i++) {
            if (this._shouldStop) return null;

            const start = performance.now();
            if (isAsync) {
                await cipher.decrypt(encrypted);
            } else {
                cipher.decrypt(encrypted);
            }
            const end = performance.now();
            timings.push(end - start);

            // Update progress bar periodically to avoid DOM thrashing
            if (i % 100 === 0) {
                this.ui.updateProgress(i, samples, name);
                // Yield to the event loop to keep the UI responsive
                await new Promise(resolve => setTimeout(resolve, 0));
            }
        }

        this.ui.updateProgress(samples, samples, name);
        return this._calculateMetrics(name, timings);
    }

    /**
     * Calculates the final performance metrics from an array of timings.
     * @param {string} name - The name of the cipher.
     * @param {number[]} timings - An array of execution times in ms.
     * @returns {BenchmarkResult}
     */
    _calculateMetrics(name, timings) {
        if (timings.length === 0) {
            return { name, avgTime: 0, stdDev: 0, opsPerSec: 0 };
        }

        const sum = timings.reduce((a, b) => a + b, 0);
        const avgTime = sum / timings.length;

        const squareDiffs = timings.map(value => {
            const diff = value - avgTime;
            return diff * diff;
        });
        const avgSquareDiff = squareDiffs.reduce((a, b) => a + b, 0) / timings.length;
        const stdDev = Math.sqrt(avgSquareDiff);

        const opsPerSec = avgTime > 0 ? 1000 / avgTime : Infinity;

        return { name, avgTime, stdDev, opsPerSec };
    }
}

/**
 * Factory function to create a new BenchmarkRunner instance.
 * @param {BenchmarkConfig} config
 * @param {UIManager} ui
 * @param {Object<string, function>} cipherFactories
 * @returns {BenchmarkRunner}
 */
export function createBenchmarkRunner(config, ui, cipherFactories) {
    return new BenchmarkRunner(config, ui, cipherFactories);
}