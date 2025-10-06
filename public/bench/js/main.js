/**
 * @file Main entry point for the CryptoCurtain benchmark tool.
 * @typedef {import('./benchmark.js').BenchmarkRunner} BenchmarkRunner
 */

import { UIManager } from './ui.js';
import { createBenchmarkRunner } from './benchmark.js';

// ** THE FIX IS HERE: Use robust, static imports for all library variants. **
import cryptoCurtainXOR from './src/cryptoCurtainXOR.js';
import cryptoCurtainSPECK from './src/cryptoCurtainSPECK.js';
import cryptoCurtainChaCha20 from './src/cryptoCurtainChaCha20.js';
import cryptoCurtainAES from './src/cryptoCurtainAES.js';

// Create a map to easily access the imported functions by name.
const cipherMap = {
    cryptoCurtainXOR,
    cryptoCurtainSPECK,
    cryptoCurtainChaCha20,
    cryptoCurtainAES
};

// --- DOM Element Collection ---
/** @type {import('./ui.js').UIElements} */
const domElements = {
    errorPanel: document.getElementById('error-panel'),
    errorMessage: document.getElementById('error-message'),
    errorDismissBtn: document.getElementById('error-dismiss-btn'),
    inputType: document.getElementById('input-type'),
    inputData: document.getElementById('input-data'),
    samples: document.getElementById('samples'),
    inputKey: document.getElementById('input-key'),
    inputSeed: document.getElementById('input-seed'),
    cipherCheckboxes: document.querySelectorAll('input[name="cipher"]'),
    startStopBtn: document.getElementById('start-stop-btn'),
    showcaseContainer: document.getElementById('showcase-container'),
    showcaseGrid: document.getElementById('showcase-grid'),
    resultsContainer: document.getElementById('results-container'),
    progressBarContainer: document.getElementById('progress-bar-container'),
    progressBarInner: document.getElementById('progress-bar-inner'),
    progressText: document.getElementById('progress-text'),
    currentCipherName: document.getElementById('current-cipher-name'),
    resultsTbody: document.getElementById('results-tbody'),
    chartContainer: document.getElementById('chart-container'),
};

// --- Example Data ---
const exampleData = {
    'string': `"Hello, World! This is a test of the cryptoCurtain library."`,
    'number': `12345.6789`,
    // ** FIX: Removed comments to make this valid JSON **
    'json-object':
        `{
  "id": "user-abc-123",
  "username": "testuser",
  "roles": ["editor", "viewer"],
  "prefs": {
    "theme": "dark",
    "notifications": true
  }
}`,
    'json-array':
        `[
  { "item": "Apple", "quantity": 10 },
  { "item": "Orange", "quantity": 5 },
  { "item": "Banana", "quantity": 20 }
]`
};

/** @type {BenchmarkRunner | null} */
let benchmarkRunner = null;

/**
 * Main application setup.
 */
function main() {
    mermaid.initialize({ startOnLoad: false, theme: 'dark' });

    const ui = new UIManager(domElements);

    domElements.inputData.value = exampleData[domElements.inputType.value];

    domElements.inputType.addEventListener('change', (e) => {
        domElements.inputData.value = exampleData[e.target.value];
    });

    domElements.startStopBtn.addEventListener('click', async () => {
        if (benchmarkRunner && benchmarkRunner.isRunning()) {
            benchmarkRunner.stop();
        } else {
            const config = ui.getConfig();
            if (!config) return;

            ui.setRunningState();
            // Pass the pre-imported ciphers to the runner
            benchmarkRunner = createBenchmarkRunner(config, ui, cipherMap);

            try {
                await benchmarkRunner.runShowcase();
                await benchmarkRunner.runBenchmarks();
                await ui.renderFinalChart(benchmarkRunner.getResults());
            } catch (error) {
                if (error.name !== 'BenchmarkCancellation') {
                    console.error('An unexpected error occurred during the benchmark run:', error);
                    ui.displayError(
                        'A critical error occurred. The benchmark has been stopped. Please check the console for technical details.',
                        error
                    );
                }
            } finally {
                ui.setIdleState(benchmarkRunner.getResults().length > 0);
            }
        }
    });
}

// Run the application
main();