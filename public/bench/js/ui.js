/**
 * @file Manages all DOM interactions for the benchmark tool.
 * @typedef {import('./benchmark.js').BenchmarkResult} BenchmarkResult
 */

/**
 * A collection of all DOM elements the UI will interact with.
 * @typedef {object} UIElements
 * @property {HTMLElement} errorPanel
 * @property {HTMLElement} errorMessage
 * @property {HTMLButtonElement} errorDismissBtn
 * @property {HTMLSelectElement} inputType
 * @property {HTMLTextAreaElement} inputData
 * @property {HTMLSelectElement} samples
 * @property {HTMLInputElement} inputKey
 * @property {HTMLInputElement} inputSeed
 * @property {NodeListOf<HTMLInputElement>} cipherCheckboxes
 * @property {HTMLButtonElement} startStopBtn
 * @property {HTMLElement} showcaseContainer
 * @property {HTMLElement} showcaseGrid
 * @property {HTMLElement} resultsContainer
 * @property {HTMLElement} progressBarContainer
 * @property {HTMLElement} progressBarInner
 * @property {HTMLElement} progressText
 * @property {HTMLElement} currentCipherName
 * @property {HTMLElement} resultsTbody
 * @property {HTMLElement} chartContainer
 */

/**
 * Represents the configuration settings gathered from the UI.
 * @typedef {object} BenchmarkConfig
 * @property {any} data - The parsed input data.
 * @property {string} dataType - The selected data type ('string', 'json-object', etc.).
 * @property {number} samples - The number of loops to run.
 * @property {string} key - The secret key.
 * @property {string} seed - The salt/seed.
 * @property {string[]} selectedCiphers - An array of the names of ciphers to test (e.g., ['cryptoCurtainXOR', 'cryptoCurtainAES']).
 */

/**
 * Manages all rendering and DOM manipulation for the benchmark page.
 */
export class UIManager {
    /**
     * @param {UIElements} elements
     */
    constructor(elements) {
        this.dom = elements;
        this.formElements = [
            elements.inputType, elements.inputData, elements.samples,
            elements.inputKey, elements.inputSeed, ...elements.cipherCheckboxes
        ];
        this.dom.errorDismissBtn.addEventListener('click', () => this.hideError());
    }

    /**
     * Displays an error message to the user in a non-blocking panel.
     * @param {string} userMessage - A user-friendly message.
     * @param {Error} [error] - The original error object, for console logging.
     */
    displayError(userMessage, error) {
        this.dom.errorMessage.textContent = userMessage;
        this.dom.errorPanel.classList.add('visible');
        if (error) {
            console.error(error);
        }
    }

    /**
     * Hides the error panel.
     */
    hideError() {
        this.dom.errorPanel.classList.remove('visible');
    }

    /**
     * Gathers all configuration values from the UI inputs.
     * @returns {BenchmarkConfig | null} The current configuration or null if invalid.
     */
    getConfig() {
        this.hideError(); // Clear previous errors on a new run
        const dataStr = this.dom.inputData.value;
        const dataType = this.dom.inputType.value;
        let data;

        try {
            switch (dataType) {
                case 'json-object':
                case 'json-array':
                    data = JSON.parse(dataStr);
                    break;
                case 'number':
                    data = Number(dataStr);
                    if (isNaN(data)) throw new Error('Invalid number input.');
                    break;
                case 'string':
                default:
                    data = dataStr;
                    break;
            }
        } catch (e) {
            this.displayError(`Invalid Input: ${e.message}. Please check the data in the text area.`, e);
            return null;
        }

        const selectedCiphers = Array.from(this.dom.cipherCheckboxes)
            .filter(cb => cb.checked)
            .map(cb => cb.value);

        if (selectedCiphers.length === 0) {
            this.displayError('Please select at least one cipher variant to benchmark.');
            return null;
        }

        return {
            data,
            dataType,
            samples: Number(this.dom.samples.value),
            key: this.dom.inputKey.value,
            seed: this.dom.inputSeed.value,
            selectedCiphers,
        };
    }

    /**
     * Updates the UI to reflect a "running" state.
     */
    setRunningState() {
        this.hideError();
        this.formElements.forEach(el => el.disabled = true);
        this.dom.startStopBtn.disabled = false; // Keep stop button enabled
        this.dom.startStopBtn.textContent = 'Stop Benchmark';
        this.dom.startStopBtn.classList.add('running');
        this.dom.showcaseContainer.style.display = 'block';
        this.dom.resultsContainer.style.display = 'block';
        this.dom.progressBarContainer.style.display = 'block';
        this.dom.chartContainer.style.display = 'none';
        this.dom.resultsTbody.innerHTML = '';
        this.dom.showcaseGrid.innerHTML = '';
        this.updateProgress(0, 0);
    }

    /**
     * Resets the UI to the initial "idle" state.
     * @param {boolean} finished - If true, indicates the benchmark completed normally.
     */
    setIdleState(finished = false) {
        this.formElements.forEach(el => el.disabled = false);
        this.dom.startStopBtn.disabled = false;
        this.dom.startStopBtn.textContent = finished ? 'Run New Benchmark' : 'Start Benchmark';
        this.dom.startStopBtn.classList.remove('running');
        this.dom.progressBarContainer.style.display = 'none';
    }

    /**
     * Renders the initial "showcase" cards with encrypted output and size info.
     * @param {string} variantName - The name of the cipher variant.
     * @param {string | undefined} encryptedString - The encrypted output.
     * @param {Error} [error] - An error object if encryption failed.
     */
    renderShowcaseCard(variantName, encryptedString, error) {
        const card = document.createElement('div');
        card.className = 'showcase-card';

        let outputHTML, metaHTML;
        if (encryptedString) {
            const byteLength = new TextEncoder().encode(encryptedString).length;
            outputHTML = `<div class="showcase-output">${encryptedString}</div>`;
            metaHTML = `<div class="showcase-meta">Length: ${encryptedString.length} chars | Size: ${byteLength} bytes</div>`;
        } else {
            const errorMessage = error ? error.message : "Encryption returned undefined.";
            outputHTML = `<div class="showcase-output" style="color: var(--fail-color);">${errorMessage}</div>`;
            metaHTML = `<div class="showcase-meta">Length: N/A | Size: N/A</div>`;
        }

        card.innerHTML = `
            <h3>${variantName}</h3>
            ${outputHTML}
            ${metaHTML}
        `;
        this.dom.showcaseGrid.appendChild(card);
    }

    /**
     * Updates the progress bar and text indicators.
     * @param {number} currentSample - The current loop number.
     * @param {number} totalSamples - The total number of loops.
     * @param {string} [variantName] - The name of the currently running cipher.
     */
    updateProgress(currentSample, totalSamples, variantName) {
        if (variantName) {
            this.dom.currentCipherName.textContent = variantName;
        }
        const percent = totalSamples > 0 ? (currentSample / totalSamples) * 100 : 0;
        this.dom.progressBarInner.style.width = `${percent}%`;
        this.dom.progressText.textContent = `${currentSample.toLocaleString()} / ${totalSamples.toLocaleString()}`;
    }

    /**
     * Adds a result row to the main results table.
     * @param {BenchmarkResult} result
     */
    renderResultRow(result) {
        const row = this.dom.resultsTbody.insertRow();
        row.innerHTML = `
            <td><strong>${result.name}</strong></td>
            <td>${result.avgTime.toFixed(4)} ms</td>
            <td>&pm; ${result.stdDev.toFixed(4)}</td>
            <td>${result.opsPerSec.toLocaleString('en-US', {maximumFractionDigits: 0})}</td>
        `;
    }

    /**
     * Renders the final comparison bar chart using Mermaid.js.
     * @param {BenchmarkResult[]} allResults
     */
    async renderFinalChart(allResults) {
        if (!allResults || allResults.length === 0) {
            this.dom.chartContainer.style.display = 'none';
            return;
        };

        // Sort results by performance (higher ops/sec is better)
        allResults.sort((a, b) => b.opsPerSec - a.opsPerSec);

        const labels = allResults.map(r => `"${r.name}"`).join(', ');
        const ops = allResults.map(r => r.opsPerSec.toFixed(0)).join(', ');

        const chartDefinition = `
xychart
    title "Performance Comparison: Operations per Second (Higher is Better)"
    x-axis "Variant" [${labels}]
    y-axis "Operations / second"
    bar [${ops}]
        `;

        this.dom.chartContainer.innerHTML = chartDefinition;
        this.dom.chartContainer.removeAttribute('data-processed');
        this.dom.chartContainer.style.display = 'block';

        // Re-render the Mermaid chart
        if (window.mermaid) {
            await mermaid.run({
                nodes: [this.dom.chartContainer]
            });
        }
    }
}