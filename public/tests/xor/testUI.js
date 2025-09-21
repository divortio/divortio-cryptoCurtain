// --- SVG Icons ---
const PASS_ICON = `<svg class="icon" viewBox="0 0 24 24" fill="currentColor"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-2 15l-5-5 1.41-1.41L10 14.17l7.59-7.59L19 8l-9 9z"></path></svg>`;
const FAIL_ICON = `<svg class="icon" viewBox="0 0 24 24" fill="currentColor"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z"></path></svg>`;
const CLOCK_ICON = `<svg class="icon" viewBox="0 0 24 24" fill="currentColor" style="color: #9e9e9e"><path d="M11.99 2C6.47 2 2 6.48 2 12s4.47 10 9.99 10C17.52 22 22 17.52 22 12S17.52 2 11.99 2zM12 20c-4.42 0-8-3.58-8-8s3.58-8 8-8 8 3.58 8 8-3.58 8-8 8zm.5-13H11v6l5.25 3.15.75-1.23-4.5-2.67z"></path></svg>`;

export class TestUI {
    constructor(resultsEl, summaryEls) {
        this.resultsContainer = resultsEl;
        this.summaryEls = summaryEls;
        this.currentSuite = null;
    }

    reset() {
        this.resultsContainer.innerHTML = '';
        this.summaryEls.status.textContent = 'Running tests...';
        this.summaryEls.failureReport.style.display = 'none';
        this.summaryEls.failedTestsContainer.innerHTML = '';
    }

    createSuite(suiteName) {
        const details = document.createElement('details');
        const summary = document.createElement('summary');
        const title = document.createElement('span');
        title.className = 'suite-title';
        title.textContent = suiteName;
        const suiteSummary = document.createElement('span');
        suiteSummary.className = 'suite-summary';

        summary.appendChild(title);
        summary.appendChild(suiteSummary);
        details.appendChild(summary);

        const testContainer = document.createElement('div');
        testContainer.className = 'test-container';
        details.appendChild(testContainer);
        this.resultsContainer.appendChild(details);

        this.currentSuite = {
            name: suiteName,
            container: testContainer,
            summaryEl: suiteSummary,
            passed: 0,
            failed: 0,
        };
        return this.currentSuite;
    }

    updateSuiteSummary(suite) {
        suite.summaryEl.innerHTML = `
            <span class="summary-item pass">${PASS_ICON} ${suite.passed}</span>
            <span class="summary-item fail">${FAIL_ICON} ${suite.failed}</span>
        `;
        if (suite.failed === 0) suite.summaryEl.querySelector('.fail').style.display = 'none';
        if (suite.passed === 0) suite.summaryEl.querySelector('.pass').style.display = 'none';
    }

    renderTestResult({suite, id, name, passed, reason = ''}) {
        const testCaseEl = document.createElement('div');
        testCaseEl.className = 'test-case';
        testCaseEl.id = `test-${id}`;

        testCaseEl.innerHTML = `
            <span class="test-id">T${id}</span>
            <span class="status ${passed ? 'pass' : 'fail'}">${passed ? PASS_ICON : FAIL_ICON}</span>
            <span class="test-title">${name}</span>
        `;
        suite.container.appendChild(testCaseEl);

        if (!passed) {
            const reasonEl = document.createElement('div');
            reasonEl.className = 'fail-reason';
            reasonEl.textContent = reason.replace(/</g, "&lt;").replace(/>/g, "&gt;");
            suite.container.appendChild(reasonEl);
        }
    }

    renderFailureReport(failedTests) {
        const groupedBySuite = failedTests.reduce((acc, test) => {
            if (!acc[test.suite]) acc[test.suite] = [];
            acc[test.suite].push(test);
            return acc;
        }, {});

        for (const suiteName in groupedBySuite) {
            const suiteForReport = this.createSuite(suiteName);
            suiteForReport.container.parentElement.open = true; // Auto-expand failed suites in summary

            for (const test of groupedBySuite[suiteName]) {
                // *** THE FIX IS HERE ***
                // We destructure 'test' to avoid overwriting the 'suite' object.
                const {suite: testSuiteName, ...restOfTest} = test;
                this.renderTestResult({suite: suiteForReport, ...restOfTest, passed: false});
            }
            this.updateSuiteSummary({...suiteForReport, passed: 0, failed: groupedBySuite[suiteName].length});
        }
    }

    finalize(totalPassed, totalFailed, duration, failedTests) {
        this.summaryEls.passed.innerHTML = `${PASS_ICON} Passed: ${totalPassed}`;
        this.summaryEls.failed.innerHTML = `${FAIL_ICON} Failed: ${totalFailed}`;
        this.summaryEls.time.innerHTML = `${CLOCK_ICON} Time: ${duration.toFixed(2)}ms`;

        if (totalFailed > 0) {
            this.summaryEls.status.textContent = 'Tests Failed!';
            this.summaryEls.status.style.color = 'var(--fail-color)';

            const originalContainer = this.resultsContainer;
            this.resultsContainer = this.summaryEls.failedTestsContainer; // Temporarily switch container
            this.renderFailureReport(failedTests);
            this.resultsContainer = originalContainer; // Switch back

            this.summaryEls.failureReport.style.display = 'block';
        } else {
            this.summaryEls.status.textContent = 'All Tests Passed!';
            this.summaryEls.status.style.color = 'var(--pass-color)';
            this.summaryEls.failureReport.style.display = 'none';
        }
    }
}