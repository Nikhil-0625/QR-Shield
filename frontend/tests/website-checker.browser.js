/* Synthetic UI checks. Never starts FastAPI or visits submitted destinations. */
window.runWebsiteCheckerChecks = async function () {
    let count = 0;
    const check = (value, detail) => { if (!value) throw new Error(detail); count++; };
    const id = value => document.getElementById(value);
    const wait = async predicate => { for (let n = 0; n < 100; n++) { if (predicate()) return; await new Promise(resolve => setTimeout(resolve, 10)); } throw new Error('Synthetic browser state did not settle'); };
    const fixture = (changes = {}) => ({ status: 'success', submitted_url: 'https://www.wikipedia.org/', normalized_url: 'https://www.wikipedia.org/', domain: 'www.wikipedia.org', registered_domain: 'wikipedia.org', decoded_content: 'https://www.wikipedia.org/', final_url: 'https://www.wikipedia.org/', risk_score: null, analysis_score: 25, analysis_score_status: 'available', analysis_risk_level: 'Moderate', analysis_confidence: 50, analysis_confidence_basis: { completed_checks: 2, unavailable_checks: 2, excluded_not_applicable_checks: 0 }, risk_label: 'unverified', rule_score: 0, risk_breakdown: [], ml_status: 'excluded', ml_note: 'Experimental ML excluded: training and inference features are not fully compatible.', network_analysis: 'offline', security_checks: [{ name: 'URL structure', status: 'checked', detail: 'Inspected the address offline.' }, { name: 'TLS certificate', status: 'unavailable', detail: 'TLS check did not return a result.' }, { name: 'Google Safe Browsing', status: 'clear', detail: 'No known threat was reported.' }], unavailable_checks: ['TLS certificate', 'Domain age', 'Redirect journey'], explanation: 'No major rule-based indicators were found, but this website could not be verified.', recommended_action: 'Verify the sender before paying or logging in.', scan_id: 17, ...changes });
    const overallRisk = (code, level, label, tone, explanation, action) => ({ code, level, label, tone, explanation, action });
    window.__websiteFixture = fixture;
    const jsonResponse = data => ({ ok: true, status: 200, json: async () => data });
    let requests = [], downloads = [], navigations = 0;
    const oldOpen = window.open;
    const oldClick = HTMLAnchorElement.prototype.click;
    const oldClipboard = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
    window.open = () => { navigations++; throw new Error('Unexpected navigation'); };
    HTMLAnchorElement.prototype.click = function () { downloads.push({ href: this.href, name: this.download }); };
    const respond = handler => { window.fetch = async (url, options) => { requests.push({ url: String(url), options }); return handler(url, options); }; };
    const submit = async (value = 'https://www.wikipedia.org/') => {
        id('website-url').value = value;
        id('website-form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
        await wait(() => !id('website-analyze').disabled);
    };
    const show = async data => { respond(() => jsonResponse(data)); await submit(); };
    try {
        const expectedActions = {
            safe: 'No known security threats detected. You may proceed with caution.',
            warning: 'Suspicious indicators detected. Avoid proceeding until the concerns are resolved.',
            danger: 'Potential security threat detected. Do not proceed.',
            neutral: 'Unable to complete verification. Treat this destination with caution.'
        };
        for (const [label, title, tone] of [['safe', 'No Known Threats Detected', 'safe'], ['suspicious', 'Suspicious — Proceed with Caution', 'warning'], ['unsafe', 'High Risk', 'danger'], ['unverified', 'Unable to Verify', 'neutral']]) {
            const safeEvidence = label === 'safe' ? { live_reputation: { provider: 'Google Safe Browsing', status: 'clear', reason: 'No known threats were reported.', checked_at: new Date().toISOString(), verdict_expires_at: new Date(Date.now() + 60000).toISOString() }, website_verdict: { code: 'no_known_threats' } } : {};
            await show(fixture({ risk_label: label, ...safeEvidence }));
            check(!id('website-results').hidden, 'Result is visible');
            check(id('website-verdict-title').textContent === title, 'Correct verdict title');
            check(id('website-verdict').dataset.tone === tone, 'Correct semantic tone');
            check(id('website-action').textContent === expectedActions[tone], 'Recommended action matches the actual ' + label + ' verdict');
            check(id('website-analysis-score-indicator').parentElement === id('website-verdict')
                && getComputedStyle(id('website-analysis-score-indicator')).display !== 'none', 'Circular score is visible beside the verdict copy');
            const viewportWidth = document.documentElement.clientWidth;
            const scoreRect = id('website-analysis-score-indicator').getBoundingClientRect();
            const copyRect = document.querySelector('.website-verdict-copy').getBoundingClientRect();
            const resultRect = id('website-results').getBoundingClientRect();
            check(document.documentElement.scrollWidth <= viewportWidth + 1,
                'No horizontal page overflow at ' + viewportWidth + 'px');
            check(resultRect.left >= -1 && resultRect.right <= viewportWidth + 1,
                'Result card fits the viewport at ' + viewportWidth + 'px');
            check(viewportWidth <= 560 ? copyRect.top >= scoreRect.bottom - 1 : copyRect.left >= scoreRect.right - 1,
                'Score and verdict copy use the responsive layout at ' + viewportWidth + 'px');
            check(id('website-analysis-score-out-of').textContent === '/100', 'Circular score retains its /100 scale');
            check(id('website-verdict-footnote').textContent === 'QR Shield provides an automated security assessment. Always use caution when accessing online destinations.',
                'Website Checker uses the unified security disclaimer');
            check(!document.querySelector('.website-technical').open, 'Technical details initially collapsed');
            check(id('website-results').dataset.resultView === 'simple' && id('website-simple-view-btn').getAttribute('aria-pressed') === 'true', 'Simple view is the default');
            check(id('website-analysis-score').textContent === '25' && id('website-analysis-risk-level').textContent === 'Moderate risk',
                'Prominent website score and five-level risk classification are rendered');
            check(id('website-normalized-url').textContent === 'https://www.wikipedia.org/', 'Analyzed URL is visible before opening elsewhere');
        }
        check(!id('website-explanation') && !document.querySelector('.website-analysis-score-note'),
            'Result card omits the redundant explanation paragraphs');
        check(id('website-simple-checks').textContent.includes('Address format') && id('website-simple-checks').textContent.includes('Unavailable'), 'Simple view summarizes real available and unavailable checks');
        check(!id('website-simple-uncertainty').hidden
            && id('website-simple-uncertainty').textContent === 'Some checks were not available. Unavailable checks have not passed.',
            'A result with one or more unavailable checks keeps the cautionary notice');
        check(id('website-simple-checks').textContent.includes('Checked') && !id('website-simple-checks').textContent.includes('Checked offline'),
            'Successfully completed offline rule checks use the concise Checked label');
        check(id('website-results').querySelectorAll('.result-summary-chip').length === 5, 'Completed, not-checked, unavailable, not-applicable and warning counts remain visible');
        const summaryText = () => id('website-results').querySelector('.result-summary-chips').textContent;
        await show(fixture({
            analysis_score: 0, analysis_score_status: 'available', analysis_risk_level: 'Low',
            overall_risk: overallRisk('low', 'LOW', 'NO KNOWN THREATS', 'safe', 'No known threat.', 'Verify the sender.'),
            live_reputation: observation('clear'), unavailable_checks: [],
            security_checks: [
                { name: 'URL structure', status: 'checked', detail: 'Completed.' },
                { name: 'HTTPS certificate', status: 'verified', detail: 'Verified.' },
                { name: 'Redirect analysis', status: 'completed', detail: 'Completed.' },
                { name: 'Domain registration / RDAP', status: 'not_applicable', detail: 'Not applicable.' },
                { name: 'Google Safe Browsing', status: 'clear', detail: 'No known threat was reported.' }
            ]
        }));
        check(summaryText().includes('4 checks completed') && summaryText().includes('0 not checked')
            && summaryText().includes('0 unavailable') && summaryText().includes('1 not applicable'),
            'Completed, not-checked, unavailable and not-applicable counts match rendered Website Checker rows');
        check(id('website-analysis-score').textContent === '0' && id('website-analysis-risk-level').textContent === 'Likely safe',
            'A completed analysis preserves a valid zero score');

        const inconclusive = overallRisk('inconclusive', 'INCONCLUSIVE', 'EVIDENCE UNAVAILABLE', 'neutral',
            'Important checks did not complete.', 'Verify independently before proceeding.');
        const blockedChecks = [
            { name: 'URL structure', status: 'checked', detail: 'Completed.' },
            { name: 'HTTPS certificate', status: 'blocked', detail: 'Network access is restricted.' },
            { name: 'Redirect analysis', status: 'blocked', detail: 'Network access is restricted.' },
            { name: 'Domain registration / RDAP', status: 'not_applicable', detail: 'Not applicable.' },
            { name: 'Google Safe Browsing', status: 'clear', detail: 'No known threat was reported.' }
        ];
        await show(fixture({ analysis_score: 0, analysis_score_status: 'available', analysis_risk_level: 'Low',
            overall_risk: inconclusive, live_reputation: observation('clear'), security_checks: blockedChecks,
            unavailable_checks: ['TLS certificate verification', 'Redirect destination'] }));
        check(summaryText().includes('2 not checked') && summaryText().includes('0 unavailable'),
            'Two policy-blocked Website Checker rows count as not checked, not unavailable');
        check(id('website-simple-checks').textContent.includes('Not checked because this destination is restricted by security policy.'),
            'Policy-blocked Website Checker rows explain the restriction');
        check(id('website-verdict-title').textContent === 'INCONCLUSIVE'
            && id('website-action').textContent === expectedActions.neutral
            && id('website-analysis-score').textContent === '0',
            'Policy-blocked checks preserve inconclusive verdict and action while retaining available zero score');

        await show(fixture({ overall_risk: inconclusive, live_reputation: observation('clear'),
            security_checks: [blockedChecks[0], blockedChecks[1],
                { name: 'Redirect analysis', status: 'unavailable', detail: 'The redirect service timed out.' },
                blockedChecks[3], blockedChecks[4]],
            unavailable_checks: ['TLS certificate verification', 'Redirect destination'] }));
        check(summaryText().includes('1 not checked') && summaryText().includes('1 unavailable'),
            'One policy-blocked and one technical Website Checker failure remain separate');

        await show(fixture({ overall_risk: inconclusive, live_reputation: observation('clear'),
            security_checks: [blockedChecks[0],
                { name: 'HTTPS certificate', status: 'unavailable', detail: 'TLS timed out.' },
                { name: 'Redirect analysis', status: 'unavailable', detail: 'Redirect timed out.' },
                blockedChecks[3], blockedChecks[4]],
            unavailable_checks: ['TLS certificate verification', 'Redirect destination'] }));
        check(summaryText().includes('0 not checked') && summaryText().includes('2 unavailable'),
            'Two genuine Website Checker technical failures count as unavailable');

        await show(fixture({ overall_risk: inconclusive, live_reputation: observation('clear'),
            domain_registration: { status: 'not_performed', reason: 'Policy skipped the lookup.' },
            security_checks: [
                { name: 'URL structure', status: 'checked', detail: 'Completed.' },
                { name: 'HTTPS certificate', status: 'not_performed', detail: 'Policy skipped the check.' },
                { name: 'Redirect analysis', status: 'not_applicable', detail: 'Not applicable.' },
                { name: 'Domain registration / RDAP', status: 'not_performed', detail: 'Policy skipped the lookup.' },
                { name: 'Google Safe Browsing', status: 'clear', detail: 'No known threat was reported.' }
            ], unavailable_checks: ['TLS certificate verification', 'Domain registration / RDAP'] }));
        check(summaryText().includes('2 not checked') && summaryText().includes('1 not applicable')
            && summaryText().includes('0 unavailable') && id('website-simple-checks').textContent.includes('Not checked'),
            'Not-performed and not-applicable Website Checker statuses remain separate from unavailable checks');
        check(id('website-technical-data').textContent.includes('RDAP lookup status')
            && id('website-technical-data').textContent.includes('Not checked'),
            'Technical RDAP details preserve the not-checked state');

        await show(fixture({ analysis_score: 37, analysis_score_status: 'available', analysis_risk_level: 'Moderate',
            overall_risk: inconclusive, live_reputation: observation('clear'), security_checks: blockedChecks }));
        check(id('website-analysis-score').textContent === '37' && id('website-analysis-risk-level').textContent === 'Moderate risk'
            && id('website-verdict-title').textContent === 'INCONCLUSIVE' && id('website-action').textContent === expectedActions.neutral,
            'Inconclusive Website Checker result retains an available nonzero score without changing verdict or action');
        check(id('website-simple-message').textContent.includes('completed checks only and does not guarantee safety'),
            'Website Checker explains the limited scope of its available score');

        await show(fixture({ analysis_score: null, analysis_score_status: 'unavailable', analysis_risk_level: 'Unavailable',
            overall_risk: inconclusive, live_reputation: observation('clear'), security_checks: blockedChecks }));
        check(id('website-analysis-score').textContent === 'Unavailable'
            && id('website-analysis-risk-level').textContent === 'Risk classification unavailable'
            && id('website-verdict-title').textContent === 'INCONCLUSIVE',
            'Genuinely unavailable Website Checker score stays unavailable under an inconclusive verdict');
        await show(fixture({
            risk_label: 'safe',
            website_verdict: { code: 'no_known_threats' },
            overall_risk: overallRisk('low', 'LOW', 'NO KNOWN THREATS', 'safe',
                'Completed deterministic checks found no known threat.', 'Check the address and sender.'),
            live_reputation: observation('clear'),
            analysis_confidence_basis: { completed_checks: 5, unavailable_checks: 0, excluded_not_applicable_checks: 1 },
            security_checks: [
                { name: 'URL structure', status: 'checked', detail: 'Checked.' },
                { name: 'HTTPS certificate', status: 'verified', detail: 'Certificate verified.' },
                { name: 'Redirect analysis', status: 'completed', detail: 'Completed.' },
                { name: 'Domain registration / RDAP', status: 'not_applicable', detail: 'Not applicable.' },
                { name: 'Google Safe Browsing', status: 'clear', detail: 'No known threat reported.' },
                { name: 'Experimental ML', status: 'not_checked', detail: 'Excluded by configuration.' }
            ],
            unavailable_checks: ['Experimental ML']
        }));
        const zeroUnavailableSummary = id('website-results').querySelector('.result-summary-chips').textContent;
        check(zeroUnavailableSummary.includes('0 unavailable') && zeroUnavailableSummary.includes('0 not checked')
            && id('website-simple-uncertainty').hidden
            && !id('website-simple-security').textContent.includes('Some checks were not available.'),
            'Zero displayed unavailable checks hides all simple-view unavailable-check warnings');
        check(!/Experimental ML|70\/30|Scoring status|rule-based points|Provider timed out/.test(id('website-simple-checks').textContent), 'Simple security summary hides implementation details');
        check(getComputedStyle(id('website-ml-note')).display === 'none' && getComputedStyle(document.querySelector('.website-technical')).display === 'none', 'Technical-only content is hidden in Simple view');
        id('website-technical-view-btn').click();
        check(id('website-results').dataset.resultView === 'technical' && id('website-technical-view-btn').getAttribute('aria-pressed') === 'true' && document.querySelector('.website-technical').open, 'Technical control reveals technical view and details');
        check(getComputedStyle(id('website-ml-note')).display !== 'none' && id('website-technical-data').textContent.includes('Combined risk score'), 'Technical view preserves raw analysis fields');
        check(id('website-technical-data').textContent.includes(expectedActions.neutral), 'Technical view uses the same recommended action copy');
        check(id('website-technical-data').textContent.includes('Analysis confidence') &&
            id('website-technical-data').textContent.includes('50%'), 'Confidence appears only in Detailed Analysis');
        id('website-simple-view-btn').click();
        check(id('website-results').dataset.resultView === 'simple' && !document.querySelector('.website-technical').open, 'Simple control hides and collapses technical details');
        check(id('website-technical-data').textContent.includes('Not calculated'), 'No invented combined score');
        check(id('website-ml-note').textContent.includes('excluded'), 'Technical ML note remains available in the DOM');
        check(id('website-checks').textContent.includes('Not checked'), 'Unavailable checks never shown as passed');
        check(!id('website-verdict').textContent.includes('%'), 'No unsupported probability in summary');
        await show(fixture({domain_age_days:42,domain_registration:{status:'available',registration_date:'2026-01-01T00:00:00Z',checked_at:'2026-02-12T00:00:00Z',reason:'A matching registration event was observed.'},
            risk_score_reason:'Combined score is unavailable because ML is excluded.',rule_score:0,
            security_checks:[{name:'Domain registration / RDAP',status:'performed',detail:'Registration observed; age is not proof of safety.'}]}));
        check(id('website-technical-data').textContent.includes('42 days at lookup'), 'Observed registration age is explicit');
        check(id('website-technical-data').textContent.includes('2026-01-01T00:00:00Z'), 'Registration date remains available');
        check(id('website-technical-data').textContent.includes('Combined score is unavailable because ML is excluded.'), 'No replacement combined score');
        check(id('website-checks').textContent.includes('RDAP completed')&&!id('website-checks').textContent.includes('Checked offline'), 'Live registration is not mislabeled as offline');
        await show(fixture({ analysis_score: 0, analysis_score_status: 'available', analysis_risk_level: 'Low',
            risk_score: null, risk_label: 'unverified', ml_phishing_probability: null, ml_status: 'excluded',
            overall_risk: overallRisk('low', 'LOW', 'NO KNOWN THREATS', 'safe',
                'Available deterministic analysis indicates low risk.', 'Check the address and sender.'),
            live_reputation: { status: 'disabled', reason: 'Not checked.' }, website_verdict: { code: 'unable_to_verify' },
            unavailable_checks: ['ML verdict', 'Domain registration / RDAP'],
            domain_registration: { status: 'unavailable' },
            score_explanation: { domain_registration: { status: 'available', registered_domain: 'example.test',
                registrar: 'Example Registrar', registration_date: '2024-01-02T00:00:00Z',
                expiration_date: '2028-01-02T00:00:00Z', domain_age_days: 700 } },
            security_checks: [{ name: 'Domain registration / RDAP', status: 'unavailable', detail: 'Stale unavailable status.' }] }));
        check(id('website-analysis-score').textContent === '0' && id('website-analysis-risk-level').textContent === 'Likely safe',
            'Available zero analysis score and backend risk level are displayed as actual values');
        check(id('website-simple-checks').textContent.includes('Registration data available')
            && id('website-simple-checks').textContent.includes('Example Registrar')
            && id('website-simple-checks').textContent.includes('700 days at lookup'),
            'Simple View uses available nested RDAP fields instead of a stale unavailable status');
        check(!id('website-simple-uncertainty').textContent.includes('RDAP'),
            'Available nested RDAP data is not reported as an unavailable check');
        const injection = '<script>window.__websiteInjection=1</script><img src=x onerror="window.__websiteInjection=2">';
        await show(fixture({ submitted_url: injection, normalized_url: 'https://example.test/?q=' + injection, explanation: injection, ml_note: injection, risk_label: 'suspicious', risk_breakdown: [{ name: injection, reason: injection, points: 15 }], security_checks: [{ name: injection, status: 'unavailable', detail: injection }], unavailable_checks: [injection] }));
        check(id('website-findings').textContent.includes(injection), 'Finding content preserved as text');
        check(!id('website-explanation') && id('website-technical-data').textContent.includes(injection),
            'Scanned explanation remains in the technical view without a duplicate summary paragraph');
        check(id('website-technical-data').textContent.includes(injection), 'Technical values preserved safely');
        check(id('website-results').querySelectorAll('script,img').length === 0 && !window.__websiteInjection, 'No active injected HTML');
        check(id('website-normalized-url').textContent.includes(injection), 'Long scanned URL safely rendered');
        id('website-technical-view-btn').click();
        check(document.querySelector('.website-technical').open, 'Technical disclosure opens from the view control');
        requests = [];
        for (const invalid of ['', 'javascript:alert(1)', 'ftp://example.test/', 'https://name:pass@example.test/', 'https://exa mple.test/', 'x'.repeat(8193)]) {
            await submit(invalid);
            check(id('website-input-status').dataset.tone === 'error', 'Invalid input has clear feedback');
        }
        check(requests.length === 0, 'Invalid input sends no request');
        await show(fixture());
        check(requests[0].options.headers.Authorization === 'Bearer synthetic-only', 'Bearer auth preserved');
        check(JSON.parse(requests[0].options.body).url === 'https://www.wikipedia.org/', 'Submitted URL passed unchanged');
        requests = [];
        let release;
        respond(() => new Promise(resolve => { release = resolve; }));
        id('website-url').value = 'https://www.wikipedia.org/pending';
        id('website-form').dispatchEvent(new Event('submit', { cancelable: true }));
        id('website-form').dispatchEvent(new Event('submit', { cancelable: true }));
        check(requests.length === 1 && id('website-analyze').disabled, 'Duplicate submissions blocked');
        check(id('website-analyze-label').textContent.includes('Analyzing'), 'Actual pending loading label');
        check(!document.querySelector('.website-spinner').hidden && id('website-results').hidden, 'Loading reflects pending request');
        const signal = requests[0].options.signal;
        id('website-clear').click();
        check(signal.aborted && !id('website-analyze').disabled, 'Clear aborts and restores controls');
        release(jsonResponse(fixture()));
        await new Promise(resolve => setTimeout(resolve, 20));
        check(id('website-results').hidden && id('website-url').value === '', 'Stale response cannot repopulate cleared state');
        for (const status of [400, 413, 422, 429, 500]) {
            respond(() => ({ ok: false, status }));
            await submit();
            check(id('website-input-status').dataset.tone === 'error' && !id('website-analyze').disabled, 'HTTP error restores controls');
            check(id('website-results').hidden, 'HTTP error has no fabricated verdict');
        }
        respond(() => { throw new TypeError('Synthetic network failure'); });
        await submit();
        check(id('website-input-status').textContent.includes('Could not connect'), 'Network error copy');
        respond(() => ({ ok: true, status: 200, json: async () => { throw new SyntaxError('Synthetic malformed JSON'); } }));
        await submit();
        check(id('website-input-status').textContent.includes('unexpected response'), 'Malformed JSON safely rejected');
        respond(() => jsonResponse({ status: 'success', risk_label: 'safe' }));
        await submit();
        check(id('website-results').hidden, 'Incomplete response never renders safe');
        const originalTimeout = window.setTimeout;
        let observedTimeout = false;
        window.setTimeout = (callback, delay, ...args) => originalTimeout(callback, delay === 40000 ? (observedTimeout = true, 5) : delay, ...args);
        respond((_, options) => new Promise((_, reject) => options.signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')), { once: true })));
        await submit();
        window.setTimeout = originalTimeout;
        check(observedTimeout && id('website-input-status').textContent.includes('timed out'), 'Actual abort timeout handled without long test delay');
        check(!id('website-analyze').disabled && document.querySelector('.website-spinner').hidden, 'Timeout clears loading');
        Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { readText: async () => 'https://www.wikipedia.org/pasted' } });
        id('website-paste').click();
        await wait(() => !id('website-paste').disabled);
        check(id('website-url').value === 'https://www.wikipedia.org/pasted', 'Clipboard success populates exact link');
        Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { readText: async () => { throw new Error('Denied'); } } });
        id('website-paste').click();
        await wait(() => !id('website-paste').disabled);
        check(id('website-input-status').textContent.includes('Clipboard access is unavailable'), 'Clipboard denial has manual paste guidance');
        await show(fixture());
        const pdf = new Blob(['%PDF-1.4\nSynthetic report'], { type: 'application/pdf' });
        respond(() => ({ ok: true, status: 200, headers: new Headers({ 'Content-Type': 'application/pdf' }), blob: async () => pdf }));
        id('website-report').click();
        await wait(() => !id('website-report').disabled);
        check(downloads.length === 1 && downloads[0].name === 'qr-shield-website-report-17.pdf', 'Existing report download path creates PDF download');
        check(requests.at(-1).url.endsWith('/report/17') && requests.at(-1).options.headers.Authorization === 'Bearer synthetic-only', 'Report uses existing authenticated endpoint');
        respond(() => ({ ok: true, status: 200, headers: new Headers({ 'Content-Type': 'text/html' }), blob: async () => new Blob(['<html>error</html>']) }));
        id('website-report').click();
        await wait(() => !id('website-report').disabled);
        check(downloads.length === 1 && id('website-report-status').textContent.includes('Could not download'), 'HTML response cannot masquerade as PDF');
        respond(() => ({ ok: true, status: 200, headers: new Headers({ 'Content-Type': 'application/pdf' }), blob: async () => new Blob(['not a PDF']) }));
        id('website-report').click();
        await wait(() => !id('website-report').disabled);
        check(downloads.length === 1, 'Invalid PDF signature rejected');
        await show(fixture({ scan_id: null }));
        check(id('website-report').disabled, 'Unstored result has no misleading download');
        check(navigations === 0 && ![...document.querySelectorAll('#website-results a[href^="http"]')].some(link => link.href.startsWith('https://www.wikipedia.org/')), 'Never opens or links the submitted destination');
        const offlineVerdict = { code: 'unable_to_verify', title: 'Unable to Verify', explanation: 'Offline rules do not establish legitimacy.', action: 'Verify the address independently.' };
        const observation = (status, expiry = 60000) => ({ provider: 'Google Safe Browsing', status, reason: status === 'threat' ? 'Potential threat reported by the provider.' : 'No known match. This is not proof of safety.', threat_types: status === 'threat' ? ['SOCIAL_ENGINEERING'] : [], checked_at: new Date().toISOString(), cache_expires_at: new Date(Date.now() + expiry).toISOString(), verdict_expires_at: new Date(Date.now() + expiry).toISOString(), cached: false });
        await show(fixture({ live_reputation: { status: 'disabled', reason: 'Disabled by configuration.' }, website_verdict: offlineVerdict, offline_verdict: offlineVerdict }));
        check(id('website-analysis-mode').textContent.includes('Offline checks only'), 'Disabled live check has user-facing offline-only indicator');
        check(id('website-google-warning').hidden, 'Offline findings have no Google warning attribution');
        await show(fixture({ live_reputation: observation('clear'), website_verdict: { code: 'no_known_threats' }, offline_verdict: offlineVerdict, analysis_timestamp: '2026-10-25T12:00:00Z' }));
        check(id('website-verdict-title').textContent === 'No Known Threats Detected', 'Fresh completed no-match has qualified no-known-threat verdict');
        check(id('website-reputation-status').textContent === 'No known threat reported', 'Provider result remains separate');
        check(id('website-simple-checks').textContent.includes('No known threat reported') && !id('website-simple-checks').textContent.includes('Passed'), 'No threat-list match is never labeled as a passed safety check');
        check(id('website-reputation-data').textContent.includes('Google Safe Browsing') && id('website-reputation-data').textContent.includes('2026-10-25T12:00:00Z'), 'Provider and analysis timestamp rendered');
        check(id('website-google-warning').hidden, 'No-match does not attribute an offline warning to Google');
        check(document.querySelector('.website-reputation-limits').textContent.includes('does not prove safety'), 'Live no-match retains false-negative disclaimer');
        await show(fixture({ risk_label: 'unverified', risk_score: null, analysis_score: 0,
            analysis_score_status: 'available', analysis_risk_level: 'Low', ml_phishing_probability: null,
            overall_risk: overallRisk('low', 'LOW', 'NO KNOWN THREATS', 'safe',
                'Based on completed deterministic checks. No known threat was reported and no rule-based indicators were detected. This does not guarantee safety.',
                'Check the address and sender before sharing sensitive information.'),
            live_reputation: observation('clear'), website_verdict: { code: 'no_known_threats' }, unavailable_checks: ['ML verdict'] }));
        const redundantSafeExplanation = 'Based on completed deterministic checks. No known threat was reported and no rule-based indicators were detected. This does not guarantee safety.';
        check(id('website-verdict-label').hidden && id('website-verdict-title').classList.contains('is-visually-hidden')
            && id('website-verdict-title').textContent === 'LOW',
            'The redundant overall-risk and LOW headings are visually removed while classification remains accessible');
        check(id('website-analysis-score').textContent === '0' && id('website-analysis-score-out-of').textContent === '/100'
            && id('website-analysis-risk-level').textContent === 'Likely safe',
            'The score and risk category remain visible after removing the heading');
        check(!id('website-explanation') && !document.querySelector('.website-analysis-score-note'),
            'Low result contains no redundant risk explanation paragraphs');
        check(!id('website-technical-data').textContent.includes(redundantSafeExplanation)
            && id('website-technical-data').textContent.includes('Overall risk explanation')
            && id('website-technical-data').textContent.includes('unavailable checks remain listed separately')
            && id('website-reputation-data').textContent.includes('Google Safe Browsing')
            && id('website-reputation-status').textContent === 'No known threat reported',
            'Technical explanation and provider details remain available without the redundant disclaimer');
        check(id('website-technical-data').textContent.includes('Combined risk score') && id('website-technical-data').textContent.includes('Not calculated'),
            'Combined score stays unavailable separately from deterministic risk');
        await show(fixture({ risk_label: 'unverified', overall_risk: overallRisk('known_dangerous', 'HIGH', 'DANGEROUS', 'danger',
            'A known dangerous threat was reported by Google Safe Browsing.', 'Do not visit this address.'),
            live_reputation: observation('threat'), website_verdict: { code: 'known_dangerous' } }));
        check(id('website-verdict-title').textContent === 'HIGH' && id('website-verdict').dataset.tone === 'danger',
            'Deterministic high result uses danger presentation');
        await show(fixture({ risk_label: 'unverified', live_reputation: { status: 'disabled', reason: 'Not checked.' },
            overall_risk: overallRisk('inconclusive', 'INCONCLUSIVE', 'EVIDENCE UNAVAILABLE', 'neutral',
                'Important deterministic security evidence could not be completed. Unavailable checks have not passed.', 'Verify independently.') }));
        check(id('website-verdict-title').textContent === 'INCONCLUSIVE' && id('website-verdict').dataset.tone === 'neutral',
            'Unavailable evidence never falls through to LOW');
        const maliciousType = '<script>window.__websiteInjection=3</script>';
        await show(fixture({ live_reputation: { ...observation('threat'), threat_types: ['SOCIAL_ENGINEERING', maliciousType] }, website_verdict: { code: 'known_dangerous' }, offline_verdict: offlineVerdict }));
        check(id('website-verdict-label').textContent === 'Known Dangerous' && id('website-verdict').dataset.tone === 'danger', 'Known threat is prominent and qualified');
        check(!id('website-google-warning').hidden && id('website-google-warning').textContent.includes('Advisory provided by Google'), 'Google threat has required attribution');
        check(id('website-reputation-data').textContent.includes(maliciousType) && !id('website-reputation-data').querySelector('script'), 'Provider strings also render safely as text');
        check(id('website-google-warning').querySelector('a').href === 'https://safebrowsing.google.com/', 'Attribution uses fixed trusted advisory URL');
        await show(fixture({ risk_label: 'suspicious', live_reputation: observation('clear'), website_verdict: { code: 'suspicious' }, offline_verdict: { code: 'suspicious' } }));
        check(id('website-verdict-title').textContent.includes('Suspicious') && id('website-google-warning').hidden, 'No-match never overrides existing offline warning');
        await show(fixture({ live_reputation: { status: 'unavailable', reason: 'Threat check unavailable. Timeout.' }, website_verdict: offlineVerdict, offline_verdict: offlineVerdict }));
        check(id('website-verdict-title').textContent === 'Unable to Verify' && id('website-reputation-detail').textContent === 'Threat check unavailable. No safe result was reported.', 'Provider failures preserve honest unknown state without exposing raw error detail');
        check(id('website-simple-checks').textContent.includes('Threat check unavailable'), 'Simple view identifies the unavailable threat check');
        id('website-technical-view-btn').click();
        check(id('website-technical-data').textContent.includes('Threat check unavailable. Timeout.'), 'Technical view retains the sanitized provider reason');
        id('website-simple-view-btn').click();
        await show(fixture({ live_reputation: observation('threat', -1000), website_verdict: { code: 'known_dangerous' }, offline_verdict: offlineVerdict }));
        check(id('website-verdict-title').textContent === 'Unable to Verify' && id('website-google-warning').hidden, 'Expired provider match is never shown as a current Google warning');
        await show(fixture({ risk_label: 'unverified', overall_risk: overallRisk('low', 'LOW', 'NO KNOWN THREATS', 'safe',
            'Previously completed deterministic checks.', 'Previously safe action.'),
            live_reputation: observation('clear', -1000), website_verdict: { code: 'no_known_threats' } }));
        check(id('website-verdict-title').textContent === 'Unable to Verify' && id('website-verdict').dataset.tone === 'neutral',
            'Expired no-match evidence cannot leave a stale LOW result');
        check(id('website-technical-data').textContent.includes('Live reputation'),
            'Expired reputation is listed as unavailable in technical details');
        await show(fixture({ risk_label: 'unverified', overall_risk: overallRisk('known_dangerous', 'HIGH', 'DANGEROUS', 'danger',
            'Previously reported threat.', 'Previously dangerous action.'),
            live_reputation: observation('threat', -1000), website_verdict: { code: 'known_dangerous' }, offline_verdict: offlineVerdict }));
        check(id('website-verdict-title').textContent === 'Unable to Verify' && id('website-google-warning').hidden,
            'Expired threat evidence is no longer shown as current or dangerous');
        await show(fixture({ risk_label: 'suspicious', overall_risk: overallRisk('known_dangerous', 'HIGH', 'DANGEROUS', 'danger',
            'Previously reported threat.', 'Previously dangerous action.'), risk_breakdown: [{ name: 'Lookalike brand', category: 'domain' }],
            live_reputation: observation('threat', -1000), website_verdict: { code: 'known_dangerous' },
            offline_verdict: { code: 'suspicious' } }));
        check(id('website-verdict-title').textContent === 'MEDIUM' && id('website-verdict').dataset.tone === 'warning',
            'Rule-based warning remains after provider threat evidence expires');
        await show(fixture({ live_reputation: observation('threat', 150), website_verdict: { code: 'known_dangerous' }, offline_verdict: offlineVerdict }));
        const beforeExpiry = requests.length;
        await wait(() => id('website-google-warning').hidden);
        check(id('website-verdict-title').textContent === 'Unable to Verify' && requests.length === beforeExpiry, 'In-page expiry downgrades without automatic requests');
        await show(fixture({ live_reputation: { status: 'unexpected', reason: 'Malformed response' }, website_verdict: { code: 'no_known_threats' } }));
        check(id('website-results').hidden, 'Malformed reputation cannot produce a safe result');
        await show(fixture({ live_reputation: observation('clear'), website_verdict: { code: 'known_dangerous' } }));
        check(id('website-results').hidden, 'Conflicting reputation and verdict response is rejected');
        document.documentElement.dataset.websiteChecks = String(count);
        return count;
    } finally {
        window.open = oldOpen;
        HTMLAnchorElement.prototype.click = oldClick;
        if (oldClipboard) Object.defineProperty(navigator, 'clipboard', oldClipboard);
        else delete navigator.clipboard;
    }
};
