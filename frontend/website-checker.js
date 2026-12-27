(function () {
    'use strict';
    const byId = id => document.getElementById(id);
    const form = byId('website-form');
    if (!form) return;
    const api = window.QR_SHIELD_API_BASE || (location.hostname === 'localhost' || location.hostname === '127.0.0.1' || location.protocol === 'file:'
        ? 'http://127.0.0.1:8000' : 'https://aauc0ba9-fastapi-qr-shield-api.apps-2.websson.cloud');
    const input = byId('website-url');
    const analyzeButton = byId('website-analyze');
    const pasteButton = byId('website-paste');
    const reportButton = byId('website-report');
    const results = byId('website-results');
    const status = byId('website-input-status');
    let sequence = 0;
    let pending = false;
    let controller = null;
    let reportController = null;
    let scanId = null;
    let expiryTimer = null;

    function token() {
        try { return localStorage.getItem('access_token'); } catch (_) { return null; }
    }
    function expired() {
        try { localStorage.removeItem('access_token'); } catch (_) { /* Session already unavailable. */ }
        location.href = 'login.html';
    }
    if (!token()) {
        location.href = 'login.html';
        return;
    }
    byId('website-logout').addEventListener('click', expired);

    function message(text, error = false) {
        status.textContent = text;
        status.dataset.tone = error ? 'error' : 'neutral';
    }
    const query = new URLSearchParams(location.search);
    const controlledDemoUrl = 'http://paypal-account-security.example/verify/login';
    const demoUrl = query.get('demo_url');
    let controlledDemoFlow = false;
    const demoUrls = {
        safe: 'https://www.google.com/',
        suspicious: 'http://example.com/login'
    };
    if (demoUrl !== null) {
        // URLSearchParams safely decodes the query value; accept only this local demo fixture.
        if (demoUrl === controlledDemoUrl && !validate(demoUrl)) {
            input.value = demoUrl;
            controlledDemoFlow = true;
            message('Controlled Phishing Simulation / Local Demo. This reserved .example URL is only prefilled; no check runs until you select Analyze Website.');
        } else {
            message('The controlled demo URL is invalid. No website has been checked.', true);
        }
    } else {
        const demoScenario = query.get('demoScenario');
        if (Object.prototype.hasOwnProperty.call(demoUrls, demoScenario)) {
            input.value = demoUrls[demoScenario];
            message('Demo Scenario: ' + (demoScenario === 'safe' ? 'Safe HTTPS example' : 'Suspicious HTTP example') +
                '. Review the controlled URL, then select Analyze Website to run QR Shield’s existing checks.');
        }
    }
    function busy(value) {
        pending = value;
        analyzeButton.disabled = value;
        pasteButton.disabled = value;
        input.readOnly = value;
        form.setAttribute('aria-busy', String(value));
        analyzeButton.querySelector('.website-spinner').hidden = !value;
        byId('website-analyze-label').textContent = value ? 'Analyzing Website…' : 'Analyze Website';
    }
    function node(tag, text, className) {
        const element = document.createElement(tag);
        if (text !== undefined && text !== null) element.textContent = String(text);
        if (className) element.className = className;
        return element;
    }
    function validate(value) {
        if (!value) return 'Enter a website link to analyze.';
        if (value.length > 8192) return 'This website link is too long. Use 8,192 characters or fewer.';
        if (/[\u0000-\u0020\u007f]/.test(value) || value.includes('\\')) return 'Enter a valid website link without spaces or control characters.';
        try {
            const candidate = /^[a-z][a-z0-9+.-]*:/i.test(value) ? value : 'https://' + value;
            const url = new URL(candidate);
            if (!['http:', 'https:'].includes(url.protocol) || !url.hostname || url.username || url.password) return 'Use an HTTP or HTTPS website link without embedded credentials.';
        } catch (_) { return 'Enter a valid HTTP or HTTPS website link.'; }
        return null;
    }
    function createControlledDemoResult(url) {
        const indicators = [
            ['HTTP instead of HTTPS', 'The synthetic URL uses unencrypted HTTP; no connection was made.'],
            ['Brand impersonation / brand-like hostname', 'The hostname combines a PayPal-like brand name with the reserved .example domain; it does not identify a real PayPal site.'],
            ['Account/security verification context', 'The hostname and path use account, security, and verification language as a simulated lure.'],
            ['Login/credential collection path', 'The /verify/login path represents a simulated credential-entry destination; no page was opened.'],
            ['Suspicious URL structure', 'Brand-like wording combined with account and login terms is shown as an illustrative phishing pattern.']
        ].map(([name, reason]) => ({ name, reason }));
        const networkChecks = [
            'DNS lookup', 'HTTP request', 'HTTPS certificate', 'Redirect analysis',
            'Domain registration / RDAP', 'Google Safe Browsing'
        ];
        return {
            status: 'success',
            submitted_url: url,
            normalized_url: url,
            domain: 'paypal-account-security.example',
            risk_label: 'unsafe',
            risk_score: null,
            rule_score: null,
            risk_score_reason: 'No score was calculated for this controlled simulation.',
            explanation: 'Controlled simulation only; no real website was checked. The illustrative indicators are: HTTP instead of HTTPS, a brand-like hostname, account/security verification context, a login/credential collection path, and suspicious URL structure.',
            recommended_action: 'Do not visit this simulated address or enter credentials. It is a controlled demonstration only.',
            analysis_timestamp: new Date().toISOString(),
            live_reputation: {
                status: 'disabled',
                provider: 'Not queried',
                reason: 'No reputation request was made for this controlled simulation.'
            },
            domain_registration: {
                status: 'not_applicable',
                reason: 'The reserved .example domain was not looked up.'
            },
            ml_status: 'excluded',
            ml_note: 'Experimental ML was not used. No score was generated for this simulation.',
            risk_breakdown: indicators.map(item => ({
                source: 'controlled_demo', category: 'phishing', name: item.name, reason: item.reason
            })),
            security_checks: [
                ...indicators.map(item => ({ name: item.name, status: 'warning', detail: item.reason })),
                ...networkChecks.map(name => ({
                    name, status: 'not_checked',
                    detail: 'Not performed for the controlled demo; no DNS or network request was made.'
                })),
                { name: 'Experimental ML', status: 'not_checked', detail: 'Not used for this controlled simulation.' }
            ],
            unavailable_checks: [...networkChecks, 'Experimental ML']
        };
    }
    function addDetail(list, label, value) {
        list.append(node('dt', label), node('dd', value === null || value === undefined || value === '' ? 'Not available' : value));
    }
    function expiredOverallRisk(data) {
        const existing = data.overall_risk;
        if (existing && ['suspicious', 'integrity_review', 'inconclusive'].includes(existing.code)) return existing;
        const hasRuleWarning = data.offline_verdict?.code === 'suspicious' ||
            ['suspicious', 'unsafe'].includes(String(data.risk_label || '').toLowerCase()) ||
            (Array.isArray(data.risk_breakdown) && data.risk_breakdown.some(item => item && item.category !== 'transport' &&
                !['HTTP Connection', 'HTTPS Downgrade Redirect', 'HTTPS Validation Failed'].includes(item.name)));
        return hasRuleWarning
            ? { code: 'suspicious', level: 'MEDIUM', label: 'SUSPICIOUS', tone: 'warning',
                explanation: 'Rule-based security indicators require review. These indicators are not proof of phishing.',
                action: "Don't enter passwords or payment details. Verify the website independently." }
            : { code: 'inconclusive', level: 'INCONCLUSIVE', label: 'EVIDENCE UNAVAILABLE', tone: 'neutral',
                explanation: 'The live reputation result has expired. Unavailable checks have not passed.',
                action: 'Verify the address and sender independently before logging in, paying, or sharing information.' };
    }
    function setWebsiteResultView(view) {
        const technical = view === 'technical';
        results.dataset.resultView = technical ? 'technical' : 'simple';
        byId('website-simple-view-btn').setAttribute('aria-pressed', String(!technical));
        byId('website-technical-view-btn').setAttribute('aria-pressed', String(technical));
        results.querySelector('.website-technical').open = technical;
    }
    function checkLabel(name) {
        return ({
            'URL structure': 'Address format',
            'Hostname and registered domain': 'Website address',
            'Brand impersonation': 'Brand pattern',
            'URL scheme': 'Connection type',
            'Domain registration / RDAP': 'Domain information',
            'Destination DNS resolution': 'Destination lookup',
            'TLS certificate verification': 'HTTPS certificate',
            'Google Safe Browsing': 'Known threat check',
            'Redirect destination': 'Redirect analysis'
        })[name] || name;
    }
    function getDomainRegistration(data) {
        const primary = data.domain_registration && typeof data.domain_registration === 'object' ? data.domain_registration : null;
        const explained = data.score_explanation?.domain_registration && typeof data.score_explanation.domain_registration === 'object'
            ? data.score_explanation.domain_registration : null;
        const candidates = [primary, explained].filter(Boolean);
        const hasValues = value => Object.values(value).some(item => item !== null && item !== undefined && item !== '');
        return candidates.find(value => String(value.status || '').toLowerCase() === 'available')
            || candidates.find(hasValues) || {};
    }
    function domainRegistrationSummary(data, registration) {
        const details = [];
        const addText = (label, value) => {
            if (typeof value === 'string' && value.trim()) details.push(label + ': ' + value.trim());
        };
        addText('Registered domain', registration.registered_domain || data.registered_domain);
        addText('Registrar', registration.registrar);
        addText('Registration date', registration.registration_date);
        const ageValue = registration.domain_age_days ?? data.domain_age_days;
        const age = typeof ageValue === 'number' ? ageValue : typeof ageValue === 'string' && ageValue.trim() ? Number(ageValue) : NaN;
        if (Number.isSafeInteger(age) && age >= 0) details.push('Domain age: ' + age + ' days at lookup');
        addText('Expires', registration.expiration_date);
        return details.join(' | ');
    }
    function renderSimpleChecks(data, reputation, state, controlledDemo = false) {
        const list = byId('website-simple-checks');
        list.replaceChildren();
        const registration = getDomainRegistration(data);
        const registrationAvailable = String(registration.status || '').toLowerCase() === 'available';
        const add = (label, value, tone, detail) => {
            const row = node('li');
            const icon = node('span', null, 'result-check-icon');
            icon.dataset.status = tone;
            icon.setAttribute('aria-hidden', 'true');
            const name = node('strong', label);
            const copy = node('span', null, 'result-check-copy');
            copy.append(name);
            const badge = node('span', value, 'website-check-status result-status-chip');
            badge.dataset.status = tone;
            row.append(icon, copy, badge);
            if (detail) copy.append(node('small', detail, 'website-simple-check-detail'));
            list.append(row);
        };
        const labels = new Set();
        const addOnce = (...args) => {
            if (labels.has(args[0])) return;
            labels.add(args[0]);
            add(...args);
        };
        const statusCopy = status => ({
            available: ['Registration data available', 'checked'],
            checked: ['Checked', 'checked'], performed: ['Completed', 'checked'],
            completed: ['Completed', 'checked'], verified: ['Passed', 'passed'], passed: ['Passed', 'passed'],
            clear: ['No known threat reported', 'checked'], not_applicable: ['Not applicable', 'neutral'],
            blocked: ['Not checked', 'not_checked'], warning: ['Warning found', 'warning'],
            failed: ['Failed', 'failed'], threat: ['Threat detected', 'threat'],
            unavailable: ['Unavailable', 'unavailable'], not_checked: ['Not checked', 'not_checked'],
            disabled: ['Not checked', 'not_checked'], not_performed: ['Not checked', 'not_checked']
        })[String(status || '').toLowerCase()] || ['Unavailable', 'unavailable'];
        data.security_checks.forEach(item => {
            if (/\bml\b|machine learning/i.test(item.name)) return;
            const checkStatus = String(item.status).toLowerCase();
            const isRegistrationCheck = item.name === 'Domain registration / RDAP';
            let [value, tone] = statusCopy(item.status);
            if (isRegistrationCheck && registrationAvailable
                && ['unavailable', 'not_checked', 'blocked', 'disabled'].includes(checkStatus)) {
                [value, tone] = ['Registration data available', 'checked'];
            }
            const displayedValue = isRegistrationCheck && registrationAvailable
                ? value
                : item.name === 'Domain registration / RDAP' && checkStatus === 'unavailable'
                ? 'Unavailable'
                : item.name === 'Google Safe Browsing' && checkStatus === 'unavailable'
                    ? 'Unavailable' : value;
            const detail = checkStatus === 'blocked'
                ? 'Not checked because this destination is restricted by security policy.'
                : isRegistrationCheck && registrationAvailable
                ? domainRegistrationSummary(data, registration)
                : ['unavailable', 'not_checked', 'not_performed', 'blocked', 'failed'].includes(checkStatus) ? item.detail : '';
            addOnce(checkLabel(item.name), displayedValue, tone,
                detail);
        });
        if (registration.status) {
            addOnce('Domain information', registrationAvailable ? 'Registration data available'
                : String(registration.status).toLowerCase() === 'not_applicable' ? 'Not applicable'
                : ['blocked', 'disabled', 'not_checked', 'not_performed'].includes(String(registration.status).toLowerCase()) ? 'Not checked' : 'Unavailable',
                registrationAvailable ? 'checked' : String(registration.status).toLowerCase() === 'not_applicable' ? 'neutral'
                    : ['blocked', 'disabled', 'not_checked', 'not_performed'].includes(String(registration.status).toLowerCase()) ? 'not_checked' : 'unavailable',
                registrationAvailable ? domainRegistrationSummary(data, registration)
                    : String(registration.status).toLowerCase() === 'blocked'
                        ? 'Not checked because this destination is restricted by security policy.' : registration.reason || '');
        }
        const reputationStatus = state;
        const reputationCopy = {
            threat: ['Threat reported', 'threat'], clear: ['No known threat reported', 'checked'],
            disabled: ['Not checked', 'not_checked'], unavailable: ['Unavailable', 'unavailable']
        }[reputationStatus];
        if (reputationCopy) addOnce('Known threat check', reputationCopy[0], reputationCopy[1],
            state === 'unavailable' ? 'Threat check unavailable. No safe result was reported.' : reputation.provider || '');
        else if (data.unavailable_checks.some(item => /live reputation/i.test(item))) addOnce('Known threat check', 'Unavailable', 'unavailable');
        const findings = Array.isArray(data.risk_breakdown) ? data.risk_breakdown
            .filter(item => item && typeof item.name === 'string').map(item => item.name) : [];
        addOnce(controlledDemo ? 'Simulation indicators' : 'Address warning signs',
            controlledDemo ? 'Illustrative indicators' : findings.length ? 'Warning signs found' : 'None reported by available checks',
            controlledDemo || findings.length ? 'warning' : 'checked', findings.join(', '));
        byId('website-simple-message').textContent = controlledDemo
            ? 'This is a controlled phishing simulation. The indicators below are illustrative and are not findings from live URL analysis.'
            : 'The statuses below distinguish completed, not-checked, unavailable and not-applicable checks.' +
                (typeof data.analysis_score === 'number' && Number.isFinite(data.analysis_score)
                    && data.analysis_score_status === 'available'
                    ? ' The analysis score reflects evidence from completed checks only and does not guarantee safety.'
                    : ' A completed check does not guarantee safety.');
        return findings;
    }
    function simpleExplanation(code, findings, reputationStatus) {
        if (code === 'unable_to_verify' || code === 'unverified') return "We couldn't complete all security checks for this address.";
        if (code === 'known_dangerous') return 'The threat check reported a known warning for this address. Verify it before continuing.';
        if (code === 'suspicious' || code === 'unsafe' || findings.length) return 'This address has warning signs. Verify it independently before sharing passwords or payment details.';
        if (code === 'no_known_threats' || code === 'safe') return reputationStatus === 'clear'
            ? 'No known threat was reported. A new or unlisted threat may be missed.'
            : "We couldn't complete all security checks for this address.";
        return 'Some warning signs may be present. Verify the address and sender before continuing.';
    }
    function render(data, focus = true, controlledDemo = false) {
        const requestedView = focus ? 'simple' : (results.dataset.resultView === 'technical' ? 'technical' : 'simple');
        if (expiryTimer !== null) clearTimeout(expiryTimer);
        expiryTimer = null;
        const verdicts = {
            safe: { label: 'Assessment', title: 'No Known Threats Detected', tone: 'safe', symbol: 'm8 12 3 3 5-6' },
            suspicious: { label: 'Suspicious', title: 'Suspicious — Proceed with Caution', tone: 'warning', symbol: 'M12 8v5m0 3h.01' },
            unsafe: { label: 'High risk', title: 'High Risk', tone: 'danger', symbol: 'M12 8v5m0 3h.01' },
            unverified: { label: 'Unable to Verify', title: 'Unable to Verify', tone: 'neutral', symbol: 'M9.5 9a2.5 2.5 0 1 1 4.4 1.6c-.9.5-1.9.9-1.9 2.4m0 3h.01' }
        };
        let reputation = data.live_reputation || { status: 'disabled', reason: 'Live reputation was not checked.' };
        let reputationExpired = false;
        const expires = Date.parse(reputation.verdict_expires_at);
        if (['threat', 'clear'].includes(reputation.status) && (!Number.isFinite(expires) || expires <= Date.now())) {
            reputationExpired = true;
            const expiredThreat = reputation.status === 'threat';
            reputation = { status: 'unavailable', reason: 'The reputation observation has expired. Analyze the website again for a current result.' };
            const offline = data.offline_verdict || { code: data.risk_label === 'suspicious' ? 'suspicious' : 'unable_to_verify' };
            const unavailable = Array.isArray(data.unavailable_checks) ? data.unavailable_checks : [];
            data = { ...data, overall_risk: expiredOverallRisk(data), unavailable_checks: [...new Set([...unavailable, 'Live reputation'])],
                security_checks: Array.isArray(data.security_checks) ? data.security_checks.map(item =>
                    item && item.name === 'Google Safe Browsing'
                        ? { ...item, status: 'unavailable', detail: reputation.reason } : item) : data.security_checks,
                ...(expiredThreat ? { analysis_score: null, analysis_score_status: 'unavailable',
                    analysis_risk_level: 'Unavailable',
                    analysis_score_reason: 'The Safe Browsing threat observation expired; the previous analysis score is no longer current.' } : {}),
                website_verdict: offline, explanation: offline?.explanation || 'Reputation evidence has expired. The available offline rules do not verify website legitimacy.',
                recommended_action: offline?.action || "Verify the address and sender before logging in or paying." };
        }
        const state = ['threat', 'clear', 'unavailable', 'disabled'].includes(reputation.status) ? reputation.status : 'unavailable';
        const registration = getDomainRegistration(data);
        const registrationAvailable = String(registration.status || '').toLowerCase() === 'available';
        if (Array.isArray(data.security_checks)) {
            const currentStatus = state === 'disabled' ? 'not_checked' : state;
            data = { ...data, security_checks: data.security_checks.map(item =>
                item && item.name === 'Google Safe Browsing'
                    ? { ...item, status: currentStatus,
                        detail: state === 'unavailable' ? reputation.reason : item.detail }
                    : item) };
        }
        const fallbackCode = data.risk_label === 'safe' && state !== 'clear' ? 'unable_to_verify' : data.risk_label;
        const resultCode = data.website_verdict?.code || fallbackCode;
        const liveVerdicts = {
            known_dangerous: { label: 'Known Dangerous', title: 'High Risk', tone: 'danger', symbol: 'M12 8v5m0 3h.01' },
            no_known_threats: { label: 'Live reputation + offline rules', title: 'No Known Threats Detected', tone: 'safe', symbol: 'm8 12 3 3 5-6' },
            suspicious: { ...verdicts.suspicious, title: 'Suspicious — Proceed with Caution' },
            unable_to_verify: verdicts.unverified
        };
        const overallRisk = data.overall_risk && typeof data.overall_risk === 'object'
            && ['known_dangerous', 'suspicious', 'integrity_review', 'transport_warning', 'inconclusive', 'low'].includes(data.overall_risk.code)
            ? data.overall_risk : null;
        const overallSymbols = {
            safe: 'm8 12 3 3 5-6', warning: 'M12 8v5m0 3h.01',
            danger: 'M12 8v5m0 3h.01', neutral: 'M9.5 9a2.5 2.5 0 1 1 4.4 1.6c-.9.5-1.9.9-1.9 2.4m0 3h.01'
        };
        const verdict = controlledDemo
            ? { label: 'Controlled Phishing Simulation / Local Demo', title: 'UNSAFE — CONTROLLED DEMO',
                tone: 'danger', symbol: 'M12 8v5m0 3h.01' }
            : overallRisk
                ? { label: reputationExpired && overallRisk.code === 'inconclusive' ? 'Unable to Verify' : 'Overall Risk · ' + overallRisk.label,
                    title: reputationExpired && overallRisk.code === 'inconclusive' ? 'Unable to Verify' : overallRisk.level,
                    tone: overallRisk.tone, symbol: overallSymbols[overallRisk.tone] || overallSymbols.neutral }
                : liveVerdicts[resultCode] || verdicts[data.risk_label] || verdicts.unverified;
        byId('website-verdict').dataset.tone = verdict.tone;
        const verdictLabel = byId('website-verdict-label');
        const lowRiskSummary = overallRisk?.code === 'low';
        verdictLabel.hidden = lowRiskSummary;
        verdictLabel.textContent = verdict.label;
        const verdictTitle = byId('website-verdict-title');
        verdictTitle.classList.toggle('is-visually-hidden', lowRiskSummary);
        verdictTitle.textContent = verdict.title;
        byId('website-verdict-symbol').setAttribute('d', verdict.symbol);
        const recommendedAction = ({
            safe: 'No known security threats detected. You may proceed with caution.',
            warning: 'Suspicious indicators detected. Avoid proceeding until the concerns are resolved.',
            danger: 'Potential security threat detected. Do not proceed.',
            neutral: 'Unable to complete verification. Treat this destination with caution.'
        })[verdict.tone] || 'Unable to complete verification. Treat this destination with caution.';
        byId('website-action').textContent = recommendedAction;
        byId('website-normalized-url').textContent = data.normalized_url;
        byId('website-ml-note').textContent = data.ml_note || 'ML output is unavailable and is not used in this verdict.';

        const rawAnalysisScore = data.analysis_score;
        const validAnalysisScore = data.analysis_score_status === 'available'
            && typeof rawAnalysisScore === 'number' && Number.isFinite(rawAnalysisScore)
            && rawAnalysisScore >= 0 && rawAnalysisScore <= 100;
        const scoreBandFromValue = validAnalysisScore
            ? rawAnalysisScore < 20 ? 'safe' : rawAnalysisScore < 40 ? 'moderate'
                : rawAnalysisScore < 60 ? 'elevated' : rawAnalysisScore < 80 ? 'high' : 'critical'
            : 'unavailable';
        const bandFromRiskLevel = {
            low: 'safe', moderate: 'moderate', elevated: 'elevated', high: 'high', critical: 'critical'
        };
        const analysisRiskLevel = typeof data.analysis_risk_level === 'string' ? data.analysis_risk_level.trim().toLowerCase() : '';
        const scoreBand = validAnalysisScore ? bandFromRiskLevel[analysisRiskLevel] || scoreBandFromValue : 'unavailable';
        const scoreClassifications = {
            safe: 'Likely safe',
            moderate: 'Moderate risk',
            elevated: 'Elevated risk',
            high: 'High risk',
            critical: 'Critical risk'
        };
        const scoreClassification = scoreClassifications[scoreBand];
        const analysisLevel = scoreClassification;
        const scoreIndicator = byId('website-analysis-score-indicator');
        scoreIndicator.dataset.band = scoreBand;
        byId('website-analysis-score').textContent = validAnalysisScore ? String(rawAnalysisScore) : 'Unavailable';
        byId('website-analysis-score-out-of').textContent = validAnalysisScore ? '/100' : '';
        byId('website-analysis-risk-level').textContent = validAnalysisScore
            ? scoreClassification : 'Risk classification unavailable';
        const scoreProgress = byId('website-analysis-score-progress');
        const scoreCircumference = 263.8938;
        scoreProgress.setAttribute('stroke-dashoffset', String(scoreCircumference));
        if (validAnalysisScore) {
            window.requestAnimationFrame(() => {
                scoreProgress.setAttribute('stroke-dashoffset', String(scoreCircumference * (1 - rawAnalysisScore / 100)));
            });
        }
        scoreIndicator.setAttribute('aria-label', validAnalysisScore
            ? 'Risk Score: ' + rawAnalysisScore + ' out of 100. ' + scoreClassification + '.'
            : 'Risk Score unavailable. Risk classification unavailable.');

        byId('website-analysis-mode').textContent = controlledDemo ? 'Controlled demo · no network checks' : state === 'disabled' ? 'Offline checks only' : state === 'unavailable' ? 'Live threat check: Unavailable' : 'Live threat check completed';
        const providerStatus = byId('website-reputation-status');
        providerStatus.textContent = { threat: 'Threat reported', clear: 'No known threat reported', disabled: 'Not checked', unavailable: 'Unavailable' }[state];
        providerStatus.dataset.status = state;
        byId('website-reputation-detail').textContent = {
            threat: 'A known threat-list match was reported. This may indicate risk.',
            clear: 'No known threat was reported. This does not confirm legitimacy or guarantee safety.',
            disabled: 'The live threat check was not run.',
            unavailable: 'Threat check unavailable. No safe result was reported.'
        }[state];
        const providerDetails = byId('website-reputation-data');
        providerDetails.replaceChildren();
        addDetail(providerDetails, 'Provider', reputation.provider || 'Google Safe Browsing');
        addDetail(providerDetails, 'Analysis timestamp', data.analysis_timestamp);
        addDetail(providerDetails, 'Provider checked at', reputation.checked_at || 'Not checked');
        addDetail(providerDetails, 'Observation', reputation.cached ? 'Cached provider result' : ['threat', 'clear'].includes(state) ? 'New provider result' : 'No completed live check');
        if (state === 'threat') addDetail(providerDetails, 'Reported categories', (reputation.threat_types || []).join(', '));
        byId('website-google-warning').hidden = state !== 'threat';

        const findingsForSimple = renderSimpleChecks(data, reputation, state, controlledDemo);
        const resultExplanation = overallRisk?.code === 'low'
            ? 'Completed deterministic checks returned ' + overallRisk.level + '; unavailable checks remain listed separately.'
            : overallRisk?.explanation || simpleExplanation(resultCode, findingsForSimple, state);
        const findingsNote = byId('website-findings-note');
        if (findingsNote) findingsNote.textContent = controlledDemo
            ? 'Synthetic scenario indicators only; these are not results from live URL analysis.'
            : 'Rule-based evidence from the submitted address.';

        const findings = byId('website-findings');
        findings.replaceChildren();
        if (!data.risk_breakdown.length) {
            findings.append(node('p', 'No rule-based warning signs were detected in this address. This does not verify the website or its owner.', 'website-no-findings'));
        }
        data.risk_breakdown.forEach(item => {
            const card = node('article', null, 'website-finding');
            card.append(node('h4', item.name || 'Security finding'));
            if (typeof item.points === 'number' && Number.isFinite(item.points)) card.append(node('span', item.points + ' rule-based points', 'website-finding-points'));
            if (typeof item.reason === 'string') card.append(node('p', item.reason));
            findings.append(card);
        });

        const checks = byId('website-checks');
        checks.replaceChildren();
        data.security_checks.forEach(item => {
            const row = node('li');
            const heading = node('div', null, 'website-check-heading');
            const rawStatus = String(item.status || '').toLowerCase();
            const isRegistrationCheck = item.name === 'Domain registration / RDAP';
            const status = isRegistrationCheck && registrationAvailable
                && ['unavailable', 'not_checked', 'blocked', 'disabled'].includes(rawStatus) ? 'available' : rawStatus;
            const state = ['available', 'checked', 'performed', 'passed', 'completed', 'verified', 'clear'].includes(status) ? 'checked'
                : status === 'not_applicable' ? 'neutral'
                : ['blocked', 'not_checked', 'disabled', 'not_performed'].includes(status) ? 'not_checked'
                : status === 'warning' ? 'warning' : status === 'failed' ? 'failed' : status === 'threat' ? 'threat' : 'unavailable';
            const icon = node('span', null, 'result-check-icon');
            icon.dataset.status = state === 'checked' ? 'passed' : state;
            icon.setAttribute('aria-hidden', 'true');
            const label = ['blocked', 'not_checked', 'disabled', 'not_performed'].includes(status) ? 'Not checked'
                : status === 'unavailable' ? 'Unavailable'
                : status === 'failed' ? 'Failed'
                : status === 'threat' ? 'Threat detected'
                : status === 'clear' ? 'No known threat reported'
                : status === 'available' ? (item.name === 'Domain registration / RDAP' ? 'Registration data available' : 'Data available')
                : status === 'not_applicable' ? 'Not applicable'
                : state === 'neutral' ? 'Not applicable'
                : status === 'passed' || status === 'verified' ? 'Passed'
                : status === 'warning' ? 'Warning found'
                : state === 'checked' ? (item.name === 'Domain registration / RDAP' ? 'RDAP completed' : 'Check completed')
                : state === 'warning' ? 'Warning found' : 'Unavailable';
            const badge = node('span', label, 'website-check-status result-status-chip');
            badge.dataset.status = state;
            heading.append(icon, node('strong', item.name), badge);
            row.append(heading);
            const checkDetail = status === 'blocked'
                ? 'Not checked because this destination is restricted by security policy.'
                : isRegistrationCheck && registrationAvailable ? domainRegistrationSummary(data, registration) : item.detail;
            if (typeof checkDetail === 'string' && checkDetail) row.append(node('p', checkDetail));
            checks.append(row);
        });
        if (!data.security_checks.length) checks.append(node('li', 'No check details are available.'));

        const technical = byId('website-technical-data');
        technical.replaceChildren();
        addDetail(technical, 'Submitted URL', data.submitted_url);
        addDetail(technical, 'Normalized URL', data.normalized_url);
        addDetail(technical, 'Hostname', data.domain);
        addDetail(technical, 'Registered domain', registration.registered_domain || data.registered_domain);
        let scheme = 'Not available';
        try { scheme = new URL(data.normalized_url).protocol.replace(':', '').toUpperCase(); } catch (_) { /* Display no invented scheme. */ }
        addDetail(technical, 'URL scheme', scheme);
        addDetail(technical, 'Source', 'Website Link');
        addDetail(technical, 'Analysis explanation', data.explanation);
        addDetail(technical, 'Recommended action', recommendedAction);
        addDetail(technical, 'Deterministic overall risk', overallRisk ? overallRisk.level + ' — ' + overallRisk.label : 'Unavailable');
        addDetail(technical, 'Overall risk explanation', overallRisk ? resultExplanation : 'No deterministic overall-risk classification was returned.');
        addDetail(technical, 'Live reputation response', reputation.reason);
        addDetail(technical, 'Overall analysis score', validAnalysisScore
            ? rawAnalysisScore + ' / 100 — ' + (analysisLevel || 'Risk level unavailable') : 'Unavailable');
        addDetail(technical, 'Analysis score explanation', data.analysis_score_reason || 'The score uses available rule findings and ML only when that model ran. Unavailable checks are not treated as passes.');
        const confidenceBasis = data.analysis_confidence_basis && typeof data.analysis_confidence_basis === 'object'
            ? data.analysis_confidence_basis : {};
        addDetail(technical, 'Analysis confidence', Number.isInteger(data.analysis_confidence)
            && data.analysis_confidence >= 0 && data.analysis_confidence <= 100 ? data.analysis_confidence + '%' : 'Unavailable');
        addDetail(technical, 'Completed checks', Number.isInteger(confidenceBasis.completed_checks) ? confidenceBasis.completed_checks : 'Unavailable');
        addDetail(technical, 'Unavailable or not-checked checks', Number.isInteger(confidenceBasis.unavailable_checks) ? confidenceBasis.unavailable_checks : 'Unavailable');
        addDetail(technical, 'Confidence calculation', 'Completed checks divided by completed plus unavailable or not-checked checks. Neither unavailable nor not-checked checks are counted as passed.');
        const validScore = typeof data.risk_score === 'number' && Number.isFinite(data.risk_score) && data.risk_score >= 0 && data.risk_score <= 100;
        addDetail(technical, 'Combined risk score', validScore ? data.risk_score + ' / 100' : 'Not calculated — unavailable.');
        addDetail(technical, 'Scoring status', validScore ? 'Available — heuristic, not a probability' : 'Unavailable');
        addDetail(technical, 'Scoring explanation', typeof data.risk_score_reason === 'string' ? data.risk_score_reason : 'The existing combined score is not replaced when experimental ML is excluded. Missing checks have not passed.');
        addDetail(technical, 'Rule-based points (performed checks only)', typeof data.rule_score === 'number' && Number.isFinite(data.rule_score) && data.rule_score >= 0 ? data.rule_score : 'Unavailable');
        addDetail(technical, 'Registrar', registration.registrar);
        addDetail(technical, 'Registration date (UTC)', registration.registration_date);
        const domainAge = registration.domain_age_days ?? data.domain_age_days;
        const validDomainAge = typeof domainAge === 'number' ? Number.isSafeInteger(domainAge) && domainAge >= 0
            : typeof domainAge === 'string' && /^\d+$/.test(domainAge) && Number.isSafeInteger(Number(domainAge));
        addDetail(technical, 'Domain age', validDomainAge ? Number(domainAge) + ' days at lookup' : 'Unavailable');
        addDetail(technical, 'Expiration date (UTC)', registration.expiration_date);
        addDetail(technical, 'RDAP lookup status', ({available:'Registration data available',blocked:'Not checked',disabled:'Not checked',not_checked:'Not checked',not_performed:'Not checked',unavailable:'Unavailable',not_applicable:'Not applicable'})[registration.status] || 'Not recorded / unavailable');
        addDetail(technical, 'RDAP details', registration.status === 'blocked'
            ? 'Not checked because this destination is restricted by security policy.'
            : typeof registration.reason === 'string' ? registration.reason : 'No reliable registration lookup was recorded.');
        addDetail(technical, 'Registration lookup time', registration.checked_at);
        addDetail(technical, 'Registration privacy and limitations', 'Only the registered domain is sent to a trusted registration service, not the URL path or query. Domain age does not prove safety; a new domain is not automatically malicious.');
        addDetail(technical, 'Experimental ML', data.ml_note || 'Not used in this assessment.');
        const technicalStatusChecks = Array.isArray(data.security_checks) ? data.security_checks : [];
        const technicalNotChecked = technicalStatusChecks.filter(item => item && ['blocked', 'not_checked', 'not_performed', 'disabled'].includes(String(item.status || '').toLowerCase())).map(item => item.name);
        const technicalUnavailable = technicalStatusChecks.filter(item => item && String(item.status || '').toLowerCase() === 'unavailable').map(item => item.name);
        addDetail(technical, 'Not checked', technicalNotChecked.length ? technicalNotChecked.join(', ') : 'None reported');
        addDetail(technical, 'Unavailable checks', technicalUnavailable.length ? technicalUnavailable.join(', ') : 'None reported');
        setWebsiteResultView(requestedView);
        const simpleChecks = byId('website-simple-checks');
        const renderedChecks = Array.from(simpleChecks.querySelectorAll(':scope > li'));
        const statusOf = row => row.querySelector('.website-check-status')?.dataset.status || 'unavailable';
        const notCheckedCount = renderedChecks.filter(row => statusOf(row) === 'not_checked').length;
        const unavailableCount = renderedChecks.filter(row => statusOf(row) === 'unavailable').length;
        const notApplicableCount = renderedChecks.filter(row => statusOf(row) === 'neutral').length;
        const completedCount = renderedChecks.filter(row => ['checked', 'passed', 'warning', 'failed', 'threat'].includes(statusOf(row))).length;
        const warningCount = renderedChecks.filter(row => row.querySelector('[data-status="warning"], [data-status="failed"], [data-status="threat"]')).length;
        const uncertainty = byId('website-simple-uncertainty');
        const hasIncompleteChecks = notCheckedCount > 0 || unavailableCount > 0;
        uncertainty.hidden = !controlledDemo && !hasIncompleteChecks;
        uncertainty.textContent = controlledDemo
            ? 'DNS, reputation, TLS, redirect, and RDAP checks were not performed for this controlled demo.'
            : [
                notCheckedCount ? 'Some checks were not checked. Not checked does not mean passed.' : '',
                unavailableCount ? 'Some checks were not available. Unavailable checks have not passed.' : ''
            ].filter(Boolean).join(' ');
        const summary = node('div', null, 'result-summary-chips');
        [
            completedCount + ' checks completed',
            notCheckedCount + ' not checked',
            unavailableCount + ' unavailable',
            notApplicableCount + ' not applicable',
            warningCount + ' warnings'
        ].forEach(text => summary.append(node('span', text, 'result-summary-chip')));
        const address = results.querySelector('.website-address');
        address.classList.add('result-destination-card');
        byId('website-normalized-url').classList.add('result-destination-url');
        const disclaimer = results.querySelector('.website-simple-disclaimer, .website-verdict-footnote');
        if (disclaimer) {
            disclaimer.className = 'website-verdict-footnote';
            disclaimer.textContent = 'QR Shield provides an automated security assessment. Always use caution when accessing online destinations.';
            if (!byId('website-verdict').contains(disclaimer)) {
                byId('website-verdict').querySelector('div').append(disclaimer);
            }
        }
        results.querySelector('.result-summary-chips')?.remove();
        const viewToggle = results.querySelector('.website-view-toggle');
        results.insertBefore(summary, viewToggle);
        results.insertBefore(address, viewToggle);
        scanId = Number.isInteger(data.scan_id) && data.scan_id > 0 ? data.scan_id : null;
        reportButton.disabled = !scanId;
        byId('website-report-status').textContent = scanId ? '' : 'No stored report is available for this check.';
        results.hidden = false;
        if (focus) byId('website-verdict-title').focus({ preventScroll: true });
        if (['threat', 'clear'].includes(state) && Number.isFinite(expires)) {
            const request = sequence;
            expiryTimer = setTimeout(() => { if (request === sequence) render(data, false); }, Math.min(2147483647, Math.max(0, expires - Date.now()) + 25));
        }
        results.scrollIntoView({ block: 'start' });
    }
    function validResponse(data) {
        return data && data.status === 'success' && typeof data.normalized_url === 'string' && typeof data.explanation === 'string' && typeof data.recommended_action === 'string' &&
            (!data.overall_risk || (data.overall_risk && typeof data.overall_risk === 'object' &&
                ['known_dangerous', 'suspicious', 'integrity_review', 'transport_warning', 'inconclusive', 'low'].includes(data.overall_risk.code) &&
                ['HIGH', 'MEDIUM', 'REVIEW REQUIRED', 'CAUTION', 'INCONCLUSIVE', 'LOW'].includes(data.overall_risk.level) &&
                typeof data.overall_risk.label === 'string' && typeof data.overall_risk.explanation === 'string' &&
                typeof data.overall_risk.action === 'string' && ['danger', 'warning', 'neutral', 'safe'].includes(data.overall_risk.tone))) &&
            (!data.website_verdict || (['known_dangerous', 'no_known_threats', 'suspicious', 'unable_to_verify'].includes(data.website_verdict.code) &&
                (data.website_verdict.code !== 'known_dangerous' || data.live_reputation?.status === 'threat') &&
                (data.website_verdict.code !== 'no_known_threats' || (data.live_reputation?.status === 'clear' && data.risk_label !== 'suspicious')))) &&
            (!data.live_reputation || (['disabled', 'unavailable', 'threat', 'clear'].includes(data.live_reputation.status) &&
                typeof data.live_reputation.reason === 'string' && (!data.live_reputation.threat_types ||
                (Array.isArray(data.live_reputation.threat_types) && data.live_reputation.threat_types.every(item => typeof item === 'string'))))) &&
            ['safe', 'suspicious', 'unsafe', 'unverified'].includes(data.risk_label) && Array.isArray(data.risk_breakdown) && data.risk_breakdown.every(item => item && typeof item === 'object') &&
            Array.isArray(data.security_checks) && data.security_checks.every(item => item && typeof item === 'object' && typeof item.name === 'string') &&
            Array.isArray(data.unavailable_checks) && data.unavailable_checks.every(item => typeof item === 'string');
    }

    byId('website-simple-view-btn').addEventListener('click', () => setWebsiteResultView('simple'));
    byId('website-technical-view-btn').addEventListener('click', () => setWebsiteResultView('technical'));

    form.addEventListener('submit', async event => {
        event.preventDefault();
        if (pending) return;
        const value = input.value.trim();
        const error = validate(value);
        input.setAttribute('aria-invalid', String(Boolean(error)));
        if (error) { message(error, true); input.focus(); return; }
        if (controlledDemoFlow && value === controlledDemoUrl) {
            sequence++;
            if (expiryTimer !== null) clearTimeout(expiryTimer);
            expiryTimer = null;
            if (reportController) reportController.abort();
            reportController = null;
            scanId = null;
            reportButton.disabled = true;
            reportButton.textContent = 'Download Report';
            render(createControlledDemoResult(value), true, true);
            message('UNSAFE — CONTROLLED DEMO. No DNS, HTTP, TLS, redirect, RDAP, or reputation request was made.');
            return;
        }
        const request = ++sequence;
        if (expiryTimer !== null) clearTimeout(expiryTimer);
        expiryTimer = null;
        if (reportController) reportController.abort();
        reportController = null;
        scanId = null;
        results.hidden = true;
        reportButton.disabled = true;
        reportButton.textContent = 'Download Report';
        busy(true);
        message('Analyzing the website address offline…');
        const requestController = typeof AbortController === 'function' ? new AbortController() : null;
        controller = requestController;
        let timedOut = false;
        const deadline = requestController ? setTimeout(() => { timedOut = true; requestController.abort(); }, 40000) : null;
        try {
            const response = await fetch(api + '/website/check', { method: 'POST', headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token() }, body: JSON.stringify({ url: value }), ...(requestController ? { signal: requestController.signal } : {}) });
            if (request !== sequence) return;
            if (response.status === 401) { expired(); return; }
            if (!response.ok) {
                if (response.status === 429) throw new Error('rate');
                if ([400, 413, 422].includes(response.status)) throw new Error('input');
                throw new Error('server');
            }
            let data;
            try { data = await response.json(); } catch (_) { throw new Error('response'); }
            if (request !== sequence) return;
            if (!validResponse(data)) throw new Error('response');
            render(data);
            message('Analysis complete. Review the findings and unavailable checks below.');
        } catch (failure) {
            if (request !== sequence) return;
            const messages = { rate: 'Too many checks. Wait a moment before trying again.', input: 'This address cannot be checked. Use a public HTTP or HTTPS website link; local and private destinations are blocked.', server: 'The website checker is temporarily unavailable. Please try again later.', response: 'The server returned an unexpected response. No security verdict was shown.' };
            message(timedOut ? 'The request timed out. Please try again when the connection is stable.' : messages[failure.message] || 'Could not connect to QR Shield. Check your connection and try again.', true);
        } finally {
            if (deadline !== null) clearTimeout(deadline);
            if (request === sequence) { controller = null; busy(false); }
        }
    });
    byId('website-clear').addEventListener('click', () => {
        sequence++;
        if (expiryTimer !== null) clearTimeout(expiryTimer);
        expiryTimer = null;
        if (controller) controller.abort();
        controller = null;
        if (reportController) reportController.abort();
        reportController = null;
        busy(false);
        scanId = null;
        input.value = '';
        input.removeAttribute('aria-invalid');
        results.hidden = true;
        reportButton.disabled = true;
        reportButton.textContent = 'Download Report';
        message('');
        byId('website-report-status').textContent = '';
        byId('website-analysis-mode').textContent = 'Offline rules · optional live reputation';
        input.focus();
    });
    pasteButton.addEventListener('click', async () => {
        if (pending || pasteButton.disabled) return;
        const request = sequence;
        pasteButton.disabled = true;
        try {
            if (!window.isSecureContext || typeof navigator.clipboard?.readText !== 'function') throw new Error('unavailable');
            const text = await navigator.clipboard.readText();
            if (request !== sequence || pending) return;
            if (text.length > 8192) { message('This website link is too long. Use 8,192 characters or fewer.', true); return; }
            input.value = text.trim();
            input.removeAttribute('aria-invalid');
            message('Link pasted. Select Analyze Website to check it.');
            input.focus();
        } catch (_) {
            if (request === sequence) { message('Clipboard access is unavailable. Paste the link into the URL field using your browser.', true); input.focus(); }
        } finally { if (request === sequence) pasteButton.disabled = pending; }
    });
    reportButton.addEventListener('click', async () => {
        if (!scanId || reportButton.disabled) return;
        const id = scanId;
        const request = sequence;
        const reportStatus = byId('website-report-status');
        reportButton.disabled = true;
        reportButton.textContent = 'Preparing Report…';
        reportStatus.textContent = '';
        reportStatus.dataset.tone = 'neutral';
        const downloadController = typeof AbortController === 'function' ? new AbortController() : null;
        reportController = downloadController;
        const deadline = downloadController ? setTimeout(() => downloadController.abort(), 40000) : null;
        try {
            const response = await fetch(api + '/report/' + encodeURIComponent(id), { headers: { Authorization: 'Bearer ' + token() }, ...(downloadController ? { signal: downloadController.signal } : {}) });
            if (request !== sequence) return;
            if (response.status === 401) { expired(); return; }
            if (!response.ok) throw new Error('Report unavailable');
            if (!/^application\/pdf(?:\s*;|$)/i.test(response.headers.get('Content-Type') || '')) throw new Error('Unexpected report format');
            const blob = await response.blob();
            if (request !== sequence) return;
            if (await blob.slice(0, 5).text() !== '%PDF-') throw new Error('Unexpected report content');
            if (request !== sequence) return;
            const href = URL.createObjectURL(blob);
            const link = node('a');
            link.href = href;
            link.download = 'qr-shield-website-report-' + id + '.pdf';
            document.body.append(link);
            link.click();
            link.remove();
            setTimeout(() => URL.revokeObjectURL(href), 1000);
            reportStatus.textContent = 'PDF report downloaded.';
        } catch (_) {
            if (request === sequence) { reportStatus.textContent = 'Could not download the report. Please try again.'; reportStatus.dataset.tone = 'error'; }
        } finally {
            if (deadline !== null) clearTimeout(deadline);
            if (request === sequence) {
                reportController = null;
                reportButton.disabled = !scanId;
                reportButton.textContent = 'Download Report';
            }
        }
    });
}());
