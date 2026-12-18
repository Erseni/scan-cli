import { createHash } from 'node:crypto';
import { FAILURE_FINDING, FAILURE_NO_BASELINE, FAILURE_SCORE_UNMEASURED, missingBaselineText } from './evaluate.js';

const CODE_QUALITY_SEVERITY = {
    critical: 'critical',
    high: 'major',
    medium: 'minor',
    low: 'info',
};

function findingTitle(finding) {
    const where = finding.check === null ? finding.category : finding.category + '/' + finding.check;
    const codes = finding.codes.length > 0 ? ' (' + finding.codes.join(', ') + ')' : '';
    return '[' + (finding.severity ?? 'unrated') + '] ' + where + ': ' + finding.label + codes;
}

export function failureText(failure) {
    if (failure.kind === FAILURE_FINDING) {
        return findingTitle(failure.finding);
    }
    if (failure.kind === FAILURE_NO_BASELINE) {
        return missingBaselineText(failure.key, failure.baseline);
    }
    if (failure.kind === FAILURE_SCORE_UNMEASURED) {
        return 'Score ' + failure.key + ' was not measured, so the minimum of ' + failure.required + ' cannot be confirmed';
    }
    return 'Score ' + failure.key + ' is ' + failure.actual + ', below the minimum of ' + failure.required;
}

function oneLine(text) {
    return String(text).replace(/\s+/g, ' ').trim();
}

export function text(outcome) {
    const lines = [];
    for (const result of outcome.results) {
        if (result.error !== undefined) {
            lines.push('ERROR ' + result.url + ': ' + result.error);
            continue;
        }
        const verdict = result.passed ? 'PASS' : (outcome.mode === 'warn' ? 'WARN' : 'FAIL');
        lines.push(verdict + ' ' + result.url + ' (score ' + (result.overall ?? 'not measured') + ', scan ' + result.token + ')');
        for (const warning of result.warnings) {
            lines.push('  warning: ' + warning);
        }
        for (const note of result.notes) {
            lines.push('  note: ' + note);
        }
        for (const failure of result.failures) {
            lines.push('  - ' + failureText(failure));
            if (failure.kind === FAILURE_FINDING && failure.finding.remediation !== null) {
                lines.push('    fix: ' + oneLine(failure.finding.remediation));
            }
        }
    }
    lines.push(outcome.summary);
    return lines.join('\n') + '\n';
}

export function json(outcome) {
    return JSON.stringify(outcome, null, 2) + '\n';
}

function escapeData(value) {
    return String(value).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

function escapeProperty(value) {
    return escapeData(value).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

export function github(outcome) {
    const command = outcome.mode === 'warn' ? 'warning' : 'error';
    const lines = [];
    for (const result of outcome.results) {
        if (result.error !== undefined) {
            lines.push('::error title=' + escapeProperty('erseni scan: ' + result.url) + '::' + escapeData(result.error));
            continue;
        }
        for (const warning of result.warnings) {
            lines.push('::warning title=' + escapeProperty('erseni scan: ' + result.url) + '::' + escapeData(warning));
        }
        for (const failure of result.failures) {
            const remediation = failure.kind === FAILURE_FINDING && failure.finding.remediation !== null ? '\n' + oneLine(failure.finding.remediation) : '';
            lines.push('::' + command + ' title=' + escapeProperty('erseni scan: ' + result.url) + '::' + escapeData(failureText(failure) + remediation));
        }
    }
    lines.push(outcome.summary);
    return lines.join('\n') + '\n';
}

function fingerprint(...parts) {
    return createHash('sha256').update(parts.join('\u0000')).digest('hex');
}

export function gitlab(outcome, { path = '.erseni-scan.json' } = {}) {
    const issues = [];
    for (const result of outcome.results) {
        if (result.error !== undefined) {
            issues.push({
                description: 'erseni scan of ' + result.url + ' failed: ' + result.error,
                check_name: 'erseni-scan/scan-failed',
                fingerprint: fingerprint(result.url, 'scan-failed'),
                severity: 'blocker',
                location: { path: path, lines: { begin: 1 } },
            });
            continue;
        }
        for (const warning of result.warnings) {
            issues.push({
                description: result.url + ': ' + warning,
                check_name: 'erseni-scan/baseline',
                fingerprint: fingerprint(result.url, 'baseline-warning'),
                severity: 'info',
                location: { path: path, lines: { begin: 1 } },
            });
        }
        for (const failure of result.failures) {
            const finding = failure.kind === FAILURE_FINDING ? failure.finding : null;
            issues.push({
                description: result.url + ': ' + failureText(failure),
                check_name: failure.kind === FAILURE_NO_BASELINE ? 'erseni-scan/baseline' : finding === null ? 'erseni-scan/score/' + failure.key : 'erseni-scan/' + finding.category + '/' + (finding.check ?? finding.codes[0] ?? 'finding'),
                fingerprint: fingerprint(result.url, failure.kind, finding === null ? failure.key : finding.category + '/' + (finding.check ?? '') + '/' + finding.codes.join(',')),
                severity: finding === null ? 'major' : (CODE_QUALITY_SEVERITY[finding.severity] ?? 'major'),
                location: { path: path, lines: { begin: 1 } },
            });
        }
    }
    return JSON.stringify(issues, null, 2) + '\n';
}

export function render(format, outcome, options = {}) {
    if (format === 'json') {
        return json(outcome);
    }
    if (format === 'github') {
        return github(outcome);
    }
    if (format === 'gitlab') {
        return gitlab(outcome, options);
    }
    return text(outcome);
}
