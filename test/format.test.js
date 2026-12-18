import assert from 'node:assert/strict';
import { test } from 'node:test';
import { FAILURE_FINDING, FAILURE_NO_BASELINE, missingBaselineText } from '../lib/evaluate.js';
import { github, gitlab } from '../lib/format.js';

const finding = { category: 'headers', check: 'csp', codes: ['security.csp'], severity: 'high', label: 'CSP\nmissing', detail: null, remediation: 'Send a CSP' };

function outcome(failures, warnings = []) {
    return { mode: 'fail', exitCode: 1, summary: 'erseni scan: 1 of 1 URLs did not pass', results: [{ url: 'https://a.example/', token: 'a'.repeat(32), overall: 80, failures: failures, notes: [], warnings: warnings, passed: failures.length === 0 }] };
}

test('a GitHub annotation stays on one line, its line breaks are escaped', () => {
    const lines = github(outcome([{ kind: FAILURE_FINDING, finding: finding }])).trimEnd().split('\n');

    assert.equal(lines.length, 2);
    assert.equal(lines[0], '::error title=erseni scan%3A https%3A//a.example/::[high] headers/csp: CSP%0Amissing (security.csp)%0ASend a CSP');
});

test('a missing baseline is its own Code Quality issue, as a failure major and as a warning info', () => {
    const failed = JSON.parse(gitlab(outcome([{ kind: FAILURE_NO_BASELINE, key: 'noEarlierScanOfUrl', baseline: 'previous' }])));
    assert.equal(failed[0].check_name, 'erseni-scan/baseline');
    assert.equal(failed[0].severity, 'major');
    assert.match(failed[0].description, /No earlier scan to compare with \(noEarlierScanOfUrl\)/);

    const warned = JSON.parse(gitlab(outcome([], [missingBaselineText('noEarlierScanOfUrl', 'previous')])));
    assert.deepEqual(warned.map((issue) => [issue.check_name, issue.severity]), [['erseni-scan/baseline', 'info']]);
    assert.match(warned[0].fingerprint, /^[a-f0-9]{64}$/);
    assert.notEqual(warned[0].fingerprint, failed[0].fingerprint);
});

test('a missing baseline failure names the fixed baseline it was missing for', () => {
    const fixed = 'b'.repeat(32);
    const failed = JSON.parse(gitlab(outcome([{ kind: FAILURE_NO_BASELINE, key: 'noEarlierScanOfUrl', baseline: fixed }])));

    assert.match(failed[0].description, new RegExp('The baseline ' + fixed + ' finished before the first scan of this address'));
    assert.doesNotMatch(failed[0].description, /The next run compares with this scan/);
});

test('a warning is a GitHub warning annotation also in mode fail', () => {
    const lines = github(outcome([], [missingBaselineText('noEarlierScanOfUrl', 'previous')])).trimEnd().split('\n');

    assert.equal(lines.length, 2);
    assert.match(lines[0], /^::warning title=erseni scan%3A https%3A\/\/a\.example\/::No earlier scan to compare with \(noEarlierScanOfUrl\)/);
});
