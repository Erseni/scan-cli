import assert from 'node:assert/strict';
import { test } from 'node:test';
import { DEFAULTS } from '../lib/config.js';
import { ComparisonUnavailable, FAILURE_FINDING, FAILURE_NO_BASELINE, FAILURE_SCORE, FAILURE_SCORE_UNMEASURED, ScanWithoutOpenedPage, ScanWithoutReport, evaluate } from '../lib/evaluate.js';
import { report } from './support/fake-scan.js';

const config = (overrides = {}) => ({ ...DEFAULTS, urls: ['https://a.example/'], ...overrides });

function row(check, severity, { category = 'headers', codes = ['security.' + check] } = {}) {
    return { category: category, check: check, label: check, severity: severity, codes: codes, previousVerdict: 'passed', currentVerdict: 'violated' };
}

function scan(findings = [], overrides = {}) {
    return { token: 'a'.repeat(32), url: 'https://a.example/', status: 'finished', resultAvailable: true, report: report({ findings: findings, ...overrides }) };
}

function comparison(newFindings, extra = {}) {
    return { comparison: { comparable: true, newFindings: newFindings, resolvedFindings: [], unchangedFindings: [], ...extra }, comparisonUnavailable: null };
}

const checksOf = (result) => result.failures.filter((failure) => failure.kind === FAILURE_FINDING).map((failure) => failure.finding.check ?? failure.finding.codes[0]);

test('only new findings from the severity on count', () => {
    const result = evaluate(config({ severity: 'high' }), scan(), comparison([row('csp', 'critical'), row('hsts', 'high'), row('referrer', 'medium'), row('frame', 'low')]));

    assert.deepEqual(checksOf(result), ['csp', 'hsts']);
    assert.equal(result.passed, false);
});

test('the lowest severity counts at the threshold low and nothing passes without a new finding', () => {
    assert.deepEqual(checksOf(evaluate(config({ severity: 'low' }), scan(), comparison([row('frame', 'low')]))), ['frame']);
    assert.equal(evaluate(config({ severity: 'critical' }), scan(), comparison([row('hsts', 'high')])).passed, true);
    assert.equal(evaluate(config(), scan(), comparison([])).passed, true);
});

test('a finding without a severity counts at every threshold and says so', () => {
    const result = evaluate(config({ severity: 'critical' }), scan(), comparison([row('csp', null, { codes: [] })]));

    assert.deepEqual(checksOf(result), ['csp']);
    assert.ok(result.notes.some((note) => note.includes('without a severity')));
});

test('categories are filtered by category and by the group they belong to', () => {
    const rows = [row('csp', 'high'), row('https-available', 'high', { category: 'transport' })];

    assert.deepEqual(checksOf(evaluate(config({ includeCategories: ['transport'] }), scan(), comparison(rows))), ['https-available']);
    assert.deepEqual(checksOf(evaluate(config({ excludeCategories: ['headers'] }), scan(), comparison(rows))), ['https-available']);
    assert.deepEqual(checksOf(evaluate(config({ excludeCategories: ['security'] }), scan(), comparison(rows))), []);
    assert.deepEqual(checksOf(evaluate(config({ includeCategories: ['security'] }), scan(), comparison(rows))), ['csp', 'https-available']);
});

test('a finding is ignored by its check or when every one of its codes is ignored', () => {
    const rows = [row('csp', 'high', { codes: ['security.csp-a', 'security.csp-b'] }), row('hsts', 'high')];

    assert.deepEqual(checksOf(evaluate(config({ ignore: ['hsts'] }), scan(), comparison(rows))), ['csp']);
    assert.deepEqual(checksOf(evaluate(config({ ignore: ['security.csp-a'] }), scan(), comparison(rows))), ['csp', 'hsts']);
    assert.deepEqual(checksOf(evaluate(config({ ignore: ['security.csp-a', 'security.csp-b'] }), scan(), comparison(rows))), ['hsts']);
});

test('without a baseline every counted finding of the report counts', () => {
    const findings = [
        { dimension: 'headers', code: 'security.a', severity: 'high', title: 'A', remediation: 'Fix A' },
        { dimension: 'headers', code: 'security.b', severity: 'low', title: 'B' },
        { dimension: 'headers', code: 'security.c', severity: 'high', title: 'C', deducts: false },
    ];

    const result = evaluate(config({ baseline: 'none', severity: 'high' }), scan(findings), null);

    assert.deepEqual(checksOf(result), ['security.a']);
    assert.equal(result.failures[0].finding.remediation, 'Fix A');
    assert.deepEqual(result.notes, [], 'without a baseline nothing is missing');
});

test('without an earlier scan of the address no finding counts as new, and onMissingBaseline decides how loud', () => {
    const findings = [{ dimension: 'headers', code: 'security.a', severity: 'high', title: 'A' }];
    const missing = { comparison: null, comparisonUnavailable: 'noEarlierScanOfUrl' };

    const warned = evaluate(config(), scan(findings), missing);
    assert.equal(warned.passed, true, 'warn is the default and passes');
    assert.deepEqual(warned.failures, []);
    assert.equal(warned.warnings.length, 1);
    assert.match(warned.warnings[0], /No earlier scan to compare with \(noEarlierScanOfUrl\)/);
    assert.deepEqual(warned.notes, []);

    const failed = evaluate(config({ onMissingBaseline: 'fail' }), scan(findings), missing);
    assert.equal(failed.passed, false);
    assert.deepEqual(failed.failures, [{ kind: FAILURE_NO_BASELINE, key: 'noEarlierScanOfUrl', baseline: 'previous' }]);
    assert.deepEqual(failed.warnings, []);

    const passed = evaluate(config({ onMissingBaseline: 'pass' }), scan(findings), missing);
    assert.equal(passed.passed, true);
    assert.deepEqual(passed.warnings, []);
    assert.match(passed.notes[0], /No earlier scan to compare with/);

});

test('without an earlier scan before a fixed baseline the text says that the next run lacks one as well', () => {
    const findings = [{ dimension: 'headers', code: 'security.a', severity: 'high', title: 'A' }];
    const missing = { comparison: null, comparisonUnavailable: 'noEarlierScanOfUrl' };
    const fixed = 'b'.repeat(32);

    const previous = evaluate(config(), scan(findings), missing);
    assert.match(previous.warnings[0], /The next run compares with this scan/);

    const warned = evaluate(config({ baseline: fixed }), scan(findings), missing);
    assert.doesNotMatch(warned.warnings[0], /The next run compares with this scan/);
    assert.match(warned.warnings[0], new RegExp('The baseline ' + fixed + ' finished before the first scan of this address, so every run with it lacks one'));

    const failed = evaluate(config({ baseline: fixed, onMissingBaseline: 'fail' }), scan(findings), missing);
    assert.deepEqual(failed.failures, [{ kind: FAILURE_NO_BASELINE, key: 'noEarlierScanOfUrl', baseline: fixed }]);
});

test('a comparison missing for another reason than a first scan is an error in every onMissingBaseline', () => {
    const findings = [{ dimension: 'headers', code: 'security.a', severity: 'high', title: 'A' }];
    for (const onMissingBaseline of ['pass', 'warn', 'fail']) {
        assert.throws(() => evaluate(config({ onMissingBaseline: onMissingBaseline }), scan(findings), { comparison: null, comparisonUnavailable: 'noWebsite' }), ComparisonUnavailable);
        assert.throws(() => evaluate(config({ baseline: 'b'.repeat(32), onMissingBaseline: onMissingBaseline }), scan(findings), null), ComparisonUnavailable);
    }
});

test('without an earlier scan the other gates still hold', () => {
    const result = evaluate(config({ minScore: 81 }), scan(), { comparison: null, comparisonUnavailable: 'noEarlierScanOfUrl' });

    assert.equal(result.passed, false);
    assert.deepEqual(result.failures.map((failure) => [failure.kind, failure.key]), [[FAILURE_SCORE, 'overall']]);
    assert.equal(result.warnings.length, 1);
});

test('a finished scan without a report is no pass but an error', () => {
    for (const broken of [{ ...scan(), report: null }, { ...scan(), report: undefined }, { ...scan(), report: [] }, null]) {
        assert.throws(() => evaluate(config(), broken, comparison([])), ScanWithoutReport);
        assert.throws(() => evaluate(config({ baseline: 'none' }), broken, null), ScanWithoutReport);
    }
});

test('a scan that opened no page is no pass but an error, whatever it is compared with', () => {
    const unopened = scan();
    unopened.report.scores = { ...unopened.report.scores, pageLoaded: false, overall: null };

    const comparisons = [comparison([], { comparable: false, incomparableReason: 'pageNotOpened' }), { comparison: null, comparisonUnavailable: 'noEarlierScanOfUrl' }];
    for (const compared of comparisons) {
        assert.throws(() => evaluate(config(), unopened, compared), ScanWithoutOpenedPage);
    }
    assert.throws(() => evaluate(config({ baseline: 'none' }), unopened, null), ScanWithoutOpenedPage);
    assert.throws(() => evaluate(config({ minCategoryScores: { transport: 50 } }), unopened, comparison([])), ScanWithoutOpenedPage);

    const opened = scan();
    opened.report.scores = { ...opened.report.scores, pageLoaded: true };
    assert.equal(evaluate(config(), opened, comparison([])).passed, true);
});

test('a new finding takes title and remediation from the finding of the report with its code', () => {
    const findings = [{ dimension: 'headers', code: 'security.csp', severity: 'high', title: 'No CSP', detail: 'Missing', remediation: 'Send a CSP' }];

    const result = evaluate(config(), scan(findings), comparison([row('csp', 'high', { codes: ['security.csp'] })]));

    assert.equal(result.failures[0].finding.remediation, 'Send a CSP');
});

test('scores below their minimum fail, at the minimum pass, and an unmeasured score fails', () => {
    const atMinimum = evaluate(config({ minScore: 80, minCategoryScores: { security: 80, headers: 75 } }), scan(), comparison([]));
    assert.equal(atMinimum.passed, true);

    const below = evaluate(config({ minScore: 81, minCategoryScores: { headers: 76 } }), scan(), comparison([]));
    assert.deepEqual(below.failures.map((failure) => [failure.kind, failure.key, failure.actual]), [[FAILURE_SCORE, 'overall', 80], [FAILURE_SCORE, 'headers', 75]]);

    const unmeasured = evaluate(config({ minScore: 10, minCategoryScores: { privacy: 10 } }), scan([], { overall: null }), comparison([]));
    assert.deepEqual(unmeasured.failures.map((failure) => [failure.kind, failure.key]), [[FAILURE_SCORE_UNMEASURED, 'overall'], [FAILURE_SCORE_UNMEASURED, 'privacy']]);
});

test('an earlier state that lacks measurements is said, its findings are still compared', () => {
    const result = evaluate(config(), scan(), comparison([row('content-security-policy', 'high')], { comparable: false, incomparableReason: 'missingMeasurements' }));

    assert.deepEqual(result.notes, ['The earlier state lacks measurements (missingMeasurements): scores are not compared, findings are.']);
    assert.deepEqual(checksOf(result), ['content-security-policy']);

    assert.deepEqual(evaluate(config(), scan(), comparison([])).notes, [], 'a comparable state adds no note');
});
