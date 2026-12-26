import { BASELINE_NONE, BASELINE_PREVIOUS, MISSING_BASELINE_FAIL, MISSING_BASELINE_WARN, SEVERITIES } from './config.js';

export const FAILURE_SCORE = 'score';
export const FAILURE_SCORE_UNMEASURED = 'scoreUnmeasured';
export const FAILURE_FINDING = 'finding';
export const FAILURE_NO_BASELINE = 'noBaseline';

export function missingBaselineText(reason, baseline) {
    const start = 'No earlier scan to compare with (' + reason + '), so new findings cannot be told from old ones. ';
    if (baseline === BASELINE_PREVIOUS) {
        return start + 'The next run compares with this scan; name a scan with --baseline <token>, or count every finding with --baseline none';
    }
    return start + 'The baseline ' + baseline + ' finished before the first scan of this address, so every run with it lacks one; '
        + 'name a later scan with --baseline <token>, compare with the scan before with --baseline previous, or count every finding with --baseline none';
}

export class ScanWithoutReport extends Error {
    constructor(scan) {
        super('The scan ' + (scan?.token ?? 'without a token') + ' of ' + (scan?.url ?? 'an unknown address') + ' finished without a report, so nothing can be checked');
    }
}

export class ScanWithoutOpenedPage extends Error {
    constructor(scan) {
        super('The scan ' + (scan?.token ?? 'without a token') + ' of ' + (scan?.url ?? 'an unknown address') + ' could not open any page, so nothing can be checked');
    }
}

export const NO_EARLIER_SCAN_OF_URL = 'noEarlierScanOfUrl';

export class ComparisonUnavailable extends Error {
    constructor(scan, reason) {
        super('The scan ' + (scan?.token ?? 'without a token') + ' of ' + (scan?.url ?? 'an unknown address') + ' cannot be compared (' + reason + '), so new findings cannot be checked');
    }
}

function groupsOf(scan) {
    const groups = scan?.report?.scores?.groups;
    return Array.isArray(groups) ? groups.filter((group) => group && typeof group.key === 'string') : [];
}

function categoryScores(scan) {
    const scores = new Map();
    for (const group of groupsOf(scan)) {
        scores.set(group.key, Number.isInteger(group.score) ? group.score : null);
        for (const dimension of Array.isArray(group.dimensions) ? group.dimensions : []) {
            if (dimension && typeof dimension.key === 'string') {
                scores.set(dimension.key, Number.isInteger(dimension.score) ? dimension.score : null);
            }
        }
    }
    return scores;
}

function groupOfCategory(scan) {
    const groups = new Map();
    for (const group of groupsOf(scan)) {
        for (const dimension of Array.isArray(group.dimensions) ? group.dimensions : []) {
            if (dimension && typeof dimension.key === 'string') {
                groups.set(dimension.key, group.key);
            }
        }
    }
    return groups;
}

export function severityCounts(severity, threshold) {
    if (severity === null || !SEVERITIES.includes(severity)) {
        return true;
    }
    return SEVERITIES.indexOf(severity) <= SEVERITIES.indexOf(threshold);
}

function categoryCounts(category, config, groupOf) {
    const keys = [category, groupOf.get(category)].filter((key) => key !== undefined);
    if (config.includeCategories.length > 0 && !keys.some((key) => config.includeCategories.includes(key))) {
        return false;
    }
    return !keys.some((key) => config.excludeCategories.includes(key));
}

function ignored(finding, config) {
    if (finding.check !== null && config.ignore.includes(finding.check)) {
        return true;
    }
    return finding.codes.length > 0 && finding.codes.every((code) => config.ignore.includes(code));
}

function reportFindings(report) {
    const findings = report?.report?.findings;
    return Array.isArray(findings) ? findings.filter((finding) => finding && typeof finding === 'object') : [];
}

function fromReport(finding) {
    return {
        category: typeof finding.dimension === 'string' ? finding.dimension : 'unknown',
        check: null,
        codes: typeof finding.code === 'string' && finding.code !== '' ? [finding.code] : [],
        severity: typeof finding.severity === 'string' ? finding.severity : null,
        label: typeof finding.title === 'string' ? finding.title : (finding.code ?? 'Finding'),
        detail: typeof finding.detail === 'string' ? finding.detail : null,
        remediation: typeof finding.remediation === 'string' ? finding.remediation : null,
    };
}

function fromComparison(row, report) {
    const codes = Array.isArray(row.codes) ? row.codes.filter((code) => typeof code === 'string') : [];
    const named = reportFindings(report).find((finding) => codes.includes(finding.code));
    return {
        category: typeof row.category === 'string' ? row.category : 'unknown',
        check: typeof row.check === 'string' ? row.check : null,
        codes: codes,
        severity: typeof row.severity === 'string' ? row.severity : null,
        label: typeof row.label === 'string' ? row.label : (row.check ?? 'Check'),
        detail: typeof named?.detail === 'string' ? named.detail : null,
        remediation: typeof named?.remediation === 'string' ? named.remediation : null,
    };
}

export function candidateFindings(config, scan, comparison) {
    if (config.baseline === BASELINE_NONE) {
        return {
            findings: reportFindings(scan).filter((finding) => finding.deducts !== false).map(fromReport),
            note: null,
            missingBaseline: null,
        };
    }
    if (comparison === null || comparison.comparison === null || comparison.comparison === undefined) {
        const reason = comparison?.comparisonUnavailable ?? 'noComparison';
        if (reason !== NO_EARLIER_SCAN_OF_URL) {
            throw new ComparisonUnavailable(scan, reason);
        }
        return {
            findings: [],
            note: null,
            missingBaseline: reason,
        };
    }
    const rows = Array.isArray(comparison.comparison.newFindings) ? comparison.comparison.newFindings : [];
    return {
        findings: rows.filter((row) => row && typeof row === 'object').map((row) => fromComparison(row, scan)),
        note: comparison.comparison.comparable === false
            ? 'The earlier state lacks measurements (' + comparison.comparison.incomparableReason + '): scores are not compared, findings are.'
            : null,
        missingBaseline: null,
    };
}

export function evaluate(config, scan, comparison) {
    if (scan === null || typeof scan !== 'object' || scan.report === null || typeof scan.report !== 'object' || Array.isArray(scan.report)) {
        throw new ScanWithoutReport(scan);
    }
    if (scan.report.scores?.pageLoaded === false) {
        throw new ScanWithoutOpenedPage(scan);
    }
    const failures = [];
    const notes = [];
    const overall = scan?.report?.scores?.overall;
    if (config.minScore !== null) {
        if (!Number.isInteger(overall)) {
            failures.push({ kind: FAILURE_SCORE_UNMEASURED, key: 'overall', required: config.minScore, actual: null });
        } else if (overall < config.minScore) {
            failures.push({ kind: FAILURE_SCORE, key: 'overall', required: config.minScore, actual: overall });
        }
    }
    const scores = categoryScores(scan);
    for (const [key, required] of Object.entries(config.minCategoryScores)) {
        const actual = scores.get(key) ?? null;
        if (actual === null) {
            failures.push({ kind: FAILURE_SCORE_UNMEASURED, key: key, required: required, actual: null });
        } else if (actual < required) {
            failures.push({ kind: FAILURE_SCORE, key: key, required: required, actual: actual });
        }
    }

    const candidates = candidateFindings(config, scan, comparison);
    if (candidates.note !== null) {
        notes.push(candidates.note);
    }
    const warnings = [];
    if (candidates.missingBaseline !== null) {
        if (config.onMissingBaseline === MISSING_BASELINE_FAIL) {
            failures.push({ kind: FAILURE_NO_BASELINE, key: candidates.missingBaseline, baseline: config.baseline });
        } else if (config.onMissingBaseline === MISSING_BASELINE_WARN) {
            warnings.push(missingBaselineText(candidates.missingBaseline, config.baseline));
        } else {
            notes.push(missingBaselineText(candidates.missingBaseline, config.baseline));
        }
    }
    const groupOf = groupOfCategory(scan);
    const counted = candidates.findings.filter((finding) => severityCounts(finding.severity, config.severity)
        && categoryCounts(finding.category, config, groupOf)
        && !ignored(finding, config));
    if (counted.some((finding) => finding.severity === null)) {
        notes.push('Findings without a severity count at every threshold, because no finding of the scan rates them.');
    }
    for (const finding of counted) {
        failures.push({ kind: FAILURE_FINDING, finding: finding });
    }

    return {
        url: scan?.url ?? null,
        token: scan?.token ?? null,
        overall: Number.isInteger(overall) ? overall : null,
        failures: failures,
        notes: notes,
        warnings: warnings,
        passed: failures.length === 0,
    };
}
