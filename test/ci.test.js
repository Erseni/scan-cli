import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { EXIT_CONFIG_ERROR, EXIT_FAILED, EXIT_PASSED, EXIT_SCAN_ERROR, runCi } from '../lib/ci.js';
import { DEFAULTS } from '../lib/config.js';
import { ScanApiError } from '../lib/client.js';
import { HELP, run, startsMcpServer } from '../lib/main.js';
import { FREE_TOKEN, FakeScan, PLAN_MESSAGE, PRO_TOKEN, report } from './support/fake-scan.js';

const NEW_HIGH = { category: 'headers', check: 'content-security-policy', label: 'Content-Security-Policy', severity: 'high', codes: ['security.missing-header.content-security-policy'], previousVerdict: 'passed', currentVerdict: 'violated' };
const NEW_LOW = { ...NEW_HIGH, check: 'referrer-policy', label: 'Referrer-Policy', severity: 'low', codes: ['security.missing-header.referrer-policy'] };

function sink() {
    let text = '';
    return { write: (chunk) => { text += chunk; }, get text() { return text; } };
}

async function ci(fake, args, { token = PRO_TOKEN } = {}) {
    const stdout = sink();
    const stderr = sink();
    const cwd = mkdtempSync(join(tmpdir(), 'erseni-scan-ci-'));
    const code = await run(['ci', '--timeout', '60', ...args], { env: { ERSENI_SCAN_TOKEN: token, ERSENI_SCAN_SERVER: fake.url }, pollMs: 1, stdout: stdout, stderr: stderr, cwd: cwd });
    return { code: code, stdout: stdout.text, stderr: stderr.text, cwd: cwd };
}

async function withFake(options, body) {
    const fake = await new FakeScan(options).start();
    try {
        return await body(fake);
    } finally {
        await fake.stop();
    }
}

test('only new findings from severity high fail the job, and the comparison is read for the new scan', async () => {
    await withFake({ comparison: { comparable: true, newFindings: [NEW_HIGH, NEW_LOW] } }, async (fake) => {
        const result = await ci(fake, ['--url', 'https://a.example/', '--severity', 'high']);

        assert.equal(result.code, EXIT_FAILED, result.stdout + result.stderr);
        assert.match(result.stdout, /FAIL https:\/\/a\.example\//);
        assert.match(result.stdout, /\[high\] headers\/content-security-policy/);
        assert.doesNotMatch(result.stdout, /referrer-policy/);
        assert.ok(fake.requests.some((request) => request.startsWith('GET /api/v1/scans/' + '1'.padStart(32, 'a') + '/compare')));
    });
});

test('the same new finding below the severity passes', async () => {
    await withFake({ comparison: { comparable: true, newFindings: [NEW_LOW] } }, async (fake) => {
        const result = await ci(fake, ['--url', 'https://a.example/', '--severity', 'high']);

        assert.equal(result.code, EXIT_PASSED, result.stdout);
        assert.match(result.stdout, /PASS/);
    });
});

test('mode warn reports the finding and keeps the job green', async () => {
    await withFake({ comparison: { comparable: true, newFindings: [NEW_HIGH] } }, async (fake) => {
        const result = await ci(fake, ['--url', 'https://a.example/', '--mode', 'warn', '--format', 'github']);

        assert.equal(result.code, EXIT_PASSED);
        assert.match(result.stdout, /^::warning title=erseni scan%3A https%3A\/\/a\.example\/::\[high\] headers\/content-security-policy/m);
        assert.match(result.stdout, /mode warn, the job stays green/);
    });
});

test('a fixed baseline token is sent as previous, and one outside the history is a configuration error', async () => {
    await withFake({ comparison: { comparable: true, newFindings: [] } }, async (fake) => {
        const passed = await ci(fake, ['--url', 'https://a.example/', '--baseline', 'b'.repeat(32)]);
        assert.equal(passed.code, EXIT_PASSED, passed.stdout + passed.stderr);
        assert.ok(fake.requests.some((request) => request.includes('/compare?locale=en-gb&previous=' + 'b'.repeat(32))));

        const unknown = await ci(fake, ['--url', 'https://a.example/', '--baseline', 'f'.repeat(32)]);
        assert.equal(unknown.code, EXIT_CONFIG_ERROR);
        assert.match(unknown.stdout, /ERROR https:\/\/a\.example\/: The baseline scan/);
    });
});

test('the first run of a freshly set up pipeline stays green and warns, fail and pass are chosen by option or file', async () => {
    await withFake({ report: report({ findings: [{ dimension: 'headers', code: 'security.a', severity: 'critical', title: 'A' }] }) }, async (fake) => {
        const first = await ci(fake, ['--url', 'https://a.example/blog']);
        assert.equal(first.code, EXIT_PASSED, first.stdout + first.stderr);
        assert.match(first.stdout, /^PASS https:\/\/a\.example\/blog/m);
        assert.match(first.stdout, /^ {2}warning: No earlier scan to compare with \(noEarlierScanOfUrl\)/m);
        assert.match(first.stdout, /all 1 URLs passed, 1 with a warning/);
        assert.doesNotMatch(first.stdout, /security\.a/);

        const failed = await ci(fake, ['--url', 'https://a.example/blog', '--on-missing-baseline', 'fail', '--format', 'json']);
        assert.equal(failed.code, EXIT_FAILED, failed.stdout + failed.stderr);
        assert.deepEqual(JSON.parse(failed.stdout).results[0].failures, [{ kind: 'noBaseline', key: 'noEarlierScanOfUrl', baseline: 'previous' }]);

        const passed = await ci(fake, ['--url', 'https://a.example/blog', '--on-missing-baseline', 'pass']);
        assert.equal(passed.code, EXIT_PASSED);
        assert.doesNotMatch(passed.stdout, /warning:/);
        assert.match(passed.stdout, /note: No earlier scan/);

        const softened = await ci(fake, ['--url', 'https://a.example/blog', '--on-missing-baseline', 'fail', '--mode', 'warn']);
        assert.equal(softened.code, EXIT_PASSED);
        assert.match(softened.stdout, /^WARN https:\/\/a\.example\/blog/m);
    });
});

test('the summary counts only the URLs that have a warning', async () => {
    const client = {
        startScan: async (url) => ({ token: url.endsWith('/new') ? 'b'.repeat(32) : 'a'.repeat(32) }),
        waitForResult: async (token) => ({ token: token, url: 'https://a.example/', status: 'finished', resultAvailable: true, report: report() }),
        compare: async (token) => (token === 'b'.repeat(32)
            ? { comparison: null, comparisonUnavailable: 'noEarlierScanOfUrl' }
            : { comparison: { comparable: true, newFindings: [] }, comparisonUnavailable: null }),
    };
    const stdout = sink();

    const outcome = await runCi({ ...DEFAULTS, urls: ['https://a.example/', 'https://a.example/new'], configPath: null }, client, { stdout: stdout, stderr: sink(), cwd: tmpdir() });

    assert.equal(outcome.exitCode, EXIT_PASSED);
    assert.equal(outcome.summary, 'erseni scan: all 2 URLs passed, 1 with a warning');
});

test('a scan the server cannot compare exits 2 with the default onMissingBaseline and in mode warn', async () => {
    const client = {
        startScan: async () => ({ token: 'a'.repeat(32) }),
        waitForResult: async (token) => ({ token: token, url: 'https://a.example/', status: 'finished', resultAvailable: true, report: report() }),
        compare: async () => ({ comparison: null, comparisonUnavailable: 'noWebsite' }),
    };

    for (const mode of ['fail', 'warn']) {
        const outcome = await runCi({ ...DEFAULTS, urls: ['https://a.example/'], mode: mode, configPath: null }, client, { stdout: sink(), stderr: sink(), cwd: tmpdir() });

        assert.equal(outcome.exitCode, EXIT_SCAN_ERROR);
        assert.match(outcome.results[0].error, /cannot be compared \(noWebsite\)/);
    }
});

test('a finished scan without a report exits 2, also in mode warn', async () => {
    await withFake({ report: null, comparison: { comparable: true, newFindings: [] } }, async (fake) => {
        const result = await ci(fake, ['--url', 'https://a.example/', '--mode', 'warn', '--format', 'json']);

        assert.equal(result.code, EXIT_SCAN_ERROR, result.stdout + result.stderr);
        assert.equal(JSON.parse(result.stdout).results[0].errorKind, 'noReport');
    });
});

test('a scan that opened no page exits 2, also in mode warn', async () => {
    const unopened = report();
    unopened.scores = { ...unopened.scores, pageLoaded: false, overall: null };

    await withFake({ report: unopened, comparison: { comparable: false, incomparableReason: 'pageNotOpened', newFindings: [] } }, async (fake) => {
        for (const mode of ['fail', 'warn']) {
            const result = await ci(fake, ['--url', 'https://a.example/', '--mode', mode, '--format', 'json']);

            assert.equal(result.code, EXIT_SCAN_ERROR, result.stdout + result.stderr);
            const outcome = JSON.parse(result.stdout).results[0];
            assert.equal(outcome.errorKind, 'pageNotOpened');
            assert.match(outcome.error, /could not open any page/);
        }
    });
});

test('baseline none reads no comparison', async () => {
    await withFake({ report: report({ findings: [{ dimension: 'headers', code: 'security.a', severity: 'critical', title: 'A' }] }) }, async (fake) => {
        const result = await ci(fake, ['--url', 'https://a.example/', '--baseline', 'none', '--format', 'json']);

        assert.equal(result.code, EXIT_FAILED);
        assert.equal(JSON.parse(result.stdout).results[0].failures[0].finding.codes[0], 'security.a');
        assert.ok(!fake.requests.some((request) => request.includes('/compare')));
    });
});

test('a failed scan exits 2 even in mode warn', async () => {
    await withFake({ failScan: true }, async (fake) => {
        const result = await ci(fake, ['--url', 'https://a.example/', '--mode', 'warn']);

        assert.equal(result.code, EXIT_SCAN_ERROR);
        assert.match(result.stdout, /The page did not load/);
    });
});

test('a scan without a result in time exits 2', async () => {
    await withFake({ pollsUntilFinished: 1000000 }, async (fake) => {
        const stdout = sink();
        const code = await run(['ci', '--url', 'https://a.example/', '--timeout', '60'], {
            env: { ERSENI_SCAN_TOKEN: PRO_TOKEN, ERSENI_SCAN_SERVER: fake.url },
            pollMs: 61000,
            stdout: stdout,
            stderr: sink(),
            cwd: mkdtempSync(join(tmpdir(), 'erseni-scan-ci-')),
        });

        assert.equal(code, EXIT_SCAN_ERROR);
        assert.match(stdout.text, /has no result yet/);
    });
});

test('a free account exits 3 with the way to the plans', async () => {
    await withFake({}, async (fake) => {
        const result = await ci(fake, ['--url', 'https://a.example/'], { token: FREE_TOKEN });

        assert.equal(result.code, EXIT_CONFIG_ERROR);
        assert.ok(result.stdout.includes(PLAN_MESSAGE));
    });
});

test('a missing token and an invalid option exit 3 before any request', async () => {
    await withFake({}, async (fake) => {
        assert.equal((await ci(fake, ['--url', 'https://a.example/'], { token: '' })).code, EXIT_CONFIG_ERROR);
        assert.equal((await ci(fake, ['--url', 'https://a.example/', '--severity', 'severe'])).code, EXIT_CONFIG_ERROR);
        assert.deepEqual(fake.requests, []);
    });
});

test('a rate limited request waits for Retry-After instead of failing', async () => {
    await withFake({ rateLimitOnce: true, comparison: { comparable: true, newFindings: [] } }, async (fake) => {
        const result = await ci(fake, ['--url', 'https://a.example/']);

        assert.equal(result.code, EXIT_PASSED, result.stdout + result.stderr);
    });
});

test('the GitLab format writes a Code Quality report to the output file and a summary to stderr', async () => {
    await withFake({ comparison: { comparable: true, newFindings: [NEW_HIGH] } }, async (fake) => {
        const result = await ci(fake, ['--url', 'https://a.example/', '--format', 'gitlab', '--output', 'gl-code-quality-report.json']);

        assert.equal(result.code, EXIT_FAILED);
        assert.equal(result.stdout, '');
        const issues = JSON.parse(readFileSync(join(result.cwd, 'gl-code-quality-report.json'), 'utf8'));
        assert.equal(issues.length, 1);
        assert.equal(issues[0].severity, 'major');
        assert.equal(issues[0].check_name, 'erseni-scan/headers/content-security-policy');
        assert.match(issues[0].fingerprint, /^[a-f0-9]{64}$/);
        assert.deepEqual(issues[0].location, { path: '.erseni-scan.json', lines: { begin: 1 } });
        assert.match(result.stderr, /FAIL https:\/\/a\.example\//);
    });
});

test('the binary prints its help and exits 3 on an unknown command', () => {
    const bin = new URL('../bin/erseni-scan.js', import.meta.url).pathname;
    const help = spawnSync(process.execPath, [bin, 'help'], { encoding: 'utf8' });
    const unknown = spawnSync(process.execPath, [bin, 'deploy'], { encoding: 'utf8' });

    assert.equal(help.status, 0);
    assert.match(help.stdout, /Exit codes: 0 passed, 1 check failed, 2 scan failed, timed out or cannot be compared, 3 configuration or access error/);
    assert.equal(unknown.status, EXIT_CONFIG_ERROR);
});

function stubClient({ startScan, waitForResult, compare } = {}) {
    const calls = [];
    return {
        calls: calls,
        startScan: startScan ?? (async (url) => ({ token: 'a'.repeat(32), url: url })),
        waitForResult: waitForResult ?? (async (token) => ({ token: token, url: 'https://a.example/', status: 'finished', resultAvailable: true, report: report() })),
        compare: async (...args) => {
            calls.push(args);
            return compare === undefined ? { comparison: { comparable: true, newFindings: [] }, comparisonUnavailable: null } : compare(...args);
        },
    };
}

async function runStub(client, overrides) {
    return runCi({ ...DEFAULTS, urls: ['https://a.example/'], configPath: null, ...overrides }, client, { stdout: sink(), stderr: sink(), cwd: tmpdir() });
}

test('baseline previous asks the server for the scan of the same address before, without naming one', async () => {
    const client = stubClient();

    const outcome = await runStub(client, {});

    assert.equal(outcome.exitCode, EXIT_PASSED);
    assert.deepEqual(client.calls, [['a'.repeat(32), null, DEFAULTS.locale]]);
});

test('a fixed baseline the server refuses with 422 is a configuration error that names the baseline', async () => {
    const client = stubClient({ compare: async () => { throw new ScanApiError('The previous scan belongs to another website.', 422); } });

    const outcome = await runStub(client, { baseline: 'b'.repeat(32) });

    assert.equal(outcome.exitCode, EXIT_CONFIG_ERROR);
    assert.match(outcome.results[0].error, /^The baseline scan b{32} cannot be compared with https:\/\/a\.example\/: The previous scan belongs to another website\.$/);
});

test('the worst exit code of all URLs wins, a later scan error does not hide an earlier configuration error', async () => {
    const client = stubClient({
        waitForResult: async (token) => {
            throw new Error('The scan ' + token + ' broke');
        },
        startScan: async (url) => {
            if (url === 'https://a.example/') {
                throw new ScanApiError('The URL is invalid.', 400);
            }
            return { token: 'c'.repeat(32) };
        },
    });

    const outcome = await runStub(client, { urls: ['https://a.example/', 'https://b.example/'] });

    assert.equal(outcome.exitCode, EXIT_CONFIG_ERROR);
    assert.deepEqual(outcome.results.map((result) => result.errorKind), ['config', 'scan']);
});

test('a request the server refuses as invalid is a configuration error', async () => {
    const client = stubClient({ startScan: async () => { throw new ScanApiError('The URL is invalid.', 400); } });

    const outcome = await runStub(client, {});

    assert.equal(outcome.exitCode, EXIT_CONFIG_ERROR);
    assert.equal(outcome.results[0].errorKind, 'config');
});

test('a start answer without a scan token is a scan error and nothing is awaited', async () => {
    let waited = false;
    const client = stubClient({
        startScan: async () => ({ status: 'queued' }),
        waitForResult: async () => {
            waited = true;
            return null;
        },
    });

    const outcome = await runStub(client, {});

    assert.equal(outcome.exitCode, EXIT_SCAN_ERROR);
    assert.match(outcome.results[0].error, /started no scan for https:\/\/a\.example\//);
    assert.equal(waited, false);
});

test('without any argument the help appears in a terminal', async () => {
    const stdout = sink();

    const code = await run([], { stdin: { isTTY: true }, stdout: stdout });

    assert.equal(code, 0);
    assert.equal(stdout.text, HELP);
});

test('the MCP server starts on mcp, and without any argument only when stdin is not a terminal', () => {
    assert.equal(startsMcpServer(['mcp'], { isTTY: true }), true);
    assert.equal(startsMcpServer([], {}), true);
    assert.equal(startsMcpServer([], { isTTY: true }), false);
    for (const command of ['ci', 'help', 'version', '--help', 'deploy']) {
        assert.equal(startsMcpServer([command], {}), false, command);
    }
});
