import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { CONFIG_FILE, ConfigError, DEFAULT_TIMEOUT_SECONDS, DEFAULTS, loadConfig } from '../lib/config.js';
import { HELP } from '../lib/main.js';

function directoryWith(config) {
    const directory = mkdtempSync(join(tmpdir(), 'erseni-scan-config-'));
    if (config !== undefined) {
        writeFileSync(join(directory, CONFIG_FILE), typeof config === 'string' ? config : JSON.stringify(config));
    }
    return directory;
}

test('a flag wins over the file and a list flag replaces the list of the file', () => {
    const cwd = directoryWith({ urls: ['https://a.example/'], severity: 'low', minScore: 50, minCategoryScores: { security: 60 } });

    const config = loadConfig(['--url', 'https://b.example/,https://c.example/', '--severity', 'high', '--min-category-score', 'headers=70'], { cwd: cwd });

    assert.deepEqual(config.urls, ['https://b.example/', 'https://c.example/']);
    assert.equal(config.severity, 'high');
    assert.equal(config.minScore, 50);
    assert.deepEqual(config.minCategoryScores, { headers: 70 });
});

test('without a file the defaults hold', () => {
    const config = loadConfig(['--url', 'https://a.example/'], { cwd: directoryWith() });

    assert.equal(config.baseline, DEFAULTS.baseline);
    assert.equal(config.onMissingBaseline, 'warn');
    assert.equal(config.mode, 'fail');
    assert.equal(config.configPath, null);
});

test('every invalid option is a configuration error, not a silent default', () => {
    const cwd = directoryWith();
    const invalid = [
        [],
        ['--url', 'ftp://a.example/'],
        ['--url', 'https://a.example/', '--severity', 'severe'],
        ['--url', 'https://a.example/', '--min-score', '101'],
        ['--url', 'https://a.example/', '--min-score', '-1'],
        ['--url', 'https://a.example/', '--baseline', 'yesterday'],
        ['--url', 'https://a.example/', '--mode', 'quiet'],
        ['--url', 'https://a.example/', '--on-missing-baseline', 'ignore'],
        ['--url', 'https://a.example/', '--timeout', '59'],
        ['--url', 'https://a.example/', '--timeout', '7201'],
        ['--url', 'https://a.example/', '--min-category-score', 'security'],
        ['--url', 'https://a.example/', '--format', 'xml'],
        ['--url', 'https://a.example/', '--unknown', 'x'],
        ['--url'],
        ['--url', 'https://a.example/', '--baseline', 'x' + 'a'.repeat(32)],
        ['--url', 'https://a.example/', '--baseline', 'a'.repeat(32) + 'x'],
    ];
    for (const argv of invalid) {
        assert.throws(() => loadConfig(argv, { cwd: cwd }), ConfigError, argv.join(' '));
    }
});

test('the limits themselves are allowed', () => {
    const config = loadConfig(['--url', 'https://a.example/', '--min-score', '100', '--timeout', '60', '--baseline', 'a'.repeat(32)], { cwd: directoryWith() });

    assert.equal(config.minScore, 100);
    assert.equal(config.timeoutSeconds, 60);
    assert.equal(config.baseline, 'a'.repeat(32));
    assert.equal(loadConfig(['--url', 'https://a.example/', '--min-score', '0', '--timeout', '7200'], { cwd: directoryWith() }).timeoutSeconds, 7200);
});

test('an unknown option names itself', () => {
    assert.throws(() => loadConfig(['--url', 'https://a.example/', '--treshold', 'high'], { cwd: directoryWith() }), /Unknown option --treshold/);
});

test('a score below 0 in the file is refused', () => {
    assert.throws(() => loadConfig([], { cwd: directoryWith({ urls: ['https://a.example/'], minScore: -1 }) }), /minScore must be a whole number from 0 to 100/);
});

test('a file with unknown keys or broken JSON is refused', () => {
    assert.throws(() => loadConfig([], { cwd: directoryWith({ urls: ['https://a.example/'], treshold: 'high' }) }), /unknown keys: treshold/);
    assert.throws(() => loadConfig([], { cwd: directoryWith('{"urls": [') }), /not valid JSON/);
    assert.throws(() => loadConfig(['--config', 'missing.json'], { cwd: directoryWith() }), /Cannot read/);
});

test('every invalid value in the file is a configuration error, not a silent default', () => {
    const invalid = [
        [],
        'just text',
        null,
        { urls: ['https://a.example/', ''] },
        { urls: ['https://a.example/'], ignore: ['security.a', '   '] },
        { urls: ['https://a.example/'], excludeCategories: ['1headers'] },
        { urls: ['https://a.example/'], includeCategories: ['head ers'] },
        { urls: ['https://a.example/'], minCategoryScores: null },
        { urls: ['https://a.example/'], minCategoryScores: 5 },
        { urls: ['https://a.example/'], minCategoryScores: [] },
        { urls: ['https://a.example/'], locale: 'fr-fr' },
        { urls: ['https://a.example/'], onMissingBaseline: 'Fail' },
        { urls: ['https://a.example/'], output: '' },
        { urls: ['https://a.example/'], output: 5 },
    ];
    for (const raw of invalid) {
        assert.throws(() => loadConfig([], { cwd: directoryWith(JSON.stringify(raw)) }), ConfigError, JSON.stringify(raw));
    }
});

test('a valid category, locale and output from the file are taken', () => {
    const config = loadConfig([], { cwd: directoryWith({ urls: ['https://a.example/'], excludeCategories: ['headers'], locale: 'de-de', output: 'report.json', onMissingBaseline: 'fail' }) });
    assert.equal(config.onMissingBaseline, 'fail');
    assert.equal(loadConfig(['--on-missing-baseline', 'pass'], { cwd: directoryWith({ urls: ['https://a.example/'], onMissingBaseline: 'fail' }) }).onMissingBaseline, 'pass', 'the flag wins over the file');

    assert.deepEqual(config.excludeCategories, ['headers']);
    assert.equal(config.locale, 'de-de');
    assert.equal(config.output, 'report.json');
    assert.throws(() => loadConfig(['--url', 'https://a.example/', '--locale', 'fr-fr'], { cwd: directoryWith() }), ConfigError);
    assert.throws(() => loadConfig(['--url', 'https://a.example/', '--exclude-category', '1headers'], { cwd: directoryWith() }), ConfigError);
});

test('a check waits 45 minutes for a scan unless told otherwise', () => {
    assert.equal(DEFAULT_TIMEOUT_SECONDS, 2700);
    assert.equal(loadConfig(['--url', 'https://a.example/', '--min-score', '0'], { cwd: directoryWith() }).timeoutSeconds, 2700);
    assert.match(HELP, /--timeout <seconds>\s+wait for each scan at most this long \(default 2700\)/);
});
