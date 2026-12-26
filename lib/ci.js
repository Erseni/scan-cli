import { writeFileSync } from 'node:fs';
import { relative, resolve } from 'node:path';
import { ScanApiError, ScanFailed, ScanWaitTimeout } from './client.js';
import { BASELINE_NONE, BASELINE_PREVIOUS, ConfigError } from './config.js';
import { ScanWithoutOpenedPage, ScanWithoutReport, evaluate } from './evaluate.js';
import { render, text } from './format.js';

export const EXIT_PASSED = 0;
export const EXIT_FAILED = 1;
export const EXIT_SCAN_ERROR = 2;
export const EXIT_CONFIG_ERROR = 3;

class ConfigOrAccessProblem extends Error {}

function classify(error) {
    if (error instanceof ConfigError || error instanceof ConfigOrAccessProblem) {
        return EXIT_CONFIG_ERROR;
    }
    if (error instanceof ScanApiError && (error.isAccessError || error.isRequestError)) {
        return EXIT_CONFIG_ERROR;
    }
    return EXIT_SCAN_ERROR;
}

async function checkUrl(client, config, url) {
    const started = await client.startScan(url);
    if (typeof started?.token !== 'string') {
        throw new Error('The scan API started no scan for ' + url);
    }
    const scan = await client.waitForResult(started.token, { locale: config.locale, timeoutMs: config.timeoutSeconds * 1000 });
    let comparison = null;
    if (config.baseline !== BASELINE_NONE) {
        try {
            comparison = await client.compare(started.token, config.baseline === BASELINE_PREVIOUS ? null : config.baseline, config.locale);
        } catch (error) {
            if (error instanceof ScanApiError && (error.status === 404 || error.status === 422) && config.baseline !== BASELINE_PREVIOUS) {
                throw new ConfigOrAccessProblem('The baseline scan ' + config.baseline + ' cannot be compared with ' + url + ': ' + error.message);
            }
            throw error;
        }
    }
    return evaluate(config, scan, comparison);
}

export async function runCi(config, client, { stdout = process.stdout, stderr = process.stderr, cwd = process.cwd() } = {}) {
    const results = [];
    let exitCode = EXIT_PASSED;
    for (const url of config.urls) {
        try {
            const result = await checkUrl(client, config, url);
            results.push(result);
            if (!result.passed && config.mode === 'fail') {
                exitCode = Math.max(exitCode, EXIT_FAILED);
            }
        } catch (error) {
            const code = classify(error);
            exitCode = Math.max(exitCode, code);
            results.push({ url: url, error: error.message, errorKind: code === EXIT_CONFIG_ERROR ? 'config' : (error instanceof ScanWaitTimeout ? 'timeout' : (error instanceof ScanFailed ? 'scanFailed' : (error instanceof ScanWithoutReport ? 'noReport' : (error instanceof ScanWithoutOpenedPage ? 'pageNotOpened' : 'scan')))) });
        }
    }
    const failed = results.filter((result) => result.error === undefined && !result.passed).length;
    const errors = results.filter((result) => result.error !== undefined).length;
    const unbased = results.filter((result) => result.error === undefined && result.warnings.length > 0).length;
    const summary = errors > 0
        ? 'erseni scan: ' + errors + ' of ' + results.length + ' URLs could not be checked'
        : (failed === 0
            ? 'erseni scan: all ' + results.length + ' URLs passed' + (unbased > 0 ? ', ' + unbased + ' with a warning' : '')
            : 'erseni scan: ' + failed + ' of ' + results.length + ' URLs did not pass' + (config.mode === 'warn' ? ' (mode warn, the job stays green)' : ''));
    const outcome = { mode: config.mode, exitCode: exitCode, summary: summary, results: results };
    const path = config.configPath === null ? '.erseni-scan.json' : relative(cwd, config.configPath);
    const rendered = render(config.format, outcome, { path: path });
    if (config.output !== null) {
        writeFileSync(resolve(cwd, config.output), rendered);
        stderr.write(text(outcome));
    } else {
        stdout.write(rendered);
        if (config.format === 'json' || config.format === 'gitlab') {
            stderr.write(summary + '\n');
        }
    }
    return outcome;
}
