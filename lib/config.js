import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { LOCALES, DEFAULT_LOCALE } from './client.js';

export const CONFIG_FILE = '.erseni-scan.json';
export const SEVERITIES = ['critical', 'high', 'medium', 'low'];
export const MODES = ['fail', 'warn'];
export const FORMATS = ['text', 'json', 'github', 'gitlab'];
export const BASELINE_PREVIOUS = 'previous';
export const BASELINE_NONE = 'none';
export const MISSING_BASELINE_PASS = 'pass';
export const MISSING_BASELINE_WARN = 'warn';
export const MISSING_BASELINE_FAIL = 'fail';
export const MISSING_BASELINE = [MISSING_BASELINE_PASS, MISSING_BASELINE_WARN, MISSING_BASELINE_FAIL];
export const DEFAULT_TIMEOUT_SECONDS = 1800;
const SCAN_TOKEN = /^[a-f0-9]{32}$/;
const CATEGORY_KEY = /^[A-Za-z][A-Za-z0-9-]*$/;

export class ConfigError extends Error {}

export const DEFAULTS = Object.freeze({
    urls: [],
    minScore: null,
    minCategoryScores: {},
    baseline: BASELINE_PREVIOUS,
    onMissingBaseline: MISSING_BASELINE_WARN,
    severity: 'low',
    includeCategories: [],
    excludeCategories: [],
    ignore: [],
    mode: 'fail',
    timeoutSeconds: DEFAULT_TIMEOUT_SECONDS,
    locale: DEFAULT_LOCALE,
    format: 'text',
    output: null,
});

const KEYS = Object.keys(DEFAULTS);

const LIST_FLAGS = {
    '--url': 'urls',
    '--include-category': 'includeCategories',
    '--exclude-category': 'excludeCategories',
    '--ignore': 'ignore',
};

const VALUE_FLAGS = {
    '--min-score': 'minScore',
    '--baseline': 'baseline',
    '--on-missing-baseline': 'onMissingBaseline',
    '--severity': 'severity',
    '--mode': 'mode',
    '--timeout': 'timeoutSeconds',
    '--locale': 'locale',
    '--format': 'format',
    '--output': 'output',
};

function splitList(value) {
    return value.split(',').map((part) => part.trim()).filter((part) => part !== '');
}

function score(value, name) {
    const number = typeof value === 'string' && /^\d+$/.test(value) ? Number(value) : value;
    if (!Number.isInteger(number) || number < 0 || number > 100) {
        throw new ConfigError(name + ' must be a whole number from 0 to 100, got ' + JSON.stringify(value));
    }
    return number;
}

function stringList(value, name) {
    if (!Array.isArray(value) || value.some((entry) => typeof entry !== 'string' || entry.trim() === '')) {
        throw new ConfigError(name + ' must be a list of non-empty strings');
    }
    return value.map((entry) => entry.trim());
}

function oneOf(value, allowed, name) {
    if (!allowed.includes(value)) {
        throw new ConfigError(name + ' must be one of ' + allowed.join(', ') + ', got ' + JSON.stringify(value));
    }
    return value;
}

function categoryList(value, name) {
    const list = stringList(value, name);
    const invalid = list.find((entry) => !CATEGORY_KEY.test(entry));
    if (invalid !== undefined) {
        throw new ConfigError(name + ' holds an invalid category key: ' + JSON.stringify(invalid));
    }
    return list;
}

function url(value) {
    let parsed;
    try {
        parsed = new URL(value);
    } catch {
        throw new ConfigError('Not a valid URL: ' + JSON.stringify(value));
    }
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
        throw new ConfigError('A URL to scan must use http or https: ' + JSON.stringify(value));
    }
    return value;
}

export function validate(raw, source) {
    if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
        throw new ConfigError(source + ' must hold a JSON object');
    }
    const unknown = Object.keys(raw).filter((key) => !KEYS.includes(key));
    if (unknown.length > 0) {
        throw new ConfigError(source + ' holds unknown keys: ' + unknown.join(', ') + '. Known keys: ' + KEYS.join(', '));
    }
    const config = {};
    if (raw.urls !== undefined) {
        config.urls = stringList(raw.urls, 'urls').map(url);
    }
    if (raw.minScore !== undefined) {
        config.minScore = raw.minScore === null ? null : score(raw.minScore, 'minScore');
    }
    if (raw.minCategoryScores !== undefined) {
        if (raw.minCategoryScores === null || typeof raw.minCategoryScores !== 'object' || Array.isArray(raw.minCategoryScores)) {
            throw new ConfigError('minCategoryScores must be an object of category key to score');
        }
        config.minCategoryScores = {};
        for (const [key, value] of Object.entries(raw.minCategoryScores)) {
            categoryList([key], 'minCategoryScores');
            config.minCategoryScores[key] = score(value, 'minCategoryScores.' + key);
        }
    }
    if (raw.baseline !== undefined) {
        if (typeof raw.baseline !== 'string' || (![BASELINE_PREVIOUS, BASELINE_NONE].includes(raw.baseline) && !SCAN_TOKEN.test(raw.baseline))) {
            throw new ConfigError('baseline must be "previous", "none" or the 32 character token of a scan, got ' + JSON.stringify(raw.baseline));
        }
        config.baseline = raw.baseline;
    }
    if (raw.onMissingBaseline !== undefined) {
        config.onMissingBaseline = oneOf(raw.onMissingBaseline, MISSING_BASELINE, 'onMissingBaseline');
    }
    if (raw.severity !== undefined) {
        config.severity = oneOf(raw.severity, SEVERITIES, 'severity');
    }
    if (raw.includeCategories !== undefined) {
        config.includeCategories = categoryList(raw.includeCategories, 'includeCategories');
    }
    if (raw.excludeCategories !== undefined) {
        config.excludeCategories = categoryList(raw.excludeCategories, 'excludeCategories');
    }
    if (raw.ignore !== undefined) {
        config.ignore = stringList(raw.ignore, 'ignore');
    }
    if (raw.mode !== undefined) {
        config.mode = oneOf(raw.mode, MODES, 'mode');
    }
    if (raw.timeoutSeconds !== undefined) {
        const number = typeof raw.timeoutSeconds === 'string' && /^\d+$/.test(raw.timeoutSeconds) ? Number(raw.timeoutSeconds) : raw.timeoutSeconds;
        if (!Number.isInteger(number) || number < 60 || number > 7200) {
            throw new ConfigError('timeoutSeconds must be a whole number of seconds from 60 to 7200, got ' + JSON.stringify(raw.timeoutSeconds));
        }
        config.timeoutSeconds = number;
    }
    if (raw.locale !== undefined) {
        config.locale = oneOf(raw.locale, LOCALES, 'locale');
    }
    if (raw.format !== undefined) {
        config.format = oneOf(raw.format, FORMATS, 'format');
    }
    if (raw.output !== undefined) {
        if (raw.output !== null && (typeof raw.output !== 'string' || raw.output.trim() === '')) {
            throw new ConfigError('output must be a file path');
        }
        config.output = raw.output;
    }
    return config;
}

export function parseFlags(argv) {
    const flags = {};
    let configPath = null;
    for (let index = 0; index < argv.length; index++) {
        const arg = argv[index];
        const equals = arg.indexOf('=');
        const name = arg.startsWith('--') && equals > 0 ? arg.slice(0, equals) : arg;
        const inline = arg.startsWith('--') && equals > 0 ? arg.slice(equals + 1) : null;
        const next = () => {
            if (inline !== null) {
                return inline;
            }
            const value = argv[index + 1];
            if (value === undefined || value.startsWith('--')) {
                throw new ConfigError(name + ' needs a value');
            }
            index++;
            return value;
        };
        if (name === '--config') {
            configPath = next();
        } else if (LIST_FLAGS[name] !== undefined) {
            const key = LIST_FLAGS[name];
            flags[key] = [...(flags[key] ?? []), ...splitList(next())];
        } else if (name === '--min-category-score') {
            const value = next();
            const match = /^([^=:]+)[=:](.+)$/.exec(value);
            if (match === null) {
                throw new ConfigError('--min-category-score takes category=score, for example security=80, got ' + JSON.stringify(value));
            }
            flags.minCategoryScores = { ...(flags.minCategoryScores ?? {}), [match[1].trim()]: match[2].trim() };
        } else if (VALUE_FLAGS[name] !== undefined) {
            flags[VALUE_FLAGS[name]] = next();
        } else {
            throw new ConfigError('Unknown option ' + arg + '. Run erseni-scan help for the options');
        }
    }
    return { flags: flags, configPath: configPath };
}

export function loadConfig(argv, { cwd = process.cwd() } = {}) {
    const { flags, configPath } = parseFlags(argv);
    const path = resolve(cwd, configPath ?? CONFIG_FILE);
    let fromFile = {};
    if (configPath !== null || existsSync(path)) {
        let text;
        try {
            text = readFileSync(path, 'utf8');
        } catch (error) {
            throw new ConfigError('Cannot read the configuration ' + path + ': ' + error.message);
        }
        let raw;
        try {
            raw = JSON.parse(text);
        } catch (error) {
            throw new ConfigError('The configuration ' + path + ' is not valid JSON: ' + error.message);
        }
        fromFile = validate(raw, path);
    }
    const config = { ...DEFAULTS, ...fromFile, ...validate(flags, 'the command line'), configPath: existsSync(path) ? path : null };
    if (config.urls.length === 0) {
        throw new ConfigError('No URL to scan: give --url or "urls" in ' + CONFIG_FILE);
    }
    return config;
}
