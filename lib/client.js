export const DEFAULT_SERVER = 'https://scan.erseni.com';
export const TOKEN_VARIABLE = 'ERSENI_SCAN_TOKEN';
export const SERVER_VARIABLE = 'ERSENI_SCAN_SERVER';
export const DEFAULT_LOCALE = 'en-gb';
export const LOCALES = ['en-gb', 'de-de'];
export const DEFAULT_POLL_MS = 15000;
const MAX_RATE_LIMIT_WAITS = 20;
const DEFAULT_RETRY_AFTER_SECONDS = 30;

export class ScanApiError extends Error {
    constructor(message, status, body = null) {
        super(message);
        this.status = status;
        this.body = body;
    }

    get isAccessError() {
        return this.status === 401 || this.status === 403;
    }

    get isRequestError() {
        return this.status === 400 || this.status === 404 || this.status === 422;
    }
}

export class ScanWaitTimeout extends Error {
    constructor(token, lastStatus) {
        super('The scan ' + token + ' has no result yet (status ' + lastStatus + ')');
        this.token = token;
        this.lastStatus = lastStatus;
    }
}

export class ScanFailed extends Error {
    constructor(token, message) {
        super('The scan ' + token + ' failed: ' + (message ?? 'no reason given'));
        this.token = token;
    }
}

export function normaliseServer(server) {
    let url;
    try {
        url = new URL(server);
    } catch {
        throw new Error('Not a valid server URL: ' + server);
    }
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname))) {
        throw new Error('The server must be reached over https: ' + server);
    }
    return url.toString().replace(/\/+$/, '');
}

export function sleep(ms, signal) {
    return new Promise((resolveSleep, rejectSleep) => {
        if (signal?.aborted) {
            rejectSleep(signal.reason);
            return;
        }
        const timer = setTimeout(resolveSleep, ms);
        signal?.addEventListener('abort', () => {
            clearTimeout(timer);
            rejectSleep(signal.reason);
        }, { once: true });
    });
}

function messageOf(body, status) {
    if (body && typeof body === 'object') {
        if (typeof body.errorMessage === 'string' && body.errorMessage !== '') {
            const fields = body.fieldErrors && typeof body.fieldErrors === 'object'
                ? Object.entries(body.fieldErrors).map(([field, message]) => field + ': ' + message)
                : [];
            return fields.length > 0 ? body.errorMessage + ' (' + fields.join(', ') + ')' : body.errorMessage;
        }
    }
    return 'The scan API answered with HTTP ' + status;
}

export class ScanClient {
    constructor({ server = DEFAULT_SERVER, token, version = '0.0.0', fetchImpl = globalThis.fetch, pollMs = DEFAULT_POLL_MS, sleepImpl = sleep }) {
        if (typeof token !== 'string' || token.trim() === '') {
            throw new ScanApiError('No API token: set ' + TOKEN_VARIABLE + ' to a token from the API tokens page of your erseni scan account.', 401);
        }
        this.server = normaliseServer(server);
        this.token = token.trim();
        this.version = version;
        this.fetchImpl = fetchImpl;
        this.pollMs = pollMs;
        this.sleep = sleepImpl;
    }

    async request(method, path, { body, signal } = {}) {
        for (let waits = 0; ; waits++) {
            const response = await this.fetchImpl(this.server + path, {
                method: method,
                headers: {
                    Authorization: 'Bearer ' + this.token,
                    Accept: 'application/json',
                    'User-Agent': 'erseni-scan/' + this.version,
                    ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
                },
                body: body === undefined ? undefined : JSON.stringify(body),
                signal: signal,
            });
            const text = await response.text();
            let json = null;
            if (text !== '') {
                try {
                    json = JSON.parse(text);
                } catch {
                    throw new ScanApiError('The scan API did not answer with JSON (HTTP ' + response.status + ')', response.status);
                }
            }
            if (response.status === 429 && waits < MAX_RATE_LIMIT_WAITS) {
                const retryAfter = Number.parseInt(response.headers.get('Retry-After') ?? '', 10);
                await this.sleep((Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter : DEFAULT_RETRY_AFTER_SECONDS) * 1000, signal);
                continue;
            }
            if (!response.ok) {
                throw new ScanApiError(messageOf(json, response.status), response.status, json);
            }
            return json;
        }
    }

    startScan(url, options = {}) {
        return this.request('POST', '/api/v1/scans', { ...options, body: { url: url } });
    }

    getScan(token, locale = DEFAULT_LOCALE, options = {}) {
        return this.request('GET', '/api/v1/scans/' + encodeURIComponent(token) + '?locale=' + encodeURIComponent(locale), options);
    }

    getSecurity(token, locale = DEFAULT_LOCALE, options = {}) {
        return this.request('GET', '/api/v1/scans/' + encodeURIComponent(token) + '/security?locale=' + encodeURIComponent(locale), options);
    }

    compare(token, previous = null, locale = DEFAULT_LOCALE, options = {}) {
        const query = new URLSearchParams({ locale: locale });
        if (previous !== null && previous !== '') {
            query.set('previous', previous);
        }
        return this.request('GET', '/api/v1/scans/' + encodeURIComponent(token) + '/compare?' + query.toString(), options);
    }

    async waitForResult(token, { locale = DEFAULT_LOCALE, timeoutMs, signal, read = (scanToken) => this.getScan(scanToken, locale, { signal: signal }) } = {}) {
        const deadline = Date.now() + timeoutMs;
        for (;;) {
            const scan = await read(token);
            if (scan.status === 'failed') {
                throw new ScanFailed(token, scan.scanErrorMessage);
            }
            if (scan.resultAvailable === true) {
                return scan;
            }
            if (Date.now() + this.pollMs > deadline) {
                throw new ScanWaitTimeout(token, scan.status);
            }
            await this.sleep(this.pollMs, signal);
        }
    }
}
