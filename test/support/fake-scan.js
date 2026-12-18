import { createServer } from 'node:http';

export const PRO_TOKEN = 'pro-token';
export const FREE_TOKEN = 'free-token';
export const PLAN_MESSAGE = 'API access requires a Pro, Agency or Business plan. Plans: https://scan.example/pricing';

function sendJson(response, status, payload, headers = {}) {
    response.writeHead(status, { 'Content-Type': 'application/json', ...headers });
    response.end(JSON.stringify(payload));
}

function readBody(request) {
    return new Promise((resolveBody) => {
        const chunks = [];
        request.on('data', (chunk) => chunks.push(chunk));
        request.on('end', () => resolveBody(Buffer.concat(chunks).toString('utf8')));
    });
}

export function report({ overall = 80, groups = [{ key: 'security', score: 80, dimensions: [{ key: 'headers', score: 75 }, { key: 'transport', score: 90 }] }], findings = [] } = {}) {
    return { scores: { overall: overall, groups: groups }, findings: findings };
}

export class FakeScan {
    constructor({ pollsUntilFinished = 1, report: scanReport = report(), comparison = null, failScan = false, rateLimitOnce = false } = {}) {
        this.pollsUntilFinished = pollsUntilFinished;
        this.report = scanReport;
        this.comparison = comparison;
        this.failScan = failScan;
        this.rateLimitOnce = rateLimitOnce;
        this.scans = new Map();
        this.requests = [];
        this.counter = 0;
    }

    async start() {
        this.server = createServer((request, response) => {
            this.route(request, response).catch((error) => sendJson(response, 500, { errorMessage: error.message }));
        });
        await new Promise((resolveListen) => this.server.listen(0, '127.0.0.1', resolveListen));
        this.url = 'http://127.0.0.1:' + this.server.address().port;
        return this;
    }

    stop() {
        return new Promise((resolveClose) => this.server.close(resolveClose));
    }

    async route(request, response) {
        const url = new URL(request.url, 'http://localhost');
        this.requests.push(request.method + ' ' + url.pathname + url.search);
        const bearer = /^Bearer (.+)$/.exec(request.headers.authorization ?? '')?.[1];
        if (bearer === undefined) {
            sendJson(response, 401, { errorMessage: 'Invalid or missing API token.' });
            return;
        }
        if (bearer === FREE_TOKEN) {
            sendJson(response, 403, { errorMessage: PLAN_MESSAGE, pricingUrl: 'https://scan.example/pricing' });
            return;
        }
        if (this.rateLimitOnce) {
            this.rateLimitOnce = false;
            sendJson(response, 429, { errorMessage: 'Too many requests.' }, { 'Retry-After': '1' });
            return;
        }
        if (request.method === 'POST' && url.pathname === '/api/v1/scans') {
            const body = JSON.parse(await readBody(request));
            const token = String(++this.counter).padStart(32, 'a');
            this.scans.set(token, { url: body.url, polls: 0 });
            sendJson(response, 202, { token: token, status: 'queued', statusUrl: '/api/v1/scans/' + token });
            return;
        }
        const match = /^\/api\/v1\/scans\/([a-f0-9]{32})(\/security|\/compare)?$/.exec(url.pathname);
        const scan = match === null ? undefined : this.scans.get(match[1]);
        if (scan === undefined) {
            sendJson(response, 404, { errorMessage: 'Scan not found.' });
            return;
        }
        const token = match[1];
        const finished = scan.polls >= this.pollsUntilFinished;
        if (match[2] === '/compare') {
            const previous = url.searchParams.get('previous');
            if (previous !== null && previous === 'f'.repeat(32)) {
                sendJson(response, 404, { errorMessage: 'The previous scan is not part of the last 20 states of this website.' });
                return;
            }
            sendJson(response, 200, {
                token: token,
                resultAvailable: finished,
                comparison: finished ? this.comparison : null,
                comparisonUnavailable: !finished ? 'scanUnfinished' : (this.comparison === null ? 'noEarlierScanOfUrl' : null),
            });
            return;
        }
        scan.polls++;
        const status = this.failScan ? 'failed' : (finished ? 'finished' : 'running');
        const body = { token: token, url: scan.url, status: status, resultAvailable: !this.failScan && finished, scanErrorMessage: this.failScan ? 'The page did not load.' : null };
        if (match[2] === '/security') {
            body.security = finished ? { score: 70 } : null;
        } else if (finished) {
            body.report = this.report;
        }
        sendJson(response, 200, body);
    }
}
