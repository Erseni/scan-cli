import { readFileSync } from 'node:fs';
import { EXIT_CONFIG_ERROR, EXIT_SCAN_ERROR, runCi } from './ci.js';
import { DEFAULT_POLL_MS, DEFAULT_SERVER, SERVER_VARIABLE, ScanApiError, ScanClient, TOKEN_VARIABLE } from './client.js';
import { CONFIG_FILE, ConfigError, DEFAULT_TIMEOUT_SECONDS, loadConfig } from './config.js';
import { serveStdio } from './mcp.js';

export const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

export const HELP = `erseni-scan ${VERSION}: the erseni scan API as an MCP server and as a CI check

Usage:
  erseni-scan mcp                 run the MCP server on stdin and stdout; without any
                                  argument this also happens when stdin is not a terminal
  erseni-scan ci [options]        scan, compare and fail the job on what the options name
  erseni-scan help | version

Environment:
  ${TOKEN_VARIABLE}    API token from the API tokens page (Pro, Agency or Business plan), required
  ${SERVER_VARIABLE}   server, default ${DEFAULT_SERVER}

CI options (they win over ${CONFIG_FILE} in the working directory):
  --config <file>                   configuration file, default ${CONFIG_FILE}
  --url <url>                       address to scan, repeatable or comma separated
  --min-score <0-100>               minimum overall score
  --min-category-score <key>=<n>    minimum score of a group or category, repeatable
  --baseline previous|none|<token>  count only findings new against the scan of the same
                                    address before, a fixed scan, or every finding (default
                                    previous)
  --on-missing-baseline pass|warn|fail   what a URL without an earlier scan does to the
                                    check of new findings (default warn: passes, warns)
  --severity critical|high|medium|low   lowest severity that counts (default low)
  --include-category <key>          only findings of these groups or categories
  --exclude-category <key>          leave out findings of these groups or categories
  --ignore <code|check>             leave out findings with this code or check, repeatable
  --mode fail|warn                  warn reports and keeps the job green (default fail)
  --timeout <seconds>               wait for each scan at most this long (default ${DEFAULT_TIMEOUT_SECONDS})
  --locale en-gb|de-de              language of labels and texts
  --format text|json|github|gitlab  output format (gitlab is a Code Quality report)
  --output <file>                   write the output to a file, a summary goes to stderr

Exit codes: 0 passed, 1 check failed, 2 scan failed, timed out or cannot be compared, 3 configuration or access error.
`;

function client(env, pollMs) {
    return new ScanClient({
        server: env[SERVER_VARIABLE] && env[SERVER_VARIABLE] !== '' ? env[SERVER_VARIABLE] : DEFAULT_SERVER,
        token: env[TOKEN_VARIABLE] ?? '',
        version: VERSION,
        pollMs: pollMs,
    });
}

export function startsMcpServer(argv, stdin) {
    return argv[0] === 'mcp' || (argv.length === 0 && !stdin.isTTY);
}

export async function run(argv = process.argv.slice(2), { env = process.env, stdin = process.stdin, stdout = process.stdout, stderr = process.stderr, cwd = process.cwd(), pollMs = DEFAULT_POLL_MS } = {}) {
    const [command, ...rest] = argv;
    if (startsMcpServer(argv, stdin)) {
        serveStdio(VERSION, env);
        return null;
    }
    if (command === 'version' || command === '--version') {
        stdout.write(VERSION + '\n');
        return 0;
    }
    if (command === undefined || command === 'help' || command === '--help' || command === '-h') {
        stdout.write(HELP);
        return 0;
    }
    if (command !== 'ci') {
        stderr.write('Unknown command ' + command + '\n\n' + HELP);
        return EXIT_CONFIG_ERROR;
    }
    try {
        const config = loadConfig(rest, { cwd: cwd });
        const outcome = await runCi(config, client(env, pollMs), { stdout: stdout, stderr: stderr, cwd: cwd });
        return outcome.exitCode;
    } catch (error) {
        stderr.write('erseni-scan: ' + error.message + '\n');
        return error instanceof ConfigError || (error instanceof ScanApiError && error.isAccessError) ? EXIT_CONFIG_ERROR : EXIT_SCAN_ERROR;
    }
}
