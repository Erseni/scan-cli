import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { test } from 'node:test';

const read = (path) => readFileSync(new URL('../' + path, import.meta.url), 'utf8');
const packageJson = JSON.parse(read('package.json'));
const serverJson = JSON.parse(read('server.json'));

test('server.json names the server like the mcpName of the npm package', () => {
    assert.equal(serverJson.name, packageJson.mcpName);
});

test('server.json carries the version of package.json, so the MCP Registry gets the release that npm gets', () => {
    assert.equal(serverJson.version, packageJson.version);
    assert.deepEqual(serverJson.packages.map((entry) => [entry.identifier, entry.version]), [[packageJson.name, packageJson.version]]);
});

test('server.json keeps title and description within the 100 characters the MCP Registry accepts', () => {
    assert.ok(serverJson.title.length <= 100, serverJson.title.length + ' characters: ' + serverJson.title);
    assert.ok(serverJson.description.length <= 100, serverJson.description.length + ' characters: ' + serverJson.description);
});

test('the GitHub Action and the GitLab template run the released version by default', () => {
    assert.match(read('action.yml'), new RegExp("default: '" + packageJson.version.replaceAll('.', '\\.') + "'"));
    assert.match(read('gitlab/erseni-scan.gitlab-ci.yml'), new RegExp('ERSENI_SCAN_VERSION: "' + packageJson.version.replaceAll('.', '\\.') + '"'));
});

test('the package is MIT licensed and ships its licence', () => {
    assert.equal(packageJson.license, 'MIT');
    assert.ok(packageJson.files.includes('LICENSE'));
    assert.match(read('LICENSE'), /^MIT License/);
});

const examples = readdirSync(new URL('../examples/', import.meta.url), { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => new URL((entry.parentPath ?? entry.path) + '/' + entry.name, 'file://').pathname.split('/examples/')[1]);

test('every pipeline example runs the released version, fails on new findings and stays green on its first run', () => {
    assert.ok(examples.length >= 15, 'examples found: ' + examples.join(', '));
    for (const example of examples) {
        const text = read('examples/' + example);
        const versions = [...text.matchAll(/@erseni\/scan@([0-9.]+)/g)].map((match) => match[1]);
        if (!example.startsWith('github-actions/') && !example.startsWith('gitlab-ci/')) {
            assert.deepEqual([...new Set(versions)], [packageJson.version], example);
        }
        assert.match(text.replaceAll("', '", ' '), /--baseline previous --on-missing-baseline warn --severity high/, example);
        assert.doesNotMatch(text, /ERSENI_SCAN_TOKEN\s*[:=]\s*['"]?[a-zA-Z0-9]{20,}/, example);
    }
    assert.ok(packageJson.files.includes('examples/'));
});

test('the README shows every pipeline example as it is in examples/', () => {
    const readme = read('README.md');
    for (const example of examples) {
        assert.ok(readme.includes(read('examples/' + example).trimEnd() + '\n```'), example);
    }
});
