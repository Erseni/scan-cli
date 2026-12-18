import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ScanClient, normaliseServer } from '../lib/client.js';

test('the server is reached over https, plain http only on the own machine', () => {
    assert.equal(normaliseServer('https://scan.example/'), 'https://scan.example');
    assert.equal(normaliseServer('http://localhost:8080/'), 'http://localhost:8080');
    assert.equal(normaliseServer('http://127.0.0.1:9000'), 'http://127.0.0.1:9000');
    for (const server of ['http://scan.example/', 'http://10.0.0.1/', 'ftp://scan.example/', 'scan.example']) {
        assert.throws(() => normaliseServer(server), Error, server);
    }
    assert.throws(() => new ScanClient({ server: 'http://scan.example', token: 'x' }), /must be reached over https/);
});
