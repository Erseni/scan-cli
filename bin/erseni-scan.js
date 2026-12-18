#!/usr/bin/env node
import { run } from '../lib/main.js';

const code = await run();
if (code !== null) {
    process.exitCode = code;
}
