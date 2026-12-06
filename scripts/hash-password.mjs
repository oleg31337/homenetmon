#!/usr/bin/env node
/**
 * Generate an ADMIN_PASSWORD_HASH value for homenetmon.
 *
 *   node scripts/hash-password.mjs 'my secret password'
 *   echo -n 'my secret password' | node scripts/hash-password.mjs
 *
 * Paste the output into your docker .env:
 *   ADMIN_PASSWORD_HASH=scrypt$16384$8$1$...
 */
import crypto from 'crypto';
import { createInterface } from 'readline';

function hashPassword(password, { N = 16384, r = 8, p = 1 } = {}) {
    const salt = crypto.randomBytes(16);
    const hash = crypto.scryptSync(password, salt, 32, { N, r, p, maxmem: 128 * N * r * 2 });
    return ['scrypt', N, r, p, salt.toString('base64'), hash.toString('base64')].join('$');
}

function ask(prompt) {
    return new Promise((resolve) => {
        const rl = createInterface({ input: process.stdin, output: process.stderr });
        rl.question(prompt, (answer) => { rl.close(); resolve(answer); });
    });
}

(async () => {
    let password = process.argv[2];
    if (password === undefined) {
        if (!process.stdin.isTTY) {
            const chunks = [];
            for await (const chunk of process.stdin) chunks.push(chunk);
            password = Buffer.concat(chunks).toString('utf8').replace(/\n$/, '');
        } else {
            password = await ask('Password: ');
        }
    }
    if (!password) {
        console.error('No password given. Usage: node scripts/hash-password.mjs <password>');
        process.exit(1);
    }
    console.log(hashPassword(password));
})();
