#!/usr/bin/env node
/**
 * Generate a Cloudflare Workers-compatible PBKDF2-SHA256 password hash.
 *
 * Usage:
 *   node scripts/hash-password.mjs
 *   ADMIN_PASSWORD="your-strong-password" node scripts/hash-password.mjs
 */
import readline from 'node:readline';
import { hashPassword } from '../src/lib/security.js';

function promptPassword() {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY) {
      reject(new Error('Set ADMIN_PASSWORD env var or run in an interactive terminal.'));
      return;
    }
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    process.stdout.write('Enter admin password (min 12 chars recommended): ');
    const origWrite = rl._writeToOutput.bind(rl);
    rl._writeToOutput = (str) => {
      if (str.includes('\n') || str.includes('\r')) origWrite(str);
    };
    rl.question('', (answer) => {
      rl.close();
      process.stdout.write('\n');
      resolve(answer);
    });
  });
}

const password = process.env.ADMIN_PASSWORD || (await promptPassword());
if (!password || password.length < 8) {
  console.error('Error: password must be at least 8 characters long.');
  process.exit(1);
}
if (password.length < 12) {
  console.warn('Warning: consider using at least 12 characters for the owner password.');
}

const hash = await hashPassword(password);
console.log('\nStore this value as the OWNER_PASSWORD_HASH secret (never commit it):');
console.log(hash);
console.log('\nExample (staging):');
console.log('  npx wrangler secret put OWNER_PASSWORD_HASH --env staging');
