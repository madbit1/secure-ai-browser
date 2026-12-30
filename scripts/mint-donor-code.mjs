#!/usr/bin/env node
// Mints a supporter code (SAB-DONOR-XXXXXXXX.<ed25519 sig>) that unlocks
// custom-first start-page backgrounds. Verified offline by the app against
// the embedded public key — the private key never ships.
//
// Usage:
//   node scripts/mint-donor-code.mjs            # key from donor-private-key.txt
//   SAB_DONOR_KEY=<pkcs8-der-base64> node scripts/mint-donor-code.mjs
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const keyB64 = process.env.SAB_DONOR_KEY
  || fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'donor-private-key.txt'), 'utf8').trim();

const privateKey = crypto.createPrivateKey({
  key: Buffer.from(keyB64, 'base64'), format: 'der', type: 'pkcs8'
});
const id = 'SAB-DONOR-' + crypto.randomBytes(4).toString('hex').toUpperCase();
const sig = crypto.sign(null, Buffer.from(id), privateKey).toString('base64url');
console.log(id + '.' + sig);
