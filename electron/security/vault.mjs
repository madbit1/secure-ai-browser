import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { Low } from 'lowdb';
import { JSONFile } from 'lowdb/node';
import { nanoid } from 'nanoid';

function deriveKeyFromPassword(password, salt) {
  return crypto.pbkdf2Sync(password, salt, 120000, 32, 'sha512');
}

function encryptJson(obj, key) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const plaintext = Buffer.from(JSON.stringify(obj), 'utf8');
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ciphertext]).toString('base64');
}

function decryptJson(encoded, key) {
  const buf = Buffer.from(encoded, 'base64');
  const iv = buf.subarray(0, 12);
  const tag = buf.subarray(12, 28);
  const ciphertext = buf.subarray(28);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(plaintext.toString('utf8'));
}

export function createVaultApi({ dataDir }) {
  fs.mkdirSync(dataDir, { recursive: true });
  const dbPath = path.join(dataDir, 'secure_vault.json');
  const adapter = new JSONFile(dbPath);
  const db = new Low(adapter, { kv: {}, vault_entries: [] });

  let unlockedKey = null;

  async function init() {
    await db.read();
    db.data ||= { kv: {}, vault_entries: [] };
    await db.write();
  }

  function getKv(key) {
    return db.data.kv[key] || null;
  }
  async function setKv(key, value) {
    db.data.kv[key] = value;
    await db.write();
  }

  return {
    initializeVault: async ({ masterPassword, userEmail }) => {
      await init();
      if (!masterPassword || masterPassword.length < 10) {
        return { ok: false, error: 'Master password too short' };
      }
      const existing = getKv('salt');
      if (existing) return { ok: false, error: 'Vault already initialized' };
      const salt = crypto.randomBytes(32);
      const key = deriveKeyFromPassword(masterPassword, salt);
      const secretKey = crypto.randomBytes(32).toString('hex');
      await setKv('salt', salt.toString('base64'));
      await setKv('userEmail', userEmail || '');
      await setKv('secretKey', secretKey);
      const checkCipher = encryptJson({ ok: true }, key);
      await setKv('check', checkCipher);
      unlockedKey = key;
      return { ok: true, secretKey };
    },

    unlockVault: async ({ masterPassword }) => {
      await init();
      const saltB64 = getKv('salt');
      if (!saltB64) return { ok: false, error: 'Vault not initialized' };
      const salt = Buffer.from(saltB64, 'base64');
      const key = deriveKeyFromPassword(masterPassword, salt);
      const check = getKv('check');
      try {
        const res = decryptJson(check, key);
        if (res && res.ok) {
          unlockedKey = key;
          return { ok: true };
        }
      } catch (e) {
        return { ok: false, error: 'Invalid master password' };
      }
      return { ok: false, error: 'Unlock failed' };
    },

    addEntry: async (entry) => {
      await init();
      if (!unlockedKey) return { ok: false, error: 'Vault locked' };
      const id = nanoid();
      const now = Date.now();
      const enc = encryptJson(entry, unlockedKey);
      db.data.vault_entries.push({ id, created_at: now, updated_at: now, enc });
      await db.write();
      return { ok: true, id };
    },

    listEntries: async () => {
      await init();
      if (!unlockedKey) return { ok: false, error: 'Vault locked' };
      const items = db.data.vault_entries
        .sort((a, b) => b.created_at - a.created_at)
        .map(r => ({ id: r.id, ...decryptJson(r.enc, unlockedKey) }));
      return { ok: true, items };
    },

    deleteEntry: async (id) => {
      await init();
      if (!unlockedKey) return { ok: false, error: 'Vault locked' };
      db.data.vault_entries = db.data.vault_entries.filter(e => e.id !== id);
      await db.write();
      return { ok: true };
    },

    lock: async () => {
      unlockedKey = null;
      return { ok: true };
    },

    requestPasswordReset: async () => {
      await init();
      const email = getKv('userEmail');
      const secretKey = getKv('secretKey');
      if (!email || !secretKey) return { ok: false, error: 'Reset not configured' };
      return { ok: true, email, secretKey };
    },

    resetWithSecret: async ({ secretKey, newMasterPassword }) => {
      await init();
      const stored = getKv('secretKey');
      if (!stored || stored !== secretKey) return { ok: false, error: 'Invalid secret key' };
      if (!newMasterPassword || newMasterPassword.length < 10) return { ok: false, error: 'New password too short' };
      const salt = crypto.randomBytes(32);
      const key = deriveKeyFromPassword(newMasterPassword, salt);
      await setKv('salt', salt.toString('base64'));
      const checkCipher = encryptJson({ ok: true }, key);
      await setKv('check', checkCipher);
      unlockedKey = key;
      return { ok: true };
    },

    getRecoveryInfo: async () => {
      await init();
      const email = getKv('userEmail');
      const secretKey = getKv('secretKey');
      if (!email || !secretKey) return { ok: false, error: 'No recovery info' };
      return { ok: true, email, secretKey };
    },
  };
}


