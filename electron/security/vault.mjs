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
  const db = new Low(adapter, { kv: {}, vault_entries: [], wallet_entries: [] });

  let unlockedKey = null;
  let vaultLockTimer = null;
  let vaultAutoLockMin = 10; // minutes; configurable via setAutoLockMinutes
  let walletKey = null;
  let walletLockTimer = null;

  // Unlock with the recovery passkey — verifies against the PBKDF2 verifier
  // then unwraps the real data key. The key itself is never stored.
  async function unlockWithRecoveryKey(secretKey) {
    await init();
    const saltB64 = getKv('salt');
    const verifier = getKv('secretKeyVerifier');
    const wrap = getKv('recoveryWrap');
    if (!saltB64 || !verifier || !wrap) return { ok: false, error: 'Recovery not configured' };
    const salt = Buffer.from(saltB64, 'base64');
    const guess = deriveKeyFromPassword(String(secretKey || '').trim(), salt);
    if (guess.toString('base64') !== verifier) return { ok: false, error: 'Invalid recovery key' };
    try {
      const rk = deriveKeyFromPassword('recovery:' + String(secretKey).trim(), salt);
      const payload = decryptJson(wrap, rk);
      unlockedKey = Buffer.from(payload.k, 'base64');
      armVaultLock();
      return { ok: true };
    } catch (e) {
      return { ok: false, error: 'Recovery unwrap failed' };
    }
  }

  // One-time migration for vaults that still carry the plaintext key:
  // convert to verifier+wrap and erase the plaintext. Runs while unlocked
  // — a locked vault can't be rewrapped, and leaving it untouched is no
  // worse than the status quo.
  async function migrateRecoveryStorage() {
    await init();
    const plain = getKv('secretKey');
    const saltB64 = getKv('salt');
    if (!plain || !saltB64) return { ok: true, migrated: false };
    if (!unlockedKey) return { ok: false, error: 'Vault locked — migrates on next unlock' };
    const salt = Buffer.from(saltB64, 'base64');
    await setKv('secretKeyVerifier', deriveKeyFromPassword(plain, salt).toString('base64'));
    const rk = deriveKeyFromPassword('recovery:' + plain, salt);
    await setKv('recoveryWrap', encryptJson({ k: unlockedKey.toString('base64') }, rk));
    delete db.data.kv['secretKey'];
    await db.write();
    return { ok: true, migrated: true };
  }

  async function init() {
    await db.read();
    db.data ||= { kv: {}, vault_entries: [], wallet_entries: [] };
    db.data.wallet_entries ||= [];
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
      // Recovery (passkey): the secret key itself is never stored — only a
      // PBKDF2 verifier plus the data key wrapped under a key derived from
      // it. A stolen vault file can't reveal the key or the vault contents.
      await setKv('secretKeyVerifier', deriveKeyFromPassword(secretKey, salt).toString('base64'));
      const rk = deriveKeyFromPassword('recovery:' + secretKey, salt);
      await setKv('recoveryWrap', encryptJson({ k: key.toString('base64') }, rk));
      const checkCipher = encryptJson({ ok: true }, key);
      await setKv('check', checkCipher);
      unlockedKey = key;
      armVaultLock();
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
          armVaultLock();
          migrateRecoveryStorage().catch(() => {});
          return { ok: true };
        }
      } catch (e) {
        return { ok: false, error: 'Invalid master password' };
      }
      return { ok: false, error: 'Unlock failed' };
    },

    setAutoLockMinutes: (min) => {
      const m = Number(min);
      if (m > 0 && m <= 1440) vaultAutoLockMin = m;
      return { ok: true, minutes: vaultAutoLockMin };
    },

    addEntry: async (entry) => {
      await init();
      if (!unlockedKey) return { ok: false, error: 'Vault locked' };
      const id = nanoid();
      const now = Date.now();
      const enc = encryptJson(entry, unlockedKey);
      db.data.vault_entries.push({ id, created_at: now, updated_at: now, enc });
      await db.write();
      armVaultLock(); // sliding inactivity window
      return { ok: true, id };
    },

    listEntries: async () => {
      await init();
      if (!unlockedKey) return { ok: false, error: 'Vault locked' };
      const items = db.data.vault_entries
        .sort((a, b) => b.created_at - a.created_at)
        .map(r => ({ id: r.id, ...decryptJson(r.enc, unlockedKey) }));
      armVaultLock(); // sliding inactivity window
      return { ok: true, items };
    },

    deleteEntry: async (id) => {
      await init();
      if (!unlockedKey) return { ok: false, error: 'Vault locked' };
      db.data.vault_entries = db.data.vault_entries.filter(e => e.id !== id);
      await db.write();
      armVaultLock(); // sliding inactivity window
      return { ok: true };
    },

    lock: async () => {
      unlockedKey = null;
      if (vaultLockTimer) clearTimeout(vaultLockTimer);
      return { ok: true };
    },

    requestPasswordReset: async () => {
      await init();
      const email = getKv('userEmail');
      if (!email || !getKv('secretKeyVerifier')) return { ok: false, error: 'Reset not configured' };
      return { ok: true, email, configured: true };
    },

    // Unlock with the recovery passkey — the key was shown once at setup;
    // it is never stored. Unwraps the real vault key.
    unlockWithRecovery: ({ secretKey }) => unlockWithRecoveryKey(secretKey),

    resetWithSecret: async ({ secretKey, newMasterPassword }) => {
      await init();
      // Verify via unlock — same check, then rotate to the new password.
      const unlocked = await unlockWithRecoveryKey(secretKey);
      if (!unlocked.ok) return { ok: false, error: 'Invalid secret key' };
      if (!newMasterPassword || newMasterPassword.length < 10) return { ok: false, error: 'New password too short' };
      const salt = crypto.randomBytes(32);
      const key = deriveKeyFromPassword(newMasterPassword, salt);
      await setKv('salt', salt.toString('base64'));
      // Re-wrap under the new salt so the recovery key keeps working.
      await setKv('secretKeyVerifier', deriveKeyFromPassword(String(secretKey).trim(), salt).toString('base64'));
      const rk = deriveKeyFromPassword('recovery:' + String(secretKey).trim(), salt);
      await setKv('recoveryWrap', encryptJson({ k: key.toString('base64') }, rk));
      const checkCipher = encryptJson({ ok: true }, key);
      await setKv('check', checkCipher);
      unlockedKey = key;
      armVaultLock();
      return { ok: true };
    },

    getRecoveryInfo: async () => {
      await init();
      const email = getKv('userEmail');
      if (!email || !getKv('secretKeyVerifier')) return { ok: false, error: 'No recovery info' };
      // The key itself is not retrievable — it was shown once at setup.
      return { ok: true, email, configured: true };
    },

    migrateRecoveryStorage,

    // --- Card wallet: separate salt/password, masked by default ---
    // Deliberately stricter than the password vault: the full PAN is
    // never returned from a plain list — only via revealCard (which
    // re-authenticates every call) or cardData during a 3-minute
    // autofill window after an explicit unlock.
    initWallet: async ({ walletPassword }) => {
      await init();
      if (!walletPassword || walletPassword.length < 8) {
        return { ok: false, error: 'Wallet password must be at least 8 characters' };
      }
      if (getKv('wallet_salt')) return { ok: false, error: 'Wallet already initialized' };
      const salt = crypto.randomBytes(32);
      const key = deriveKeyFromPassword(walletPassword, salt);
      await setKv('wallet_salt', salt.toString('base64'));
      await setKv('wallet_check', encryptJson({ ok: true }, key));
      walletKey = key;
      armWalletLock();
      return { ok: true };
    },

    unlockWallet: async ({ walletPassword }) => {
      await init();
      const saltB64 = getKv('wallet_salt');
      if (!saltB64) return { ok: false, error: 'Wallet not initialized' };
      const salt = Buffer.from(saltB64, 'base64');
      const key = deriveKeyFromPassword(walletPassword, salt);
      try {
        const res = decryptJson(getKv('wallet_check'), key);
        if (res && res.ok) {
          walletKey = key;
          armWalletLock();
          return { ok: true };
        }
      } catch (e) { /* falls through */ }
      return { ok: false, error: 'Invalid wallet password' };
    },

    walletStatus: async () => {
      await init();
      return { ok: true, initialized: !!getKv('wallet_salt'), unlocked: !!walletKey };
    },

    lockWallet: async () => {
      walletKey = null;
      if (walletLockTimer) clearTimeout(walletLockTimer);
      return { ok: true };
    },

    addCard: async (card) => {
      await init();
      if (!walletKey) return { ok: false, error: 'Wallet locked' };
      const id = nanoid();
      const now = Date.now();
      db.data.wallet_entries.push({ id, created_at: now, updated_at: now, enc: encryptJson(card, walletKey) });
      await db.write();
      return { ok: true, id };
    },

    listCards: async () => {
      await init();
      if (!walletKey) return { ok: false, error: 'Wallet locked' };
      const items = db.data.wallet_entries.map(r => {
        const c = decryptJson(r.enc, walletKey);
        return {
          id: r.id,
          label: c.label || 'Card',
          name: c.name || '',
          expiry: c.expiry || '',
          last4: (c.number || '').replace(/\s/g, '').slice(-4),
          brand: guessBrand(c.number)
        };
      });
      return { ok: true, items };
    },

    // Always re-authenticates — independent of the unlock window
    revealCard: async ({ id, walletPassword }) => {
      await init();
      const saltB64 = getKv('wallet_salt');
      if (!saltB64) return { ok: false, error: 'Wallet not initialized' };
      const salt = Buffer.from(saltB64, 'base64');
      const key = deriveKeyFromPassword(walletPassword || '', salt);
      try {
        decryptJson(getKv('wallet_check'), key);
      } catch (e) {
        return { ok: false, error: 'Invalid wallet password' };
      }
      const row = db.data.wallet_entries.find(e => e.id === id);
      if (!row) return { ok: false, error: 'Not found' };
      try {
        return { ok: true, card: decryptJson(row.enc, key) };
      } catch (e) {
        return { ok: false, error: 'Decrypt failed' };
      }
    },

    // Full data only inside the 3-minute unlocked window (autofill path)
    cardData: async (id) => {
      await init();
      if (!walletKey) return { ok: false, error: 'Wallet locked' };
      const row = db.data.wallet_entries.find(e => e.id === id);
      if (!row) return { ok: false, error: 'Not found' };
      return { ok: true, card: decryptJson(row.enc, walletKey) };
    },

    deleteCard: async (id) => {
      await init();
      if (!walletKey) return { ok: false, error: 'Wallet locked' };
      db.data.wallet_entries = db.data.wallet_entries.filter(e => e.id !== id);
      await db.write();
      return { ok: true };
    },

    // Integrity probe used by the deep security check
    verifyIntegrity: async () => {
      await init();
      const out = { vault: 'not-initialized', wallet: 'not-initialized', entries: db.data.vault_entries.length, cards: db.data.wallet_entries.length };
      if (getKv('salt') && unlockedKey) {
        try { decryptJson(getKv('check'), unlockedKey); out.vault = 'ok'; }
        catch (e) { out.vault = 'corrupt'; }
      } else if (getKv('salt')) out.vault = 'locked';
      if (getKv('wallet_salt') && walletKey) {
        try { decryptJson(getKv('wallet_check'), walletKey); out.wallet = 'ok'; }
        catch (e) { out.wallet = 'corrupt'; }
      } else if (getKv('wallet_salt')) out.wallet = 'locked';
      return out;
    },
  };

  function armVaultLock() {
    if (vaultLockTimer) clearTimeout(vaultLockTimer);
    vaultLockTimer = setTimeout(() => { unlockedKey = null; }, vaultAutoLockMin * 60 * 1000);
  }

  function armWalletLock() {
    if (walletLockTimer) clearTimeout(walletLockTimer);
    walletLockTimer = setTimeout(() => { walletKey = null; }, 3 * 60 * 1000);
  }

  function guessBrand(number) {
    const n = (number || '').replace(/\s/g, '');
    if (/^4/.test(n)) return 'Visa';
    if (/^5[1-5]/.test(n) || /^2[2-7]/.test(n)) return 'Mastercard';
    if (/^3[47]/.test(n)) return 'Amex';
    if (/^6/.test(n)) return 'Discover';
    return 'Card';
  }
}


