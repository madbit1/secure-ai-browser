import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { Low } from 'lowdb';
import { JSONFile } from 'lowdb/node';
import { nanoid } from 'nanoid';

// Iterations are stamped per credential: verifiers carry "iter$b64",
// wrap slots get a sibling "<name>Iter" kv entry. Unstamped values were
// written at the legacy count — never assume, always pass iter explicitly.
const KDF_ITERS = 300000;        // OWASP-current for PBKDF2-HMAC-SHA512
const KDF_ITERS_LEGACY = 120000; // pre-bump vaults

function deriveKeyFromPassword(password, salt, iter) {
  return crypto.pbkdf2Sync(password, salt, iter, 32, 'sha512');
}

function encryptJson(obj, key) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const plaintext = Buffer.from(JSON.stringify(obj), 'utf8');
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ciphertext]).toString('base64');
}

function xorKeys(a, b) {
  return Buffer.from(a.map((x, i) => x ^ b[i]));
}

function combineWrapKeys(a, b) {
  return crypto.createHash('sha256').update(Buffer.concat([a, b])).digest();
}

function unwrapShare(wrap, key) {
  if (!wrap) return null;
  try {
    return Buffer.from(decryptJson(wrap, key).k, 'base64');
  } catch (e) {
    return null;
  }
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

  // Iteration stamp helpers — reads default to the legacy count so
  // pre-bump vaults keep working; writes always stamp KDF_ITERS.
  const iterOf = (name) => Number(getKv(name + 'Iter')) || KDF_ITERS_LEGACY;
  const verifierValue = (secret, vsalt) =>
    `${KDF_ITERS}$` + deriveKeyFromPassword(secret, vsalt, KDF_ITERS).toString('base64');
  const verifierMatches = (cand, vsalt, stored) => {
    const s = String(stored || '');
    const m = /^(\d+)\$(.+)$/.exec(s);
    const guess = deriveKeyFromPassword(cand, vsalt, m ? Number(m[1]) : KDF_ITERS_LEGACY).toString('base64');
    return guess === (m ? m[2] : s);
  };
  const wrapKeyFor = (label, vsalt, wrapName) =>
    deriveKeyFromPassword(label, vsalt, iterOf(wrapName));
  async function writeWrap(name, payloadB64, wrapKey) {
    await setKv(name, encryptJson({ k: payloadB64 }, wrapKey));
    await setKv(name + 'Iter', String(KDF_ITERS));
  }

  // Unlock with a recovery credential — the recovery passkey OR a revocable
  // email code. Both verify against PBKDF2 verifiers under the stable
  // verifier salt and unwrap the data key from their own wrap slot; the
  // codes themselves are never stored.
  async function unlockWithPassword(masterPassword) {
    const salt = Buffer.from(getKv('salt'), 'base64');
    // The wrap's own iteration stamp decides the derivation — the master
    // wrap may have been written at a different count than other slots.
    const mk = deriveKeyFromPassword(masterPassword, salt, iterOf('masterWrap'));
    try {
      const mw = getKv('masterWrap');
      if (mw) {
        const payload = decryptJson(mw, mk);
        unlockedKey = Buffer.from(payload.k, 'base64');
      } else {
        // Legacy vault: entries were encrypted under the derived key
        // itself — it becomes the data key on migration.
        const res = decryptJson(getKv('check'), mk);
        if (!(res && res.ok)) throw new Error('bad');
        unlockedKey = mk;
      }
      armVaultLock();
      await migrateRecoveryStorage().catch(() => {});
      return { ok: true };
    } catch (e) {
      return { ok: false, error: 'Invalid master password' };
    }
  }

  async function unlockWithRecoveryKey(secretKey) {
    await init();
    const saltB64 = getKv('salt');
    if (!saltB64) return { ok: false, error: 'Vault not initialized' };
    // Verifiers/wraps derive under vsalt, which never rotates — password
    // resets change 'salt' only, so recovery credentials survive them.
    const vsalt = Buffer.from(getKv('vsalt') || saltB64, 'base64');
    if (getKv('twoFactor')) {
      return { ok: false, error: 'Two-factor unlock enabled — master password plus a second credential required', requiresSecondFactor: true };
    }
    const cand = String(secretKey || '').trim().toLowerCase().replace(/[^0-9a-f]/g, '');
    if (!cand) return { ok: false, error: 'Invalid recovery key' };
    let wrap = null;
    let wrapLabel = null;
    let wrapName = null;
    if (verifierMatches(cand, vsalt, getKv('secretKeyVerifier'))) {
      wrapName = 'recoveryWrap'; wrap = getKv(wrapName); wrapLabel = 'recovery:' + cand;
    } else if (verifierMatches(cand, vsalt, getKv('emailCodeVerifier'))) {
      wrapName = 'emailCodeWrap'; wrap = getKv(wrapName); wrapLabel = 'emailcode:' + cand;
    }
    if (!wrap) return { ok: false, error: 'Invalid recovery key' };
    try {
      const rk = wrapKeyFor(wrapLabel, vsalt, wrapName);
      const payload = decryptJson(wrap, rk);
      unlockedKey = Buffer.from(payload.k, 'base64');
      armVaultLock();
      // Awaited, not fire-and-forget: init()'s db.read() swaps db.data, and
      // letting it race a following write (e.g. password reset) can revert
      // freshly written keys.
      await migrateRecoveryStorage().catch(() => {});
      return { ok: true };
    } catch (e) {
      return { ok: false, error: 'Recovery unwrap failed' };
    }
  }

  // One-time migration for older vault formats. Two jobs:
  // 1) plaintext 'secretKey' -> verifier+wrap (the original fix)
  // 2) single-key model -> data-key model: entries stay under the existing
  //    key as the data key; a 'masterWrap' is added so future password
  //    changes only re-wrap the data key instead of orphaning every entry,
  //    and a stable 'vsalt' lets verifiers survive password rotation.
  // Runs while unlocked — a locked vault can't be rewrapped.
  async function migrateRecoveryStorage() {
    await init();
    const saltB64 = getKv('salt');
    if (!saltB64 || !unlockedKey) return { ok: true, migrated: false };
    if (!getKv('vsalt')) await setKv('vsalt', saltB64);
    if (!getKv('masterWrap')) {
      // Legacy vault: entries were encrypted under the master-derived key,
      // which simply becomes the data key.
      await setKv('masterWrap', encryptJson({ k: unlockedKey.toString('base64') }, unlockedKey));
    }
    const plain = getKv('secretKey');
    if (!plain) return { ok: true, migrated: false };
    const vsalt = Buffer.from(getKv('vsalt'), 'base64');
    await setKv('secretKeyVerifier', verifierValue(plain, vsalt));
    const rk = deriveKeyFromPassword('recovery:' + plain, vsalt, KDF_ITERS);
    await writeWrap('recoveryWrap', unlockedKey.toString('base64'), rk);
    delete db.data.kv['secretKey'];
    await db.write();
    return { ok: true, migrated: true };
  }

  async function init() {
    await db.read();
    if (!db.data) {
      db.data = { kv: {}, vault_entries: [], wallet_entries: [] };
      await db.write();
    }
    db.data.kv ||= {};
    db.data.vault_entries ||= [];
    db.data.wallet_entries ||= [];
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
      const vsalt = crypto.randomBytes(32);
      const key = crypto.randomBytes(32); // data key — encrypts entries; never changes
      const mk = deriveKeyFromPassword(masterPassword, salt, KDF_ITERS);
      const secretKey = crypto.randomBytes(32).toString('hex');
      await setKv('salt', salt.toString('base64'));
      await setKv('vsalt', vsalt.toString('base64'));
      await setKv('userEmail', userEmail || '');
      // Multi-slot model (like LUKS): entries encrypt under the random data
      // key; each credential — master password, recovery key, email code —
      // gets a verifier (PBKDF2 under stable vsalt) plus a wrap slot holding
      // the data key. Rotating one credential never orphans the others.
      await setKv('secretKeyVerifier', verifierValue(secretKey, vsalt));
      const rk = deriveKeyFromPassword('recovery:' + secretKey, vsalt, KDF_ITERS);
      await writeWrap('recoveryWrap', key.toString('base64'), rk);
      await writeWrap('masterWrap', key.toString('base64'), mk);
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
      if (getKv('twoFactor')) {
        return { ok: false, error: 'Two-factor unlock enabled', requiresSecondFactor: true };
      }
      return unlockWithPassword(masterPassword);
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

    // Total wipe: last resort when master password AND recovery
    // credentials are all lost. Destroys entries, cards, verifiers and
    // wraps — afterwards the vault can be initialized fresh. The UI must
    // confirm explicitly before calling this.
    resetVault: async () => {
      const entries = db.data.vault_entries.length;
      const cards = db.data.wallet_entries.length;
      db.data.kv = {};
      db.data.vault_entries = [];
      db.data.wallet_entries = [];
      unlockedKey = null;
      walletKey = null;
      if (vaultLockTimer) clearTimeout(vaultLockTimer);
      if (walletLockTimer) clearTimeout(walletLockTimer);
      await db.write();
      return { ok: true, wipedEntries: entries, wipedCards: cards };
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

    // ---- Remembered unlock (DPAPI/keystore-wrapped data key) --------------
    // "Stay unlocked on this device": the OS keystore (safeStorage) wraps
    // the raw data key; on next boot the app unwraps and feeds it back via
    // unlockWithDataKey. Refused under two-factor — a remembered key would
    // bypass the second credential that 2FA exists to require.
    exportDataKey: async () => {
      await init();
      if (!unlockedKey) return { ok: false, error: 'Vault locked' };
      if (getKv('twoFactor')) return { ok: false, error: 'Not available with two-factor unlock' };
      return { ok: true, dataKey: unlockedKey.toString('base64') };
    },
    unlockWithDataKey: async ({ dataKey }) => {
      await init();
      if (!getKv('salt')) return { ok: false, error: 'Vault not initialized' };
      if (getKv('twoFactor')) {
        return { ok: false, error: 'Two-factor unlock enabled — master password plus a second credential required', requiresSecondFactor: true };
      }
      let key;
      try { key = Buffer.from(String(dataKey || ''), 'base64'); } catch (e) { key = null; }
      if (!key || !key.length) return { ok: false, error: 'Invalid key' };
      try {
        // Validate: masterWrap holds the data key under itself, so a wrong
        // key fails its GCM tag or round-trips to a different value.
        if (getKv('masterWrap')) {
          const payload = decryptJson(getKv('masterWrap'), key);
          if (!Buffer.from(payload.k, 'base64').equals(key)) throw new Error('bad');
        } else if (getKv('check')) {
          const res = decryptJson(getKv('check'), key);
          if (!(res && res.ok)) throw new Error('bad');
        } else {
          return { ok: false, error: 'Vault not initialized' };
        }
        unlockedKey = key;
        armVaultLock();
        await migrateRecoveryStorage().catch(() => {});
        return { ok: true };
      } catch (e) {
        return { ok: false, error: 'Stored key no longer valid' };
      }
    },

    resetWithSecret: async ({ secretKey, newMasterPassword }) => {
      await init();
      if (getKv('twoFactor')) {
        return { ok: false, error: 'Two-factor enabled — recovery key and email code are both required', requiresTwoFactorReset: true };
      }
      // Verify via unlock — accepts recovery key OR email code — then
      // rotate the master password. Under the data-key model only the
      // master wrap is rebuilt: entries and the other wrap slots survive.
      const unlocked = await unlockWithRecoveryKey(secretKey);
      if (!unlocked.ok) return { ok: false, error: 'Invalid secret key' };
      if (!newMasterPassword || newMasterPassword.length < 10) return { ok: false, error: 'New password too short' };
      const salt = crypto.randomBytes(32);
      const mk = deriveKeyFromPassword(newMasterPassword, salt, KDF_ITERS);
      await setKv('salt', salt.toString('base64'));
      await writeWrap('masterWrap', unlockedKey.toString('base64'), mk);
      await setKv('check', encryptJson({ ok: true }, unlockedKey));
      armVaultLock();
      return { ok: true };
    },

    // Emailed recovery code — a second, REVOCABLE wrap slot meant to be
    // mailed to yourself once. Same strength as the recovery key (256-bit,
    // never stored — only verifier + wrap), but it can be rotated or
    // revoked without touching the master password or the recovery key.
    generateEmailCode: async ({ recoveryKey } = {}) => {
      await init();
      if (!unlockedKey) return { ok: false, error: 'Vault locked' };
      const vsaltB64 = getKv('vsalt') || getKv('salt');
      if (!vsaltB64) return { ok: false, error: 'Vault not initialized' };
      const vsalt = Buffer.from(vsaltB64, 'base64');
      const code = crypto.randomBytes(32).toString('hex');
      const ek = deriveKeyFromPassword('emailcode:' + code, vsalt, KDF_ITERS);
      if (getKv('twoFactor')) {
        // Under 2FA the email slot wraps share B, and the emergency wrap
        // pairs this code with the recovery key — the recovery key must be
        // re-entered to rebuild both.
        const cand = String(recoveryKey || '').trim().toLowerCase().replace(/[^0-9a-f]/g, '');
        if (!verifierMatches(cand, vsalt, getKv('secretKeyVerifier'))) {
          return { ok: false, error: 'Two-factor enabled — enter your recovery key to rotate the code' };
        }
        // Opening the existing recovery wrap uses ITS iteration stamp;
        // the new emergency wrap is built from fresh-stamp derivations.
        const rkOpen = wrapKeyFor('recovery:' + cand, vsalt, 'recoveryWrap');
        const dkB = unwrapShare(getKv('recoveryWrap'), rkOpen);
        if (!dkB) return { ok: false, error: 'Recovery share unreadable' };
        const rkNew = deriveKeyFromPassword('recovery:' + cand, vsalt, KDF_ITERS);
        await setKv('emailCodeVerifier', verifierValue(code, vsalt));
        await writeWrap('emailCodeWrap', dkB.toString('base64'), ek);
        await writeWrap('emergencyWrap', unlockedKey.toString('base64'), combineWrapKeys(rkNew, ek));
        return { ok: true, emailCode: code };
      }
      await setKv('emailCodeVerifier', verifierValue(code, vsalt));
      await writeWrap('emailCodeWrap', unlockedKey.toString('base64'), ek);
      return { ok: true, emailCode: code };
    },

    revokeEmailCode: async () => {
      await init();
      delete db.data.kv['emailCodeVerifier'];
      delete db.data.kv['emailCodeWrap'];
      delete db.data.kv['emailCodeWrapIter'];
      if (getKv('twoFactor')) {
        // The pairwise emergency wrap can't be rebuilt with one half —
        // the two-secret reset path is unavailable until a new code is
        // generated (which requires the recovery key).
        delete db.data.kv['emergencyWrap'];
        delete db.data.kv['emergencyWrapIter'];
      }
      await db.write();
      return { ok: true };
    },

    emailCodeStatus: async () => {
      await init();
      return { ok: true, configured: !!getKv('emailCodeWrap'), twoFactor: !!getKv('twoFactor') };
    },

    // ---- Two-factor unlock --------------------------------------------------
    // The data key is split into two random shares (dk = A XOR B):
    //   masterWrap            -> share A under the master password
    //   recoveryWrap/emailWrap-> share B under each secondary secret
    //   emergencyWrap         -> full dk under H(recovery || emailCode), so
    //                            a forgotten master password can be reset
    //                            only by presenting BOTH secondary secrets.
    // No single credential — password, recovery key, or email code — can
    // reconstruct the data key alone. It is cryptographic, not a UI gate.
    twoFactorStatus: async () => {
      await init();
      return {
        ok: true,
        enabled: !!getKv('twoFactor'),
        canEnable: !!unlockedKey && !!getKv('recoveryWrap') && !!getKv('emailCodeWrap') && !getKv('twoFactor'),
      };
    },

    enableTwoFactor: async ({ masterPassword, recoveryKey, emailCode }) => {
      await init();
      if (!unlockedKey) return { ok: false, error: 'Vault locked' };
      if (getKv('twoFactor')) return { ok: false, error: 'Two-factor already enabled' };
      if (!getKv('recoveryWrap')) return { ok: false, error: 'No recovery key configured' };
      if (!getKv('emailCodeWrap')) return { ok: false, error: 'Generate an email code first' };
      const salt = Buffer.from(getKv('salt'), 'base64');
      const vsalt = Buffer.from(getKv('vsalt'), 'base64');
      // Verify the master password against the EXISTING wrap (its own
      // stamp), then rebuild all shares at the current iteration count.
      const mkOpen = deriveKeyFromPassword(masterPassword, salt, iterOf('masterWrap'));
      try {
        const cur = decryptJson(getKv('masterWrap'), mkOpen);
        if (Buffer.from(cur.k, 'base64').toString('hex') !== unlockedKey.toString('hex')) throw new Error('bad');
      } catch (e) { return { ok: false, error: 'Invalid master password' }; }
      const cand = String(recoveryKey || '').trim().toLowerCase().replace(/[^0-9a-f]/g, '');
      if (!verifierMatches(cand, vsalt, getKv('secretKeyVerifier'))) {
        return { ok: false, error: 'Invalid recovery key' };
      }
      const ecand = String(emailCode || '').trim().toLowerCase().replace(/[^0-9a-f]/g, '');
      if (!verifierMatches(ecand, vsalt, getKv('emailCodeVerifier'))) {
        return { ok: false, error: 'Invalid email code' };
      }
      const mk = deriveKeyFromPassword(masterPassword, salt, KDF_ITERS);
      const rk = deriveKeyFromPassword('recovery:' + cand, vsalt, KDF_ITERS);
      const ek = deriveKeyFromPassword('emailcode:' + ecand, vsalt, KDF_ITERS);
      const dkB = crypto.randomBytes(32);
      const dkA = xorKeys(unlockedKey, dkB);
      await writeWrap('masterWrap', dkA.toString('base64'), mk);
      await writeWrap('recoveryWrap', dkB.toString('base64'), rk);
      await writeWrap('emailCodeWrap', dkB.toString('base64'), ek);
      await writeWrap('emergencyWrap', unlockedKey.toString('base64'), combineWrapKeys(rk, ek));
      await setKv('twoFactor', '1');
      return { ok: true };
    },

    disableTwoFactor: async ({ masterPassword, recoveryKey, emailCode }) => {
      await init();
      if (!unlockedKey) return { ok: false, error: 'Vault locked' };
      if (!getKv('twoFactor')) return { ok: false, error: 'Two-factor not enabled' };
      const salt = Buffer.from(getKv('salt'), 'base64');
      const vsalt = Buffer.from(getKv('vsalt'), 'base64');
      const mkOpen = deriveKeyFromPassword(masterPassword, salt, iterOf('masterWrap'));
      const cand = String(recoveryKey || '').trim().toLowerCase().replace(/[^0-9a-f]/g, '');
      const ecand = String(emailCode || '').trim().toLowerCase().replace(/[^0-9a-f]/g, '');
      if (!verifierMatches(cand, vsalt, getKv('secretKeyVerifier'))) {
        return { ok: false, error: 'Invalid recovery key' };
      }
      const ekOpen = getKv('emailCodeVerifier')
        ? (() => {
            if (!verifierMatches(ecand, vsalt, getKv('emailCodeVerifier'))) return null;
            return wrapKeyFor('emailcode:' + ecand, vsalt, 'emailCodeWrap');
          })()
        : null;
      const dkA = unwrapShare(getKv('masterWrap'), mkOpen);
      if (!dkA) return { ok: false, error: 'Invalid master password' };
      let dk = unlockedKey;
      if (ekOpen) {
        const dkB = unwrapShare(getKv('emailCodeWrap'), ekOpen);
        if (dkB) dk = xorKeys(dkA, dkB);
      }
      try { decryptJson(getKv('check'), dk); } catch (e) { return { ok: false, error: 'Credential mismatch' }; }
      // Re-wrap the FULL data key under every surviving slot — fresh stamps
      const mk = deriveKeyFromPassword(masterPassword, salt, KDF_ITERS);
      const rk = deriveKeyFromPassword('recovery:' + cand, vsalt, KDF_ITERS);
      const ek = ekOpen && deriveKeyFromPassword('emailcode:' + ecand, vsalt, KDF_ITERS);
      await writeWrap('masterWrap', dk.toString('base64'), mk);
      await writeWrap('recoveryWrap', dk.toString('base64'), rk);
      if (ek) await writeWrap('emailCodeWrap', dk.toString('base64'), ek);
      delete db.data.kv['twoFactor'];
      delete db.data.kv['emergencyWrap'];
      await db.write();
      unlockedKey = dk;
      return { ok: true };
    },

    // Master password + second credential (recovery key OR email code).
    unlockTwoFactor: async ({ masterPassword, second }) => {
      await init();
      const saltB64 = getKv('salt');
      if (!saltB64) return { ok: false, error: 'Vault not initialized' };
      if (!getKv('twoFactor')) return unlockWithPassword(masterPassword);
      const salt = Buffer.from(saltB64, 'base64');
      const vsalt = Buffer.from(getKv('vsalt') || saltB64, 'base64');
      const dkA = unwrapShare(getKv('masterWrap'),
        deriveKeyFromPassword(masterPassword, salt, iterOf('masterWrap')));
      if (!dkA) return { ok: false, error: 'Invalid master password' };
      const cand = String(second || '').trim().toLowerCase().replace(/[^0-9a-f]/g, '');
      let dkB = null;
      if (verifierMatches(cand, vsalt, getKv('secretKeyVerifier'))) {
        dkB = unwrapShare(getKv('recoveryWrap'), wrapKeyFor('recovery:' + cand, vsalt, 'recoveryWrap'));
      } else if (verifierMatches(cand, vsalt, getKv('emailCodeVerifier'))) {
        dkB = unwrapShare(getKv('emailCodeWrap'), wrapKeyFor('emailcode:' + cand, vsalt, 'emailCodeWrap'));
      }
      if (!dkB) return { ok: false, error: 'Invalid second credential' };
      const dk = xorKeys(dkA, dkB);
      try { decryptJson(getKv('check'), dk); } catch (e) { return { ok: false, error: 'Credential mismatch' }; }
      unlockedKey = dk;
      armVaultLock();
      return { ok: true };
    },

    // Forgotten master password under 2FA: BOTH secondary secrets unwrap the
    // emergency slot; everything is re-split under the new password.
    resetTwoFactor: async ({ newMasterPassword, recoveryKey, emailCode }) => {
      await init();
      if (!getKv('twoFactor')) return { ok: false, error: 'Two-factor not enabled' };
      if (!newMasterPassword || newMasterPassword.length < 10) return { ok: false, error: 'New password too short' };
      const vsalt = Buffer.from(getKv('vsalt') || getKv('salt'), 'base64');
      const cand = String(recoveryKey || '').trim().toLowerCase().replace(/[^0-9a-f]/g, '');
      const ecand = String(emailCode || '').trim().toLowerCase().replace(/[^0-9a-f]/g, '');
      if (!verifierMatches(cand, vsalt, getKv('secretKeyVerifier'))) {
        return { ok: false, error: 'Invalid recovery key' };
      }
      if (!verifierMatches(ecand, vsalt, getKv('emailCodeVerifier'))) {
        return { ok: false, error: 'Invalid email code' };
      }
      // The emergency wrap's own stamp decides both halves' derivations.
      const emergIter = iterOf('emergencyWrap');
      const rkOpen = deriveKeyFromPassword('recovery:' + cand, vsalt, emergIter);
      const ekOpen = deriveKeyFromPassword('emailcode:' + ecand, vsalt, emergIter);
      const dk = unwrapShare(getKv('emergencyWrap'), combineWrapKeys(rkOpen, ekOpen));
      if (!dk) return { ok: false, error: 'Unable to recover vault' };
      const salt = crypto.randomBytes(32);
      const mk = deriveKeyFromPassword(newMasterPassword, salt, KDF_ITERS);
      const rk = deriveKeyFromPassword('recovery:' + cand, vsalt, KDF_ITERS);
      const ek = deriveKeyFromPassword('emailcode:' + ecand, vsalt, KDF_ITERS);
      const dkB = crypto.randomBytes(32);
      const dkA = xorKeys(dk, dkB);
      await setKv('salt', salt.toString('base64'));
      await writeWrap('masterWrap', dkA.toString('base64'), mk);
      await writeWrap('recoveryWrap', dkB.toString('base64'), rk);
      await writeWrap('emailCodeWrap', dkB.toString('base64'), ek);
      await writeWrap('emergencyWrap', dk.toString('base64'), combineWrapKeys(rk, ek));
      await setKv('check', encryptJson({ ok: true }, dk));
      unlockedKey = dk;
      armVaultLock();
      return { ok: true };
    },

    getUserEmail: async () => {
      await init();
      return { ok: true, email: getKv('userEmail') || '' };
    },

    setUserEmail: async ({ email }) => {
      await init();
      await setKv('userEmail', String(email || '').trim());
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
      const key = deriveKeyFromPassword(walletPassword, salt, KDF_ITERS);
      await setKv('wallet_salt', salt.toString('base64'));
      await setKv('walletIter', String(KDF_ITERS));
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
      const key = deriveKeyFromPassword(walletPassword, salt, iterOf('wallet'));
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
      const key = deriveKeyFromPassword(walletPassword || '', salt, iterOf('wallet'));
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


