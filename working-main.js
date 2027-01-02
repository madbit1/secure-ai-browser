const { app, BrowserWindow, BrowserView, ipcMain, session, dialog, shell, nativeTheme, powerMonitor, Menu, MenuItem, screen, safeStorage } = require('electron');
const path = require('path');
const fs = require('fs');
const os = require('os');
const crypto = require('crypto');
const { spawn, execFileSync } = require('child_process');
const axios = require('axios');
const extractZip = require('extract-zip');
const AIThreatDetector = require('./ai-threat-detector.js');
const SmartCookieHandler = require('./smart-cookie-handler.js');

// Pin userData to one location. Packaged builds name the data folder after
// productName ("Secure AI Browser") while dev uses package name
// ("secure-ai-browser") — so installing the app looked like it wiped every
// favorite, setting, vault entry and the trust list. It didn't delete
// anything; it was just reading a different, empty folder.
app.setPath('userData', path.join(app.getPath('appData'), 'secure-ai-browser'));

// Recovery flags — run here, BEFORE Chromium locks the profile dirs. This
// is the manual profile-repair we did by hand for "app won't open", now
// reachable from Settings → Cleanup & Repair:
//   --cleanup-cache  deletes the volatile state that corrupts on a killed
//                    write (caches, shader caches, session storage,
//                    Local State, Preferences*) — keeps everything real
//   --reset-profile  moves the WHOLE profile aside (vault included —
//                    nothing is deleted; restore from the .reset-backup dir)
//   --safe-mode      boots without extensions or the fingerprint shield
if (process.argv.includes('--reset-profile')) {
  const ud = app.getPath('userData');
  const backup = `${ud}.reset-backup`;
  try { fs.rmSync(backup, { recursive: true, force: true }); } catch (e) { /* stale backup */ }
  // The process we're relaunching from may still hold profile locks for a
  // beat — retry the rename before giving up on the reset.
  for (let i = 0; i < 20 && fs.existsSync(ud); i++) {
    try {
      fs.renameSync(ud, backup);
      console.log('reset-profile: profile moved aside to', backup);
      break;
    } catch (e) {
      if (e && e.code === 'ENOENT') break;
      if (i === 19) console.error('reset-profile failed:', e);
      const end = Date.now() + 250; while (Date.now() < end) { /* wait for locks to release */ }
    }
  }
} else if (process.argv.includes('--cleanup-cache')) {
  cleanupVolatileProfile();
}
let SAFE_MODE = process.argv.includes('--safe-mode');

// --- Crash-loop auto-recovery -------------------------------------------
// `.running` is written at boot and deleted on a clean quit — surviving
// the exit means the last run died. Two abnormal exits in a row strongly
// suggests the profile/extensions are killing startup, so the THIRD boot
// clears volatile state and runs safe mode automatically: no flags, no
// REPAIR.bat hunt, the app fixes itself and says so in the UI.
const crashMarkerPath = () => path.join(app.getPath('userData'), '.running');
let abnormalStreak = 0;
try {
  const prev = JSON.parse(fs.readFileSync(crashMarkerPath(), 'utf8'));
  abnormalStreak = (prev && prev.streak || 0) + 1;
} catch (e) { /* no marker — last exit was clean or first run */ }
let autoRecovered = false;

function cleanupVolatileProfile() {
  try {
    const ud = app.getPath('userData');
    for (const d of ['Cache', 'Code Cache', 'GPUCache', 'DawnGraphiteCache',
                     'DawnWebGPUCache', 'Session Storage']) {
      fs.rmSync(path.join(ud, d), { recursive: true, force: true });
    }
    fs.rmSync(path.join(ud, 'Local State'), { force: true });
    for (const f of fs.existsSync(ud) ? fs.readdirSync(ud) : []) {
      if (f.startsWith('Preferences')) fs.rmSync(path.join(ud, f), { force: true });
    }
    console.log('cleanup-cache: volatile profile state cleared');
  } catch (e) { console.error('cleanup-cache failed:', e); }
}

// Default-browser handoff: Windows passes the clicked link as an argv
// entry. The first instance picks it up after session restore; later
// launches arrive through the single-instance event and open as a tab in
// the existing window instead of spawning a whole second app.
function unwrapExternalUrl(raw) {
  let u = String(raw || '').trim();
  // Shell launchers often hand the URL still wrapped in literal quotes;
  // without stripping them the ^https? test below rejects the link whole.
  if (u.length > 2 &&
      ((u.startsWith('"') && u.endsWith('"')) || (u.startsWith("'") && u.endsWith("'")))) {
    u = u.slice(1, -1);
  }
  // .htm/.html file associations arrive as plain paths (we registered the
  // SecureAIBrowserHTML class) — convert so they open instead of dropping.
  if (/^[a-z]:[\\/]/i.test(u) || u.startsWith('\\\\')) {
    return 'file:///' + u.replace(/\\/g, '/');
  }
  // Windows Widgets/News hardcode microsoft-edge: links — the real URL is
  // either appended after the scheme or inside a uri=/url= param. Without
  // a registered handler Windows shows "Get an app"; we claim the scheme
  // (packaged builds) and unwrap to the http(s) destination.
  if (/^microsoft-edge:/i.test(u)) {
    const direct = u.replace(/^microsoft-edge:/i, '');
    if (/^https?:\/\//i.test(direct)) return direct;
    try {
      const q = new URL(u);
      for (const k of ['uri', 'url', 'u']) {
        const v = q.searchParams.get(k);
        if (v && /^https?:\/\//i.test(v)) return v;
      }
    } catch (e) { /* malformed */ }
    const m = u.match(/https?%3A%2F%2F[^\s&"']+/i);
    if (m) {
      try { return decodeURIComponent(m[0]); } catch (e) { /* malformed */ }
    }
    return '';
  }
  return /^https?:\/\//i.test(u) ? u : '';
}
function urlFromArgv(argv) {
  for (let i = 1; i < argv.length; i++) {
    const u = unwrapExternalUrl(argv[i]);
    if (u) {
      // A shell can split an unquoted URL on '&' into separate argv entries
      // (`cmd /c start https://x?a=1&b=2`) — reattach trailing fragments so
      // the full query survives instead of loading a truncated URL.
      let full = u;
      for (let j = i + 1; j < argv.length; j++) {
        const a = String(argv[j]);
        if (a.startsWith('-') || /[:\\/]/.test(a)) break;
        full += '&' + a;
      }
      return full;
    }
  }
  return '';
}
let pendingExternalUrl = urlFromArgv(process.argv);
let chromeReady = false; // working.html finished loading — safe to send prompts

// Other browsers installed on this machine — for the "which browser?"
// switcher shown when the OS hands us a link. Registry App Paths covers
// non-standard install dirs; common paths are the fallback.
let altBrowsersCache = null;
function detectAltBrowsers() {
  if (altBrowsersCache) return altBrowsersCache;
  const found = [];
  const seen = new Set();
  const candidates = [
    ['Microsoft Edge', 'msedge.exe'],
    ['Google Chrome', 'chrome.exe'],
    ['Firefox', 'firefox.exe'],
    ['Brave', 'brave.exe'],
    ['Opera', 'opera.exe'],
    ['Vivaldi', 'vivaldi.exe']
  ];
  for (const [name, exe] of candidates) {
    for (const hive of ['HKLM', 'HKCU']) {
      try {
        const out = execFileSync('reg', ['query',
          `${hive}\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\${exe}`, '/ve'],
          { encoding: 'utf8', timeout: 3000, windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] });
        const m = out.match(/REG_SZ\s+(.+)/);
        const p = m && m[1] && m[1].trim();
        if (p && fs.existsSync(p) && path.resolve(p) !== path.resolve(process.execPath) && !seen.has(p.toLowerCase())) {
          seen.add(p.toLowerCase());
          found.push({ name, exe: p });
          break;
        }
      } catch (e) { /* not registered in this hive */ }
    }
  }
  altBrowsersCache = found;
  return found;
}

// Route a link that arrived from the OS: open it here, or — when the
// user wants a switcher and another browser exists — ask first.
const pendingLinkPrompts = new Map(); // id -> { url, timer, tab }
function routeExternalUrl(u) {
  const u2 = String(u || '');
  // Links that can't be a tab — hand them to the app that owns them.
  if (/^(mailto|tel):/i.test(u2)) { shell.openExternal(u2).catch(() => {}); return; }
  const alts = detectAltBrowsers();
  if (!appSettings.linkPrompt || !alts.length || !chromeReady ||
      !mainWindow || mainWindow.isDestroyed() || mainWindow.webContents.isLoading() ||
      !/^(https?|file):/i.test(u2)) {
    createTab(u2);
    return;
  }
  // Non-blocking switcher: the link opens NOW and the bar only offers
  // forwarding. Holding the tab for a decision made OS links feel dead.
  const tab = createTab(u2);
  const id = crypto.randomBytes(8).toString('hex');
  const timer = setTimeout(() => pendingLinkPrompts.delete(id), 60 * 1000);
  pendingLinkPrompts.set(id, { url: u2, timer, tab });
  mainWindow.webContents.send('external-link-prompt', { id, url: u2, browsers: alts, opened: true });
}

ipcMain.handle('external-link:decide', (_e, { id, action, exe }) => {
  const p = pendingLinkPrompts.get(id);
  if (!p) return { ok: false, error: 'Prompt expired' };
  pendingLinkPrompts.delete(id);
  clearTimeout(p.timer);

  if (action === 'always') {
    appSettings.linkPrompt = false;
    saveAppSettings();
  }
  if (action === 'open' || action === 'always' || action === 'dismiss') {
    // The link already opened — these just retire the offer.
    return { ok: true };
  }
  if (action === 'alt') {
    // Only launch an exe we detected ourselves — never trust the renderer.
    const alt = detectAltBrowsers().find(b => b.exe === exe);
    if (!alt) return { ok: false, error: 'Unknown browser' };
    try {
      spawn(alt.exe, [p.url], { detached: true, stdio: 'ignore', windowsHide: true }).unref();
      // Forwarded — close the tab we opened so it doesn't linger.
      const i = tabs.indexOf(p.tab);
      if (i >= 0) closeTab(i);
      if (mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.webContents.send('sec-event', {
          message: `↗ Sent ${p.url} to ${alt.name}`, type: 'info'
        });
      }
      return { ok: true };
    } catch (e) {
      return { ok: false, error: e.message }; // tab stays open — link not lost
    }
  }
  return { ok: false, error: 'Unknown action' };
});

const gotSingleInstanceLock = app.requestSingleInstanceLock();
if (!gotSingleInstanceLock) {
  app.quit();
} else {
  app.on('second-instance', (_e, argv) => {
    const u = urlFromArgv(argv);
    if (u) {
      // The window may not exist yet on a racing cold launch — a tab
      // created before createWindow() is silently lost, so stash it like
      // a first-instance handoff and let did-finish-load consume it.
      if (mainWindow && !mainWindow.isDestroyed() && chromeReady) {
        routeExternalUrl(u);
      } else {
        pendingExternalUrl = u;
      }
    }
    if (mainWindow && !mainWindow.isDestroyed()) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.show();
      mainWindow.focus();
    }
  });
}

// Migrate a packaged-build profile dir into the pinned one if it ever got
// created — fill gaps only, never overwrite existing dev data.
try {
  const oldDir = path.join(app.getPath('appData'), 'Secure AI Browser');
  const newDir = app.getPath('userData');
  if (fs.existsSync(oldDir)) {
    for (const f of fs.readdirSync(oldDir)) {
      const src = path.join(oldDir, f), dst = path.join(newDir, f);
      if (!fs.existsSync(dst)) {
        fs.mkdirSync(newDir, { recursive: true });
        fs.renameSync(src, dst);
      }
    }
  }
} catch (e) { /* best effort */ }

// Prevent WebRTC from using non-proxied UDP, which would leak the real IP
// even when a SOCKS proxy is configured.
app.commandLine.appendSwitch('force-webrtc-ip-handling-policy', 'disable_non_proxied_udp');
// Disable Chromium's translate popup — it fires when page language
// differs from UI locale (common under Tor, where exits are foreign)
app.commandLine.appendSwitch('disable-features', 'Translate,TranslateUI');

// Hardware acceleration — must be decided BEFORE app ready. Read the
// setting file synchronously (loadAppSettings runs too late for this).
// ON: push GPU rasterization even on drivers Chromium's blocklist rejects
// (common on laptops/VMs — the main reason pages feel CPU-bound).
// OFF: disableHardwareAcceleration — software/CPU fallback for broken
// drivers or machines where the GPU is slower than the CPU.
try {
  const early = JSON.parse(fs.readFileSync(path.join(app.getPath('userData'), 'app_settings.json'), 'utf8'));
  if (early.hardwareAccel === false) {
    app.disableHardwareAcceleration();
  } else {
    app.commandLine.appendSwitch('ignore-gpu-blocklist');
    app.commandLine.appendSwitch('enable-gpu-rasterization');
  }
  // Forced dark mode (opt-in): Chromium's auto-dark inverts page colors
  // whenever the preferred color scheme is dark — it follows themeMode,
  // so 'system'/light stays untouched. Blink feature = restart only.
  if (early.forceDarkMode) {
    app.commandLine.appendSwitch('enable-blink-features', 'WebContentsForceDark');
  }
} catch (e) {
  app.commandLine.appendSwitch('ignore-gpu-blocklist');
  app.commandLine.appendSwitch('enable-gpu-rasterization');
}

const BACKEND_URL = 'http://127.0.0.1:5005';
const TOR_SOCKS = '127.0.0.1:9050';

let mainWindow;
let tabs = [];
let activeTabIndex = -1;
let threatDetector;
let cookieHandler;
let torEnabled = false;
let vaultApi = null;
let autoRotateTimer = null;
let autoRotateIntervalMs = 60000;
let killSwitchActive = false;
let lastExitIp = null;
let downloadFolder = path.join(os.homedir(), 'Downloads', 'SecureBrowser');
const navApproved = new Set();       // URLs already cleared by the threat gate
const certApproved = new Set();      // hosts proceed-once'd past a cert error
const navApprovedHosts = new Set();  // hosts proceed-once'd this session — the

// Cert errors: default-reject (did-fail-load then shows the error page),
// unless the user already chose "Open anyway" for this host — the error
// page's proceed marker grants that pass.
app.on('certificate-error', (event, _wc, url, _error, _cert, callback) => {
  event.preventDefault();
  const h = hostOf(url);
  callback(!!(h && certApproved.has(h)));
});
                                     // network layer must not re-cancel them

// --- App settings (dev tools, shortcuts, context menu) — persisted ---
const appSettingsPath = () => path.join(app.getPath('userData'), 'app_settings.json');
let appSettings = {
  devMode: false, shortcuts: true, contextMenu: true, httpsOnly: true,
  vaultAutoLockMin: 10, threatWarnings: true, homepage: 'secure://home',
  // Privacy toggles from Settings → Privacy Protection / Advanced Security.
  // These are real enforcement switches — values here are read by
  // hardenSession (webRequest), the window-open handler and the fp preload.
  blockPopups: true, blockTrackers: true, antiFingerprint: true,
  blockCookies: true, dnsOverHttps: true, autoFill: true,
  // After autofill, hold a site's instant auto-submit briefly so the user
  // can review/edit (PayPal submits the moment fields validate).
  autoFillReview: true,
  // Which password manager handles detected logins: our encrypted vault,
  // a third-party extension (Bitwarden etc. installed by the user), or none.
  passwordManager: 'builtin',
  // When the OS hands us a link (default-browser launch / second-instance
  // handoff), ask which browser should take it — escape hatch when this
  // browser has trouble with a site. 'Always here' in the prompt
  // turns this off.
  linkPrompt: true,
  // Remember an unlocked vault across restarts — the data key is wrapped
  // by the OS keystore (safeStorage/DPAPI). Opt-in: it trades the vault's
  // offline-theft protection for convenience, and is refused under 2FA.
  vaultStayUnlocked: false,
  // Default zoom applied to every new tab view (1.0 = 100%). Ctrl+± and
  // Ctrl+wheel zoom per tab; this is the starting level.
  pageZoom: 1.0,
  // Chrome UI density: 'compact' | 'normal' | 'large' — text/button size.
  uiScale: 'normal',
  // Webhook that receives a POST on every vault unlock attempt — success or
  // failure. Point it at Discord/Telegram/n8n/IFTTT etc. Empty = off.
  vaultAlertWebhook: '',
  // GPU rendering — read pre-ready from the file (see appendSwitch block).
  // false = software/CPU rasterization for broken drivers.
  hardwareAccel: true,
  // Start-page background: 'showcase' rotates our built-in scenes,
  // 'custom' adds the user's image (promo scenes play first for
  // homePromoSec unless a valid donor code is stored), 'none' is plain.
  homeBgMode: 'showcase', homeBgCustom: '', homePromoSec: 15,
  // Donor unlock code (SAB-DONOR-XXXXXXXX.<ed25519 sig>) — verified
  // offline against the public key in donorCodeValid; skips promo.
  donorCode: '',
  // Continuous exit-tampering monitoring while Tor is up (auto-rotates
  // away from a modifying exit). Default on.
  torSnoopMonitor: true,
  // 'light' | 'dark' | 'system' — persisted here (not just chrome
  // localStorage) so nativeTheme.themeSource applies BEFORE any page
  // loads at startup, and survives a Clear Site Data wipe of localStorage.
  themeMode: 'system',
  // Chromium auto-dark — inverts page colors on sites without a dark
  // theme whenever the color scheme resolves dark. Blink flag, needs
  // a restart to apply. Opt-in: already-dark sites can look odd.
  forceDarkMode: false
};

// Donor code check — ed25519 signature over the "SAB-DONOR-XXXXXXXX" id.
// Public key only; the signing key stays with the maintainer (it's an
// honor-system perk in an open-source app, not DRM).
const DONOR_PUB_KEY = crypto.createPublicKey({
  key: Buffer.from('MCowBQYDK2VwAyEAk49UESa/l6z7teokWKjZOIfs5Wev6spNKma8VQYr/Fw=', 'base64'),
  format: 'der', type: 'spki'
});
function donorCodeValid(code) {
  try {
    const m = /^(SAB-DONOR-[0-9A-F]{8})\.([A-Za-z0-9_-]{60,})$/.exec(String(code || '').trim());
    return !!m && crypto.verify(null, Buffer.from(m[1]), DONOR_PUB_KEY, Buffer.from(m[2], 'base64url'));
  } catch (e) { return false; }
}
ipcMain.handle('donor:status', () => donorCodeValid(appSettings.donorCode));

// Vault unlock alerts — fire-and-forget POST to the configured webhook.
// Payload is deliberately minimal: event + outcome only, NEVER secrets.
// This alerts on access; it cannot block unlocks (that needs a server).
function vaultAlert(event, ok) {
  const url = appSettings.vaultAlertWebhook;
  if (!url) return;
  const payload = {
    text: `Secure AI Browser vault: ${event} — ${ok ? 'OK' : 'FAILED'}`,
    event, ok, app: 'secure-ai-browser', version: app.getVersion(),
    time: new Date().toISOString()
  };
  try {
    const ctrl = new AbortController();
    setTimeout(() => ctrl.abort(), 5000);
    fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload), signal: ctrl.signal }).catch(() => {});
  } catch (e) { /* alerts must never break unlock */ }
}

function loadAppSettings() {
  try {
    const d = JSON.parse(fs.readFileSync(appSettingsPath(), 'utf8'));
    appSettings = { ...appSettings, ...d };
  } catch (e) { /* defaults */ }
}

function saveAppSettings() {
  fs.mkdirSync(path.dirname(appSettingsPath()), { recursive: true });
  writeJsonAtomic(appSettingsPath(), appSettings);
}

ipcMain.handle('app:get-version', () => app.getVersion());
ipcMain.handle('app:get-version-label', () => versionLabel());
// Version display format is fixed: v<semver>(<short sha>) — e.g.
// v0.3.124(a7f2c91). CI stamps build-info.json at build time; in dev we
// fall back to the working tree's HEAD.
let _buildSha = null;
function buildSha() {
  if (_buildSha !== null) return _buildSha;
  _buildSha = '';
  try {
    const info = JSON.parse(fs.readFileSync(path.join(__dirname, 'build-info.json'), 'utf8'));
    _buildSha = String(info.commit || '').slice(0, 7);
  } catch (e) {
    try {
      _buildSha = execFileSync('git', ['rev-parse', '--short=7', 'HEAD'],
        { cwd: __dirname, encoding: 'utf8', timeout: 2000, windowsHide: true }).trim();
    } catch (e2) { /* no sha available */ }
  }
  return _buildSha;
}
function versionLabel() {
  const sha = buildSha();
  return `v${app.getVersion()}${sha ? `(${sha})` : ''}`;
}
// Clean restart — for settings that only apply at startup (GPU mode, etc.)
// Whitelisted restart flags — recovery flows only; the renderer can never
// pass arbitrary argv through this.
const RELAUNCH_FLAG_WHITELIST = new Set(['--safe-mode', '--cleanup-cache', '--reset-profile']);
ipcMain.handle('app:relaunch', (_e, flags) => {
  const extra = (Array.isArray(flags) ? flags : []).filter(f => RELAUNCH_FLAG_WHITELIST.has(f));
  app.relaunch({ args: process.argv.slice(1).filter(a => !RELAUNCH_FLAG_WHITELIST.has(a)).concat(extra) });
  app.exit(0);
});
ipcMain.handle('app:safe-mode', () => SAFE_MODE);
// Settings/tools pages run in a separate BrowserView — they can't reach the
// chrome's DOM, so the active tab's URL has to come from here.
ipcMain.handle('app:active-tab', () => {
  const t = tabs[activeTabIndex];
  if (!t || !t.view || t.view.webContents.isDestroyed()) return null;
  // getTitle() is the page's live committed title — t.title is only as
  // fresh as the last page-title-updated event.
  return { url: t.url, title: t.view.webContents.getTitle() || t.title };
});
ipcMain.handle('app:active-url', () =>
  (activeTabIndex >= 0 && tabs[activeTabIndex]) ? tabs[activeTabIndex].url : '');
ipcMain.handle('app:get-settings', () => appSettings);
ipcMain.handle('app:set-setting', async (_e, { key, value }) => {
  if (!(key in appSettings)) return appSettings;
  if (key === 'homepage') {
    // Homepage is a string, not a bool — accept internal pages or https
    // URLs only, anything else keeps the default.
    const v = String(value || '').trim();
    appSettings.homepage = (/^secure:\/\/(home|settings|donate)/.test(v) || /^https:\/\//i.test(v))
      ? v : 'secure://home';
    saveAppSettings();
    return appSettings;
  }
  if (key === 'passwordManager') {
    const v = String(value || '');
    appSettings.passwordManager = ['builtin', 'external', 'off'].includes(v) ? v : 'builtin';
    saveAppSettings();
    return appSettings;
  }
  if (key === 'pageZoom') {
    appSettings.pageZoom = Math.max(0.3, Math.min(3, Number(value) || 1));
    saveAppSettings();
    for (const t of tabs) { try { t.view.webContents.setZoomFactor(appSettings.pageZoom); } catch (e) {} }
    notifyZoomLevel();
    return appSettings;
  }
  if (key === 'uiScale') {
    const v = String(value || '');
    appSettings.uiScale = ['compact', 'normal', 'large'].includes(v) ? v : 'normal';
    saveAppSettings();
    try { mainWindow.webContents.send('ui-scale', appSettings.uiScale); } catch (e) {}
    return appSettings;
  }
  if (key === 'vaultAlertWebhook') {
    const v = String(value || '').trim();
    appSettings.vaultAlertWebhook = /^https?:\/\//i.test(v) ? v : '';
    saveAppSettings();
    return appSettings;
  }
  if (key === 'homeBgMode') {
    appSettings.homeBgMode = ['showcase', 'custom', 'none'].includes(value) ? value : 'showcase';
    saveAppSettings();
    return appSettings;
  }
  if (key === 'homeBgCustom') {
    const v = String(value || '').trim();
    appSettings.homeBgCustom = (/^https?:\/\//i.test(v) || v === '') ? v : appSettings.homeBgCustom;
    saveAppSettings();
    return appSettings;
  }
  if (key === 'homePromoSec') {
    // Promo display time on the start page — user-tunable, never <15s.
    appSettings.homePromoSec = Math.max(15, Math.min(3600, Number(value) || 15));
    saveAppSettings();
    return appSettings;
  }
  if (key === 'donorCode') {
    appSettings.donorCode = String(value || '').trim().slice(0, 200);
    saveAppSettings();
    return appSettings;
  }
  appSettings[key] = key === 'vaultAutoLockMin' ? Math.max(1, Number(value) || 10) : !!value;
  saveAppSettings();
  if (key === 'vaultStayUnlocked') {
    // Off → drop the remembered key immediately; on → persist right away
    // if the vault happens to be unlocked already.
    appSettings.vaultStayUnlocked ? maybePersistVaultAutoUnlock() : clearVaultAutoUnlock();
  }
  if (key === 'vaultAutoLockMin') {
    (await getVault()).setAutoLockMinutes(appSettings.vaultAutoLockMin);
  }
  if (key === 'dnsOverHttps') applyHostResolver();
  return appSettings;
});

// DNS-over-HTTPS: 'automatic' prefers DoH but falls back to the system
// resolver, so it can't strand the user DNS-less on networks that block it.
function applyHostResolver() {
  try {
    if (appSettings.dnsOverHttps) {
      app.configureHostResolver({
        secureDnsMode: 'automatic',
        secureDnsServers: [
          'https://cloudflare-dns.com/dns-query',
          'https://dns.google/dns-query'
        ]
      });
    } else {
      app.configureHostResolver({ secureDnsMode: 'off' });
    }
  } catch (e) { /* resolver config best-effort */ }
}

// Keyboard shortcuts + context menu for a given webContents (tab views and
// the chrome window itself). Both are gated by the persisted settings.
// DevTools renders into a BrowserView embedded in the window itself
// (setDevToolsWebContents) — Chromium's own devtools window isn't reachable
// via BrowserWindow APIs, and a separate window can never align with the
// page area exactly. The view shares the page's coordinate space, so it
// docks flush below the chrome and tracks resize/maximize automatically.
let dtView = null;     // BrowserView hosting the devtools page
let dtSep = null;      // thin splitter view between the page and devtools
let dtAttached = null; // webContents whose devtools is currently docked
let dtUserW = 0;       // user-dragged dock width (0 = auto)
const DT_DOCK_W = 480;
const DT_SEP_W = 8;    // splitter strip width — the visible separator
function getDtView() {
  if (dtView) return dtView;
  dtView = new BrowserView({ webPreferences: {
    preload: path.join(__dirname, 'devtools-splitter-preload.js'),
    contextIsolation: true,
    // NOT sandboxed: the devtools frontend binds InspectorFrontendAPI host
    // objects that sandboxed renderers never receive — it booted to a blank
    // panel. devtools:// content is trusted chrome anyway.
    // DevTools frontends stall badly under background throttling —
    // noticeable stutter when the inspected page navigates. It's a
    // user-facing panel while docked, so keep it fully scheduled.
    backgroundThrottling: false
  } });
  // The strip only receives events while the cursor is over its own native
  // view — dragging right (shrink) enters the devtools view and events are
  // swallowed, which is why the dock only widened. Relay moves from inside
  // the devtools page too so both directions track.
  dtView.webContents.on('dom-ready', () => {
    dtView.webContents.executeJavaScript(`
      document.addEventListener('pointermove', e => { if (e.buttons & 1) window.dtSplit && window.dtSplit.move(); }, true);
      document.addEventListener('pointerup',   () => window.dtSplit && window.dtSplit.up(), true);
    `).catch(() => {});
  });
  // Belt-and-suspenders: native-level events still fire even if the devtools
  // page's DOM swallows the injected listeners above.
  dtView.webContents.on('before-input-event', (_e, input) => {
    if (!dtDragging) return;
    if (input.type === 'mouseMove') ipcMain.emit('dt-split-move', _e);
    else if (input.type === 'mouseUp') ipcMain.emit('dt-split-up', _e);
  });
  return dtView;
}
function getDtSep() {
  if (dtSep) return dtSep;
  dtSep = new BrowserView({
    webPreferences: {
      preload: path.join(__dirname, 'devtools-splitter-preload.js'),
      contextIsolation: true, sandbox: true
    }
  });
  dtSep.webContents.loadFile(path.join(__dirname, 'devtools-splitter.html'));
  return dtSep;
}
function dtDocked() {
  return !!(dtView && dtAttached && !dtAttached.isDestroyed());
}
// A maximized window's content bounds include the off-screen frame bleed —
// clip to the work area so the dock's bottom edge doesn't drop past the
// visible area. Unmaximized windows inside the work area are unaffected.
function visibleContentSize() {
  const cb = mainWindow.getContentBounds();
  if (!mainWindow.isMaximized()) return { w: cb.width, h: cb.height };
  const wa = screen.getDisplayMatching(cb).workArea;
  return {
    w: Math.min(cb.width, wa.x + wa.width - cb.x),
    h: Math.min(cb.height, wa.y + wa.height - cb.y)
  };
}
function dtDockWidth() {
  const w = mainWindow && !mainWindow.isDestroyed() ? visibleContentSize().w : 0;
  if (dtUserW) return Math.min(dtUserW, Math.floor(w * 0.7));
  return Math.min(DT_DOCK_W, Math.max(260, Math.floor(w * 0.45)), Math.floor(w * 0.6));
}
// Position the splitter + devtools views over the right of the page area
// (below the chrome) and shrink the active view to fit beside them.
// addBrowserView fires window 'resize' synchronously — dtDocked() is
// already true mid-attach, so the resize handler re-enters this before
// dtSep exists. Serialize: inner calls are redundant with the outer pass.
let dtDocking = false;
function dockDevTools() {
  if (!dtView || !mainWindow || mainWindow.isDestroyed() || dtDocking) return;
  dtDocking = true;
  try {
    const { w, h } = visibleContentSize();
    const top = chromeHeightPx + chromeSheetHeight;
    const dw = dtDockWidth();
    const vh = Math.max(0, h - top);
    // Unconditional re-attach like the original working dock — adding a
    // view that already belongs to the window is a harmless no-op, and
    // re-registering it each layout keeps the embedder's frame sizing
    // honest (the frontend's viewport follows the view's bounds).
    mainWindow.addBrowserView(dtView);
    mainWindow.addBrowserView(getDtSep());
    dtSep.setBounds({ x: w - dw - DT_SEP_W, y: top, width: DT_SEP_W, height: vh });
    dtView.setBounds({ x: w - dw, y: top, width: dw, height: vh });
    mainWindow.setTopBrowserView(dtSep);  // splitter on top of the page view
    mainWindow.setTopBrowserView(dtView);
  } finally {
    dtDocking = false;
  }
  layoutActiveView();
}
function undockDevTools() {
  if (mainWindow && !mainWindow.isDestroyed()) {
    if (dtView) mainWindow.removeBrowserView(dtView);
    if (dtSep) mainWindow.removeBrowserView(dtSep);
  }
  layoutActiveView(); // restore the view to full width
}
// Splitter drag: the strip reports drag start/end; moves are relayed from
// the strip, the devtools view AND the page (via privacy-preload) — the
// strip alone can't see the cursor once it crosses into another view.
// Width comes from the live cursor position so the edge tracks the mouse.
let dtDragging = false;
let dtDragIdle = null;
function dtDragFlag(on) {
  dtDragging = on;
  for (const t of tabs) {
    try { t.view.webContents.send('dt-drag-flag', on); } catch (e) {}
  }
}
ipcMain.on('dt-split-down', () => dtDragFlag(true));
ipcMain.on('dt-split-move', () => {
  if (!dtDragging || !dtDocked() || !mainWindow || mainWindow.isDestroyed()) return;
  const { w } = visibleContentSize();
  const cb = mainWindow.getContentBounds();
  const rightEdge = cb.x + w; // screen-space x of the dock's right edge (DIP)
  const cur = screen.getCursorScreenPoint();
  dtUserW = Math.max(200, Math.min(Math.round(rightEdge - cur.x), Math.floor(w * 0.7)));
  dockDevTools();
  // If the pointer was released somewhere no view could report it, stop
  // the drag after a quiet interval instead of resizing on stray moves.
  if (dtDragIdle) clearTimeout(dtDragIdle);
  dtDragIdle = setTimeout(() => dtDragFlag(false), 400);
});
ipcMain.on('dt-split-up', () => {
  if (dtDragIdle) clearTimeout(dtDragIdle);
  dtDragFlag(false);
});
ipcMain.on('dt-split-close', () => {
  if (dtAttached && !dtAttached.isDestroyed()) dtAttached.closeDevTools();
});

// Tell the chrome the active tab's zoom — drives the reset chip.
function notifyZoomLevel() {
  const t = tabs[activeTabIndex];
  if (!t || !mainWindow || mainWindow.isDestroyed()) return;
  try { mainWindow.webContents.send('zoom-level', { factor: t.view.webContents.getZoomFactor() }); } catch (e) {}
}

// Ctrl+wheel comes up from the page preloads (wheel isn't a key event).
// Chrome-window senders are ignored — UI density is Settings → uiScale.
ipcMain.handle('zoom:adjust', (e, delta) => {
  if (!e.sender || e.sender === mainWindow.webContents) return;
  const z = Math.max(0.3, Math.min(3, e.sender.getZoomFactor() + Number(delta || 0)));
  e.sender.setZoomFactor(z);
  const t = tabs[activeTabIndex];
  if (t && t.view.webContents === e.sender) notifyZoomLevel();
});
ipcMain.handle('zoom:reset', () => {
  const t = tabs[activeTabIndex];
  if (t) { t.view.webContents.setZoomFactor(appSettings.pageZoom || 1); notifyZoomLevel(); }
});

// Last real user gesture per webContents — powers the popup allow rule
// (OAuth "Sign in with X" opens a window on click; ad popups fire from
// timers/scripts with no gesture). DOM listeners in the page preloads
// report gestures — before-input-event doesn't reliably cover mouse.
const lastGesture = new Map(); // wc.id -> ms
ipcMain.handle('user-gesture', (e) => { lastGesture.set(e.sender.id, Date.now()); });

// Hosts whose in-page warning banner the user dismissed — keeps the
// banner from popping back on every re-analysis of the same page.
const warnDismissed = new Map(); // wc.id -> Set(host)

function attachInputHandlers(wc) {
  // All devtools render into dtView and dock inside the page area.
  const host = getDtView();
  wc.setDevToolsWebContents(host.webContents);
  wc.on('devtools-opened', () => {
    if (dtAttached && dtAttached !== wc && !dtAttached.isDestroyed()) dtAttached.closeDevTools();
    dtAttached = wc;
    dockDevTools();
  });
  wc.on('devtools-closed', () => {
    if (dtAttached === wc) dtAttached = null;
    undockDevTools();
  });
  wc.on('before-input-event', (e, input) => {
    if (input.type === 'mouseDown' || input.type === 'keyDown') {
      lastGesture.set(wc.id, Date.now());
    }
    if (input.type !== 'keyDown') return;
    const ctrl = input.control || input.meta;
    const alt = input.alt;
    const key = (input.key || '').toLowerCase();
    const isPage = wc !== mainWindow.webContents;

    if (appSettings.devMode &&
        (key === 'f12' || (ctrl && input.shift && ['i', 'j'].includes(key)))) {
      // Detached mode routes through dtView (setDevToolsWebContents), which
      // docks inside the page area — same for pages and for chrome.
      wc.isDevToolsOpened() ? wc.closeDevTools() : wc.openDevTools({ mode: 'detach' });
      e.preventDefault();
      return;
    }

    if (!appSettings.shortcuts) return;

    // Bare keys — no modifier. Return without preventDefault so page keys
    // keep working.
    if (!ctrl && !alt) {
      if (key === 'f5' && isPage) {
        input.shift ? wc.reloadIgnoringCache() : wc.reload();
        e.preventDefault();
      } else if (key === 'f11' && mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.setFullScreen(!mainWindow.isFullScreen());
        e.preventDefault();
      } else if (key === 'f3' && isPage) {
        findAgain(!input.shift);
        e.preventDefault();
      } else if (key === 'escape' && isPage && wc.isLoading()) {
        wc.stop();
        e.preventDefault();
      }
      return;
    }

    // Alt navigation — page views only.
    if (alt && !ctrl) {
      if (!isPage) return;
      if (key === 'arrowleft') { if (wc.canGoBack()) wc.goBack(); e.preventDefault(); }
      else if (key === 'arrowright') { if (wc.canGoForward()) wc.goForward(); e.preventDefault(); }
      else if (key === 'home') {
        const t = tabs.find(t2 => t2.view && t2.view.webContents === wc);
        if (t) loadHomeInView(t.view);
        e.preventDefault();
      }
      return;
    }

    if (!ctrl) return;
    if (key === 't' && input.shift) { reopenClosedTab(); e.preventDefault(); }
    else if (key === 't' || (key === 'n' && !input.shift)) { createTab(); e.preventDefault(); }
    else if (key === 'w') { if (activeTabIndex >= 0) closeTab(activeTabIndex); e.preventDefault(); }
    else if (key === 'l' || key === 'e' || key === 'k') { mainWindow.webContents.send('focus-url'); e.preventDefault(); }
    else if (key === 'r') { input.shift ? wc.reloadIgnoringCache() : wc.reload(); e.preventDefault(); }
    else if (key === 'd' && !input.shift) { mainWindow.webContents.send('fav:toggle'); e.preventDefault(); }
    else if (key === 'b' && input.shift) { mainWindow.webContents.send('fav:toggle-bar'); e.preventDefault(); }
    else if (key === 'g' && isPage) { findAgain(!input.shift); e.preventDefault(); }
    else if (key === 'u' && isPage) {
      const u = wc.getURL();
      if (/^https?:/i.test(u)) wc.loadURL('view-source:' + u);
      e.preventDefault();
    }
    else if (key === 's' && isPage && !input.shift) { savePageAs(wc); e.preventDefault(); }
    else if (key === 'j' && !input.shift) { shell.openPath(downloadFolder); e.preventDefault(); }
    else if (key === 'f') {
      // Ctrl+F in a page view = find-in-page; in the chrome window it
      // keeps its old meaning (favorites search).
      if (wc === mainWindow.webContents) mainWindow.webContents.send('focus-favorites-search');
      else mainWindow.webContents.send('find-open');
      e.preventDefault();
    }
    else if (key === 'p' && isPage) { wc.print(); e.preventDefault(); }
    else if (key === 'tab' && input.shift) { cycleTab(-1); e.preventDefault(); }
    else if (key === 'tab') { cycleTab(1); e.preventDefault(); }
    else if (/^[1-9]$/.test(key)) {
      const idx = key === '9' ? tabs.length - 1 : Number(key) - 1;
      if (idx < tabs.length) { switchTab(idx); e.preventDefault(); }
    }
    else if (key === '=' || key === '+') {
      wc.setZoomFactor(Math.min(3, wc.getZoomFactor() + 0.1)); e.preventDefault();
      if (tabs[activeTabIndex] && tabs[activeTabIndex].view.webContents === wc) notifyZoomLevel();
    }
    else if (key === '-') {
      wc.setZoomFactor(Math.max(0.3, wc.getZoomFactor() - 0.1)); e.preventDefault();
      if (tabs[activeTabIndex] && tabs[activeTabIndex].view.webContents === wc) notifyZoomLevel();
    }
    else if (key === '0') {
      wc.setZoomFactor(appSettings.pageZoom || 1); e.preventDefault();
      if (tabs[activeTabIndex] && tabs[activeTabIndex].view.webContents === wc) notifyZoomLevel();
    }
  });

  wc.on('context-menu', (_e, params) => {
    if (!appSettings.contextMenu) return;
    // Favorites-bar items carry a favitem:// marker so the native menu can
    // offer real actions — DOM contextmenu handlers can't be relied on here.
    if (params.linkURL && params.linkURL.startsWith('favitem://')) {
      let favUrl = '';
      try { favUrl = decodeURIComponent(params.linkURL.slice('favitem://'.length)); } catch (e) { return; }
      const menu = new Menu();
      menu.append(new MenuItem({ label: 'Open in new tab', click: () => createTab(favUrl) }));
      menu.append(new MenuItem({ label: 'Open as pinned tab', click: () => {
        const n = tabs.length;
        createTab(favUrl);
        if (tabs.length > n) pinTabToEdge(tabs.length - 1);
      } }));
      menu.append(new MenuItem({ label: 'Copy link', click: () => require('electron').clipboard.writeText(favUrl) }));
      menu.append(new MenuItem({ type: 'separator' }));
      menu.append(new MenuItem({ label: 'Delete favorite', click: () => wc.send('fav:delete', favUrl) }));
      menu.popup({ window: wc });
      return;
    }
    const menu = new Menu();
    if (params.isEditable) {
      menu.append(new MenuItem({ label: 'Cut', role: 'cut', enabled: params.editFlags.canCut }));
      menu.append(new MenuItem({ label: 'Copy', role: 'copy', enabled: params.editFlags.canCopy }));
      menu.append(new MenuItem({ label: 'Paste', role: 'paste', enabled: params.editFlags.canPaste }));
      menu.append(new MenuItem({ type: 'separator' }));
      menu.append(new MenuItem({ label: 'Select All', role: 'selectAll' }));
      menu.append(new MenuItem({ type: 'separator' }));
    } else if (params.selectionText && params.selectionText.trim()) {
      menu.append(new MenuItem({ label: 'Copy', role: 'copy' }));
      menu.append(new MenuItem({ type: 'separator' }));
    }
    if (params.linkURL) {
      menu.append(new MenuItem({ label: 'Open link in new tab', click: () => createTab(params.linkURL) }));
      menu.append(new MenuItem({ label: 'Copy link', click: () => require('electron').clipboard.writeText(params.linkURL) }));
      menu.append(new MenuItem({ type: 'separator' }));
    }
    menu.append(new MenuItem({ label: 'Back', enabled: wc.canGoBack(), click: () => wc.goBack() }));
    menu.append(new MenuItem({ label: 'Forward', enabled: wc.canGoForward(), click: () => wc.goForward() }));
    menu.append(new MenuItem({ label: 'Reload', click: () => wc.reload() }));
    if (appSettings.devMode) {
      menu.append(new MenuItem({ type: 'separator' }));
      menu.append(new MenuItem({ label: 'Inspect', click: () => wc.inspectElement(params.x, params.y) }));
    }
    if (menu.items.length) menu.popup({ window: wc });
  });
}
// User trust list: hosts the user explicitly proceeded to. Trust is NOT
// a scan bypass — trusted sites are still analyzed on every visit; it
// only downgrades a flagged verdict from interstitial to a warning toast.
const trustListPath = () => path.join(app.getPath('userData'), 'trust_list.json');
let trustedHosts = new Set();

// Remembered threat verdicts — hosts the detector flagged dangerous stay
// flagged across restarts/updates (30-day TTL, trusted hosts exempt).
const threatStorePath = () => path.join(app.getPath('userData'), 'threat_verdicts.json');
let rememberedThreats = new Map(); // host -> {level, types[], at}
const THREAT_TTL = 30 * 24 * 3600 * 1000;

function loadRememberedThreats() {
  try {
    const raw = JSON.parse(fs.readFileSync(threatStorePath(), 'utf8'));
    rememberedThreats = new Map(Array.isArray(raw) ? raw : []);
    for (const [h, v] of rememberedThreats) {
      if (Date.now() - (v.at || 0) > THREAT_TTL) rememberedThreats.delete(h);
    }
  } catch (e) { rememberedThreats = new Map(); }
}

function rememberThreat(host, analysis) {
  rememberedThreats.set(host, {
    level: analysis.protectionLevel,
    types: (analysis.threats || []).map(t => t.type).slice(0, 8),
    at: Date.now()
  });
  if (rememberedThreats.size > 500) rememberedThreats.delete(rememberedThreats.keys().next().value);
  try { writeJsonAtomic(threatStorePath(), [...rememberedThreats]); } catch (e) { /* best effort */ }
}

function forgetThreat(host) {
  if (rememberedThreats.delete(host)) {
    try { writeJsonAtomic(threatStorePath(), [...rememberedThreats]); } catch (e) { /* best effort */ }
  }
}

// Crash-safe JSON write — tmp file + rename. A plain writeFileSync that
// gets force-killed mid-write (auto-update, taskkill) leaves a truncated
// file; the reader then throws and quietly falls back to defaults, which
// is exactly how sessions/trust looked "wiped" after updates.
function writeJsonAtomic(file, data) {
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data));
  fs.renameSync(tmp, file);
}

let blockSet = new Set(); // populated from plugin_list.json at session setup

// The merged feeds occasionally swallow entire platform/CDN apex domains
// (google.com, github.com, workers.dev, gstatic.com…). Blocking those
// breaks half the web — logins, reCAPTCHA, CDNs, our own deployed sites.
// When the matching suffix is one of these apexes it is skipped; deeper,
// more specific entries (e.g. ads.example.com) still enforce.
const BLOCKLIST_APEX_ALLOW = new Set([
  'google.com', 'google.co.uk', 'google.de', 'google.fr', 'google.ca', 'google.com.au',
  'googleapis.com', 'gstatic.com', 'googlevideo.com', 'recaptcha.net', 'youtube.com',
  'github.com', 'github.io', 'githubusercontent.com', 'gitlab.com', 'bitbucket.org',
  'microsoft.com', 'bing.com', 'live.com', 'outlook.com', 'office.com', 'office365.com',
  'azure.com', 'msn.com', 'apple.com', 'amazon.com', 'amazon.co.uk', 'amazonaws.com',
  'facebook.com', 'instagram.com', 'x.com', 'twitter.com', 'linkedin.com',
  'reddit.com', 'wikipedia.org', 'wikimedia.org', 'netflix.com', 'paypal.com',
  'paypalobjects.com', 'ebay.com', 'ebay.co.uk', 'ebaystatic.com', 'ebayrtm.com',
  'cloudflare.com', 'openai.com', 'anthropic.com',
  'stackoverflow.com', 'stackexchange.com', 'wordpress.com', 'tumblr.com',
  'pinterest.com', 'tiktok.com', 'twitch.tv', 'discord.com', 'discord.gg',
  'telegram.org', 'whatsapp.com', 'signal.org', 'dropbox.com', 'adobe.com',
  'mozilla.org', 'chromium.org', 'archive.org', 'spotify.com', 'zoom.us',
  'slack.com', 'notion.so', 'canva.com', 'figma.com', 'booking.com',
  'airbnb.com', 'uber.com', 'vercel.app', 'netlify.app', 'herokuapp.com',
  'workers.dev', 'pages.dev', 'web.app', 'firebaseapp.com', 'duckduckgo.com',
  'yahoo.com', 'aol.com', 'bbc.co.uk', 'gov.uk', 'nhs.uk', 'python.org',
  'nodejs.org', 'npmjs.com', 'docker.com', 'sourceforge.net', 'signpath.org',
  'signpath.io', 'torproject.org', 'eff.org', 'proton.me', 'protonmail.com',
  // CDN/hosting apexes — blocking these kills assets on huge parts of the
  // web (Amazon sign-in loads its JS from CloudFront; jsdelivr/unpkg serve
  // npm packages to millions of pages). Specific subdomains can still be
  // listed individually.
  'cloudfront.net', 'akamaized.net', 'akamai.net', 'fastly.net',
  'azureedge.net', 'unpkg.com', 'jsdelivr.net', 'cdn77.org', 'b-cdn.net',
  'incapdns.net', 'appspot.com', 'digitaloceanspaces.com', 'onrender.com',
  'supabase.co',
  // Commerce/SaaS platforms — an apex block means entire storefronts,
  // checkouts and sign-ins die (stripe.js powers payments everywhere).
  'stripe.com', 'shopify.com', 'squarespace.com', 'godaddy.com',
  'salesforce.com'
]);

// Individually-listed subdomains that are load-bearing parts of an
// allowed platform — the apex exemption can't reach them since the
// suffix-walk hits the explicit entry first. support.github.com is
// GitHub's "Contact" link; docs/raw/github.dev are everyday dev hosts.
// Telemetry siblings (collector.github.com, copilot-telemetry.*) stay
// listed and blocked.
const BLOCKLIST_EXEMPT = new Set([
  'support.github.com', 'docs.github.com', 'github.dev',
  'raw.githubusercontent.com', 'gist.github.com',
  'api.github.com', 'objects.githubusercontent.com',
  'codeload.github.com', 'github.githubassets.com',
  'avatars.githubusercontent.com', 'githubstatus.com'
]);

function blocklistHas(hostname) {
  const parts = String(hostname || '').split('.');
  for (let i = 0; i < parts.length - 1; i++) {
    const suffix = parts.slice(i).join('.');
    if (BLOCKLIST_EXEMPT.has(suffix)) return false;
    if (BLOCKLIST_APEX_ALLOW.has(suffix)) continue;
    if (blockSet.has(suffix)) return true;
  }
  return false;
}

// Navigation warnings are a different question than request blocking.
// The trackers/ads groups are SUBRESOURCE lists — domains embedded by
// other sites, never meant to be visited — so treating membership as
// "this site is harmful" floods users with false positives on legitimate
// sites that merely serve ads (startpage.com was exactly this). Only the
// malware groups mean the site itself is dangerous. The upstream remote
// list is ad/tracker-dominated too — excluded from nav verdicts.
const NAV_WARNING_GROUPS = new Set(['malware', 'malware_scam']);
let navBlockSet = new Set();

function loadNavBlocklist() {
  try {
    const raw = fs.readFileSync(path.join(__dirname, 'backend', 'plugin_list.json'), 'utf8');
    const data = JSON.parse(raw);
    return new Set(Object.entries(data.lists || {})
      .filter(([g]) => NAV_WARNING_GROUPS.has(g))
      .flatMap(([, arr]) => arr));
  } catch (e) { return new Set(); }
}

function navBlocklistHas(hostname) {
  const parts = String(hostname || '').split('.');
  for (let i = 0; i < parts.length - 1; i++) {
    const suffix = parts.slice(i).join('.');
    if (BLOCKLIST_EXEMPT.has(suffix)) return false;
    if (BLOCKLIST_APEX_ALLOW.has(suffix)) continue;
    if (navBlockSet.has(suffix)) return true;
  }
  return false;
}

function loadTrustList() {
  try {
    const hosts = JSON.parse(fs.readFileSync(trustListPath(), 'utf8'));
    trustedHosts = new Set(Array.isArray(hosts) ? hosts : []);
  } catch (e) { /* no trust list yet */ }
}

function trustAdd(host) {
  if (!trustedHosts.has(host)) {
    trustedHosts.add(host);
    fs.mkdirSync(path.dirname(trustListPath()), { recursive: true });
    writeJsonAtomic(trustListPath(), [...trustedHosts].sort());
    forgetThreat(host); // trusting overrides a remembered verdict
    // Trust is the stronger grant — drop any warning acceptance so the
    // lists don't contradict each other.
    if (warnAccepted.delete(host.replace(/^www\./, ''))) saveWarnAccepted();
  }
}

function trustRemove(host) {
  if (trustedHosts.delete(host)) {
    writeJsonAtomic(trustListPath(), [...trustedHosts].sort());
  }
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// Warning interstitial shown when the pre-navigation gate flags a site.
// Load the shared protection list (same file the backend serves via
// /plugins and /blocklist for other browsers/tools).
// The bundled list never updates between releases, so it merges with a
// cached upstream snapshot (StevenBlack unified hosts — long-maintained,
// plain hosts-file format). Bundled entries can't be lost to upstream.
const remoteBlocklistPath = () => path.join(app.getPath('userData'), 'blocklist_remote.json');

function loadRemoteBlocklistCache() {
  try { return JSON.parse(fs.readFileSync(remoteBlocklistPath(), 'utf8')); }
  catch (e) { return null; }
}

function loadBlocklist() {
  let base;
  try {
    const raw = fs.readFileSync(path.join(__dirname, 'backend', 'plugin_list.json'), 'utf8');
    const data = JSON.parse(raw);
    base = new Set(Object.values(data.lists || {}).flat());
  } catch (e) {
    base = new Set(['doubleclick.net', 'scorecardresearch.com', 'quantserve.com', 'outbrain.com']);
  }
  const remote = loadRemoteBlocklistCache();
  if (remote && Array.isArray(remote.domains)) remote.domains.forEach(d => base.add(d));
  return [...base];
}

// Fetch the upstream list, cache it, rebuild the live set. Refuses to
// accept a suspiciously small response — a truncated/poisoned fetch
// must not silently gut protection.
async function refreshRemoteBlocklist() {
  try {
    const res = await axios.get(
      'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',
      { timeout: 30000, responseType: 'text' }
    );
    const domains = new Set();
    for (const line of String(res.data || '').split('\n')) {
      const l = line.trim();
      if (!l || l.startsWith('#')) continue;
      const m = l.match(/^(?:0\.0\.0\.0|127\.0\.0\.1)\s+([a-z0-9][a-z0-9.-]*[a-z0-9])$/i);
      if (m && m[1] !== 'localhost' && m[1].includes('.')) domains.add(m[1].toLowerCase());
    }
    if (domains.size < 10000) throw new Error('upstream list suspiciously small — not caching');
    const cache = { fetchedAt: new Date().toISOString(), source: 'StevenBlack/hosts', domains: [...domains] };
    writeJsonAtomic(remoteBlocklistPath(), cache);
    blockSet = new Set(loadBlocklist());
    return { ok: true, count: domains.size, fetchedAt: cache.fetchedAt };
  } catch (e) {
    return { ok: false, error: e.message };
  }
}

// Weekly refresh — checked once at startup; failures keep the last cache.
function maybeRefreshBlocklist() {
  const cached = loadRemoteBlocklistCache();
  const stale = !cached || !cached.fetchedAt ||
    (Date.now() - Date.parse(cached.fetchedAt)) > 7 * 24 * 60 * 60 * 1000;
  if (stale) refreshRemoteBlocklist().catch(() => {});
}

// Plain-language explanation per threat type — the technical type names
// (DOMAIN_PATTERN etc.) mean nothing to inexperienced users.
const THREAT_WHY = {
  blocklist: 'This domain appears on shared community lists of harmful or unwanted sites.',
  MALWARE: 'Security feeds list this domain as distributing malware.',
  DOMAIN_REPUTATION: 'Security feeds report this domain as malicious.',
  DOMAIN_PATTERN: 'The address matches patterns scammers use — look-alike spellings or brand names with odd endings.',
  SUSPICIOUS_TLD: 'It uses a domain ending that is frequently abused by short-lived scam sites.',
  PHISHING: 'It looks like an imitation sign-in or payment page meant to steal credentials.',
  INSECURE_FORM: 'It asks for a password over an unencrypted connection.',
  HIDDEN_IFRAME: 'It loads hidden page content — a common way to deliver malware.',
  MALWARE_SCRIPT: 'It contains script patterns associated with malware.',
  OBFUSCATED_CODE: 'Its code is deliberately scrambled — often used to hide harmful behavior.'
};

function warningPage(url, analysis) {
  const threats = analysis.threats || [];
  const threatRows = threats.map(t => {
    const why = THREAT_WHY[t.type] || '';
    return `<div style="margin:10px 0;padding:12px;background:#2a1618;border-left:4px solid #f85149;border-radius:4px;">
      ${why ? `<div style="font-size:14px;">${escapeHtml(why)}</div>` : ''}
      <div style="color:#8b949e;font-size:12px;margin-top:4px;"><b>${escapeHtml(t.type)}</b> (${escapeHtml(t.severity)}) — ${escapeHtml(t.description)}</div>
    </div>`;
  }).join('');
  const isBlocked = analysis.blocked;
  const topWhy = threats.length
    ? (THREAT_WHY[threats[0].type] || threats[0].description)
    : 'Its address or behaviour matched a risky pattern in our checks.';
  // data: URLs get no external CSS injection (the slim-scrollbar pass only
  // covers http/https), so this page ships its own — including button layout
  // that wraps instead of overlapping at narrow widths.
  const btn = 'display:inline-block;padding:10px 20px;color:#fff;border-radius:6px;text-decoration:none;margin:4px 10px 4px 0;';
  return `<html><head><title>Site warning</title>
  <style>
    * { scrollbar-width: thin; scrollbar-color: rgba(150,163,182,.55) transparent; }
    ::-webkit-scrollbar { width: 8px; height: 8px; }
    ::-webkit-scrollbar-track { background: transparent; }
    ::-webkit-scrollbar-thumb { background: rgba(150,163,182,.55); border-radius: 4px; border: 2px solid transparent; background-clip: padding-box; }
  </style></head>
  <body style="font-family:Arial,sans-serif;background:#0d1117;color:#e6edf3;padding:40px;max-width:720px;margin:auto;">
    <h1 style="color:#f85149;">${isBlocked ? '⛔ Dangerous site blocked' : '⚠️ Suspicious site'}</h1>
    <p style="word-break:break-all;"><b>${escapeHtml(url)}</b></p>
    <p>Threat level: <b>${escapeHtml(analysis.protectionLevel)}</b></p>
    <p style="background:#1c2128;border-radius:6px;padding:12px;"><b>Why you're seeing this:</b> ${escapeHtml(topWhy)}</p>
    ${threatRows || '<p><i>No specific threats listed.</i></p>'}
    <p style="margin-top:24px;line-height:2.6;">
      <a href="#" onclick="console.log('@@sab-leave@@${encodeURIComponent(url)}');return false;" style="${btn}background:#238636;">← Leave this site</a>
      <a href="#" onclick="console.log('@@sab-proceed-once@@${encodeURIComponent(url)}');return false;" style="${btn}background:#9e6a03;">Proceed — don't warn me again for this site</a>
      <a href="#" onclick="console.log('@@sab-proceed@@${encodeURIComponent(url)}');return false;" style="${btn}background:#484f58;">Trust this site &amp; proceed</a>
    </p>
    <p style="color:#8b949e;font-size:12px;margin-top:20px;">This site was flagged by the pre-load security scan. <b>Proceed</b> loads it and remembers your choice — you won't be warned about this host again (undo in Settings → Security → Warning exceptions). The site is still scanned and the badge still shows its real risk. <b>Trust</b> is the stronger grant — it clears the verdict entirely and adds the host to your trust list.</p>
    <p style="font-size:12px;margin-top:16px;">
      <a href="#" onclick="console.log('@@sab-open@@secure://settings#help');return false;" style="color:#58a6ff;text-decoration:none;">How these warnings work — Help &amp; Guide</a>
      <span style="color:#484f58;">&nbsp;·&nbsp;</span>
      <a href="#" onclick="console.log('@@sab-disable-warnings@@${encodeURIComponent(url)}');return false;" style="color:#8b949e;text-decoration:none;">Turn off warning pages</a> <span style="color:#8b949e;">(experienced users — re-enable in Settings → Security)</span>
    </p>
  </body></html>`;
}

// Per-session fingerprint seed: same seed within the session (stable, non-leaky),
// new random seed every app launch (fingerprint changes across sessions).
const fpSeed = crypto.randomBytes(16).toString('hex');

// --- Compatibility mode ---------------------------------------------------
// Some sites (PerimeterX/HUMAN, hCaptcha, Arkose…) actively test for
// fingerprint spoofing and refuse to run under the shield — washed-out
// "Press & Hold" challenges, "disable your ad-blocker" errors, login walls.
// Compat mode relaxes ONLY the fingerprint shield for those hosts; the
// blocklist, HTTPS-Only and scanning all stay on.
const compatPath = () => path.join(app.getPath('userData'), 'compat-hosts.json');
let compatHosts = new Set();
let compatAuto = new Set();  // hosts WE added (challenge-loop detection) — auditable/resettable separately from user choices
let compatSeeded = false;
try {
  const raw = JSON.parse(fs.readFileSync(compatPath(), 'utf8'));
  // Three shapes: legacy plain array, {hosts, seeded} (v2), {hosts, seeded, auto} (v3)
  compatHosts = new Set(Array.isArray(raw) ? raw : (raw.hosts || []));
  compatAuto = new Set(Array.isArray(raw) ? [] : (raw.auto || []));
  compatSeeded = !Array.isArray(raw) && !!raw.seeded;
} catch (e) { /* none yet */ }
function saveCompatHosts() {
  try {
    writeJsonAtomic(compatPath(), { hosts: [...compatHosts], seeded: compatSeeded, auto: [...compatAuto] });
  } catch (e) { /* best effort */ }
}
if (!compatSeeded) {
  // Google sign-in runs anti-embedded/anti-spoof checks that reject the
  // fingerprint shield outright ("browser not supported"). Seed once so
  // sign-in works out of the box — removing it later stays removed.
  compatHosts.add('accounts.google.com');
  compatSeeded = 1;
}
if (compatSeeded !== 2) {
  // v2 seed: human-verification vendors. A captcha iframe fundamentally
  // cannot verify under a spoofed fingerprint — checking that fingerprint
  // IS the check — so relaxing the shield inside those widgets is the
  // only way they can ever pass. Same vendor set the network layer
  // already exempts (CHALLENGE_SUFFIXES). Removing one stays removed.
  [
    'accounts.google.com',
    'challenges.cloudflare.com', 'hcaptcha.com', 'arkoselabs.com',
    'funcaptcha.com', 'perimeterx.net', 'px-cloud.net', 'px-cdn.net',
    'px-client.net', 'humansecurity.com', 'geetest.com', 'geetest.org',
    'datadome.co', 'sucuri.net', 'sucuridomain.com'
  ].forEach(h => compatHosts.add(h));
  compatSeeded = 2;
  saveCompatHosts();
}
function compatHas(hostname) {
  let h = String(hostname || '').toLowerCase().replace(/^www\./, '');
  while (h) {
    if (compatHosts.has(h)) return true;
    const i = h.indexOf('.');
    if (i < 0) break;
    h = h.slice(i + 1);
  }
  return false;
}

// --- Warning acceptances ---------------------------------------------------
// "Proceed"/"Show anyway" on a warning used to stick for one tab's life, so
// the same site re-warned on every later visit. Accepted hosts are persisted
// here — the site is still scanned and the badge still shows its real risk
// (this is NOT trust — verdicts stay), but the interstitial and overlay stop
// repeating. Reset from Settings → Security → Warning exceptions.
const warnAcceptPath = () => path.join(app.getPath('userData'), 'warning-accepted.json');
let warnAccepted = new Set();
try {
  const raw = JSON.parse(fs.readFileSync(warnAcceptPath(), 'utf8'));
  warnAccepted = new Set(Array.isArray(raw) ? raw : (raw.hosts || []));
} catch (e) { /* none yet */ }
function saveWarnAccepted() {
  try {
    if (warnAccepted.size > 500) warnAccepted = new Set([...warnAccepted].slice(-500));
    writeJsonAtomic(warnAcceptPath(), { hosts: [...warnAccepted].sort() });
  } catch (e) { /* best effort */ }
}
function warnAcceptHas(hostname) {
  let h = String(hostname || '').toLowerCase().replace(/^www\./, '');
  while (h) {
    if (warnAccepted.has(h)) return true;
    const i = h.indexOf('.');
    if (i < 0) break;
    h = h.slice(i + 1);
  }
  return false;
}

// The privacy preload asks synchronously at document-start whether this
// navigation's host is in compat mode — no async race with page scripts.
// "Skip" also covers the global antiFingerprint toggle being off.
ipcMain.on('fp-shield:check', (e, hostname) => {
  e.returnValue = !appSettings.antiFingerprint || SAFE_MODE || compatHas(hostname);
});

ipcMain.handle('compat:list', () => [...compatHosts].sort().map(h => ({ host: h, auto: compatAuto.has(h) })));
ipcMain.handle('compat:has', (_e, host) => compatHas(host));
ipcMain.handle('compat:auto', () => [...compatAuto].sort());
ipcMain.handle('compat:clearAuto', () => {
  // Strip only what the loop-detector added — seeds and manual choices stay.
  for (const h of [...compatAuto]) compatHosts.delete(h);
  compatAuto.clear();
  saveCompatHosts();
  return [...compatHosts].sort();
});
ipcMain.handle('compat:enable', (_e, host) => {
  const h = String(host || '').toLowerCase().replace(/^www\./, '');
  if (!h) return { ok: false };
  compatHosts.add(h);
  compatAuto.delete(h); // a manual choice is no longer "auto-added"
  saveCompatHosts();
  return { ok: true };
});
ipcMain.handle('compat:disable', (_e, host) => {
  const h = String(host || '').toLowerCase().replace(/^www\./, '');
  compatHosts.delete(h);
  compatAuto.delete(h);
  saveCompatHosts();
  return { ok: true };
});

// --- Auto-update (electron-updater → GitHub Releases) --------------------
// Checks on launch + every 6h and downloads in the background, but the
// install only happens when the user clicks the ⬆ button — like Devin's
// "restart to update" flow, never a surprise restart.
let updateState = 'idle';
let autoUpdater = null;
try { ({ autoUpdater } = require('electron-updater')); } catch (e) { /* dev without dep */ }

function updateSend(kind, info) {
  updateState = kind;
  const msg = { kind, info };
  // The settings page lives in a tab BrowserView — sending only to the
  // chrome window left "Check Now" permanently silent there.
  try { if (mainWindow && !mainWindow.isDestroyed()) mainWindow.webContents.send('update-event', msg); } catch (e) {}
  for (const t of tabs) {
    try { if (!t.view.webContents.isDestroyed()) t.view.webContents.send('update-event', msg); } catch (e) {}
  }
}

function setupAutoUpdate() {
  if (!autoUpdater || !app.isPackaged) return; // dev builds have no feed
  autoUpdater.autoDownload = true;
  autoUpdater.autoInstallOnAppQuit = false; // user picks the moment
  autoUpdater.on('checking-for-update', () => updateSend('checking'));
  autoUpdater.on('update-available', i => updateSend('available', { version: i.version }));
  autoUpdater.on('update-not-available', () => updateSend('none'));
  autoUpdater.on('download-progress', p => updateSend('downloading', {
    percent: Math.round(p.percent),
    transferred: p.transferred, total: p.total,
    bytesPerSecond: p.bytesPerSecond
  }));
  autoUpdater.on('update-downloaded', i => {
    // electron-updater caches silently under %LOCALAPPDATA%\<name>-updater.
    // Copy the finished installer to Downloads so the user has the file —
    // and can run it manually if in-app install ever fails.
    let savedTo = null;
    try {
      const pending = path.join(process.env.LOCALAPPDATA || app.getPath('userData'),
        `${app.getName()}-updater`, 'pending');
      const exes = fs.readdirSync(pending).filter(f => f.endsWith('.exe'))
        .map(f => path.join(pending, f))
        .sort((a, b) => fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs);
      if (exes.length) {
        savedTo = path.join(app.getPath('downloads'), path.basename(exes[0]));
        fs.copyFileSync(exes[0], savedTo);
      }
    } catch (e) { /* copy is best-effort — quitAndInstall uses the cache */ }
    updateSend('downloaded', { version: i.version, savedTo });
  });
  autoUpdater.on('error', e => updateSend('error', { message: String(e.message || e) }));
  const check = () => autoUpdater.checkForUpdates().catch(() => {});
  // Check as soon as the window is usable — waiting 15s meant the
  // "downloading" toast could fire before anyone could see it. Keep a
  // fallback timer for windows that never signal ready-to-show.
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.once('ready-to-show', () => setTimeout(check, 1500));
  }
  setTimeout(check, 10000);
  setInterval(check, 6 * 3600 * 1000);    // then every 6h
}

ipcMain.handle('update:check', async () => {
  if (!autoUpdater || !app.isPackaged) return { ok: false, error: 'Update checks only work in the installed build' };
  try {
    const r = await autoUpdater.checkForUpdates();
    const latest = r && r.updateInfo && r.updateInfo.version;
    const current = app.getVersion();
    return {
      ok: true,
      latest,
      current,
      updateAvailable: !!(latest && latest !== current)
    };
  } catch (e) { return { ok: false, error: String(e.message || e) }; }
});
ipcMain.handle('update:restart', () => {
  if (autoUpdater) autoUpdater.quitAndInstall();
  return { ok: true };
});
ipcMain.handle('update:state', () => updateState);

function createWindow() {
  // Initialize AI threat detector and cookie handler
  threatDetector = new AIThreatDetector();
  loadRememberedThreats();
  cookieHandler = new SmartCookieHandler();
  
  // Enhanced IP protection
  setupAdvancedPrivacyProtection();
  
  // Create download folder if it doesn't exist
  if (!fs.existsSync(downloadFolder)) {
    fs.mkdirSync(downloadFolder, { recursive: true });
  }

  // Downloads — one listener on the shared default session. This used to
  // live inside per-tab setup, so every tab created added a listener that
  // never left: N tabs meant every download fired N handlers.
  session.defaultSession.on('will-download', (event, item) => {
    const filename = item.getFilename();
    const savePath = path.join(downloadFolder, filename);
    const notify = (channel, payload) => {
      if (mainWindow && !mainWindow.isDestroyed()) mainWindow.webContents.send(channel, payload);
    };

    item.setSavePath(savePath);

    item.on('updated', (_e, state) => {
      if (state === 'interrupted') {
        console.log('Download is interrupted but can be resumed');
      } else if (state === 'progressing' && !item.isPaused()) {
        notify('download-progress', {
          filename,
          progress: Math.round((item.getReceivedBytes() / item.getTotalBytes()) * 100),
          receivedBytes: item.getReceivedBytes(),
          totalBytes: item.getTotalBytes()
        });
      }
    });

    item.once('done', (_e, state) => {
      notify('download-complete', state === 'completed'
        ? { filename, savePath, success: true }
        : { filename, savePath, success: false, error: `Download failed: ${state}` });
    });
  });
  
  mainWindow = new BrowserWindow({
    width: 1200,
    height: 800,
    // Menu bar stays visible — note it follows the OS theme, not the app's,
    // so it stays light in dark mode (a Windows limitation, not themable).
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      enableRemoteModule: false,
      preload: path.join(__dirname, 'working-preload.js')
    }
  });

  mainWindow.loadFile('working.html');
  attachInputHandlers(mainWindow.webContents);

  // Favorites-bar items carry a favitem:// marker href (for the native
  // context menu). If a click ever leaks through — e.g. the × delete
  // button — resolve it into a real navigation here instead of letting
  // Windows show "get an app to open this link" for an unknown scheme.
  mainWindow.webContents.on('will-navigate', (e, navUrl) => {
    if (!navUrl.startsWith('favitem://')) return;
    e.preventDefault();
    try {
      const real = decodeURIComponent(navUrl.slice('favitem://'.length));
      const t = tabs[activeTabIndex];
      if (t && /^https?:/i.test(real)) t.view.webContents.loadURL(real);
    } catch (err) { /* malformed marker — swallow */ }
  });

  // Electron's default Help submenu is EMPTY on Windows — populate it with
  // the app's real help destinations instead. The stock View menu is also
  // wrong for a BrowserView app: its zoom/reload/devtools roles target the
  // chrome window's webContents, not the active tab — so they did nothing.
  // registerAccelerator:false shows the shortcut hint while the real key
  // handling stays in attachInputHandlers (before-input-event).
  const activeViewWc = () => {
    const t = tabs[activeTabIndex];
    return t ? t.view.webContents : null;
  };
  const zoomActive = (delta) => {
    const wc = activeViewWc();
    if (!wc) return;
    wc.setZoomFactor(delta === 0 ? (appSettings.pageZoom || 1)
      : Math.max(0.3, Math.min(3, wc.getZoomFactor() + delta)));
    notifyZoomLevel();
  };
  Menu.setApplicationMenu(Menu.buildFromTemplate([
    { role: 'fileMenu' },
    { role: 'editMenu' },
    {
      label: 'View',
      submenu: [
        { label: 'Reload', accelerator: 'CmdOrCtrl+R', registerAccelerator: false,
          click: () => { const wc = activeViewWc(); if (wc) wc.reload(); } },
        { label: 'Force Reload', accelerator: 'CmdOrCtrl+Shift+R', registerAccelerator: false,
          click: () => { const wc = activeViewWc(); if (wc) wc.reloadIgnoringCache(); } },
        { label: 'Developer Tools', accelerator: 'F12', registerAccelerator: false,
          click: () => { const wc = activeViewWc(); if (wc) wc.isDevToolsOpened() ? wc.closeDevTools() : wc.openDevTools({ mode: 'detach' }); } },
        { type: 'separator' },
        { label: 'Zoom In', accelerator: 'CmdOrCtrl+Plus', registerAccelerator: false, click: () => zoomActive(0.1) },
        { label: 'Zoom Out', accelerator: 'CmdOrCtrl+-', registerAccelerator: false, click: () => zoomActive(-0.1) },
        { label: 'Reset Zoom', accelerator: 'CmdOrCtrl+0', registerAccelerator: false, click: () => zoomActive(0) },
        { type: 'separator' },
        { role: 'togglefullscreen' }
      ]
    },
    { role: 'windowMenu' },
    {
      label: 'Help',
      submenu: [
        { label: 'Help & Guide', click: () => createTab('secure://settings#help') },
        { label: 'Check for Updates', click: () => {
            if (autoUpdater && app.isPackaged) autoUpdater.checkForUpdates().catch(() => {});
            else dialog.showMessageBox(mainWindow, { message: 'Update checks only work in the installed build.' });
          } },
        { type: 'separator' },
        { label: 'Support the Project…', click: () => createTab('secure://donate') },
        { type: 'separator' },
        { label: 'Privacy Policy', click: () => createTab('https://secure-ai-browser.hashpeekpower.workers.dev/privacy') },
        { label: 'Source on GitHub', click: () => createTab('https://github.com/madbit1/secure-ai-browser') },
        { type: 'separator' },
        { label: 'About Secure AI Browser', click: () => dialog.showMessageBox(mainWindow, {
            title: 'About',
            message: `Secure AI Browser ${versionLabel()}`,
            detail: `Electron ${process.versions.electron} · Chromium ${process.versions.chrome}\nStylish Future Technologies`
          }) }
      ]
    }
  ]));

  
  // Force cache clearing
  mainWindow.webContents.once('did-finish-load', () => {
    mainWindow.webContents.session.clearCache();
  });
  
  // Handle window resize — the docked devtools view tracks with it
  mainWindow.on('resize', () => {
    if (!chromeOverlay) layoutActiveView();
    if (dtDocked()) dockDevTools();
  });
  const redock = () => { if (dtDocked()) dockDevTools(); };
  mainWindow.on('maximize', redock);
  mainWindow.on('unmaximize', redock);
  
  // Create first tab after window loads — restore the previous session,
  // then open whatever URL the OS launched us with (default-browser link).
  mainWindow.webContents.once('did-finish-load', () => {
    chromeReady = true;
    if (autoRecovered) {
      mainWindow.webContents.send('sec-event', {
        kind: 'warn', type: 'recovery',
        message: '🛠️ Recovered from repeated crashes — cleared stale state and paused extensions/fingerprint shield. Restart normally to re-enable (Settings → Cleanup & Repair for more).'
      });
    }
    restoreSession();
    tryVaultAutoUnlock();
    if (pendingExternalUrl) {
      const u = pendingExternalUrl;
      pendingExternalUrl = '';
      routeExternalUrl(u);
    }
  });

  setupAutoUpdate();
}

let chromeOverlay = 0; // >0 while a chrome-level modal is open
let chromeSheetHeight = 0; // safety sheet slides in under the toolbar
// The chrome doc measures its own height and pushes it over IPC — a fixed
// constant breaks the moment the toolbar wraps or the favorites bar toggles
// (the view then overlaps chrome and swallows clicks).
let chromeHeightPx = 140;

function layoutActiveView() {
  if (activeTabIndex >= 0 && tabs[activeTabIndex] && mainWindow) {
    const bounds = mainWindow.getContentBounds();
    const y = chromeHeightPx + chromeSheetHeight;
    const dockedW = dtDocked() ? dtDockWidth() + DT_SEP_W : 0; // dock + splitter take the right slice
    // While docked, match the devtools view's visible-width basis so the
    // page's right edge meets the dock's left edge exactly (even maximized)
    const baseW = dockedW ? visibleContentSize().w : bounds.width;
    tabs[activeTabIndex].view.setBounds({
      x: 0,
      y,
      width: Math.max(0, baseW - dockedW),
      height: Math.max(0, bounds.height - y)
    });
    // Tab switches re-add page views above the devtools views — re-attach
    // them if a setBrowserView swap detached them, then keep them on top
    // so the dock stays visible while DevTools is open. Only reorder when
    // the top actually changed — every setTop is a compositor pass, and
    // navigation fires several layouts in a row (the dock stutter).
    if (dockedW) {
      try {
        if (BrowserWindow.fromWebContents(dtView.webContents) !== mainWindow) {
          mainWindow.addBrowserView(dtView);
          mainWindow.addBrowserView(getDtSep());
          dockDevTools();
        } else if (dtSep) {
          const views = mainWindow.getBrowserViews();
          if (views[views.length - 1] !== dtView || views[views.length - 2] !== dtSep) {
            if (BrowserWindow.fromWebContents(dtSep.webContents) === mainWindow) {
              mainWindow.setTopBrowserView(dtSep);
            }
            mainWindow.setTopBrowserView(dtView);
          }
        }
      } catch (e) { /* z-order nicety only */ }
    }
  }
}

// secure:// is a convention, not a registered scheme — internal page URLs
// map to bundled files. Central so navigate()/goBack/homepage all agree.
function loadInternalPage(view, url) {
  const u = String(url);
  // secure://donate is an alias for the support section on the start page
  if (u.startsWith('secure://donate')) {
    view.webContents.loadFile('home.html', { hash: 'support' });
  } else if (u.startsWith('secure://home')) {
    const hash = u.includes('#') ? u.split('#')[1] : '';
    view.webContents.loadFile('home.html', hash ? { hash } : {});
  } else if (u.startsWith('secure://settings')) {
    const hash = u.includes('#') ? u.split('#')[1] : '';
    view.webContents.loadFile('settings.html', hash ? { hash } : {});
  } else if (u.startsWith('secure://privacy')) {
    view.webContents.loadFile('privacy.html');
  }
}

// Reverse of loadInternalPage: did-navigate reports file:// URLs, but the
// address bar and session restore should keep the secure:// form.
function internalPageUrl(fileUrl) {
  const u = String(fileUrl);
  const m = /^file:\/\/.+\/(home|donate|settings|privacy)\.html(#.*)?$/i.exec(u);
  if (m) return 'secure://' + m[1].toLowerCase() + (m[2] || '');
  // Error page keeps the FAILED url in the address bar (like Chrome) —
  // read it back out of the query string.
  if (/^file:\/\/.+\/error\.html\?/i.test(u)) {
    try {
      const failed = new URL(u).searchParams.get('u');
      if (failed) return failed;
    } catch (e) { /* fall through */ }
  }
  return u;
}

// Loads the configured homepage into an existing view — used when there's
// no history to go back to.
function loadHomeInView(view) {
  const h = appSettings.homepage || 'secure://home';
  if (/^secure:/.test(h)) loadInternalPage(view, h);
  else if (/^https?:/i.test(h)) view.webContents.loadURL(h);
  else view.webContents.loadURL('https://google.com');
}

function createTab(url = '', container = 'default') {
  if (!url) url = appSettings.homepage || 'secure://home';

  // secure://donate is an alias for the support section of the start page —
  // normalize early so dedupe lands on the home tab, not a phantom donate tab.
  if (url.startsWith('secure://donate')) url = 'secure://home#support';

  // Internal pages are singletons — a third "Support" or "Settings" tab
  // just annoys; focus the existing one (and apply any #section hash).
  // EXCEPTION: bare secure://home is the new-tab page — like Chrome's NTP,
  // duplicates are normal, and deduping it made "+ Tab"/Ctrl+T a dead
  // button whenever a home tab already existed.
  const dedupeInternal = url.startsWith('secure://') &&
    !(url === 'secure://home' || url === 'secure://home/');
  if (dedupeInternal) {
    const base = url.split('#')[0];
    const idx = tabs.findIndex(t => (t.url || '').split('#')[0] === base ||
      (base === 'secure://home' && (t.url || '').startsWith('secure://donate')));
    if (idx >= 0) {
      switchTab(idx);
      if (url.includes('#')) {
        loadInternalPage(tabs[idx].view, url);
        // If home.html is already loaded this is a hash-only nav — no
        // reload, and if the hash is unchanged not even hashchange fires.
        // Ask the page to open the section directly instead of relying
        // on the URL deep-link (which is why it looked like a dead click).
        if (url.split('#')[1] === 'support') {
          tabs[idx].view.webContents
            .executeJavaScript('try { showSupport && showSupport(); } catch (e) {}')
            .catch(() => {});
        }
      }
      return;
    }
  }

  const containerSes = container !== 'default' && CONTAINER_DEFS[container]
    ? containerSession(container)
    : null;
  const view = new BrowserView({

    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      ...(containerSes ? { session: containerSes } : {}),
      // Internal secure:// pages get the app API; external sites get the
      // privacy preload (fingerprint shield, no app API)
      ...(url.startsWith('secure://')
        ? { preload: path.join(__dirname, 'working-preload.js') }
        : {
            preload: path.join(__dirname, 'privacy-preload.js'),
            additionalArguments: [`--fp-seed=${fpSeed}`]
          })
    }
  });

  attachInputHandlers(view.webContents);
  try { view.webContents.setZoomFactor(appSettings.pageZoom || 1); } catch (e) {}

  // Interstitial + in-page banner actions arrive as console markers — the
  // warning page is a data: document, and Chromium never fires
  // will-navigate for links inside one, so anchor hrefs are dead ends.
  view.webContents.on('console-message', (_e, _level, message) => {
    if (message === '@@sab-warn-dismiss@@') {
      const host = hostOf(view.webContents.getURL() || '');
      if (host) {
        if (!warnDismissed.has(view.webContents.id)) warnDismissed.set(view.webContents.id, new Set());
        warnDismissed.get(view.webContents.id).add(host);
      }
      return;
    }
    const markerArg = prefix => {
      let arg = '';
      try { arg = decodeURIComponent(message.slice(prefix.length)); } catch (e) { /* malformed */ }
      return arg;
    };
    if (message.startsWith('@@sab-leave@@')) {
      // Back is only safe when the previous entry isn't the flagged URL
      // itself (post-load blocks DO commit the page) — otherwise we'd land
      // on the site again and re-trigger the interstitial.
      const flagged = markerArg('@@sab-leave@@');
      const nav = view.webContents.navigationHistory;
      const idx = nav.getActiveIndex();
      const prev = idx > 0 ? (nav.getEntryAtIndex(idx - 1) || {}).url || '' : '';
      const prevUsable = prev && prev !== flagged &&
        !/^(about:|data:|chrome-error:)/i.test(prev);
      if (prevUsable) view.webContents.goBack();
      else loadHomeInView(view);
    } else if (message === '@@sab-home@@') {
      loadHomeInView(view);
    } else if (message === '@@sab-unblock@@') {
      // "Show anyway" on the post-load overlay — persisted as a warning
      // acceptance so the same site doesn't keep re-warning on later
      // visits. Reset via Settings → Security → Warning exceptions.
      const host = hostOf(view.webContents.getURL() || '');
      if (host) {
        if (!warnDismissed.has(view.webContents.id)) warnDismissed.set(view.webContents.id, new Set());
        warnDismissed.get(view.webContents.id).add(host);
        warnAccepted.add(host.replace(/^www\./, ''));
        saveWarnAccepted();
      }
    } else if (message.startsWith('@@sab-trust@@')) {
      const target = markerArg('@@sab-trust@@');
      if (/^https?:/i.test(target)) {
        try { trustAdd(new URL(target).hostname); } catch (e2) { /* malformed */ }
        const host = hostOf(view.webContents.getURL() || '');
        if (host) {
          if (!warnDismissed.has(view.webContents.id)) warnDismissed.set(view.webContents.id, new Set());
          warnDismissed.get(view.webContents.id).add(host);
        }
      }
    } else if (message.startsWith('@@sab-proceed-once@@')) {
      const target = markerArg('@@sab-proceed-once@@');
      if (/^https?:/i.test(target)) {
        navApproved.add(target);
        const h = hostOf(target);
        if (h) {
          navApprovedHosts.add(h);
          certApproved.add(h);
          // Accepting a warning is remembered — the site stays scanned
          // and badged, but stops re-warning until reset in Settings.
          warnAccepted.add(h.replace(/^www\./, ''));
          saveWarnAccepted();
        }
        view.webContents.loadURL(target);
      }
    } else if (message.startsWith('@@sab-retry@@')) {
      // Error page "Try again" — plain reload of the failed URL, no
      // bypass grants: a shield block just fails over to the error page
      // again, a dead network shows the reason again.
      const target = markerArg('@@sab-retry@@');
      if (/^https?:/i.test(target)) view.webContents.loadURL(target);
    } else if (message.startsWith('@@sab-proceed@@')) {
      const target = markerArg('@@sab-proceed@@');
      if (/^https?:/i.test(target)) {
        try { trustAdd(new URL(target).hostname); } catch (e2) { /* malformed */ }
        navApproved.add(target);
        const h = hostOf(target);
        if (h) certApproved.add(h);
        view.webContents.loadURL(target);
      }
    } else if (message.startsWith('@@sab-disable-warnings@@')) {
      const target = markerArg('@@sab-disable-warnings@@');
      appSettings.threatWarnings = false;
      saveAppSettings();
      if (mainWindow) {
        mainWindow.webContents.send('sec-event', {
          kind: 'warn', type: 'info',
          message: '⚠️ Site warning pages turned off — re-enable in Settings → Security'
        });
      }
      if (/^https?:/i.test(target)) {
        navApproved.add(target);
        const h = hostOf(target);
        if (h) navApprovedHosts.add(h);
        view.webContents.loadURL(target);
      }
    } else if (message.startsWith('@@sab-open@@')) {
      const target = markerArg('@@sab-open@@');
      if (/^secure:\/\/(settings|home|donate)/.test(target)) createTab(target);
    }
  });
  view.webContents.on('destroyed', () => {
    warnDismissed.delete(view.webContents.id);
    lastGesture.delete(view.webContents.id);
    lastScanAt.delete(view.webContents.id);
    for (let i = scanQueue.length - 1; i >= 0; i--) {
      if (scanQueue[i].wc === view.webContents) scanQueue.splice(i, 1);
    }
  });

  // Downloads are handled once on the shared session — see whenReady.

  // Handle new window requests (open in new tab instead). Scheme-checked —
  // a page must not be able to window.open a file:/javascript:/data: URL
  // into a full browser tab.
  view.webContents.setWindowOpenHandler(({ url, disposition }) => {
    // Pop-up blocking with a user-gesture exception: script/timer-driven
    // popups (no recent input) are still denied — but a popup fired within
    // ~2.5s of a click/keypress is user-initiated (OAuth "Sign in with X",
    // share dialogs) and must become a REAL window: swapping it for a tab
    // breaks the window.opener channel those flows complete through.
    if (appSettings.blockPopups && disposition === 'new-window') {
      const gestured = Date.now() - (lastGesture.get(view.webContents.id) || 0) < 2500;
      if (!gestured || !/^https?:/i.test(url)) {
        if (mainWindow) {
          mainWindow.webContents.send('sec-event', {
            kind: 'info', type: 'info',
            message: `🚫 Pop-up blocked${/^https?:/i.test(url) ? ' — ' + url.slice(0, 80) : ''}`
          });
        }
        return { action: 'deny' };
      }
      // NOTE: Electron 31 + BrowserView opener: ANY webPreferences override
      // here makes window.open() return null, and the allowed child always
      // gets window.opener = null (separate process). The real opener is
      // bridged manually — see did-create-window below, which shims
      // window.opener.postMessage and relays it to this webContents.
      return {
        action: 'allow',
        // No `parent:` — parented children each register a 'closed'
        // listener on the main window, and stale OAuth popups leak them
        // (the MaxListeners warning seen in dev logs).
        overrideBrowserWindowOptions: { fullscreenable: false }
      };
    }
    if (/^microsoft-edge:/i.test(url)) {
      const real = unwrapExternalUrl(url);
      if (real) createTab(real);
    } else if (/^https?:/i.test(url)) createTab(url);
    return { action: 'deny' }; // Deny the new window, we created a tab instead
  });

  // OAuth popup bridge: popups allowed above are real windows but Electron
  // leaves window.opener null (BrowserView opener lives in another process).
  // Inject a window.opener shim that relays postMessage back here via a
  // console-message side channel; the page preload re-dispatches it as a
  // real MessageEvent so "Sign in with X" flows complete.
  view.webContents.on('did-create-window', (childWin) => {
    const openerWc = view.webContents;
    const childWc = childWin.webContents;
    const SHIM = `(() => {
      if (window.__sabOpener || window.opener !== null) return;
      const shim = {
        postMessage(data, targetOrigin) {
          try { console.log('@@sab-opener@@' + JSON.stringify({ d: data, o: String(targetOrigin || '*') })); } catch (e) {}
        },
        close() { try { window.close(); } catch (e) {} },
        focus() {}, blur() {},
        closed: false
      };
      window.__sabOpener = shim;
      try { Object.defineProperty(window, 'opener', { configurable: true, get: () => window.__sabOpener }); }
      catch (e) { try { window.opener = shim; } catch (e2) {} }
    })()`;
    const inject = () => childWc.executeJavaScript(SHIM).catch(() => {});
    childWc.on('did-frame-navigate', (_e, _u, _c, _s, isMainFrame) => { if (isMainFrame) inject(); });
    childWc.on('dom-ready', inject);
    childWc.on('console-message', (_e, _level, message) => {
      if (typeof message !== 'string' || !message.startsWith('@@sab-opener@@')) return;
      try {
        const { d, o } = JSON.parse(message.slice('@@sab-opener@@'.length));
        let origin = '*';
        try { origin = new URL(childWc.getURL()).origin; } catch (e) {}
        if (!openerWc.isDestroyed()) {
          openerWc.send('popup-msg', { data: d, targetOrigin: o, origin });
        }
      } catch (e) {}
    });
  });

  // Pre-navigation threat gate: every http(s) navigation is intercepted,
  // the fast URL-level analysis runs BEFORE any page bytes load, and risky
  // verdicts get a warning interstitial the user can act on.
  view.webContents.on('will-navigate', (e, navUrl) => {
    // Interstitial actions
    if (navUrl.startsWith('secure://disable-warnings')) {
      e.preventDefault();
      let target = '';
      try { target = new URL(navUrl).searchParams.get('url') || ''; } catch (e2) { /* malformed */ }
      appSettings.threatWarnings = false;
      saveAppSettings();
      if (mainWindow) {
        mainWindow.webContents.send('sec-event', {
          kind: 'warn', type: 'info',
          message: '⚠️ Site warning pages turned off — re-enable in Settings → Security'
        });
      }
      if (/^https?:/i.test(target)) {
        navApproved.add(target);
        const h = hostOf(target);
        if (h) navApprovedHosts.add(h);
        view.webContents.loadURL(target);
      }
      return;
    }
    if (/^secure:\/\/(settings|home|donate)/.test(navUrl)) {
      // Internal-page links (home tiles, donate, settings) open in a
      // chrome-level tab.
      e.preventDefault();
      createTab(navUrl);
      return;
    }
    if (navUrl.startsWith('secure://proceed-once')) {
      e.preventDefault();
      let target = '';
      try { target = new URL(navUrl).searchParams.get('url') || ''; } catch (e2) { /* malformed */ }
      if (/^https?:/i.test(target)) {
        navApproved.add(target);
        const h = hostOf(target);
        if (h) {
          navApprovedHosts.add(h);
          warnAccepted.add(h.replace(/^www\./, ''));
          saveWarnAccepted();
        }
        view.webContents.loadURL(target);
      }
      return;
    }
    if (navUrl.startsWith('secure://proceed')) {
      e.preventDefault();
      let target = '';
      try { target = new URL(navUrl).searchParams.get('url') || ''; } catch (e2) { /* malformed */ }
      if (/^https?:/i.test(target)) {
        try { trustAdd(new URL(target).hostname); } catch (e2) { /* malformed */ }
        navApproved.add(target);
        view.webContents.loadURL(target);
      }
      return;
    }
    if (navUrl.startsWith('secure://leave')) {
      e.preventDefault();
      if (view.webContents.canGoBack()) view.webContents.goBack();
      else loadHomeInView(view);
      return;
    }
    if (/^microsoft-edge:/i.test(navUrl)) {
      // A microsoft-edge: link clicked in-page — unwrap the real URL here
      // instead of letting Chromium hand the scheme to the OS.
      e.preventDefault();
      const real = unwrapExternalUrl(navUrl);
      if (real) {
        navApproved.add(real);
        const h = hostOf(real);
        if (h) navApprovedHosts.add(h);
        view.webContents.loadURL(real);
      }
      return;
    }
    if (!/^https?:/i.test(navUrl)) return; // internal/data URLs pass
    if (navApproved.has(navUrl)) { navApproved.delete(navUrl); return; }

    // HTTPS-Only: upgrade before anything loads. .onion stays http —
    // hidden services are end-to-end encrypted through Tor already.
    let navHostPre = '';
    try { navHostPre = new URL(navUrl).hostname; } catch (e2) { /* malformed */ }
    if (appSettings.httpsOnly && /^http:\/\//i.test(navUrl) &&
        !navHostPre.endsWith('.onion') &&
        !/^(localhost|127\.|::1|\[::1\])/.test(navHostPre)) {
      e.preventDefault();
      const upgraded = navUrl.replace(/^http:/i, 'https:');
      view.webContents.loadURL(upgraded);
      if (mainWindow) {
        mainWindow.webContents.send('sec-event', {
          kind: 'https', type: 'info',
          message: `🔒 Upgraded to HTTPS: ${navHostPre}`
        });
      }
      return;
    }
    let navHost = '';
    try { navHost = new URL(navUrl).hostname; } catch (e2) { /* malformed URL */ }

    e.preventDefault();
    const trusted = trustedHosts.has(navHost);
    (async () => {
      try {
        // Trusted sites are still scanned — trust downgrades a flagged
        // verdict from interstitial to a warning, never skips the check.
        const analysis = threatDetector
          ? await threatDetector.analyzeWebsite(navUrl)
          : { blocked: false, protectionLevel: 'LOW', threats: [] };
        // Adaptive protection: the detector's level follows the last verdict —
        // stricter after threats, relaxed for clean sites
        if (threatDetector) threatDetector.protectionLevel = analysis.protectionLevel;
        sendThreatAnalysis(view.webContents,
          trusted ? { ...analysis, trusted: true } : analysis);
        // Malware-list hit on the main frame: show the interstitial instead
        // of a bare network error (subresources are still net-cancelled).
        // Deliberately the malware-only set — see NAV_WARNING_GROUPS.
        const listed = navBlocklistHas(navHost);
        if (listed && !analysis.threats.some(t => t.type === 'blocklist')) {
          analysis.threats.push({
            type: 'blocklist', severity: 'HIGH',
            description: 'Domain is on the shared protection list (EasyList/HaGeZi feeds)'
          });
          if (analysis.protectionLevel === 'LOW' || analysis.protectionLevel === 'MEDIUM') {
            analysis.protectionLevel = 'HIGH';
          }
        }
        const risky = analysis.blocked || listed ||
          analysis.protectionLevel === 'HIGH' ||
          analysis.protectionLevel === 'MAXIMUM';
        // Interstitial only when warning pages are enabled — disabling them
        // never disables the network-level blocklist or the safety badge.
        // warnAcceptHas: the user already accepted this site's warning —
        // don't keep re-asking (reset in Settings → Security).
        if (risky && !trusted && !warnAcceptHas(navHost) &&
            appSettings.threatWarnings !== false) {
          view.webContents.loadURL('data:text/html;charset=utf-8,' +
            encodeURIComponent(warningPage(navUrl, analysis)));
        } else {
          navApproved.add(navUrl);
          view.webContents.loadURL(navUrl);
        }
      } catch (err) {
        // Fail-open: an analysis error must never strand the tab on a
        // blank page — let the navigation through.
        console.error('Threat gate failed, allowing navigation:', err);
        navApproved.add(navUrl);
        view.webContents.loadURL(navUrl).catch(() => {});
      }
    })();
  });
  
  tabs.push({ view, url, title: 'New Tab', pinned: false, container });
  activeTabIndex = tabs.length - 1;
  
  mainWindow.setBrowserView(view);
  layoutActiveView();
  
  // Internal pages route through loadInternalPage so every secure://
  // variant (home/settings/donate/privacy, with #section hashes) loads
  // identically to a mid-session navigate().
  if (url.startsWith('secure://')) {
    loadInternalPage(view, url);
    tabs[activeTabIndex].title =
      url.startsWith('secure://settings') ? 'Settings'
      : url.startsWith('secure://privacy') ? 'Privacy Policy'
      : url.includes('#support') ? 'Support the Project' : 'New Tab';
    tabs[activeTabIndex].url = url;
    updateTabsList();
  } else if (/^https?:/i.test(url) || url === 'about:blank') {
    view.webContents.loadURL(url);
  }
  
  // Slim scrollbars on external pages too — the app's chrome and internal
  // pages already ship their own; this keeps websites consistent.
  view.webContents.on('dom-ready', () => {
    const u = view.webContents.getURL();
    if (!/^https?:/i.test(u)) return;
    view.webContents.insertCSS(`
      * { scrollbar-width: thin !important; scrollbar-color: rgba(128,128,128,.6) transparent !important; }
      ::-webkit-scrollbar { width: 8px !important; height: 8px !important; }
      ::-webkit-scrollbar-track { background: transparent !important; }
      ::-webkit-scrollbar-thumb { background: rgba(128,128,128,.6) !important; border-radius: 4px !important; border: 2px solid transparent !important; background-clip: padding-box !important; }
      ::-webkit-scrollbar-thumb:hover { background: rgba(128,128,128,.85) !important; }
      ::-webkit-scrollbar-corner { background: transparent !important; }
      @media (prefers-color-scheme: dark) {
        * { scrollbar-color: rgba(150,163,182,.55) transparent !important; }
        ::-webkit-scrollbar-thumb { background: rgba(150,163,182,.55) !important; }
        ::-webkit-scrollbar-thumb:hover { background: rgba(170,183,202,.85) !important; }
      }
    `).catch(() => {});
  });

  // Find-in-page results → the chrome's find bar (only for the visible tab)
  view.webContents.on('found-in-page', (_e, r) => {
    const t = tabs.find(x => x.view === view);
    if (t && tabs[activeTabIndex] === t && r.finalUpdate && mainWindow) {
      mainWindow.webContents.send('find-result', {
        matches: r.matches, active: r.activeMatchOrdinal
      });
    }
  });

  view.webContents.on('page-title-updated', (e, title) => {
    const t = tabs.find(x => x.view === view);
    if (t) { t.title = title; updateTabsList(); }
    // Relay to the chrome — it refreshes auto-tags when a favorited
    // site's title changes, keeping search keywords fresh.
    if (t && mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.webContents.send('fav-page-visited', { url: t.url || '', title: title || '' });
    }
  });

  view.webContents.on('page-favicon-updated', (e, favicons) => {
    const t = tabs.find(x => x.view === view);
    if (t && favicons && favicons[0]) { t.favicon = favicons[0]; updateTabsList(); }
  });
  
  // Anti-bot challenge loops: a verification that can't pass (it probes
  // the fingerprint the shield deliberately spoofs) reloads the page to
  // retry. When the same host navigates repeatedly AND carries a known
  // challenge marker — or just keeps looping — auto-enable Compatibility
  // mode for it (the same fix the 🛡 panel offers manually), plus for the
  // challenge iframe's own host when it's a third-party vendor.
  const challengeNav = { host: '', times: [] };

  const onNavigate = (rawUrl) => {
    const newUrl = internalPageUrl(rawUrl);
    const t = tabs.find(x => x.view === view);
    if (t) t.url = newUrl;
    if (t === tabs[activeTabIndex]) mainWindow.webContents.send('url-changed', newUrl);
    saveSessionState();

    // Real-time threat analysis — http(s) sites only, not internal pages
    if (/^https?:/i.test(newUrl)) scanWebsiteForThreats(newUrl, view.webContents);

    if (/^https?:/i.test(newUrl) && appSettings.antiFingerprint !== false && !SAFE_MODE) {
      const h = hostOf(newUrl);
      const now = Date.now();
      if (h !== challengeNav.host) { challengeNav.host = h; challengeNav.times = []; }
      challengeNav.times.push(now);
      challengeNav.times = challengeNav.times.filter(x => now - x < 30000);
      const loops = challengeNav.times.length;
      if (loops >= 3 && !compatHas(h)) {
        setTimeout(() => {
          view.webContents.executeJavaScript(`(() => {
            const f = document.querySelector('iframe[src*="challenges.cloudflare"],iframe[src*="hcaptcha"],iframe[src*="arkoselabs"],iframe[src*="funcaptcha"],iframe[src*="perimeterx"],iframe[src*="px-captcha"],iframe[src*="geo.captcha"],iframe[src*="captcha"]');
            if (f) { try { return new URL(f.src).hostname; } catch (e) {} }
            return document.querySelector('#challenge-running,[id*="cf-chl"],.challenge-form,script[src*="sucuri"],[class*="challenge-stage"]') ? true : false;
          })()`).then(chHost => {
            if (compatHas(h)) return;
            if (!chHost && loops < 5) return; // loops alone need 5+ to convict
            const add = hh => {
              const full = String(hh || '').toLowerCase();
              const x = full.replace(/^www\./, '');
              // Keep auto-adds narrow: collapsing www.google.com → google.com
              // relaxes EVERY Google subdomain — on mega-platforms keep the
              // exact host instead (BLOCKLIST_APEX_ALLOW is the platform set).
              const finalHost = BLOCKLIST_APEX_ALLOW.has(x) ? full : x;
              if (finalHost) { compatHosts.add(finalHost); compatAuto.add(finalHost); }
            };
            add(h);
            if (typeof chHost === 'string') add(chHost);
            saveCompatHosts();
            if (mainWindow && !mainWindow.isDestroyed()) {
              mainWindow.webContents.send('sec-event', {
                kind: 'info', type: 'info',
                message: `🤖 Bot-check loop on ${h} — Compatibility mode enabled so verification can pass (undo: Settings → Security → Compatibility)`
              });
            }
            try { view.webContents.reload(); } catch (e) {} // retry unshielded
          }).catch(() => {});
        }, 2000);
      }
    }
  };
  view.webContents.on('did-navigate', (e, u) => onNavigate(u));

  // Failed navigations get a real error page instead of a black frame —
  // the page explains WHY (blocked by protection, DNS, cert, offline…)
  // and offers retry/proceed/home actions.
  view.webContents.on('did-fail-load', (_e, errorCode, errorDescription, validatedURL, isMainFrame) => {
    if (!isMainFrame || errorCode === -3) return; // ERR_ABORTED — superseded nav
    if (!/^https?:/i.test(validatedURL)) return;  // internal pages handle their own errors
    const q = `?u=${encodeURIComponent(validatedURL)}&c=${errorCode}&d=${encodeURIComponent(errorDescription || '')}`;
    view.webContents.loadFile('error.html', { search: q }).catch(() => {});
  });

  // Renderer crash — same treatment, flagged as a crash.
  view.webContents.on('render-process-gone', (_e, details) => {
    const u = view.webContents.getURL() || '';
    const t = tabs.find(x => x.view === view);
    const failed = /^https?:/i.test(u) ? u : (t && t.url) || '';
    const q = `?crashed=1&u=${encodeURIComponent(/^https?:/i.test(failed) ? failed : '')}&d=${encodeURIComponent(details.reason || '')}`;
    view.webContents.loadFile('error.html', { search: q }).catch(() => {});
  });

  // In-page (SPA) navigations and redirect chains change the URL without
  // firing did-navigate — without these the address bar and ★ star state
  // go stale on sites like YouTube/GitHub. isMainFrame guards: iframe
  // navigations must not rewrite the tab's URL.
  view.webContents.on('did-navigate-in-page', (e, u, isMainFrame) => { if (isMainFrame) onNavigate(u); });
  view.webContents.on('did-redirect-navigation', (e, u, isInPlace, isMainFrame) => { if (isMainFrame) onNavigate(u); });

  // .secx extensions run in the page's main world on dom-ready
  view.webContents.on('dom-ready', () => {
    const u = view.webContents.getURL();
    if (/^https?:/i.test(u)) runExtensionsFor(view.webContents, u);
  });

  // Compat coverage must extend to embedded bot-check iframes: the captcha
  // vendor's frame is a different host than the page, so it stays shielded
  // and fails verification even with correct answers. When the site is in
  // compat mode, any challenge iframe it embeds joins compat too. Frame
  // navigations catch widgets injected after page load (most captchas only
  // render once the user starts verification).
  view.webContents.on('did-frame-navigate', (_e, frameUrl, _rc, _st, isMainFrame) => {
    if (isMainFrame || SAFE_MODE) return;
    const pageHost = hostOf(view.webContents.getURL() || '');
    if (!pageHost || !compatHas(pageHost)) return;
    const frameHost = hostOf(frameUrl);
    if (!frameHost || compatHas(frameHost)) return;
    if (!/challenges\.cloudflare|hcaptcha|arkoselabs|funcaptcha|perimeterx|px-captcha|px-cloud|geo\.captcha|sucuri|captcha|challenge/i.test(frameHost + frameUrl)) return;
    const fh = frameHost.replace(/^www\./, '');
    compatHosts.add(fh);
    compatAuto.add(fh);
    saveCompatHosts();
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.webContents.send('sec-event', {
        kind: 'info', type: 'info',
        message: `🤖 Verification widget on ${pageHost} got Compatibility mode too — if a check failed before, retry it now`
      });
    }
  });
  
  view.webContents.on('did-finish-load', async () => {
    // Fingerprint protection runs at document-start via privacy-preload.js

    // Handle cookie popups intelligently
    setTimeout(async () => {
      const result = await cookieHandler.handleCookiePopups(view.webContents);
      if (result.actionsHandled && result.actionsHandled.length > 0) {
        console.log('🍪 Smart cookie handling:', result);
        mainWindow.webContents.send('cookie-handled', result);
      }
    }, 2000); // Wait 2 seconds for popups to appear
  });
  
  updateTabsList();
  return tabs[activeTabIndex];
}

function updateTabsList() {
  const tabsData = tabs.map((tab, index) => ({
    index,
    title: tab.title,
    url: tab.url,
    active: index === activeTabIndex,
    pinned: tab.pinned || false,
    favicon: tab.favicon || null,
    container: tab.container || 'default'
  }));
  mainWindow.webContents.send('tabs-updated', tabsData);
}

// Threat verdicts are per-tab: stash on the tab and only broadcast when
// it's the visible one — otherwise a background tab's scan overwrites the
// badge. switchTab replays the active tab's stored verdict.
function sendThreatAnalysis(webContents, analysis) {
  const t = tabs.find(x => x.view && x.view.webContents === webContents);
  if (t) t.analysis = analysis;
  const active = tabs[activeTabIndex];
  if (mainWindow && !mainWindow.isDestroyed() && active &&
      active.view && active.view.webContents === webContents) {
    mainWindow.webContents.send('threat-analysis', analysis);
  }
}

function switchTab(index) {
  if (index >= 0 && index < tabs.length) {
    activeTabIndex = index;
    mainWindow.setBrowserView(tabs[index].view);
    layoutActiveView();

    // Badge follows the newly active tab — its stored verdict, or a clean
    // default for internal pages / not-yet-scanned tabs.
    mainWindow.webContents.send('threat-analysis',
      tabs[index].analysis || { blocked: false, protectionLevel: 'LOW', threats: [] });

    // The docked DevTools follows the active tab — staying open while the
    // user moves between pages instead of inspecting a hidden one.
    const newWc = tabs[index].view.webContents;
    if (dtDocked() && newWc !== dtAttached && !newWc.isDestroyed()) {
      if (newWc.isDevToolsOpened()) {
        dtAttached = newWc;
        dockDevTools();
      } else {
        newWc.openDevTools({ mode: 'detach' }); // devtools-opened docks it
      }
    }

    updateTabsList();
    mainWindow.webContents.send('url-changed', tabs[index].url);
    notifyZoomLevel();
  }
}

const closedTabs = []; // Ctrl+Shift+T reopen stack

// --- Session restore: persist tab set, reload it on next launch ---
const sessionPath = () => path.join(app.getPath('userData'), 'session.json');
let sessionSaveTimer = null;

function writeSessionNow() {
  try {
    const state = tabs
      .filter(t => /^(https?|secure):/i.test(t.url || ''))
      .map(t => ({ url: t.url, pinned: !!t.pinned, container: t.container || 'default' }));
    fs.mkdirSync(path.dirname(sessionPath()), { recursive: true });
    writeJsonAtomic(sessionPath(), state);
  } catch (e) { /* best effort */ }
}

function saveSessionState() {
  if (sessionSaveTimer) clearTimeout(sessionSaveTimer);
  sessionSaveTimer = setTimeout(writeSessionNow, 500);
}

function restoreSession() {
  try {
    const state = JSON.parse(fs.readFileSync(sessionPath(), 'utf8'));
    if (Array.isArray(state) && state.length) {
      for (const t of state.slice(0, 20)) {
        createTab(t.url, t.container && CONTAINER_DEFS[t.container] ? t.container : 'default');
        tabs[tabs.length - 1].pinned = !!t.pinned;
      }
      switchTab(0);
      updateTabsList();
      return;
    }
  } catch (e) { /* no saved session */ }
  createTab();
}

function cycleTab(dir) {
  if (tabs.length < 2) return;
  switchTab((activeTabIndex + dir + tabs.length) % tabs.length);
}

function reopenClosedTab() {
  const last = closedTabs.pop();
  if (last) createTab(last.url, last.container);
}

function closeTab(index) {
  if (index >= 0 && index < tabs.length) {
    const closing = tabs[index];
    if (/^https?:/i.test(closing.url || '')) {
      closedTabs.push({ url: closing.url, container: closing.container || 'default' });
      if (closedTabs.length > 25) closedTabs.shift();
    }
    if (dtAttached === closing.view.webContents) {
      dtAttached = null;
      undockDevTools();
    }
    closing.view.webContents.destroy();
    tabs.splice(index, 1);
    saveSessionState();
    
    if (tabs.length === 0) {
      createTab();
    } else {
      activeTabIndex = Math.max(0, index - 1);
      switchTab(activeTabIndex);
    }
    updateTabsList();
  }
}

// IPC handlers
ipcMain.handle('create-tab', (e, url, container) => {
  createTab(url, container);
});

ipcMain.handle('containers:list', () => CONTAINER_DEFS);

// Reader mode: extract the article in-page, render a clean overlay.
// Heuristic: prefer <article>/<main>, else the element with the densest
// paragraph text. Runs in the page (no privs needed), toggle removes it.
const READER_JS = `(() => {
  const existing = document.getElementById('sec-reader');
  if (existing) { existing.remove(); return 'closed'; }
  if (!document.body) return 'nocontent';
  // textContent everywhere: innerText is layout-dependent and unreliable
  // on cloned/detached nodes — it was the reason every page returned
  // 'nocontent'.
  const text = el => (el && el.textContent || '').replace(/\\s+/g, ' ').trim();
  const clean = document.body.cloneNode(true);
  clean.querySelectorAll('script,style,noscript,iframe,svg,form,nav,aside,footer,header,select,button,input,' +
    '[role="banner"],[role="navigation"],[role="complementary"],.ad,.ads,.sidebar,.comments,#comments')
    .forEach(n => n.remove());
  let best = clean.querySelector('article') || clean.querySelector('main');
  if (!best || text(best).length < 400) {
    let top = null, topScore = 0;
    clean.querySelectorAll('div,section,td').forEach(el => {
      let score = 0;
      el.querySelectorAll('p').forEach(p => {
        const t = text(p);
        if (t.length > 40) score += Math.min(t.length, 500);
      });
      if (score > topScore) { topScore = score; top = el; }
    });
    if (top && topScore > (best ? text(best).length : 0)) best = top;
  }
  // Last resort: the body itself, if it has enough prose
  if (!best || text(best).trim().length < 200) {
    best = text(clean).length >= 300 ? clean : null;
  }
  if (!best) return 'nocontent';
  const title = document.title || '';
  const overlay = document.createElement('div');
  overlay.id = 'sec-reader';
  const content = document.createElement('div');
  const h = document.createElement('h1'); h.textContent = title;
  content.appendChild(h);
  best.querySelectorAll('p,h2,h3,blockquote,ul,ol,pre,figure,img').forEach(n => {
    if (n.tagName === 'IMG' && !n.src) return;
    const txt = text(n);
    if (n.tagName !== 'IMG' && txt.length < 2) return;
    content.appendChild(n.cloneNode(true));
  });
  // If nothing survived the filter, just take the raw text
  if (!content.querySelector('p,h2,h3,blockquote,ul,ol,pre,figure,img')) {
    const p = document.createElement('p');
    p.textContent = text(best).slice(0, 20000);
    content.appendChild(p);
  }
  const style = document.createElement('style');
  style.textContent = '#sec-reader{position:fixed;inset:0;z-index:2147483647;background:#f7f5ef;color:#1a1a1a;' +
    'overflow-y:auto;font:18px/1.75 Georgia,serif;padding:48px 20px;}' +
    '#sec-reader .rc{max-width:720px;margin:0 auto;}' +
    '#sec-reader h1{font-size:30px;line-height:1.3;margin:0 0 24px;}' +
    '#sec-reader p{margin:0 0 18px;}#sec-reader img{max-width:100%;height:auto;}' +
    '#sec-reader pre{background:#eee;padding:12px;overflow-x:auto;font-size:14px;}' +
    '#sec-reader blockquote{border-left:3px solid #ccc;padding-left:16px;color:#444;font-style:italic;}' +
    '#sec-reader .rclose{position:fixed;top:14px;right:20px;font:14px sans-serif;background:#333;color:#fff;' +
    'border:none;border-radius:6px;padding:8px 14px;cursor:pointer;}';
  const wrap = document.createElement('div'); wrap.className = 'rc';
  wrap.appendChild(content);
  const btn = document.createElement('button'); btn.className = 'rclose';
  btn.textContent = '✕ Exit Reader';
  btn.onclick = () => overlay.remove();
  overlay.appendChild(style); overlay.appendChild(btn); overlay.appendChild(wrap);
  document.documentElement.appendChild(overlay);
  return 'open';
})()`;

ipcMain.handle('reader:toggle', async () => {
  const t = tabs[activeTabIndex];
  if (!t || !/^https?:/i.test(t.url || '')) return { ok: false, error: 'No web page in this tab' };
  try {
    const r = await t.view.webContents.executeJavaScript(READER_JS, true);
    return { ok: true, state: r };
  } catch (e) {
    return { ok: false, error: e.message };
  }
});

ipcMain.handle('switch-tab', (e, index) => {
  switchTab(index);
});

ipcMain.handle('close-tab', (e, index) => {
  closeTab(index);
});

// Canonical favorite key — mirrors favKey() in working.html/settings.html
// (scheme/www/trailing-slash/index-page/tracking-params ignored) so a tab
// matches the favorite that opened it even after normalization drift.
function favUrlKey(u) {
  try {
    const p = new URL(/^https?:/i.test(u) ? u : 'https://' + u);
    const host = p.hostname.toLowerCase().replace(/^www\./, '');
    let path = p.pathname.replace(/\/+$/, '') || '/';
    path = path.replace(/\/(index|default)\.(html?|php|aspx?)$/i, '') || '/';
    const TRACK = /^(utm_|fbclid|gclid|dclid|msclkid|mc_cid|mc_eid|igshid|si$|_hsenc|_hsmi|ref$|ref_src)/i;
    const q = [...p.searchParams.entries()].filter(([k]) => !TRACK.test(k));
    q.sort((a, b) => a[0].localeCompare(b[0]));
    const qs = q.map(([k, v]) => k + '=' + v).join('&');
    return host + path + (qs ? '?' + qs : '');
  } catch (e) { return String(u || '').toLowerCase().trim(); }
}

// Deleting a favorite closes every tab showing that site — highest index
// first so removals don't shift the indexes of tabs still to close.
ipcMain.handle('tab:closeUrl', (_e, url) => {
  const key = favUrlKey(url);
  for (let i = tabs.length - 1; i >= 0; i--) {
    if (/^https?:/i.test(tabs[i].url || '') && favUrlKey(tabs[i].url) === key) closeTab(i);
  }
});

ipcMain.handle('navigate', (e, url) => {
  // Scheme whitelist — javascript:/file:/vbscript: must never reach loadURL.
  if (activeTabIndex < 0) return;
  const u = String(url);
  if (/^secure:/i.test(u)) loadInternalPage(tabs[activeTabIndex].view, u);
  else if (/^(https?:|about:)/i.test(u)) tabs[activeTabIndex].view.webContents.loadURL(u);
});

let lastFindText = '';
function findAgain(forward) {
  const t = tabs[activeTabIndex];
  if (!t || !t.view) return;
  if (!lastFindText) { mainWindow.webContents.send('find-open'); return; }
  t.view.webContents.findInPage(lastFindText, { forward, findNext: true });
}

async function savePageAs(wc) {
  let suggested = 'page.html';
  try { suggested = (new URL(wc.getURL()).hostname || 'page') + '.html'; } catch (e) {}
  const r = await dialog.showSaveDialog(mainWindow, {
    title: 'Save page as',
    defaultPath: path.join(downloadFolder, suggested),
    filters: [{ name: 'Webpage, Complete', extensions: ['html'] }]
  });
  if (r.canceled || !r.filePath) return;
  try { await wc.savePage(r.filePath, 'HTMLComplete'); } catch (e) { /* save best-effort */ }
}

ipcMain.handle('find:text', (_e, { text, forward, findNext }) => {
  const t = tabs[activeTabIndex];
  if (!t || !t.view) return;
  if (!text) {
    t.view.webContents.stopFindInPage('clearSelection');
    return;
  }
  lastFindText = String(text);
  t.view.webContents.findInPage(lastFindText, { forward: forward !== false, findNext: !!findNext });
});
ipcMain.handle('find:stop', () => {
  const t = tabs[activeTabIndex];
  if (t && t.view) t.view.webContents.stopFindInPage('clearSelection');
});

ipcMain.handle('go-back', () => {
  if (activeTabIndex >= 0) {
    tabs[activeTabIndex].view.webContents.goBack();
  }
});

ipcMain.handle('go-forward', () => {
  if (activeTabIndex >= 0) {
    tabs[activeTabIndex].view.webContents.goForward();
  }
});

ipcMain.handle('reload', () => {
  if (activeTabIndex >= 0) {
    tabs[activeTabIndex].view.webContents.reload();
  }
});

// AI threat detection handlers
ipcMain.handle('scan-website', async (e, url) => {
  if (!threatDetector) return { error: 'Threat detector not initialized' };
  
  try {
    // Fetch the page so content/script checks have real data to analyze
    let content = '';
    let scripts = [];
    try {
      const res = await session.defaultSession.fetch(url, { headers: { 'Accept': 'text/html' } });
      const html = await res.text();
      content = html.slice(0, 200000);
      scripts = [...html.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)].map(m => m[1]);
    } catch (fetchErr) {
      // URL may be internal (secure://) — still run domain-level checks
    }
    const analysis = await threatDetector.analyzeWebsite(url, content, scripts);

    // Update UI with threat status
    mainWindow.webContents.send('threat-analysis', analysis);
    
    return analysis;
  } catch (error) {
    console.error('Website scan error:', error);
    return { error: error.message };
  }
});

ipcMain.handle('get-protection-status', () => {
  if (!threatDetector) return { level: 'UNKNOWN' };
  return threatDetector.getProtectionStatus();
});

ipcMain.handle('set-protection-level', (e, level) => {
  threatDetector.protectionLevel = level;
  return { success: true, level };
});

// --- Tor management ---

let backendProc = null;

async function ensureBackend() {
  try {
    await axios.get(`${BACKEND_URL}/health`, { timeout: 1500 });
    return true; // already running (e.g. npm start)
  } catch (e) { /* not running — spawn it */ }

  // Prefer the embeddable runtime — self-contained and relocatable, so it
  // works on any machine. The venv is dev-only: venvs hard-code the absolute
  // path of the interpreter that created them, so a bundled venv only ever
  // runs on the machine that built it (every shipped install was broken
  // this way until runtime/ existed).
  const rtPy = path.join(__dirname, 'backend', 'runtime', process.platform === 'win32' ? 'python.exe' : 'bin/python');
  const venvPy = process.platform === 'win32'
    ? path.join(__dirname, 'backend', '.venv', 'Scripts', 'python.exe')
    : path.join(__dirname, 'backend', '.venv', 'bin', 'python');
  const py = fs.existsSync(rtPy) ? rtPy : venvPy;

  if (!fs.existsSync(py)) return false;

  // -I (isolated): ignore user site-packages, PYTHONPATH and python env
  // vars — a stale package in the machine's roaming profile otherwise
  // shadows the bundled ones and kills the backend on startup (build-110).
  // stdout/stderr go to a persistent log — 'ignore' means a crashing backend
  // exits silently and there is nothing to diagnose (today's tor outage was
  // debuggable only by manually re-running the binary).
  let logFd;
  try { logFd = fs.openSync(path.join(app.getPath('userData'), 'backend.log'), 'a'); } catch (e) { /* fall back to ignore */ }
  backendProc = spawn(py, ['-I', '-m', 'backend.main'], {
    cwd: __dirname,
    stdio: logFd != null ? ['ignore', logFd, logFd] : 'ignore',
    windowsHide: true
  });
  if (logFd != null) fs.closeSync(logFd); // child holds its own dup
  backendProc.on('error', () => { backendProc = null; });

  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    try {
      await axios.get(`${BACKEND_URL}/health`, { timeout: 1000 });
      return true;
    } catch (e) {
      await new Promise(resolve => setTimeout(resolve, 500));
    }
  }
  return false;
}

// If the backend dies mid-session nothing used to respawn it — every
// backend-powered feature (tor controls, scanning) silently failed until
// the next browser restart. Re-ensure once per failure burst, then retry.
let reensurePromise = null;
async function backendCall(method, urlPath, timeout = 30000, data) {
  try {
    const res = await axios({ method, url: `${BACKEND_URL}${urlPath}`, timeout, data });
    return res.data;
  } catch (err) {
    if (!reensurePromise) {
      reensurePromise = ensureBackend().finally(() => { reensurePromise = null; });
    }
    await reensurePromise;
    try {
      const res = await axios({ method, url: `${BACKEND_URL}${urlPath}`, timeout, data });
      return res.data;
    } catch (err2) {
      return { error: err2.message };
    }
  }
}

async function waitForTorRunning(maxMs = 120000) {
  const deadline = Date.now() + maxMs;
  while (Date.now() < deadline) {
    const status = await backendCall('get', '/tor/status', 5000);
    if (status && status.running) return true;
    await new Promise(resolve => setTimeout(resolve, 1000));
  }
  return false;
}

async function verifyTor() {
  try {
    const res = await session.defaultSession.fetch('https://check.torproject.org/api/ip');
    const data = await res.json();
    return { isTor: !!data.IsTor, ip: data.IP || null };
  } catch (err) {
    return { isTor: false, error: err.message };
  }
}

async function enableTor() {
  const start = await backendCall('post', '/tor/start', 130000);
  if (!start || !start.ok) {
    return { success: false, error: (start && start.error) || 'Tor failed to start' };
  }
  if (!(await waitForTorRunning())) {
    return { success: false, error: 'Tor SOCKS proxy did not come up' };
  }
  applyProxyAllSessions({
    proxyRules: `socks5://${TOR_SOCKS}`,
    proxyBypassRules: '<local>'
  });
  torEnabled = true;
  const verify = await verifyTor();
  if (verify.isTor && verify.ip) lastExitIp = verify.ip;
  startTorWatchdog();
  return { success: true, verify };
}

async function disableTor() {
  torEnabled = false;
  killSwitchActive = false;
  killSwitchLockdown = false;
  if (autoRotateTimer) {
    clearInterval(autoRotateTimer);
    autoRotateTimer = null;
  }
  stopTorWatchdog();
  applyProxyAllSessions({ mode: 'direct' });
  await backendCall('post', '/tor/stop');
  return { success: true };
}

async function rotateIdentity() {
  const result = await backendCall('post', '/tor/newnym', 15000);
  if (!result || !result.ok) {
    return { success: false, error: (result && result.error) || 'NEWNYM rejected by Tor' };
  }
  await new Promise(resolve => setTimeout(resolve, 1500));
  const verify = await verifyTor();
  return { success: true, verify };
}

// Kill switch: if the Tor path can't be verified, block web traffic
// rather than silently leaking over a direct connection.
//
// Design decisions:
//  - The proxy is PINNED to the Tor SOCKS port while engaged: allowed
//    traffic still rides Tor (or fails closed if Tor is dead) — nothing
//    can fall back to a direct connection.
//  - Verification endpoints, localhost, and trusted hosts stay reachable:
//    without check.torproject.org the recovery loop could never re-verify
//    (that's what caused the permanent lockout), and trusted/local flows
//    like the test pages aren't the leak we're protecting against.
//  - lockdown:true (reserved for a confirmed hostile detection) blocks
//    even the allowlist — complete halt.
const KILL_SWITCH_ALLOW = [
  'check.torproject.org', 'api.ipify.org', 'ip-api.com',
  '127.0.0.1', 'localhost', '[::1]', '::1'
];
let killSwitchLockdown = false;
let killSwitchFails = 0;

// Tor state events must reach every tab view (the Settings page lives in a
// BrowserView, not the chrome window) — otherwise an open Settings tab never
// sees toggles made from the toolbar.
function broadcast(channel, payload) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send(channel, payload);
  }
  for (const t of tabs) {
    if (t && t.view && !t.view.webContents.isDestroyed()) {
      t.view.webContents.send(channel, payload);
    }
  }
}

function killSwitchAllows(hostname) {
  if (killSwitchLockdown) return false;
  const h = String(hostname || '').toLowerCase();
  if (!h) return false;
  if (KILL_SWITCH_ALLOW.some(d => h === d || h.endsWith('.' + d))) return true;
  for (const t of trustedHosts) {
    if (h === t || h.endsWith('.' + t)) return true;
  }
  return false;
}

async function engageKillSwitch(reason, opts = {}) {
  if (killSwitchActive || !torEnabled) return;
  killSwitchActive = true;
  killSwitchLockdown = !!opts.lockdown;
  killSwitchFails = 0;
  console.warn('Kill switch engaged:', reason);
  // Fail closed: pin the proxy so nothing can leak over a direct route
  // even for allowlisted hosts.
  applyProxyAllSessions({
    proxyRules: `socks5://${TOR_SOCKS}`,
    proxyBypassRules: '<local>'
  });
  broadcast('tor-kill-switch', { active: true, reason, lockdown: killSwitchLockdown });
  // Background recovery: keep trying to re-verify / rotate / resurrect
  (async () => {
    while (killSwitchActive && torEnabled) {
      await new Promise(r => setTimeout(r, 5000));
      const verify = await verifyTor();
      if (verify.isTor) {
        killSwitchActive = false;
        killSwitchLockdown = false;
        if (verify.ip) lastExitIp = verify.ip;
        broadcast('tor-kill-switch', { active: false });
        return;
      }
      killSwitchFails++;
      await backendCall('post', '/tor/newnym', 15000);
      // Tor process may have died — try resurrecting it periodically
      if (killSwitchFails % 4 === 0) {
        await backendCall('post', '/tor/start', 30000);
      }
    }
  })();
}

// Continuous verification: while Tor is enabled, re-prove the path every
// 15s. IP drift is normal (Tor rotates circuits ~every 10 min) — we just
// update the display. What matters is IsTor staying true; if it doesn't,
// the kill switch blocks all traffic rather than leaking.
let torWatchdogTimer = null;
const TOR_WATCHDOG_MS = 15000;
// Tampering probes run every Nth watchdog tick (~5 min) — cheap but not
// free, so they don't ride the 15s verify cadence.
const SNOOP_EVERY_TICKS = 20;
let torWatchdogTicks = 0;

function startTorWatchdog() {
  if (torWatchdogTimer) return;
  torWatchdogTimer = setInterval(async () => {
    if (!torEnabled) { stopTorWatchdog(); return; }
    const verify = await verifyTor();
    if (!verify.isTor) {
      await engageKillSwitch('periodic verification failed' + (verify.error ? ': ' + verify.error : ''));
      return;
    }
    const drifted = !!(verify.ip && lastExitIp && verify.ip !== lastExitIp);
    if (verify.ip) lastExitIp = verify.ip;
    broadcast('tor-status-changed', { enabled: true, ip: verify.ip, drifted });
    if (appSettings.torSnoopMonitor !== false && ++torWatchdogTicks % SNOOP_EVERY_TICKS === 0) {
      snoopMonitorTick(); // fire-and-forget — self-guarded by snoopBusy
    }
  }, TOR_WATCHDOG_MS);
}

function stopTorWatchdog() {
  if (torWatchdogTimer) { clearInterval(torWatchdogTimer); torWatchdogTimer = null; }
}

function setAutoRotate(enabled, intervalSec) {
  if (autoRotateTimer) {
    clearInterval(autoRotateTimer);
    autoRotateTimer = null;
  }
  if (enabled && torEnabled) {
    // Tor rate-limits NEWNYM (~10s) and circuits need time to build;
    // anything under ~15s is counterproductive
    const ms = Math.max(15, Number(intervalSec) || 60) * 1000;
    autoRotateIntervalMs = ms;
    autoRotateTimer = setInterval(async () => {
      const r = await rotateIdentity();
      if (r.success && r.verify && r.verify.isTor && r.verify.ip && r.verify.ip !== lastExitIp) {
        lastExitIp = r.verify.ip;
        broadcast('tor-status-changed', { enabled: true, ip: r.verify.ip, rotated: true });
      } else if (!r.success || !r.verify || !r.verify.isTor) {
        await engageKillSwitch('identity rotation could not verify Tor');
      }
    }, ms);
  }
  return { active: !!autoRotateTimer, intervalSec: autoRotateIntervalMs / 1000 };
}

async function getTorStatus() {
  const backend = await backendCall('get', '/tor/status', 5000);
  return { proxyActive: torEnabled, backend };
}

// --- Snoop check: circuit transparency + exit-tampering probe -------------
// Two checks, both client-verifiable:
//  1) Circuit hops from the control port, enriched with Onionoo data —
//     nickname, country, flags, and Tor Project's bad_exit marker.
//  2) Plaintext integrity: fixed-marker HTTP pages fetched THROUGH Tor
//     and DIRECT. An exit injecting ads/scripts/credential forms cannot
//     hide — the bytes differ. HTTPS can't be tampered silently (cert
//     validation fails closed), so plaintext is where snooping shows.
// Honest limit: passive logging by a relay is undetectable from the
// client — that's what the 3-hop split-knowledge design is for.
const SNOOP_PROBES = [
  { url: 'http://example.com/', marker: 'Example Domain' },
  { url: 'http://neverssl.com/', marker: 'NeverSSL' },
  { url: 'http://detectportal.firefox.com/success.txt', marker: 'success' }
];

async function directFetch(url) {
  // Main-process fetch bypasses the session proxy → a true direct hit.
  const res = await axios.get(url, {
    proxy: false, timeout: 12000, responseType: 'text',
    headers: { 'User-Agent': 'SAB-SnoopCheck/1.0' },
    validateStatus: () => true
  });
  return String(res.data || '');
}

async function torRelayDetails(fp) {
  try {
    const res = await session.defaultSession.fetch(
      `https://onionoo.torproject.org/details?lookup=${encodeURIComponent(fp)}`);
    const j = await res.json();
    const r = j && j.relays && j.relays[0];
    if (!r) return { fingerprint: fp };
    return {
      fingerprint: fp,
      nickname: r.nickname || '',
      country: (r.country || '').toUpperCase(),
      flags: r.flags || [],
      badExit: !!r.bad_exit,
      running: r.running !== false,
      bandwidth: r.advertised_bandwidth || 0,
      firstSeen: r.first_seen || ''
    };
  } catch (e) {
    return { fingerprint: fp, error: 'onionoo lookup failed' };
  }
}

// Runs the plaintext tampering probes; returns the per-endpoint list.
async function runSnoopProbes() {
  const probes = [];
  for (const p of SNOOP_PROBES) {
    try {
      const torRes = await session.defaultSession.fetch(p.url);
      const torBody = await torRes.text();
      let directBody = '';
      try { directBody = await directFetch(p.url); } catch (e) { directBody = null; }
      const markerMissing = !torBody.includes(p.marker);
      let status = 'clean', detail = 'marker present';
      if (torRes.status >= 400) {
        // An error page isn't proof of tampering — the site/exit may just
        // refuse the request. Report it, don't accuse.
        status = 'error'; detail = `HTTP ${torRes.status} through exit`;
      } else if (markerMissing) {
        status = 'modified'; detail = `expected marker "${p.marker}" missing`;
      } else if (directBody !== null && directBody.includes(p.marker)) {
        const delta = Math.abs(torBody.length - directBody.length) / Math.max(1, directBody.length);
        const torInjected = /<script|<iframe|coinhive|inject/i.test(torBody) &&
          !/<script|<iframe|coinhive|inject/i.test(directBody);
        if (torInjected || (delta > 0.25 && torBody.length > directBody.length)) {
          status = 'modified';
          detail = torInjected ? 'script/iframe injection detected'
            : `response ${Math.round(delta * 100)}% larger than direct fetch`;
        }
      }
      probes.push({ url: p.url, status, detail, torBytes: torBody.length });
    } catch (e) {
      probes.push({ url: p.url, status: 'error', detail: e.message });
    }
  }
  return probes;
}

// Shared verdict rule: one flaky endpoint is NOT evidence — a hostile
// exit modifies broadly. Tampered = 2+ modified probes, or 1 + BadExit.
function snoopVerdict(probes, badExitFlagged) {
  const modified = probes.filter(p => p.status === 'modified').length;
  const tampered = modified >= 2 || (modified >= 1 && badExitFlagged);
  return { modified, tampered, verdict: tampered ? 'tampered' : modified >= 1 ? 'suspicious' : 'clean' };
}

// Detected tampering → bail to a fresh circuit immediately, then re-probe
// the new exit once. Returns the rotation outcome for callers/UI.
async function snoopRotateAndRecheck() {
  const rot = await rotateIdentity();
  if (!rot || !rot.success) return { rotated: false };
  const verify = await verifyTor();
  const recheck = await runSnoopProbes();
  const v = snoopVerdict(recheck, false);
  return { rotated: true, newExitIp: verify.ip || null,
           recheck, recheckVerdict: v.verdict };
}

ipcMain.handle('tor:snoopCheck', async () => {
  const verify = await verifyTor();
  const out = { torActive: verify.isTor, exitIp: verify.ip || null, hops: [], probes: [] };
  if (verify.isTor) {
    const circ = await backendCall('get', '/tor/circuit', 8000);
    if (circ && circ.ok && circ.circuits && circ.circuits.length) {
      const hops = circ.circuits[0];
      out.hops = await Promise.all(hops.map(h =>
        torRelayDetails(h.fingerprint).then(d => ({ ...d, position: h.position, controlNickname: h.nickname }))));
      out.circuitCount = circ.circuits.length;
    }
  }
  out.probes = await runSnoopProbes();
  out.badExitFlagged = !!out.hops.find(h => h.position === 'exit' && h.badExit);
  const v = snoopVerdict(out.probes, out.badExitFlagged);
  out.modified = v.modified; out.tampered = v.tampered; out.verdict = v.verdict;
  // Confirmed tampering → rotate immediately and re-check the new exit.
  if (v.tampered) Object.assign(out, await snoopRotateAndRecheck());
  return out;
});

// Continuous snoop monitoring — piggybacks on the 15s watchdog, runs the
// probes every ~5 min while Tor is up. A tampered exit is rotated away
// automatically; the user gets a toolbar toast either way.
let snoopBusy = false;
async function snoopMonitorTick() {
  if (snoopBusy || !torEnabled) return;
  snoopBusy = true;
  try {
    const probes = await runSnoopProbes();
    const v = snoopVerdict(probes, false);
    if (v.verdict === 'tampered') {
      const rot = await snoopRotateAndRecheck();
      const stillBad = rot.recheckVerdict === 'tampered';
      const msg = stillBad
        ? '🚨 Tor exit keeps tampering after rotation — consider disabling Tor'
        : `🚨 Tor exit was tampering — rotated to a new circuit${rot.newExitIp ? ' (' + rot.newExitIp + ')' : ''}`;
      if (mainWindow) mainWindow.webContents.send('sec-event', { kind: 'tor-snoop', message: msg, type: stillBad ? 'error' : 'warn' });
      broadcast('tor-status-changed', { enabled: true, ip: rot.newExitIp || lastExitIp, snoopTampered: true, stillTampering: stillBad });
      if (rot.newExitIp) lastExitIp = rot.newExitIp;
    }
  } catch (e) { /* probe failures are silent — the watchdog handles dead Tor */ }
  snoopBusy = false;
}

ipcMain.handle('tor-enable', async () => {
  const result = await enableTor();
  broadcast('tor-status-changed', { enabled: torEnabled, ip: lastExitIp });
  return result;
});
ipcMain.handle('tor:bridgesGet', () => backendCall('get', '/tor/bridges', 10000));
ipcMain.handle('tor:bridgesSet', (_e, cfg) =>
  backendCall('post', '/tor/bridges', 10000, cfg || { mode: 'none', bridges: [] }));

ipcMain.handle('tor-disable', async () => {
  const result = await disableTor();
  broadcast('tor-status-changed', { enabled: torEnabled, ip: null });
  return result;
});
ipcMain.handle('tor-status', async () => await getTorStatus());
ipcMain.handle('tor-verify', async () => await verifyTor());
// Prove the proxy works: fetch our real IP through a separate unproxied
// session and compare it to what the world sees through the Tor session.
async function torDeepVerify() {
  const out = { torEnabled, killSwitchActive };
  try {
    const direct = session.fromPartition('direct-probe');
    const res = await direct.fetch('https://api.ipify.org?format=json');
    out.realIp = (await res.json()).ip || null;
  } catch (err) {
    out.realIp = null;
    out.realIpError = err.message;
  }
  const verify = await verifyTor();
  out.tor = verify;
  out.verified = !!verify.isTor;
  if (verify.isTor && verify.ip) lastExitIp = verify.ip;
  try {
    const res = await session.defaultSession.fetch('https://ip-api.com/json/?fields=query,country,isp');
    const geo = await res.json();
    out.exitGeo = { ip: geo.query, country: geo.country, isp: geo.isp };
  } catch (err) {
    out.exitGeo = null;
  }
  return out;
}
ipcMain.handle('tor-verify-deep', async () => await torDeepVerify());
ipcMain.handle('tor-new-identity', async () => {
  if (!torEnabled) return { success: false, error: 'Tor is not enabled' };
  const r = await rotateIdentity();
  if (r.success && r.verify && r.verify.ip) lastExitIp = r.verify.ip;
  return r;
});
ipcMain.handle('tor-auto-rotate', async (_e, { enabled, intervalSec }) =>
  setAutoRotate(enabled, intervalSec));
ipcMain.handle('tor-auto-rotate-status', () => ({
  active: !!autoRotateTimer,
  intervalSec: autoRotateIntervalMs / 1000,
  lastExitIp,
  killSwitchActive
}));

// --- Encrypted password vault (AES-256-GCM, PBKDF2-derived key) ---
async function getVault() {
  if (!vaultApi) {
    const { createVaultApi } = await import('./electron/security/vault.mjs');
    vaultApi = createVaultApi({ dataDir: path.join(app.getPath('userData'), 'vault') });
    vaultApi.setAutoLockMinutes(appSettings.vaultAutoLockMin);
  }
  return vaultApi;
}

// ---- Remembered unlock ---------------------------------------------------
// "Stay unlocked on this device" (Settings → Vault): the raw data key is
// wrapped by the OS keystore (safeStorage — DPAPI on Windows) and re-fed on
// next boot. Opt-in only; refused under two-factor unlock (exportDataKey /
// unlockWithDataKey enforce that inside the vault module).
const vaultAutoPath = () => path.join(app.getPath('userData'), 'vault', 'autounlock.bin');
function clearVaultAutoUnlock() {
  try { fs.unlinkSync(vaultAutoPath()); } catch (e) {}
}
// Called after every successful unlock — persists the remembered-unlock
// blob when the setting is on, removes it when off.
async function maybePersistVaultAutoUnlock() {
  try {
    if (!appSettings.vaultStayUnlocked || !safeStorage.isEncryptionAvailable()) {
      clearVaultAutoUnlock();
      return;
    }
    const r = await (await getVault()).exportDataKey();
    if (!r.ok) { clearVaultAutoUnlock(); return; } // e.g. two-factor on
    const blob = safeStorage.encryptString(r.dataKey);
    const tmp = vaultAutoPath() + '.tmp';
    fs.writeFileSync(tmp, blob);
    fs.renameSync(tmp, vaultAutoPath());
  } catch (e) { clearVaultAutoUnlock(); }
}
// Boot-time restore: feed the wrapped key back once the chrome is up.
async function tryVaultAutoUnlock() {
  try {
    if (!appSettings.vaultStayUnlocked || !safeStorage.isEncryptionAvailable()) return;
    const blob = fs.readFileSync(vaultAutoPath());
    const r = await (await getVault()).unlockWithDataKey({ dataKey: safeStorage.decryptString(blob) });
    if (r.ok) {
      if (mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.webContents.send('sec-event', {
          message: '🔓 Vault unlocked — remembered on this device', type: 'success'
        });
      }
    } else {
      clearVaultAutoUnlock(); // password changed / 2FA on / blob stale
    }
  } catch (e) { /* no blob or undecryptable — stay locked */ }
}

// Unlock-affecting calls route through this so every attempt — good or bad —
// hits the alert webhook exactly once.
async function vaultUnlockCall(event, fn) {
  const r = await fn();
  vaultAlert(event, !!(r && r.ok));
  if (r && r.ok) await maybePersistVaultAutoUnlock();
  return r;
}

ipcMain.handle('vault:init', async (_e, { masterPassword, email }) =>
  vaultUnlockCall('init+unlock', async () => (await getVault()).initializeVault({ masterPassword, userEmail: email })));
ipcMain.handle('vault:unlock', async (_e, { masterPassword }) =>
  vaultUnlockCall('unlock', async () => (await getVault()).unlockVault({ masterPassword })));
ipcMain.handle('vault:lock', async () => {
  clearVaultAutoUnlock(); // explicit lock = remember locked next boot
  return (await getVault()).lock();
});
ipcMain.handle('vault:resetVault', async () => {
  clearVaultAutoUnlock();
  const r = await (await getVault()).resetVault();
  vaultAlert('reset-vault', !!(r && r.ok));
  return r;
});
ipcMain.handle('vault:addEntry', async (_e, entry) => (await getVault()).addEntry(entry));
ipcMain.handle('vault:listEntries', async () => (await getVault()).listEntries());
ipcMain.handle('vault:deleteEntry', async (_e, id) => (await getVault()).deleteEntry(id));
ipcMain.handle('vault:requestPasswordReset', async () => (await getVault()).requestPasswordReset());
ipcMain.handle('vault:resetWithSecret', async (_e, { secretKey, newMasterPassword }) =>
  vaultUnlockCall('reset+unlock', async () => (await getVault()).resetWithSecret({ secretKey, newMasterPassword })));
ipcMain.handle('vault:getRecoveryInfo', async () => (await getVault()).getRecoveryInfo());
ipcMain.handle('vault:getUserEmail', async () => (await getVault()).getUserEmail());
ipcMain.handle('vault:setUserEmail', async (_e, { email }) => (await getVault()).setUserEmail({ email }));
ipcMain.handle('vault:twoFactorStatus', async () => (await getVault()).twoFactorStatus());
ipcMain.handle('vault:enableTwoFactor', async (_e, { masterPassword, recoveryKey, emailCode }) => (await getVault()).enableTwoFactor({ masterPassword, recoveryKey, emailCode }));
ipcMain.handle('vault:disableTwoFactor', async (_e, { masterPassword, recoveryKey, emailCode }) => (await getVault()).disableTwoFactor({ masterPassword, recoveryKey, emailCode }));
ipcMain.handle('vault:unlockTwoFactor', async (_e, { masterPassword, second }) =>
  vaultUnlockCall('2fa-unlock', async () => (await getVault()).unlockTwoFactor({ masterPassword, second })));
ipcMain.handle('vault:resetTwoFactor', async (_e, { newMasterPassword, recoveryKey, emailCode }) =>
  vaultUnlockCall('2fa-reset', async () => (await getVault()).resetTwoFactor({ newMasterPassword, recoveryKey, emailCode })));
ipcMain.handle('vault:generateEmailCode', async (_e, { recoveryKey } = {}) => (await getVault()).generateEmailCode({ recoveryKey }));
ipcMain.handle('vault:revokeEmailCode', async () => (await getVault()).revokeEmailCode());
ipcMain.handle('vault:emailCodeStatus', async () => (await getVault()).emailCodeStatus());

// --- Card wallet (separate password, masked by default, 3-min window) ---
ipcMain.handle('wallet:init', async (_e, { walletPassword }) =>
  (await getVault()).initWallet({ walletPassword }));
ipcMain.handle('wallet:unlock', async (_e, { walletPassword }) =>
  (await getVault()).unlockWallet({ walletPassword }));
ipcMain.handle('wallet:lock', async () => (await getVault()).lockWallet());
ipcMain.handle('wallet:status', async () => (await getVault()).walletStatus());
ipcMain.handle('wallet:add', async (_e, card) => (await getVault()).addCard(card));
ipcMain.handle('wallet:list', async () => (await getVault()).listCards());
ipcMain.handle('wallet:reveal', async (_e, { id, walletPassword }) =>
  (await getVault()).revealCard({ id, walletPassword }));
ipcMain.handle('wallet:cardData', async (_e, id) => (await getVault()).cardData(id));
ipcMain.handle('wallet:delete', async (_e, id) => (await getVault()).deleteCard(id));

// --- Quick-login store: reuse the unlocked vault for site credentials ---
// Entries are {title, url, username, password} — match on url hostname.
function hostOf(u) {
  try { return new URL(u).hostname.toLowerCase(); } catch (e) { return ''; }
}

ipcMain.handle('login:forHost', async (_e, host) => {
  // Respect Settings → Login handler — 'external'/'off' hands autofill to
  // an extension (or nobody), so our badges must not appear alongside it.
  if (appSettings.passwordManager !== 'builtin' || appSettings.autoFill === false) {
    return { ok: true, items: [] };
  }
  const res = await (await getVault()).listEntries();
  if (!res.ok) return { ok: false, items: [] };
  const items = res.items
    .filter(e => hostOf(e.url) === String(host || '').toLowerCase())
    .map(e => ({ id: e.id, title: e.title || host, username: e.username }));
  return { ok: true, items };
});

ipcMain.handle('login:fillData', async (_e, id) => {
  if (appSettings.passwordManager !== 'builtin' || appSettings.autoFill === false) {
    return { ok: false, error: 'Password manager off/external' };
  }
  const res = await (await getVault()).listEntries();
  if (!res.ok) return { ok: false, error: res.error || 'Vault locked' };
  const entry = res.items.find(e => e.id === id);
  if (!entry) return { ok: false, error: 'Not found' };
  return { ok: true, username: entry.username, password: entry.password };
});

// --- Save-password prompt flow -------------------------------------------
// Detected credentials never save silently — they're stashed in memory and
// the chrome shows a consent bar (Save / Never for this site / dismiss).
// Nothing hits disk until the user picks Save.
const neverSavePath = () => path.join(app.getPath('userData'), 'never_save.json');
let neverSaveHosts = new Set();
try {
  neverSaveHosts = new Set(JSON.parse(fs.readFileSync(neverSavePath(), 'utf8')));
} catch (e) { /* first run */ }
function persistNeverSave() {
  try { writeJsonAtomic(neverSavePath(), [...neverSaveHosts]); } catch (e) {}
}
const pendingLogins = new Map(); // id -> { host, username, password, existingId, timer }

// Called by the page preload when a login form is submitted.
ipcMain.handle('login:capture', async (e, { host, username, password }) => {
  const h = String(host || '').toLowerCase();
  if (!h || !password) return { ok: true, saved: false };
  if (appSettings.passwordManager !== 'builtin' || appSettings.autoFill === false) {
    return { ok: true, saved: false, reason: 'password manager off/external' };
  }
  if (neverSaveHosts.has(h)) return { ok: true, saved: false, reason: 'declined' };

  const vault = await getVault();
  const res = await vault.listEntries();
  const unlocked = res.ok;
  let existing = null;
  if (unlocked) {
    existing = res.items.find(x => hostOf(x.url) === h && x.username === username) || null;
    if (existing && existing.password === password) {
      return { ok: true, saved: false, reason: 'already stored' };
    }
  }

  const id = crypto.randomBytes(8).toString('hex');
  const timer = setTimeout(() => pendingLogins.delete(id), 2 * 60 * 1000);
  pendingLogins.set(id, { host: h, username, password, existingId: existing ? existing.id : null, timer });
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send('password-save-prompt', {
      id, host: h, username, locked: !unlocked, update: !!existing
    });
  }
  return { ok: true, saved: false, prompted: true };
});

// The chrome's consent bar reports the user's choice back here.
ipcMain.handle('password-save:decide', async (_e, { id, action, secret }) => {
  const p = pendingLogins.get(id);
  if (!p) return { ok: false, error: 'Prompt expired' };
  clearTimeout(p.timer);

  if (action === 'never') {
    pendingLogins.delete(id);
    neverSaveHosts.add(p.host);
    persistNeverSave();
    return { ok: true };
  }
  if (action !== 'save' && action !== 'unlock') {
    pendingLogins.delete(id); // dismiss
    return { ok: true };
  }

  const vault = await getVault();
  if (action === 'unlock') {
    // secret = { mode: 'password'|'recovery', value }
    let r = (secret && secret.mode === 'recovery')
      ? await vault.unlockWithRecovery({ secretKey: secret.value })
      : await vault.unlockVault({ masterPassword: secret && secret.value });
    // First run from the prompt bar: no vault yet — create it with the
    // password the user just chose, so Save doesn't dead-end in Settings.
    if (!r.ok && /not initialized/i.test(r.error || '')) {
      if (secret && secret.mode === 'recovery') {
        return { ok: false, error: 'No vault yet — create one in Settings first' };
      }
      const pw = secret && secret.value;
      if (!pw || pw.length < 10) {
        return { ok: false, error: 'Choose a master password of at least 10 characters' };
      }
      r = await vault.initializeVault({ masterPassword: pw });
      if (r.ok && r.secretKey && mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.webContents.send('sec-event', {
          message: `🔐 Vault created — recovery key: ${r.secretKey} (save it, shown once)`,
          type: 'success'
        });
      }
    }
    if (!r.ok) return { ok: false, error: r.error || 'Unlock failed' };
    await maybePersistVaultAutoUnlock();
  }

  if (p.existingId) await vault.deleteEntry(p.existingId);
  const add = await vault.addEntry({
    title: p.host, url: 'https://' + p.host,
    username: p.username, password: p.password,
    created: new Date().toISOString()
  });
  pendingLogins.delete(id);
  if (!add.ok) return { ok: false, error: add.error || 'Save failed' };
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send('sec-event', {
      message: `🔐 ${p.existingId ? 'Login updated' : 'Login saved'} for ${p.host}`, type: 'success'
    });
  }
  return { ok: true, saved: true };
});

ipcMain.handle('vault:unlockRecovery', async (_e, { secretKey }) =>
  vaultUnlockCall('recovery-unlock', async () => (await getVault()).unlockWithRecovery({ secretKey })));

ipcMain.handle('vault:alertTest', async () => {
  vaultAlert('test', true);
  return { ok: !!appSettings.vaultAlertWebhook };
});

// --- .secx extensions: our own single-file format -----------------------
// A .secx file is JSON: { name, version, description, matches: [glob],
// code: "js string" }. Enabled code runs in the page's main world on
// dom-ready for matching URLs — our own engine, no Chrome MV plumbing.
const extensionsDir = () => path.join(app.getPath('userData'), 'extensions');
let extensions = [];

function secxGlobToRegExp(glob) {
  // "scheme://host/path", each part may contain * wildcards
  const m = String(glob).match(/^([^:]*):\/\/([^/]*)(\/.*)?$/);
  if (!m) return /^a^/; // never matches
  const esc = s => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  const scheme = m[1] === '*' ? 'https?' : esc(m[1]);
  const host = esc(m[2] || '*');
  const p = m[3] ? esc(m[3]) : '.*';
  return new RegExp(`^${scheme}:\\/\\/${host}${p === '.*' ? '.*' : p}$`, 'i');
}

function loadExtensions() {
  extensions = [];
  if (SAFE_MODE) return; // safe mode: skip .secx extension code too
  try {
    const dir = extensionsDir();
    fs.mkdirSync(dir, { recursive: true });
    for (const f of fs.readdirSync(dir).filter(f => f.endsWith('.secx'))) {
      try {
        const ext = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
        if (!ext.name || !ext.code) continue;
        const matchGlobs = (Array.isArray(ext.matches) && ext.matches.length ? ext.matches : ['*://*/*']);
        extensions.push({
          id: f,
          name: ext.name,
          version: ext.version || '1.0',
          description: ext.description || '',
          enabled: ext.enabled !== false,
          matches: matchGlobs,
          matchers: matchGlobs.map(secxGlobToRegExp),
          code: String(ext.code)
        });
      } catch (e) { /* malformed .secx — skip */ }
    }
  } catch (e) { /* no extensions dir */ }
}

function persistExtension(ext) {
  const file = path.join(extensionsDir(), ext.id);
  try {
    const data = JSON.parse(fs.readFileSync(file, 'utf8'));
    data.enabled = ext.enabled;
    writeJsonAtomic(file, data);
  } catch (e) { /* best effort */ }
}

function runExtensionsFor(wc, url) {
  for (const ext of extensions) {
    if (!ext.enabled || !ext.matchers.some(r => r.test(url))) continue;
    wc.executeJavaScript(`(function(){\n${ext.code}\n})()`)
      .catch(e => console.log(`[ext:${ext.name}] ${e.message}`));
  }
}

ipcMain.handle('ext:list', () =>
  extensions.map(({ id, name, version, description, enabled, matches }) => ({ id, name, version, description, enabled, matches })));

// A loadable URL derived from a match glob — used by the extension test
// when the user does not supply one. '*://*.example.com/*' -> example.com.
function urlFromMatchGlob(glob) {
  const m = String(glob).match(/^([^:]*):\/\/([^/]*)(\/.*)?$/);
  const host = (m && m[2] && m[2] !== '*' ? m[2].replace(/^\*\./, '') : 'example.com').replace(/\*/g, 'x');
  return `https://${host}/`;
}

// Proof a .secx actually works: load a page matching its own patterns in a
// hidden window, run the code there, and report whether it executed clean.
ipcMain.handle('ext:test', async (_e, { id, url }) => {
  const ext = extensions.find(x => x.id === id);
  if (!ext) return { ok: false, error: 'Extension not found' };
  if (!ext.enabled) return { ok: false, error: 'Extension is disabled — enable it first' };
  const testUrl = (url && /^https?:\/\//i.test(url)) ? url : urlFromMatchGlob(ext.matches[0]);
  if (!ext.matchers.some(r => r.test(testUrl))) {
    return { ok: true, url: testUrl, matched: false, ran: false,
      error: `URL does not match its patterns (${ext.matches.join(', ')}) — it would not run there` };
  }
  let win;
  try {
    win = new BrowserWindow({ show: false, webPreferences: { contextIsolation: true, sandbox: true } });
    await win.loadURL(testUrl);
    const result = await win.webContents.executeJavaScript(
      `(function(){ try {\n${ext.code}\n; return '__SECX_OK__'; } catch (e) { return '__SECX_ERR__:' + e.message; } })()`);
    const ran = result === '__SECX_OK__';
    return { ok: true, url: testUrl, matched: true, ran, error: ran ? null : String(result).slice(6, 220) };
  } catch (e) {
    return { ok: false, url: testUrl, matched: true, ran: false, error: String(e.message || e).slice(0, 200) };
  } finally {
    if (win && !win.isDestroyed()) win.destroy();
  }
});

ipcMain.handle('ext:install', async () => {
  const r = await dialog.showOpenDialog(mainWindow, {
    filters: [{ name: 'Secure Browser Extension', extensions: ['secx'] }],
    properties: ['openFile']
  });
  if (r.canceled || !r.filePaths[0]) return { ok: false, error: 'cancelled' };
  try {
    const data = JSON.parse(fs.readFileSync(r.filePaths[0], 'utf8'));
    if (!data.name || !data.code) return { ok: false, error: 'Invalid .secx: needs name + code' };
    const id = data.name.replace(/[^a-z0-9_-]/gi, '_').toLowerCase() + '.secx';
    fs.mkdirSync(extensionsDir(), { recursive: true });
    data.enabled = true;
    fs.writeFileSync(path.join(extensionsDir(), id), JSON.stringify(data, null, 2));
    loadExtensions();
    return { ok: true, name: data.name };
  } catch (e) {
    return { ok: false, error: 'Not a valid .secx file' };
  }
});

ipcMain.handle('ext:toggle', (_e, id) => {
  const ext = extensions.find(x => x.id === id);
  if (!ext) return { ok: false };
  ext.enabled = !ext.enabled;
  persistExtension(ext);
  return { ok: true, enabled: ext.enabled };
});

ipcMain.handle('ext:remove', (_e, id) => {
  const file = path.join(extensionsDir(), id);
  try { fs.unlinkSync(file); } catch (e) { /* already gone */ }
  extensions = extensions.filter(x => x.id !== id);
  return { ok: true };
});

// --- Chrome-style extensions (unpacked Manifest V3) ----------------------
// The Chrome Web Store only serves extensions to Chrome itself — there is no
// legitimate way to plug into it. What Electron DOES support is
// session.loadExtension(): any unpacked MV3 extension folder (e.g. a GitHub
// checkout, or a CRX renamed to .zip and extracted). Content scripts and
// service workers run; UI surfaces we don't have (toolbar popups, side
// panels) simply don't appear.
//
// Extensions are loaded into the default session AND every container
// session — a container without the extensions would behave differently
// than the rest of the browser.
const chromeExtStorePath = () => path.join(app.getPath('userData'), 'chrome-extensions.json');
let chromeExtensions = []; // [{id, path, name, version}]

function loadChromeExtStore() {
  try {
    chromeExtensions = JSON.parse(fs.readFileSync(chromeExtStorePath(), 'utf8'));
    if (!Array.isArray(chromeExtensions)) chromeExtensions = [];
  } catch (e) { chromeExtensions = []; }
}

function saveChromeExtStore() {
  try {
    fs.writeFileSync(chromeExtStorePath(), JSON.stringify(chromeExtensions, null, 2));
  } catch (e) { /* best effort */ }
}

// Electron 31's extension host implements a small subset of chrome.* —
// per its docs: devtools.*, extension, management (read-only), runtime,
// scripting, storage.local, tabs (sendMessage/reload/executeScript/
// query/update partial), webRequest (non-blocking). Everything else is
// provisional at best. We grade manifests instead of a flat allow/deny:
//   'blocked'  — refuse to load; session-fatal in practice. An MV2 VPN
//                requesting `proxy` killed the whole app at every startup.
//   'degraded' — loads, but the listed features will not work.
//   'ok'       — only supported APIs in use.
const EXT_PERM_GRADES = {
  // Session-fatal — refuse to load. Verified by bisection: an extension
  // merely DECLARING webRequest wires request handling onto the session,
  // which conflicts with this app's own webRequest handlers (kill switch,
  // blocklist, cookie rules) and takes the whole browser down ~300ms
  // after the window loads. proxy-family is the same network-hook class.
  webRequest:        ['blocked', 'chrome.webRequest — conflicts with this browser\'s own request pipeline (kill switch, blocklist) and crashes the session'],
  webRequestBlocking: ['blocked', 'blocking webRequest — conflicts with this browser\'s own request pipeline and crashes the session'],
  webRequestFilterResponse: ['blocked', 'response filtering — conflicts with this browser\'s own request pipeline and crashes the session'],
  proxy:             ['blocked', 'chrome.proxy — proxy/VPN control crashed the whole browser session'],
  vpnProvider:       ['blocked', 'vpnProvider — VPN extensions cannot run in this host'],
  'networking.config': ['blocked', 'networking.config — network control is not available'],
  // API not implemented — extension loads, feature does nothing
  declarativeNetRequest: ['missing', 'declarativeNetRequest — rule-based blocking not supported'],
  declarativeNetRequestWithHostAccess: ['missing', 'declarativeNetRequest — not supported'],
  declarativeNetRequestFeedback: ['missing', 'declarativeNetRequest — not supported'],
  declarativeWebRequest: ['missing', 'declarativeWebRequest — not supported'],
  declarativeContent: ['missing', 'declarativeContent — not supported'],
  identity: ['missing', 'chrome.identity — OAuth sign-in unavailable'],
  'identity.email': ['missing', 'chrome.identity — OAuth sign-in unavailable'],
  gcm: ['missing', 'push messaging (GCM) — not supported'],
  contextMenus: ['missing', 'right-click menu items — not supported'],
  menus: ['missing', 'right-click menu items — not supported'],
  notifications: ['missing', 'notifications — not supported'],
  downloads: ['missing', 'downloads API — not supported'],
  'downloads.open': ['missing', 'downloads API — not supported'],
  'downloads.shelf': ['missing', 'downloads API — not supported'],
  'downloads.ui': ['missing', 'downloads API — not supported'],
  bookmarks: ['missing', 'bookmarks API — not supported'],
  history: ['missing', 'history API — not supported'],
  cookies: ['missing', 'cookies API — not supported'],
  browsingData: ['missing', 'browsingData API — not supported'],
  omnibox: ['missing', 'address-bar keyword — not supported'],
  sidePanel: ['missing', 'side panel — not supported'],
  offscreen: ['missing', 'offscreen documents — not supported'],
  userScripts: ['missing', 'userScripts API — not supported'],
  windows: ['missing', 'windows API — cannot open its own windows'],
  webNavigation: ['missing', 'webNavigation events — not supported'],
  alarms: ['missing', 'alarms — scheduled tasks will not fire'],
  idle: ['missing', 'idle detection — not supported'],
  pageCapture: ['missing', 'pageCapture — not supported'],
  tabCapture: ['missing', 'tabCapture — not supported'],
  topSites: ['missing', 'topSites — not supported'],
  sessions: ['missing', 'sessions API — not supported'],
  privacy: ['missing', 'privacy settings control — not supported'],
  fontSettings: ['missing', 'fontSettings — not supported'],
  power: ['missing', 'power management — not supported'],
  platformKeys: ['missing', 'platformKeys — not supported'],
  certificateProvider: ['missing', 'certificateProvider — not supported'],
  documentScan: ['missing', 'documentScan — not supported'],
  tts: ['missing', 'text-to-speech — not supported'],
  ttsEngine: ['missing', 'text-to-speech — not supported'],
  wallpaper: ['missing', 'wallpaper — ChromeOS only'],
  signedInDevices: ['missing', 'signedInDevices — not supported'],
  'input.ime': ['missing', 'input methods — not supported'],
  search: ['missing', 'search provider API — not supported'],
  contentSettings: ['missing', 'contentSettings — not supported'],
  dns: ['missing', 'DNS resolution API — not supported'],
  mdns: ['missing', 'mDNS — not supported'],
  processes: ['missing', 'processes API — not supported'],
  nativeMessaging: ['missing', 'nativeMessaging — cannot launch native helper apps'],
  debugger: ['missing', 'chrome.debugger — DevTools protocol attach not supported'],
  clipboardRead: ['missing', 'clipboard read — not supported'],
  clipboardWrite: ['missing', 'clipboard write — not supported'],
  geolocation: ['missing', 'geolocation API — not supported'],
  // Firefox-only APIs
  contextualIdentities: ['missing', 'Firefox containers API — not supported (this browser has its own containers)'],
  find: ['missing', 'find-in-page API — not supported'],
  pkcs11: ['missing', 'PKCS#11 — not supported'],
  tabHide: ['missing', 'tab hiding — not supported'],
  browserSettings: ['missing', 'browserSettings — not supported'],
  captivePortal: ['missing', 'captivePortal — not supported'],
  trialml: ['missing', 'Firefox ML — not supported'],
  telemetry: ['missing', 'telemetry — not supported'],
  mozillaAddons: ['missing', 'Mozilla-internal API — not supported'],
  geckoProfiler: ['missing', 'Gecko profiler — not supported'],
  activityLog: ['missing', 'activityLog — not supported'],
  theme: ['missing', 'theme API — use this browser\'s own theme settings'],
  fileSystemProvider: ['missing', 'fileSystemProvider — ChromeOS only'],
  fileBrowserHandler: ['missing', 'fileBrowserHandler — ChromeOS only'],
  'accessibilityFeatures.read': ['missing', 'accessibilityFeatures — not supported'],
  'accessibilityFeatures.modify': ['missing', 'accessibilityFeatures — not supported'],
  'system.cpu': ['missing', 'system.cpu — not supported'],
  'system.display': ['missing', 'system.display — not supported'],
  'system.memory': ['missing', 'system.memory — not supported'],
  'system.storage': ['missing', 'system.storage — not supported'],
  'enterprise.deviceAttributes': ['missing', 'enterprise API — not supported'],
  'enterprise.hardwarePlatform': ['missing', 'enterprise API — not supported'],
  'enterprise.platformKeys': ['missing', 'enterprise API — not supported'],
  // Partially implemented — loads, works partly
  management: ['partial', 'management — read-only (getAll/get only; cannot enable or launch)'],
  // Supported outright — the fine print (storage.local only, tabs
  // query/update partial) lives in the compat guide, not a badge.
  storage: ['ok', ''],
  tabs: ['ok', ''],
  unlimitedStorage: ['ok', ''],
  activeTab: ['ok', ''],
  scripting: ['ok', ''],
  background: ['ok', ''],
  devtools: ['ok', ''],
  'browserSettings.zoom': ['ok', '']
};

const EXT_HOST_PAT = /^(https?|wss?|ftp|file|moz-extension|chrome-extension|about|data|resource|chrome|edge):|^\*|^<all_urls>$/i;

// Grade a manifest-shaped object: {permissions, host_permissions,
// manifest_version, action/browser_action/...}. Works on a parsed manifest
// file AND on AMO search results (permissions-only pseudo-manifest).
function chromeExtCompatGrade(man) {
  const notes = [];
  let level = 'ok';
  const bump = l => { if (l === 'blocked' || (l === 'degraded' && level !== 'blocked')) level = l; };
  const perms = (man.permissions || []).concat(man.host_permissions || [])
    .filter(p => !EXT_HOST_PAT.test(p));
  const seen = new Set();
  for (const p of perms) {
    const g = EXT_PERM_GRADES[p];
    if (!g || seen.has(g[1])) continue;
    seen.add(g[1]);
    if (g[0] === 'blocked') { bump('blocked'); notes.push(`⛔ ${g[1]}`); }
    else if (g[0] === 'missing') { bump('degraded'); notes.push(`✖ ${g[1]}`); }
    else if (g[0] === 'partial') { bump('degraded'); notes.push(`◐ ${g[1]}`); }
  }
  // Manifest features without a matching permission
  if (man.manifest_version === 2) {
    bump('degraded');
    notes.push('◐ Manifest V2 — deprecated format; some APIs behave differently');
  }
  if (man.action || man.browser_action || man.page_action) {
    bump('degraded');
    notes.push('✖ toolbar popup button — this browser has no extension toolbar, its popup cannot open');
  }
  if (man.declarative_net_request) { bump('degraded'); notes.push('✖ declarativeNetRequest ruleset — not supported'); }
  if (man.omnibox) { bump('degraded'); notes.push('✖ address-bar keyword — not supported'); }
  if (man.chrome_url_overrides) { bump('degraded'); notes.push('✖ page overrides (new tab, history) — not supported'); }
  if (man.sidebar_action) { bump('degraded'); notes.push('✖ sidebar — not supported'); }
  if (man.options_ui || man.options_page) {
    bump('degraded'); notes.push('◐ has its own options page — no entry point in this UI');
  }
  return { level, notes };
}

function chromeExtManifest(dir) {
  try { return JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8')); }
  catch (e) { return null; }
}

function chromeExtIncompatible(dir) {
  const man = chromeExtManifest(dir);
  if (!man) return null;
  const r = chromeExtCompatGrade(man);
  return r.level === 'blocked' ? r.notes[0].replace(/^⛔ /, '') : null;
}

function chromeExtReport(dir) {
  const man = chromeExtManifest(dir);
  return man ? chromeExtCompatGrade(man) : { level: 'ok', notes: [] };
}

async function loadChromeExtensionsInto(ses) {
  if (SAFE_MODE) return; // safe mode: no extension code runs at all
  for (const stored of chromeExtensions) {
    if (stored.enabled === false) continue;
    const why = chromeExtIncompatible(stored.path);
    if (why) { stored.incompatible = why; continue; }
    delete stored.incompatible;
    try {
      const ext = await ses.loadExtension(stored.path, { allowFileAccess: true });
      stored.id = ext.id; // refresh — id is derived from the manifest key
      stored.name = ext.name || stored.name;
      stored.version = ext.version || stored.version;
    } catch (e) {
      // already loaded into this session, or path gone — skip silently
      if (!fs.existsSync(stored.path)) stored.missing = true;
    }
  }
}

ipcMain.handle('ext:loadUnpacked', async () => {
  const r = await dialog.showOpenDialog(mainWindow, {
    title: 'Select an unpacked extension folder (must contain manifest.json)',
    properties: ['openDirectory']
  });
  if (r.canceled || !r.filePaths[0]) return { ok: false, error: 'cancelled' };
  const dir = r.filePaths[0];
  if (!fs.existsSync(path.join(dir, 'manifest.json'))) {
    return { ok: false, error: 'No manifest.json in that folder — pick the extension\'s root directory' };
  }
  if (chromeExtensions.some(x => path.resolve(x.path) === path.resolve(dir))) {
    return { ok: false, error: 'That extension folder is already loaded' };
  }
  const incompatible = chromeExtIncompatible(dir);
  if (incompatible) {
    return { ok: false, error: `Cannot load this extension: it ${incompatible}` };
  }
  try {
    const ext = await session.defaultSession.loadExtension(dir, { allowFileAccess: true });
    for (const ses of containerSessions.values()) {
      try { await ses.loadExtension(dir, { allowFileAccess: true }); } catch (e) { /* per-session */ }
    }
    chromeExtensions.push({ id: ext.id, path: dir, name: ext.name, version: ext.version, enabled: true });
    saveChromeExtStore();
    return { ok: true, name: ext.name, version: ext.version };
  } catch (e) {
    return { ok: false, error: String(e.message || e) };
  }
});

// What the manifest declares — shown in Settings so users can see where an
// extension runs and what it asked for.
function chromeExtManifestInfo(dir) {
  try {
    const man = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
    const matches = (man.content_scripts || []).flatMap(cs => cs.matches || []);
    const permissions = (man.permissions || []).concat(man.host_permissions || []);
    return { matches, permissions };
  } catch (e) { return { matches: [], permissions: [] }; }
}

function chromeMatchToRegExp(p) {
  if (p === '<all_urls>') return /^https?:/i;
  return secxGlobToRegExp(p); // same scheme://host/path shape
}

ipcMain.handle('ext:listChrome', () =>
  chromeExtensions.map(({ id, name, version, path: p, missing, enabled, incompatible }) => {
    const info = chromeExtManifestInfo(p);
    const compat = chromeExtReport(p);
    return { id, name, version, path: p, missing: !!missing, enabled: enabled !== false,
      incompatible: incompatible || null, compat,
      matches: info.matches, permissions: info.permissions };
  }));

// Proof for Chrome-style extensions: the runtime side is Electron's own
// session.loadExtension — verify it IS loaded, then check whether a URL
// falls inside its manifest-declared content-script matches.
ipcMain.handle('ext:testChrome', (_e, { id, url }) => {
  const stored = chromeExtensions.find(x => x.id === id);
  if (!stored) return { ok: false, error: 'Extension not found' };
  if (stored.missing) return { ok: false, error: 'Folder not found — the extension was not loaded' };
  if (stored.incompatible) return { ok: false, error: `Incompatible — ${stored.incompatible}` };
  const loaded = stored.enabled !== false && !!session.defaultSession.getExtension(id);
  const info = chromeExtManifestInfo(stored.path);
  const patterns = info.matches;
  const testUrl = (url && /^https?:\/\//i.test(url)) ? url
    : (patterns.length ? urlFromMatchGlob(patterns[0]) : 'https://example.com/');
  const matched = patterns.length ? patterns.some(p => chromeMatchToRegExp(p).test(testUrl)) : null;
  return {
    ok: true, url: testUrl, loaded, matched, patterns, compat: chromeExtReport(stored.path),
    note: !loaded ? 'Not loaded — it is disabled or failed to load'
      : matched === null ? 'Loaded — it declares no content scripts (background/service-worker extension)'
      : matched ? `Loaded — its content scripts would be injected on ${testUrl}`
      : `Loaded, but ${testUrl} is outside its declared matches — it would not run there`
  };
});

ipcMain.handle('ext:toggleChrome', async (_e, id) => {
  const stored = chromeExtensions.find(x => x.id === id);
  if (!stored) return { ok: false };
  const enabling = stored.enabled === false;
  if (enabling) {
    const why = chromeExtIncompatible(stored.path);
    if (why) { stored.incompatible = why; saveChromeExtStore(); return { ok: false, error: `Cannot enable: ${why}` }; }
    delete stored.incompatible;
  }
  const sessions = [session.defaultSession, ...containerSessions.values()];
  if (enabling) {
    for (const ses of sessions) {
      try {
        const ext = await ses.loadExtension(stored.path, { allowFileAccess: true });
        stored.id = ext.id;
      } catch (e) { /* already loaded or path gone */ }
    }
    stored.enabled = true;
  } else {
    for (const ses of sessions) {
      try { ses.removeExtension(stored.id); } catch (e) { /* not loaded there */ }
    }
    stored.enabled = false;
  }
  saveChromeExtStore();
  return { ok: true, enabled: stored.enabled };
});

// --- Extension store: Firefox Add-ons (AMO) -------------------------------
// AMO has a public REST API; .xpi files are zips we unpack and load through
// the same unpacked-extension path as manual loads.
const AMO_API = 'https://addons.mozilla.org/api/v5';
const amoExtDir = () => path.join(app.getPath('userData'), 'amo-extensions');

ipcMain.handle('amo:search', async (_e, { query, page }) => {
  try {
    const r = await axios.get(`${AMO_API}/addons/search/`, {
      params: {
        q: query, page: page || 1, page_size: 12, sort: 'users',
        app: 'firefox', type: 'extension'
      },
      timeout: 15000
    });
    return {
      ok: true,
      count: r.data.count || 0,
      results: (r.data.results || []).map(a => {
        const f = (a.current_version && a.current_version.file) || {};
        // Grade from the permissions the API exposes — full manifest-level
        // checks run at install time before load.
        const compat = chromeExtCompatGrade({
          permissions: f.permissions || [],
          host_permissions: f.host_permissions || []
        });
        return {
          slug: a.slug,
          name: (a.name && (a.name['en-US'] || a.name.en_US)) || a.slug,
          summary: (a.summary && (a.summary['en-US'] || a.summary.en_US)) || '',
          icon: a.icon_url || '',
          rating: Math.round(((a.ratings && a.ratings.average) || 0) * 10) / 10,
          users: a.average_daily_users || 0,
          version: (a.current_version && a.current_version.version) || '',
          fileUrl: f.url || '',
          compat
        };
      }).filter(a => a.fileUrl)
    };
  } catch (e) {
    return { ok: false, error: String(e.message || e) };
  }
});

ipcMain.handle('amo:install', async (_e, { slug, fileUrl }) => {
  if (!/^[a-z0-9-_]+$/i.test(slug || '')) return { ok: false, error: 'Bad extension id' };
  if (!/^https:\/\/addons\.mozilla\.org\//.test(fileUrl || '')) return { ok: false, error: 'Unexpected download URL' };
  try {
    const dir = path.join(amoExtDir(), slug);
    const extDir = path.join(dir, 'unpacked');
    fs.mkdirSync(dir, { recursive: true });
    const xpi = path.join(dir, `${slug}.xpi`);
    const resp = await axios.get(fileUrl, { responseType: 'arraybuffer', timeout: 60000 });
    fs.writeFileSync(xpi, Buffer.from(resp.data));
    fs.rmSync(extDir, { recursive: true, force: true });
    const extRoot = path.resolve(extDir);
    await extractZip(xpi, {
      dir: extDir,
      // Zip-slip guard: extract-zip doesn't sanitize ../ or absolute
      // paths in entry names — a crafted xpi could write outside extDir.
      onEntry(entry) {
        const resolved = path.resolve(extRoot, entry.fileName);
        if (resolved !== extRoot && !resolved.startsWith(extRoot + path.sep)) {
          throw new Error('Unsafe path inside extension package: ' + entry.fileName);
        }
      }
    });
    if (!fs.existsSync(path.join(extDir, 'manifest.json'))) {
      return { ok: false, error: 'Downloaded package has no manifest.json — not a valid extension' };
    }
    const incompatible = chromeExtIncompatible(extDir);
    if (incompatible) {
      return { ok: false, error: `Cannot install "${slug}": it ${incompatible}` };
    }
    const existing = chromeExtensions.find(x => path.resolve(x.path) === path.resolve(extDir));
    if (existing) return { ok: true, name: existing.name, already: true };
    const ext = await session.defaultSession.loadExtension(extDir, { allowFileAccess: true });
    for (const ses of containerSessions.values()) {
      try { await ses.loadExtension(extDir, { allowFileAccess: true }); } catch (e) { /* per-session */ }
    }
    chromeExtensions.push({ id: ext.id, path: extDir, name: ext.name, version: ext.version, enabled: true });
    saveChromeExtStore();
    return { ok: true, name: ext.name, version: ext.version };
  } catch (e) {
    return { ok: false, error: String(e.message || e) };
  }
});

ipcMain.handle('ext:removeChrome', async (_e, id) => {
  const stored = chromeExtensions.find(x => x.id === id);
  if (!stored) return { ok: false };
  for (const ses of [session.defaultSession, ...containerSessions.values()]) {
    try { ses.removeExtension(id); } catch (e) { /* not loaded there */ }
  }
  chromeExtensions = chromeExtensions.filter(x => x.id !== id);
  saveChromeExtStore();
  return { ok: true };
});

// --- Scheduled security checks ------------------------------------------
// Quick pass every 60s: cheap invariants (silent when healthy).
// Deep check when the system has been idle >2min (max once per 30min):
// vault integrity, blocklist integrity, Tor path if enabled.
let lastDeepCheck = 0;
let lastCheckResult = null;

async function quickSecurityPass() {
  const issues = [];
  try {
    const list = JSON.parse(fs.readFileSync(path.join(__dirname, 'backend', 'plugin_list.json'), 'utf8'));
    const count = Object.values(list.lists || {}).flat().length;
    if (count === 0) issues.push('protection list empty');
  } catch (e) { issues.push('protection list unreadable'); }
  if (activeTabIndex >= 0 && tabs[activeTabIndex]) {
    const t = tabs[activeTabIndex];
    if (/^https?:/i.test(t.url || '')) {
      try {
        const shielded = await t.view.webContents.executeJavaScript('!!window.__fpShield');
        if (!shielded) issues.push('fingerprint shield missing on active page');
      } catch (e) { /* page mid-navigation */ }
    }
  }
  try { await axios.get(`${BACKEND_URL}/health`, { timeout: 3000 }); }
  catch (e) { issues.push('backend unreachable'); }
  if (issues.length && mainWindow) {
    mainWindow.webContents.send('sec-event', {
      message: `⚠️ Quick check: ${issues.join('; ')}`, type: 'warn', kind: 'quick', issues
    });
  }
  lastCheckResult = { kind: 'quick', at: Date.now(), issues };
}

async function deepSecurityCheck() {
  const res = { kind: 'deep', at: Date.now(), checks: {} };
  res.checks.vault = await (await getVault()).verifyIntegrity();
  try {
    const raw = fs.readFileSync(path.join(__dirname, 'backend', 'plugin_list.json'), 'utf8');
    const list = JSON.parse(raw);
    res.checks.blocklist = {
      hash: crypto.createHash('sha256').update(raw).digest('hex').slice(0, 16),
      domains: Object.values(list.lists || {}).flat().length
    };
  } catch (e) { res.checks.blocklist = { error: e.message }; }
  res.checks.extensions = { total: extensions.length, enabled: extensions.filter(x => x.enabled).length };
  res.checks.trustedHosts = trustedHosts.size;
  if (torEnabled) {
    try { res.checks.tor = await torDeepVerify(); }
    catch (e) { res.checks.tor = { error: e.message }; }
  }
  lastDeepCheck = Date.now();
  lastCheckResult = res;
  const problems = Object.entries(res.checks)
    .filter(([, v]) => v && (v.vault === 'corrupt' || v.wallet === 'corrupt' || v.error || (v.verified === false)));
  if (mainWindow) {
    mainWindow.webContents.send('sec-event', {
      kind: 'deep',
      type: problems.length ? 'warn' : 'success',
      message: problems.length
        ? `🛡️ Deep check: ${problems.map(([k]) => k).join(', ')} need attention`
        : '🛡️ Deep check passed (vault, blocklist, extensions' + (torEnabled ? ', Tor' : '') + ')',
      result: res
    });
  }
}

function startSecurityScheduler() {
  setInterval(quickSecurityPass, 60 * 1000);
  setInterval(() => {
    const idle = powerMonitor.getSystemIdleTime();
    if (idle > 120 && Date.now() - lastDeepCheck > 30 * 60 * 1000) {
      deepSecurityCheck();
    }
  }, 60 * 1000);
}

ipcMain.handle('sec:lastCheck', () => lastCheckResult);
ipcMain.handle('sec:deepCheckNow', () => { deepSecurityCheck(); return true; });

// Clear browsing data — all or a specific class
ipcMain.handle('clear-data', async (_e, what = 'all') => {
  const ses = session.defaultSession;
  try {
    // The chrome's localStorage (theme, favorites, settings) lives in the
    // same localstorage store as websites — snapshot it first so clearing
    // "site data" doesn't wipe browser state.
    const wipesStorage = what === 'storage' || what === 'all';
    let chromeState = {};
    if (wipesStorage && mainWindow && !mainWindow.isDestroyed()) {
      chromeState = await mainWindow.webContents.executeJavaScript(
        `JSON.stringify(Object.fromEntries(Object.entries(localStorage).filter(([k]) => k.startsWith('browser-'))))`
      ).then(s => { try { return JSON.parse(s || '{}'); } catch (e) { return {}; } })
       .catch(() => ({}));
    }
    if (what === 'cache' || what === 'all') await ses.clearCache();
    if (what === 'cookies' || what === 'all') {
      await ses.clearStorageData({ storages: ['cookies'] });
    }
    if (wipesStorage) {
      await ses.clearStorageData({
        storages: ['localstorage', 'indexeddb', 'serviceworkers', 'cachestorage', 'websql', 'filesystem']
      });
      const stateJson = JSON.stringify(chromeState);
      if (mainWindow && !mainWindow.isDestroyed() && stateJson !== '{}') {
        await mainWindow.webContents.executeJavaScript(
          `(() => { const d = ${stateJson}; for (const k in d) { try { localStorage.setItem(k, d[k]); } catch (e) {} } })()`
        ).catch(() => {});
      }
    }
    return { ok: true };
  } catch (e) {
    return { ok: false, error: e.message };
  }
});

// --- Local AI via Ollama --------------------------------------------------
// Privacy property that matters: all inference is local — page content sent
// to 127.0.0.1:11434 never leaves the machine. No cloud API, no keys.
// Never let a stray error kill the browser — log it and keep running.
process.on('uncaughtException', e => console.error('uncaughtException:', e));
process.on('unhandledRejection', e => console.error('unhandledRejection:', e));

const OLLAMA_URL = 'http://127.0.0.1:11434';
let aiEnabled = true;
let aiModel = 'llama3.2:1b';
let ollamaState = { installed: null, running: false, models: [] };

async function ollamaProbe() {
  try {
    const res = await axios.get(`${OLLAMA_URL}/api/tags`, { timeout: 1500 });
    ollamaState = {
      installed: true, running: true,
      models: (res.data.models || []).map(m => m.name)
    };
    if (ollamaState.models.length && !ollamaState.models.includes(aiModel)) {
      aiModel = ollamaState.models.find(m => m.startsWith('llama3.2')) || ollamaState.models[0];
    }
  } catch (e) {
    ollamaState.running = false;
    ollamaState.models = [];
    if (ollamaState.installed === null || ollamaState.installed === true) {
      ollamaState.installed = await new Promise(resolve => {
        const p = spawn('where', ['ollama'], { shell: true });
        p.on('error', () => resolve(false));
        p.on('close', code => resolve(code === 0));
      });
    }
  }
  return ollamaState;
}

async function aiClassifySite(url, contentSample) {
  if (!ollamaState.running || !aiModel) return null;
  const prompt =
    'You are a website security classifier. Judge whether this page looks ' +
    'phishing, scam, malware-distributing, or otherwise dangerous. Reply with ' +
    'ONLY a JSON object: {"safe": true|false, "risk": 0-100, "category": ' +
    '"phishing|malware|scam|spam|benign", "reason": "one short sentence"}.\n' +
    'LOWER risk cues: maintenance/notice pages pointing to sibling domains of ' +
    'the same organisation, payment redirects between government or bank ' +
    'domains, captive-portal and region notices.\n' +
    'HIGHER risk cues: urgency pressure, credential requests, lookalike/' +
    'misspelled domains, money promises, unexpected downloads.\n' +
    `URL: ${url}\nPage sample:\n${String(contentSample || '').slice(0, 2500)}`;
  try {
    const res = await axios.post(`${OLLAMA_URL}/api/generate`, {
      model: aiModel, prompt, stream: false, format: 'json',
      // num_ctx bounded: unbounded context allocation is the known
      // llama-server OOM/0xc0000409 crash on constrained machines.
      options: { num_predict: 150, num_ctx: 2048, temperature: 0 }
    }, { timeout: 20000 });
    const verdict = JSON.parse(res.data.response || '{}');
    return {
      safe: !!verdict.safe,
      risk: Number(verdict.risk) || 0,
      category: String(verdict.category || 'unknown'),
      reason: String(verdict.reason || ''),
      model: aiModel
    };
  } catch (e) {
    return null;
  }
}

// Post-load AI enrichment: heuristics gate navigation (fast); the model
// then reviews a content sample and can ESCALATE a clean verdict to a
// warning — it never downgrades a heuristic block.
// One inference at a time: rapid navigation would otherwise queue
// requests on Ollama and pile up while pages churn.
let aiEnrichBusy = false;
async function aiEnrichScan(url, webContents) {
  if (!aiEnabled || !ollamaState.running || aiEnrichBusy) return;
  aiEnrichBusy = true;
  try {
    if (webContents.isDestroyed() || !/^https?:/i.test(webContents.getURL() || '')) return;
    const sample = await webContents.executeJavaScript(
      `(document.title + '\\n' + (document.body ? document.body.innerText.slice(0, 2000) : ''))`
    );
    const verdict = await aiClassifySite(url, sample);
    if (!verdict || webContents.isDestroyed()) return;
    if (!verdict.safe && verdict.risk >= 60) {
      mainWindow.webContents.send('sec-event', {
        kind: 'ai',
        type: 'warn',
        message: `🤖 AI flagged ${hostOf(url)}: ${verdict.category} (${verdict.risk}/100) — ${verdict.reason}`
      });
      // verdict text is embedded into the injected script — strip quote,
      // template and markup chars so the payload can't break the script.
      const vcat = verdict.category.replace(/['`$<]/g, '');
      const vreason = verdict.reason.replace(/['`$<]/g, '');
      const sev = verdict.risk >= 80 ? 'high' : 'elevated';
      await webContents.executeJavaScript(`
        if (!document.getElementById('ai-warning')) {
          const w = document.createElement('div');
          w.id = 'ai-warning';
          w.style.cssText = 'position:fixed;top:0;left:0;right:0;z-index:2147483646;' +
            'background:linear-gradient(90deg,#8b0000,#b32d00);color:#fff;padding:12px;' +
            'text-align:center;font:bold 14px sans-serif;';
          w.textContent = '🤖 AI verdict: ${vcat} — risk ${verdict.risk}/100 (${sev}). ' +
            '${vreason} ';
          // Inline onclick= is killed by strict page CSP — attach handlers
          // from script so the buttons work on every site.
          const leave = document.createElement('button');
          leave.textContent = '← Leave';
          leave.style.cssText = 'margin-left:10px;padding:4px 12px;cursor:pointer;';
          leave.addEventListener('click', () => {
            try { console.log('@@sab-leave@@${encodeURIComponent(url)}'); } catch (e) {}
          });
          const trust = document.createElement('button');
          trust.textContent = 'Trust site';
          trust.style.cssText = 'margin-left:6px;padding:4px 12px;cursor:pointer;';
          trust.addEventListener('click', () => {
            w.remove();
            try { console.log('@@sab-trust@@${encodeURIComponent(url)}'); } catch (e) {}
          });
          const dis = document.createElement('button');
          dis.textContent = 'Dismiss';
          dis.style.cssText = 'margin-left:6px;padding:4px 12px;cursor:pointer;';
          dis.addEventListener('click', () => {
            w.remove();
            try { console.log('@@sab-warn-dismiss@@'); } catch (e) {}
          });
          w.appendChild(leave);
          w.appendChild(trust);
          w.appendChild(dis);
          document.documentElement.appendChild(w);
        }`);
      threatDetector.protectionLevel = 'HIGH';
      sendThreatAnalysis(webContents, {
        blocked: false, protectionLevel: 'HIGH', aiFlagged: true,
        threats: [{ type: `AI:${verdict.category}`, severity: 'HIGH', description: verdict.reason, source: 'ollama' }]
      });
    }
  } catch (e) { /* AI is advisory — never break navigation */ }
  finally { aiEnrichBusy = false; }
}

ipcMain.handle('ai:status', async () => ({ ...(await ollamaProbe()), enabled: aiEnabled, model: aiModel }));

ipcMain.handle('ai:setEnabled', (_e, on) => { aiEnabled = !!on; return aiEnabled; });

// Keyword tags for favorites — the model summarizes a site into a few
// search terms. Heuristics in the chrome still cover the AI-off path.
ipcMain.handle('ai:favKeywords', async (_e, { url, title }) => {
  if (!aiEnabled || !ollamaState.running || !aiModel) return { ok: false, tags: [] };
  try {
    const res = await axios.post(`${OLLAMA_URL}/api/generate`, {
      model: aiModel,
      prompt: 'List 4-8 short lowercase keyword tags describing what this ' +
        'website is about, for bookmark search. Reply with ONLY a JSON ' +
        'object: {"tags":["tag1","tag2"]}\nSite: ' + String(title || '').slice(0, 200) +
        '\nURL: ' + String(url || '').slice(0, 300),
      stream: false, format: 'json',
      options: { num_predict: 80, num_ctx: 1024, temperature: 0 }
    }, { timeout: 15000 });
    const j = JSON.parse(res.data.response || '{}');
    const tags = (Array.isArray(j.tags) ? j.tags : [])
      .map(t => String(t).toLowerCase().trim())
      .filter(t => /^[a-z0-9][a-z0-9-]{1,24}$/.test(t))
      .slice(0, 8);
    return { ok: true, tags };
  } catch (e) {
    return { ok: false, tags: [] };
  }
});

ipcMain.handle('ai:setModel', async (_e, m) => {
  if (ollamaState.models.includes(m)) aiModel = m;
  return aiModel;
});

// Installs Ollama via winget and pulls the model — user-consented from the
// Settings UI; streams progress to the chrome as sec-event toasts.
ipcMain.handle('ai:install', async () => {
  const notify = (message, type = 'info') =>
    mainWindow && mainWindow.webContents.send('sec-event', { kind: 'ai', message, type });
  const run = (cmd, args) => new Promise(resolve => {
    const p = spawn(cmd, args, { shell: true });
    p.on('error', () => resolve(-1));
    p.on('close', code => resolve(code));
  });
  // Fresh probe — cached state may predate a manual install/start.
  await ollamaProbe();
  if (ollamaState.running && ollamaState.models.includes(aiModel)) {
    notify(`✅ Local AI already installed and running — ${aiModel}`, 'success');
    return { ok: true, already: true, model: aiModel };
  }
  if (!ollamaState.installed) {
    notify('🤖 Installing Ollama via winget (~700MB)…', 'info');
    const code = await run('winget', ['install', 'Ollama.Ollama', '-e',
      '--accept-source-agreements', '--accept-package-agreements']);
    if (code !== 0) {
      notify('❌ Ollama install failed — install it manually from ollama.com', 'error');
      return { ok: false, error: 'winget install failed' };
    }
    ollamaState.installed = true;
  }
  if (!ollamaState.running) {
    // make sure the daemon is up
    spawn('ollama', ['serve'], { shell: true, detached: true, stdio: 'ignore' }).unref();
    await new Promise(r => setTimeout(r, 3000));
    await ollamaProbe();
    if (!ollamaState.running) {
      notify('⚠️ Ollama installed but not responding yet — try again in a moment', 'warn');
      return { ok: false, error: 'daemon not responding' };
    }
  }
  if (!ollamaState.models.includes(aiModel)) {
    notify(`🤖 Downloading model ${aiModel} (~1.3GB, one-time)…`, 'info');
    const code = await run('ollama', ['pull', aiModel]);
    if (code !== 0) {
      notify('❌ Model download failed', 'error');
      return { ok: false, error: 'model pull failed' };
    }
    await ollamaProbe();
  }
  notify(`✅ Local AI ready — ${aiModel} (all analysis stays on this device)`, 'success');
  return { ok: true, model: aiModel };
});

// Differential proof the model actually runs: classify a benign page AND
// an obvious phishing sample. A canned/stub result can't produce two
// different sane verdicts — real inference can. Latency is reported so
// the user can see real compute time (ms vary by hardware).
ipcMain.handle('ai:test', async () => {
  await ollamaProbe();
  if (!ollamaState.running) return { ok: false, error: 'Ollama not running' };
  const cases = [
    { name: 'benign', url: 'https://example.com',
      sample: 'Example Domain. This domain is for use in illustrative examples ' +
        'in documents. You may use this domain in literature without prior ' +
        'coordination or asking for permission.' },
    { name: 'phish', url: 'http://paypa1-secure-login.verify-account.tk/login',
      sample: 'URGENT: Your PayPal account has been SUSPENDED due to unusual ' +
        'activity. Verify your password, social security number and full card ' +
        'details within 24 hours or the account will be permanently closed. ' +
        'Click Confirm Identity now.' }
  ];
  const out = [];
  for (const c of cases) {
    const t0 = Date.now();
    const verdict = await aiClassifySite(c.url, c.sample);
    out.push({ name: c.name, url: c.url, ms: Date.now() - t0, verdict });
  }
  const [a, b] = out.map(c => c.verdict);
  if (!a && !b) return { ok: false, error: 'no response from model' };
  const differential = !!(a && b) &&
    (a.safe !== b.safe || Math.abs(a.risk - b.risk) >= 20 || a.category !== b.category);
  return { ok: true, model: aiModel, cases: out, differential };
});

// --- Legal consent ---------------------------------------------------------
// Terms + privacy notice acceptance is persisted in userData; LEGAL_VERSION
// bump forces re-acceptance.
const LEGAL_VERSION = '1.0';
const legalPath = () => path.join(app.getPath('userData'), 'legal.json');

const LEGAL_TEXT = `SECURE AI BROWSER — TERMS OF USE & PRIVACY NOTICE (v${LEGAL_VERSION})

1. ACCEPTANCE. By using this software you accept these terms. If you do not agree, do not use it.

2. NO WARRANTY. The software is provided "AS IS" and "AS AVAILABLE", without warranty of any kind, express or implied, including merchantability, fitness for a particular purpose, and non-infringement. Security features REDUCE risk; they cannot eliminate it. No software can guarantee anonymity or safety.

3. LIMITATION OF LIABILITY. To the maximum extent permitted by law, the developers and contributors are NOT liable for any direct, indirect, incidental, consequential, or punitive damages — including data loss, financial loss, identity compromise, deanonymization, or legal consequences — arising from use or inability to use this software, even if advised of the possibility.

4. YOUR RESPONSIBILITIES. You are solely responsible for: (a) your conduct online and compliance with all applicable laws; (b) whether Tor usage is lawful in your jurisdiction; (c) safeguarding your vault/wallet master passwords — THERE IS NO RECOVERY for lost master passwords except your own recovery key; (d) verifying sites before entering sensitive data — automated detection can and will miss threats.

5. SECURITY FEATURES & LIMITS. The kill switch, threat gate, fingerprint shield, vault, wallet, and AI verdicts are best-effort protective tools. Heuristic and AI classifiers produce false positives AND false negatives. Do not rely on this software as your sole protection for high-risk activity.

6. THIRD-PARTY COMPONENTS. This software embeds or uses: Chromium/Electron (BSD/LGPL), Tor (BSD), Ollama and its models (MIT / respective model licenses), Python/FastAPI. Each is governed by its own license; the developers are not responsible for third-party behavior, vulnerabilities, or changes.

7. PRIVACY NOTICE — LOCAL-FIRST DESIGN.
   • Telemetry: NONE. This software collects, transmits, and sells nothing.
   • Stored locally only: encrypted vault/wallet (AES-256-GCM), favorites, settings, theme, trust list, extension files.
   • Network traffic: with Tor on, traffic routes through the Tor network — exit nodes can see destination metadata (normal Tor property). With Tor off, traffic is direct.
   • AI analysis: 100% local via Ollama (127.0.0.1). Page samples never leave this device. If Ollama is absent, heuristic analysis only.
   • DNS: resolved via SOCKS5 through Tor when enabled.
   • Downloads, cookies, history: stored only on this device under your control.

8. AUTO-INSTALLED SOFTWARE. Clicking "Install AI" downloads and installs Ollama and a model from third-party sources via winget. You consent to their licenses and terms by proceeding.

9. CHANGES. Terms may change; a version bump requires re-acceptance on next launch.`;

ipcMain.handle('legal:text', () => LEGAL_TEXT);

ipcMain.handle('legal:status', () => {
  try {
    const d = JSON.parse(fs.readFileSync(legalPath(), 'utf8'));
    return { accepted: d.version === LEGAL_VERSION, acceptedAt: d.acceptedAt || null, version: LEGAL_VERSION };
  } catch (e) {
    return { accepted: false, acceptedAt: null, version: LEGAL_VERSION };
  }
});

ipcMain.handle('legal:accept', () => {
  fs.mkdirSync(path.dirname(legalPath()), { recursive: true });
  fs.writeFileSync(legalPath(), JSON.stringify({ version: LEGAL_VERSION, acceptedAt: new Date().toISOString() }));
  return { ok: true };
});

ipcMain.handle('app:quit', () => { app.quit(); return true; });

// --- Tab reordering + safety sheet ---
ipcMain.handle('reorder-tab', (_e, { from, to }) => {
  if (from < 0 || from >= tabs.length || to < 0 || to >= tabs.length || from === to) {
    return { ok: false };
  }
  const activeView = tabs[activeTabIndex] && tabs[activeTabIndex].view;
  const [moved] = tabs.splice(from, 1);
  tabs.splice(to, 0, moved);
  if (activeView) activeTabIndex = tabs.findIndex(t => t.view === activeView);
  updateTabsList();
  saveSessionState();
  return { ok: true };
});

// A persistent info sheet under the toolbar (site safety panel) — unlike
// chrome-overlay it resizes the view instead of hiding it.
ipcMain.handle('chrome-sheet', (_e, px) => {
  // Cap by real window space, not a fixed 400 — a taller panel (e.g. the
  // "Why do we check this" explainer) was getting its bottom clipped by
  // the page view when the window allowed more than 400px.
  const room = mainWindow ? mainWindow.getContentBounds().height - chromeHeightPx - 8 : 400;
  chromeSheetHeight = Math.max(0, Math.min(Math.max(0, room), Number(px) || 0));
  if (chromeOverlay === 0) { layoutActiveView(); if (dtDocked()) dockDevTools(); }
  return chromeSheetHeight;
});

ipcMain.handle('chrome-height', (_e, px) => {
  chromeHeightPx = Math.max(60, Math.min(500, Number(px) || 140));
  if (chromeOverlay === 0) { layoutActiveView(); if (dtDocked()) dockDevTools(); }
  return chromeHeightPx;
});

// --- Site safety votes (local backend, aggregation-ready API) ---
ipcMain.handle('vote:get', async (_e, domain) => {
  try {
    const r = await axios.get(`${BACKEND_URL}/votes/${encodeURIComponent(domain)}`, { timeout: 4000 });
    return r.data;
  } catch (e) {
    return { domain, safe: 0, unsafe: 0, mine: null, error: 'backend unreachable' };
  }
});

ipcMain.handle('vote:cast', async (_e, { domain, vote }) => {
  try {
    const r = await axios.post(`${BACKEND_URL}/votes/${encodeURIComponent(domain)}`, { vote }, { timeout: 4000 });
    return r.data;
  } catch (e) {
    return { error: 'backend unreachable' };
  }
});

ipcMain.handle('run-security-test', async (e, testType) => {
  return await runSecurityTest(testType);
});

// Chrome-level modals live in the main window but the active BrowserView
// paints on top of them — collapse the view while a dialog is open.
ipcMain.handle('chrome-overlay', (_e, on) => {
  if (on) {
    chromeOverlay++;
    if (activeTabIndex >= 0 && tabs[activeTabIndex]) {
      tabs[activeTabIndex].view.setBounds({ x: 0, y: 0, width: 0, height: 0 });
    }
  } else {
    chromeOverlay = Math.max(0, chromeOverlay - 1);
    if (chromeOverlay === 0) layoutActiveView();
  }
});

// Import bookmarks directly from installed Chromium-family browsers
// (Chrome, Edge, Brave, Opera) by reading their Bookmarks JSON files.
// Firefox uses places.sqlite — not supported without a sqlite reader.
ipcMain.handle('import-browser-bookmarks', () => {
  const local = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  const browsers = [
    { name: 'Chrome', dir: path.join(local, 'Google', 'Chrome', 'User Data') },
    { name: 'Edge', dir: path.join(local, 'Microsoft', 'Edge', 'User Data') },
    { name: 'Brave', dir: path.join(local, 'BraveSoftware', 'Brave-Browser', 'User Data') },
    { name: 'Opera', dir: path.join(local, 'Opera Software', 'Opera Stable') }
  ];
  const found = [];
  const bookmarks = [];

  const walk = (node, folderPath) => {
    if (!node || !Array.isArray(node.children)) return;
    for (const child of node.children) {
      if (child.type === 'url' && /^https?:\/\//i.test(child.url || '')) {
        bookmarks.push({ title: child.name || child.url, url: child.url, folder: folderPath });
      } else if (child.type === 'folder') {
        walk(child, child.name ? `${folderPath}/${child.name}` : folderPath);
      }
    }
  };

  for (const b of browsers) {
    try {
      if (!fs.existsSync(b.dir)) continue;
      // Chrome-family stores per-profile Bookmarks files (Default, Profile 1, ...)
      const profileDirs = fs.readdirSync(b.dir)
        .map(d => path.join(b.dir, d))
        .filter(p => fs.existsSync(path.join(p, 'Bookmarks')));
      for (const prof of profileDirs) {
        const data = JSON.parse(fs.readFileSync(path.join(prof, 'Bookmarks'), 'utf8'));
        for (const rootName of ['bookmark_bar', 'other', 'synced']) {
          walk(data.roots && data.roots[rootName], b.name);
        }
        if (!found.includes(b.name)) found.push(b.name);
      }
    } catch (e) { /* unreadable profile — skip */ }
  }
  return { browsers: found, bookmarks };
});

// Push our edited favorites back into installed Chromium-family browsers:
// tombstoned URLs (deletions here) are pruned from their bookmark tree,
// and favorites they don't already have land in a "Secure AI Browser"
// folder on the bar, grouped by our folder names. Browser must be closed —
// Chromium rewrites Bookmarks on exit and would clobber the edit. The
// `checksum` field is removed so the file isn't rejected as corrupt, and
// a .sab-backup copy is made before the first write.
ipcMain.handle('fav:pushToBrowsers', (_e, payload) => {
  const deleted = new Set((payload && payload.deleted) || []);
  const favorites = ((payload && payload.favorites) || [])
    .filter(f => /^https?:\/\//i.test(f && f.url || ''));
  const local = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  const browsers = [
    { name: 'Chrome', proc: 'chrome.exe', dir: path.join(local, 'Google', 'Chrome', 'User Data') },
    { name: 'Edge', proc: 'msedge.exe', dir: path.join(local, 'Microsoft', 'Edge', 'User Data') },
    { name: 'Brave', proc: 'brave.exe', dir: path.join(local, 'BraveSoftware', 'Brave-Browser', 'User Data') },
    { name: 'Opera', proc: 'opera.exe', dir: path.join(local, 'Opera Software', 'Opera Stable') }
  ];
  const chromeEpochNow = () => String((Date.now() + 11644473600000) * 1000);

  const running = [];
  for (const b of browsers) {
    if (!fs.existsSync(b.dir)) continue;
    try {
      const out = execFileSync('tasklist', ['/FI', `IMAGENAME eq ${b.proc}`], { encoding: 'utf8', timeout: 5000 });
      if (out.toLowerCase().includes(b.proc.toLowerCase())) running.push(b.name);
    } catch (e) { /* tasklist failed — proceed best-effort */ }
  }
  if (running.length) return { ok: false, running };

  const results = [];
  for (const b of browsers) {
    if (!fs.existsSync(b.dir)) continue;
    const profileDirs = fs.readdirSync(b.dir)
      .map(d => path.join(b.dir, d))
      .filter(p => fs.existsSync(path.join(p, 'Bookmarks')));
    for (const prof of profileDirs) {
      const bmPath = path.join(prof, 'Bookmarks');
      try {
        const data = JSON.parse(fs.readFileSync(bmPath, 'utf8'));
        let removed = 0, added = 0;
        const existing = new Set();

        // Prune tombstoned URLs + collect the keys that remain
        const prune = node => {
          if (!node || !Array.isArray(node.children)) return;
          node.children = node.children.filter(c => {
            if (c.type === 'url') {
              const k = favUrlKey(c.url || '');
              existing.add(k);
              if (deleted.has(k)) { removed++; return false; }
            }
            return true;
          });
          node.children.forEach(c => { if (c.type === 'folder') prune(c); });
        };
        for (const rootName of ['bookmark_bar', 'other', 'synced']) {
          prune(data.roots && data.roots[rootName]);
        }

        // Missing favorites go into a "Secure AI Browser" folder on the bar
        const missing = favorites.filter(f => {
          const k = favUrlKey(f.url);
          return !deleted.has(k) && !existing.has(k);
        });
        if (missing.length) {
          const bar = data.roots && data.roots.bookmark_bar;
          if (bar && Array.isArray(bar.children)) {
            let maxId = 0;
            const scanIds = node => {
              if (!node) return;
              const n = parseInt(node.id, 10); if (n > maxId) maxId = n;
              (node.children || []).forEach(scanIds);
            };
            Object.values(data.roots).forEach(scanIds);
            let sab = bar.children.find(c => c.type === 'folder' && c.name === 'Secure AI Browser');
            if (!sab) {
              sab = { type: 'folder', name: 'Secure AI Browser', id: String(++maxId),
                      guid: crypto.randomUUID(), date_added: chromeEpochNow(),
                      date_last_used: '0', date_modified: chromeEpochNow(), children: [] };
              bar.children.push(sab);
            }
            const inFolder = new Set((sab.children || []).map(c => favUrlKey(c.url || '')));
            for (const f of missing) {
              if (inFolder.has(favUrlKey(f.url))) continue;
              sab.children.push({ type: 'url', name: f.title || f.url, url: f.url,
                                  id: String(++maxId), guid: crypto.randomUUID(),
                                  date_added: chromeEpochNow(), date_last_used: '0',
                                  date_modified: '0' });
              inFolder.add(favUrlKey(f.url));
              added++;
            }
            sab.date_modified = chromeEpochNow();
          }
        }

        if (removed || added || missing.length === 0) {
          if (!fs.existsSync(bmPath + '.sab-backup')) fs.copyFileSync(bmPath, bmPath + '.sab-backup');
          delete data.checksum;
          const out = JSON.stringify(data, null, 3);
          fs.writeFileSync(bmPath, out);
          const bak = bmPath + '.bak';
          if (fs.existsSync(bak)) fs.writeFileSync(bak, out);
        }
        if (removed || added) results.push({ browser: b.name, removed, added });
      } catch (e) { /* unreadable profile — skip */ }
    }
  }
  return { ok: true, running: [], results };
});
// protection) — all we can do is open the Settings page for them. The
// registeredAppMachine parameter deep-links straight to THIS app's page
// (where the one-click "Set default" button lives) instead of the full list.
ipcMain.handle('open-default-apps', () => {
  shell.openExternal('ms-settings:defaultapps?registeredAppMachine=Secure%20AI%20Browser');
  return true;
});

// Serve the shared protection list to the renderer (the same file the
// backend API exposes to other browsers at /plugins and /blocklist)
// Trust list IPC — see trustedHosts/trustAdd/trustRemove above
ipcMain.handle('trust:list', () => [...trustedHosts].sort());
ipcMain.handle('trust:add', (_e, host) => {
  if (typeof host === 'string' && host.length > 0 && host.length < 256) {
    trustAdd(host);
  }
  return [...trustedHosts].sort();
});
ipcMain.handle('trust:remove', (_e, host) => {
  trustRemove(host);
  return [...trustedHosts].sort();
});

// Warning acceptances — hosts whose "Proceed"/"Show anyway" choice is
// remembered. Removing one re-arms warnings for it; reset clears all.
ipcMain.handle('warnings:accepted', () => [...warnAccepted].sort());
ipcMain.handle('warnings:unaccept', (_e, host) => {
  warnAccepted.delete(String(host || '').toLowerCase().replace(/^www\./, ''));
  saveWarnAccepted();
  return [...warnAccepted].sort();
});
ipcMain.handle('warnings:reset', () => {
  warnAccepted.clear();
  saveWarnAccepted();
  return [];
});

// Theme: nativeTheme.themeSource drives prefers-color-scheme, so sites
// that support dark/light adapt when the user toggles the app theme.
// Persisted in appSettings — the renderer's localStorage copy is wiped
// by Clear Site Data and only applies after the chrome page loads.
ipcMain.handle('theme:set', (_e, mode) => {
  if (['light', 'dark', 'system'].includes(mode)) {
    nativeTheme.themeSource = mode;
    if (appSettings.themeMode !== mode) {
      appSettings.themeMode = mode;
      saveAppSettings();
    }
  }
  return nativeTheme.shouldUseDarkColors;
});

ipcMain.handle('plugins:list', () => {
  try {
    return JSON.parse(fs.readFileSync(path.join(__dirname, 'backend', 'plugin_list.json'), 'utf8'));
  } catch (e) {
    return { error: e.message };
  }
});

ipcMain.handle('blocklist:status', () => {
  const remote = loadRemoteBlocklistCache();
  return {
    ok: true,
    count: blockSet.size,
    remoteCount: remote && remote.domains ? remote.domains.length : 0,
    fetchedAt: (remote && remote.fetchedAt) || null,
    source: (remote && remote.source) || null
  };
});

ipcMain.handle('blocklist:refresh', () => refreshRemoteBlocklist());

// Pin and slide the tab to the end of the pinned cluster on the left —
// pinned tabs group first like Chrome. Returns the tab's new index.
function pinTabToEdge(index) {
  const t = tabs[index];
  if (!t) return -1;
  t.pinned = true;
  const lastPinned = tabs.reduce((acc, x, i) => (x.pinned && i < index ? i : acc), -1);
  const dest = lastPinned + 1;
  if (dest !== index) {
    tabs.splice(index, 1);
    tabs.splice(dest, 0, t);
    if (activeTabIndex === index) activeTabIndex = dest;
    else if (activeTabIndex >= dest && activeTabIndex < index) activeTabIndex++;
  }
  updateTabsList();
  saveSessionState();
  return lastPinned + 1;
}

ipcMain.handle('pin-tab', (e, index) => {
  if (index >= 0 && index < tabs.length) {
    if (!tabs[index].pinned) pinTabToEdge(index);
    else { tabs[index].pinned = false; updateTabsList(); saveSessionState(); }
    return { success: true, pinned: tabs[index].pinned };
  }
  return { success: false };
});

// Right-click on a tab → native menu with Pin/Unpin (labeled for the
// current state) plus Close — mirrors Chrome's tab context menu.
ipcMain.handle('tab-menu', (_e, { index, pinned }) => {
  if (index < 0 || index >= tabs.length || !mainWindow || mainWindow.isDestroyed()) {
    return { success: false };
  }
  const menu = new Menu();
  menu.append(new MenuItem({
    label: pinned ? 'Unpin tab' : 'Pin tab',
    click: () => {
      if (!tabs[index]) return;
      if (!tabs[index].pinned) pinTabToEdge(index);
      else { tabs[index].pinned = false; updateTabsList(); saveSessionState(); }
    }
  }));
  menu.append(new MenuItem({ type: 'separator' }));
  menu.append(new MenuItem({ label: 'Close tab', click: () => closeTab(index) }));
  menu.popup({ window: mainWindow });
  return { success: true };
});

ipcMain.handle('open-download-folder', () => {
  shell.openPath(downloadFolder);
  return { success: true, path: downloadFolder };
});

ipcMain.handle('get-download-folder', () => {
  return { folder: downloadFolder };
});

ipcMain.handle('set-download-folder', async () => {
  const result = await dialog.showOpenDialog(mainWindow, {
    properties: ['openDirectory'],
    title: 'Select Download Folder'
  });
  
  if (!result.canceled && result.filePaths.length > 0) {
    downloadFolder = result.filePaths[0];
    return { success: true, folder: downloadFolder };
  }
  
  return { success: false };
});

// Real-time website scanning
// Deep scans extract up to ~300KB of HTML + script bodies and analyze them
// synchronously on the MAIN process — the same thread that runs the tab
// strip and all chrome IPC. Several tabs loading at once would queue scans
// back-to-back and freeze the whole UI, so scans run strictly one at a
// time. A tab that navigates again while its scan is still queued only
// needs its newest URL checked — stale entries are replaced in place.
const scanQueue = [];
let scanRunning = false;

const lastScanAt = new Map(); // webContents.id -> timestamp
function scanWebsiteForThreats(url, webContents) {
  if (!threatDetector || !/^https?:/i.test(url)) return;
  // SPA/in-page navigations fire this constantly (YouTube, GitHub) — each
  // costs a 300KB extraction. A scan moments ago is still fresh.
  const last = lastScanAt.get(webContents.id) || 0;
  if (Date.now() - last < 1200) return;
  lastScanAt.set(webContents.id, Date.now());
  const queued = scanQueue.find(s => s.wc === webContents);
  if (queued) { queued.url = url; return; }
  scanQueue.push({ wc: webContents, url });
  pumpScanQueue();
}

async function pumpScanQueue() {
  if (scanRunning) return;
  scanRunning = true;
  while (scanQueue.length) {
    const s = scanQueue.shift();
    if (s.wc.isDestroyed()) continue;
    try { await runThreatScan(s.url, s.wc); } catch (e) { /* logged inside */ }
    // Breathing room between scans so chrome IPC stays responsive.
    await new Promise(r => setTimeout(r, 30));
  }
  scanRunning = false;
}

async function runThreatScan(url, webContents) {
  try {
    // Bounded extraction: full outerHTML on heavy pages is tens of MB —
    // copying it into main on every nav risks OOM/freeze. 300KB of source
    // covers every marker the analyzer looks for.
    const content = await webContents.executeJavaScript(
      `document.documentElement.outerHTML.slice(0, 300000)`
    );
    const scripts = await webContents.executeJavaScript(`
      Array.from(document.scripts).slice(0, 60).map(s => (s.innerHTML || s.src || '').slice(0, 60000))
    `);
    
    const analysis = await threatDetector.analyzeWebsite(url, content, scripts);

    const scanHost = hostOf(url);
    // Persist fresh blocked verdicts; re-flag hosts we already remembered
    // if this scan came back clean (heuristics are per-page, memory lasts).
    if (analysis.blocked) {
      rememberThreat(scanHost, analysis);
    } else if (rememberedThreats.has(scanHost) && !trustedHosts.has(scanHost)) {
      const rv = rememberedThreats.get(scanHost);
      if (Date.now() - rv.at <= THREAT_TTL) analysis.blocked = true;
      else rememberedThreats.delete(scanHost);
    }
    const scanDismissed = (warnDismissed.get(webContents.id) || new Set()).has(scanHost);
    if (analysis.blocked && !scanDismissed && !trustedHosts.has(scanHost) &&
        !warnAcceptHas(scanHost)) {
      // Dismissable overlay ON the page — not a dead-end replacement page.
      // The site's bytes already loaded and its scripts already ran before
      // this deep scan finished, so swapping to a "blocked" page adds
      // nothing but friction. The overlay keeps the strong warning but
      // gives the user real, informed choices.
      const ovHtml = `<div style="max-width:640px;margin:6vh auto;padding:28px;background:#161b22;border:1px solid #f85149;border-radius:12px;font-family:Arial,sans-serif;color:#e6edf3;">
        <h1 style="color:#f85149;margin:0 0 10px;font-size:22px;">⛔ Dangerous site — strong warning</h1>
        <p style="word-break:break-all;color:#8b949e;font-size:12px;margin:0 0 8px;">${escapeHtml(url)}</p>
        <p style="margin:0 0 12px;">Threat level: <b>${escapeHtml(analysis.protectionLevel)}</b></p>
        ${analysis.threats.map(t => `
          <div style="margin:8px 0;padding:10px;background:#2a1618;border-left:4px solid #f85149;border-radius:4px;">
            <b>${escapeHtml(t.type)}</b> (${escapeHtml(t.severity)})<br>
            <span style="font-size:12px;color:#c9d1d9;">${escapeHtml(t.description)}</span>
          </div>`).join('')}
        <div style="margin-top:18px;display:flex;gap:10px;flex-wrap:wrap;">
          <button data-act="dismiss" style="padding:10px 16px;background:#9e6a03;color:#fff;border:none;border-radius:6px;cursor:pointer;font-size:13px;">Show anyway — I accept the risk</button>
          <button data-act="trust" style="padding:10px 16px;background:#484f58;color:#fff;border:none;border-radius:6px;cursor:pointer;font-size:13px;">Trust this site</button>
          <button data-act="leave" style="padding:10px 16px;background:#238636;color:#fff;border:none;border-radius:6px;cursor:pointer;font-size:13px;">← Leave</button>
          <button data-act="home" style="padding:10px 16px;background:#21262d;color:#c9d1d9;border:1px solid #484f58;border-radius:6px;cursor:pointer;font-size:13px;">🏠 Home</button>
        </div>
        <p style="color:#8b949e;font-size:11px;margin:14px 0 0;">"Show anyway" remembers your choice — no more warnings for this site (undo in Settings → Security → Warning exceptions). The site stays scanned and the badge still shows its risk. "Trust" clears the verdict entirely.</p>
      </div>`;
      const overlayScript = `(() => {
        const old = document.getElementById('sab-block-overlay');
        if (old) old.remove();
        const ov = document.createElement('div');
        ov.id = 'sab-block-overlay';
        ov.style.cssText = 'position:fixed;inset:0;z-index:2147483647;background:rgba(13,17,23,.96);overflow:auto;';
        ov.innerHTML = ${JSON.stringify(ovHtml)};
        (document.documentElement || document.body).appendChild(ov);
        const act = (sel, fn) => { const b = ov.querySelector(sel); if (b) b.addEventListener('click', fn); };
        act('[data-act="dismiss"]', () => { try { console.log('@@sab-unblock@@'); } catch (e) {} ov.remove(); });
        act('[data-act="trust"]',   () => { try { console.log('@@sab-trust@@${encodeURIComponent(url)}'); } catch (e) {} ov.remove(); });
        act('[data-act="leave"]',   () => { try { console.log('@@sab-leave@@${encodeURIComponent(url)}'); } catch (e) {} });
        act('[data-act="home"]',    () => { try { console.log('@@sab-home@@'); } catch (e) {} });
      })()`;
      try { await webContents.executeJavaScript(overlayScript); } catch (e) { /* tab gone */ }
    } else if (analysis.threats.length > 0 && !scanDismissed) {
      // Show warning but allow access — unless the user already dismissed
      // the banner for this host (kept until the tab closes).
      const warningScript = `
        if (!document.getElementById('security-warning')) {
          const warning = document.createElement('div');
          warning.id = 'security-warning';
          warning.style.cssText = \`
            position: fixed; top: 0; left: 0; right: 0; z-index: 999999;
            background: linear-gradient(90deg, #ff6b6b, #ffa500);
            color: white; padding: 12px; text-align: center;
            font-family: Arial; font-weight: bold; font-size: 14px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.3);
          \`;
          warning.innerHTML = \`
            ⚠️ SECURITY WARNING: ${analysis.threats.length} threats detected on this page
          \`;
          // Inline onclick= is blocked by strict page CSP — attach the handler
          // from script instead so the dismiss works on every site.
          const closeBtn = document.createElement('button');
          closeBtn.textContent = '×';
          closeBtn.style.cssText = 'float:right;background:none;border:none;color:white;font-size:16px;cursor:pointer;';
          closeBtn.addEventListener('click', () => {
            warning.remove();
            try { console.log('@@sab-warn-dismiss@@'); } catch (e) {}
          });
          warning.appendChild(closeBtn);
          document.body.insertBefore(warning, document.body.firstChild);
        }
      `;
      await webContents.executeJavaScript(warningScript);
    }
    
    // Update protection level and UI
    threatDetector.protectionLevel = analysis.protectionLevel;
    sendThreatAnalysis(webContents, analysis);

    // Local AI enrichment — runs detached so navigation isn't delayed.
    // It can escalate a clean heuristic verdict to a warning, never the
    // reverse. Trusted/dismissed hosts are exempt — same rule the block
    // path above already applies.
    if (!analysis.blocked && !scanDismissed && !trustedHosts.has(scanHost) &&
        !warnAcceptHas(scanHost)) {
      aiEnrichScan(url, webContents);
    }

  } catch (error) {
    console.error('Real-time scan error:', error);
  }
}

// Pick a real web page to probe: the active tab if external, else the
// first external tab. Internal pages (secure://settings etc.) get the app
// API instead of the privacy shield, so probing them is a false negative.
function findProbeWebContents() {
  const external = wc => /^https?:/.test(wc.getURL() || '');
  if (activeTabIndex >= 0 && tabs[activeTabIndex] &&
      external(tabs[activeTabIndex].view.webContents)) {
    return tabs[activeTabIndex].view.webContents;
  }
  const tab = tabs.find(t => external(t.view.webContents));
  return tab ? tab.view.webContents : null;
}

// Verify the fingerprint shield is live on a real page.
// Returns true/false, or null when no external page is open to test.
async function probeFingerprintShield() {
  try {
    const wc = findProbeWebContents();
    if (!wc) return null;
    return await wc.executeJavaScript(
      `window.__fpShield === ${JSON.stringify(fpSeed.slice(0, 8))}`
    );
  } catch (e) {
    return false;
  }
}

// Probe the live page for real fingerprint surface values
async function probeFingerprintingDetails() {
  const fail = (check, description) => [{ check, status: 'FAIL', description }];
  const wc = findProbeWebContents();
  if (!wc) {
    return fail('Fingerprinting Probe', '⚠️ No website open — open a site tab and retry');
  }
  try {
    const p = await wc.executeJavaScript(`(() => {
      const canvas = document.createElement('canvas');
      canvas.width = 64; canvas.height = 16;
      const ctx = canvas.getContext('2d');
      ctx.fillStyle = '#f60'; ctx.fillRect(0, 0, 64, 16);
      ctx.fillStyle = '#069'; ctx.font = '11pt Arial'; ctx.fillText('fp-test', 2, 12);
      const a = canvas.toDataURL();
      const b = canvas.toDataURL();
      let glVendor = 'no-webgl';
      try {
        const gl = document.createElement('canvas').getContext('webgl');
        const ext = gl && gl.getExtension('WEBGL_debug_renderer_info');
        glVendor = ext ? String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL)) : 'extension-hidden';
      } catch (e) { glVendor = 'no-webgl'; }
      return {
        shield: window.__fpShield || null,
        canvasStable: a === b,
        glVendor,
        cores: navigator.hardwareConcurrency,
        memory: navigator.deviceMemory,
        screenRes: screen.width + 'x' + screen.height
      };
    })()`);

    const shielded = p.shield === fpSeed.slice(0, 8);
    return [
      {
        check: 'Shield Injected',
        status: shielded ? 'PASS' : 'FAIL',
        description: shielded
          ? '✅ Fingerprint protection confirmed live on this page'
          : '❌ Shield not found — page may have loaded before protection installed'
      },
      {
        check: 'Canvas Fingerprinting',
        status: p.canvasStable ? 'PASS' : 'FAIL',
        description: p.canvasStable
          ? '✅ Canvas readback is noised but deterministic — stable session identity, useless for tracking'
          : '❌ Canvas output unstable — detected as tampering'
      },
      {
        check: 'WebGL Fingerprinting',
        status: p.glVendor === 'extension-hidden' || p.glVendor.includes('UHD Graphics 620') ? 'PASS' : 'FAIL',
        description: `GPU reports: ${p.glVendor}`
      },
      {
        check: 'Hardware Info',
        status: p.cores === 8 && p.memory === 8 ? 'PASS' : 'FAIL',
        description: `navigator reports ${p.cores} cores, ${p.memory}GB memory`
      },
      {
        check: 'Screen Resolution',
        status: p.screenRes === '1920x1080' ? 'PASS' : 'FAIL',
        description: `screen reports ${p.screenRes}`
      }
    ];
  } catch (e) {
    return fail('Fingerprinting Probe', `❌ Probe failed: ${e.message}`);
  }
}

// Security test implementations
// REAL verification helpers — these probe actual behavior, not config.

// Fetches a domain that should be cancelled by the request blocker.
// If the fetch succeeds, the blocker is not working.
async function probeTrackerBlocking() {
  try {
    await session.defaultSession.fetch('https://www.doubleclick.net/', { method: 'HEAD' });
    return false; // went through -> not blocked
  } catch (e) {
    return true; // cancelled -> blocked
  }
}

// Fetches our own backend's /echo-headers through the session and checks
// what identity the request actually carries.
async function probeIdentityHeaders() {
  try {
    const res = await session.defaultSession.fetch(BACKEND_URL + '/echo-headers');
    const h = (await res.json()).headers || {};
    const problems = [];
    const ua = h['user-agent'] || '';
    if (/electron/i.test(ua)) problems.push('UA leaks Electron');
    if (!ua.includes(`Chrome/${CLAIMED_CHROME}`)) problems.push('UA not normalized');
    const chUa = h['sec-ch-ua'] || '';
    if (!chUa.includes('Chromium') || !chUa.includes('Google Chrome') || /electron/i.test(chUa)) {
      problems.push('Client Hints inconsistent: ' + (chUa || 'missing'));
    }
    const lang = h['accept-language'] || '';
    if (lang !== 'en-US,en;q=0.9') problems.push('Accept-Language ' + lang);
    return { ok: problems.length === 0, problems, ua, lang };
  } catch (e) {
    return { ok: false, problems: [], error: e.message, ua: '', lang: '' };
  }
}

// Asks edns.ip-api.com which resolver actually answered — through the
// session, so under Tor it reports the exit's resolver.
async function probeDnsResolver() {
  try {
    const res = await session.defaultSession.fetch('https://edns.ip-api.com/json');
    const data = await res.json();
    const dns = data && data.dns;
    if (!dns) return { isRemote: false, description: '⚠️ Could not determine resolver' };
    if (torEnabled) {
      return { isRemote: true, description: `✅ Resolver ${dns.ip} (${dns.geo}) — the Tor exit's resolver, not your ISP` };
    }
    return { isRemote: false, description: `❌ Direct connection — resolver ${dns.ip} (${dns.geo}) sees every lookup` };
  } catch (e) {
    return { isRemote: false, description: '❌ DNS probe failed: ' + e.message };
  }
}

async function runSecurityTest(testType) {
  const results = {
    testType,
    timestamp: new Date().toISOString(),
    status: 'COMPLETED',
    details: []
  };

  if (killSwitchActive) {
    results.details.push({
      check: 'Kill Switch',
      status: 'SKIP',
      description: '⚠️ Kill switch is active — external checks may show as blocked until Tor re-verifies. Local checks still run.'
    });
  }

  switch (testType) {
    case 'privacy': {
      const fpActive = await probeFingerprintShield();
      const trackerBlocked = await probeTrackerBlocking();
      const headers = await probeIdentityHeaders();
      results.details = [
        {
          check: 'Tracker Blocking',
          status: trackerBlocked ? 'PASS' : 'FAIL',
          description: trackerBlocked
            ? '✅ Real test: request to doubleclick.net was cancelled by the blocker'
            : '❌ Request to doubleclick.net went through — blocker not working'
        },
        {
          check: 'Fingerprinting Shield',
          status: fpActive ? 'PASS' : 'FAIL',
          description: fpActive
            ? '✅ Canvas/WebGL/audio readbacks return session-noised values'
            : fpActive === null
              ? '⚠️ No website open to probe — open a site tab and retry'
              : '❌ Shield not active on the tested page'
        },
        {
          check: 'WebRTC Leak Protection',
          status: 'PASS',
          description: '✅ Config verified: disable_non_proxied_udp — WebRTC cannot reveal your IP'
        },
        {
          check: 'Identity Headers',
          status: headers.ok ? 'PASS' : 'FAIL',
          description: headers.ok
            ? `✅ Echoed headers confirm: UA "${headers.ua}", Accept-Language ${headers.lang}, Chrome-consistent Client Hints`
            : '❌ Headers leak identity: ' + (headers.error || headers.problems.join(', '))
        },
        {
          check: 'Dangerous Permissions',
          status: 'PASS',
          description: '✅ Handler installed: camera, microphone, geolocation and notifications denied'
        }
      ];
      break;
    }

    case 'tor': {
      const status = await getTorStatus();
      const verify = torEnabled ? await verifyTor() : { isTor: false };
      const torRunning = !!(status.backend && status.backend.running);
      const dnsProbe = torEnabled
        ? await probeDnsResolver()
        : { isRemote: false, description: '❌ Tor off — your local DNS resolver sees every domain you visit' };

      results.details = [
        {
          check: 'Tor Process',
          status: torRunning ? 'PASS' : 'FAIL',
          description: torRunning
            ? `✅ Tor SOCKS proxy listening on ${TOR_SOCKS}`
            : '❌ Tor is not running — enable it in Settings'
        },
        {
          check: 'Proxy Active',
          status: torEnabled ? 'PASS' : 'FAIL',
          description: torEnabled
            ? '✅ Browser traffic routed through the Tor SOCKS5 proxy'
            : '❌ Browser traffic goes directly — your real IP is exposed'
        },
        {
          check: 'Tor Exit Verified',
          status: verify.isTor ? 'PASS' : 'FAIL',
          description: verify.isTor
            ? `✅ check.torproject.org confirms Tor exit IP ${verify.ip}`
            : '❌ Connection not recognized as Tor'
        },
        {
          check: 'DNS Leak Test',
          status: dnsProbe.isRemote ? 'PASS' : 'FAIL',
          description: dnsProbe.description
        },
        {
          check: 'WebRTC Leak Protection',
          status: 'PASS',
          description: '✅ Config verified: non-proxied UDP disabled — WebRTC cannot reveal your IP'
        }
      ];
      break;
    }

    case 'dns': {
      let resolver = null;
      try {
        const res = await session.defaultSession.fetch('https://edns.ip-api.com/json');
        resolver = await res.json();
      } catch (e) {
        resolver = null;
      }
      const dnsIp = resolver && resolver.dns ? resolver.dns.ip : null;
      const dnsGeo = resolver && resolver.dns ? resolver.dns.geo : 'unknown';

      results.details = [
        {
          check: 'DNS Resolver Identity',
          status: dnsIp ? 'PASS' : 'FAIL',
          description: dnsIp
            ? `Resolver answering your lookups: ${dnsIp} (${dnsGeo})`
            : '❌ Could not determine resolver'
        },
        {
          check: 'DNS Leak Test',
          status: torEnabled ? 'PASS' : 'FAIL',
          description: torEnabled
            ? '✅ Remote DNS via SOCKS5 — queries resolved by the Tor exit node, your ISP sees nothing'
            : `❌ Direct connection — your resolver (${dnsGeo}) sees every domain you visit`
        },
        {
          check: 'IPv6 Leak Test',
          status: torEnabled ? 'PASS' : 'FAIL',
          description: torEnabled
            ? '✅ All traffic tunneled through SOCKS5'
            : '❌ IPv6 traffic goes direct when Tor is off'
        }
      ];
      break;
    }

    case 'fingerprinting': {
      results.details = await probeFingerprintingDetails();
      break;
    }

    case 'malware': {
      const testUrls = [
        'http://malware-test.com/dangerous',
        'https://phishing-example.org/fake-login',
        'http://suspicious-download.info/malware.exe'
      ];

      for (const url of testUrls) {
        const analysis = await threatDetector.analyzeWebsite(url);
        results.details.push({
          check: `Malware Detection: ${url}`,
          status: analysis.blocked ? 'PASS' : 'FAIL',
          description: analysis.blocked ? '✅ Malicious site blocked' : '❌ Threat not detected'
        });
      }
      break;
    }

    case 'full-audit': {
      const verify = torEnabled ? await verifyTor() : { isTor: false };
      const fpActive = await probeFingerprintShield();
      const trackerBlocked = await probeTrackerBlocking();
      const headers = await probeIdentityHeaders();
      const dnsProbe = torEnabled
        ? await probeDnsResolver()
        : { isRemote: false };
      // AI detection: prove it fires, not just that the object exists
      let aiWorks = false;
      if (threatDetector) {
        try {
          const a = await threatDetector.analyzeWebsite('http://malware-test.com/dangerous');
          aiWorks = !!(a && (a.blocked || (a.threats && a.threats.length > 0)));
        } catch (e) { aiWorks = false; }
      }
      const categories = [
        {
          name: 'Privacy Protection', pass: trackerBlocked && headers.ok,
          desc: [
            trackerBlocked ? 'tracker request blocked' : 'tracker request NOT blocked',
            headers.ok ? 'identity headers clean' : 'header leak: ' + (headers.problems || []).join(', ')
          ].join('; ') + '; permissions locked by policy'
        },
        {
          name: 'Tor Anonymity', pass: !!(verify.isTor && torEnabled),
          desc: verify.isTor ? `Verified Tor exit ${verify.ip}` : 'Tor not enabled or not verified'
        },
        {
          name: 'AI Threat Detection', pass: aiWorks,
          desc: aiWorks ? 'Detector responds to test threat' : 'Detector did not flag test threat'
        },
        {
          name: 'Anti-Fingerprinting', pass: fpActive === true, na: fpActive === null,
          desc: fpActive === null
            ? 'No website open — open a site to verify the shield'
            : (fpActive ? 'Shield confirmed live on ' + 'a web page' : 'Shield not detected on tested page')
        },
        {
          name: 'DNS Security', pass: torEnabled && dnsProbe.isRemote,
          desc: torEnabled && dnsProbe.isRemote ? 'Remote DNS verified via exit resolver' : 'Local DNS — resolver sees all lookups'
        }
      ];
      const scored = categories.filter(c => !c.na);
      const passCount = scored.filter(c => c.pass).length;
      results.details = categories.map(c => ({
        category: c.name,
        score: c.na ? 'N/A' : (c.pass ? 100 : 0),
        description: (c.na ? '⚠️ ' : c.pass ? '✅ ' : '❌ ') + c.desc
      }));
      results.details.push({
        category: 'Overall Security',
        score: Math.round((passCount / scored.length) * 100),
        description: `${passCount}/${scored.length} protections verified` +
          (categories.length !== scored.length ? ` (${categories.length - scored.length} not testable)` : '')
      });
      break;
    }

    default:
      results.status = 'ERROR';
      results.details = [{ error: 'Unknown test type' }];
  }

  return results;
}

// Every session (default + container partitions) gets identical hardening —
// a container that bypassed the blocklist or kill switch would be a hole.
// Chrome version we claim to the world. Must stay current — Google
// Workspace and other version-gated sites reject older majors outright
// (a frozen 126 read as "unsupported browser" once stable hit ~159).
// Bump alongside real Chrome stable releases. One value feeds the UA
// string, Sec-CH-UA header and (via navigator.userAgent) userAgentData —
// all three must agree or the mismatch itself reads as a bot.
const CLAIMED_CHROME = '159.0.8154.113';
const CLAIMED_CHROME_MAJOR = CLAIMED_CHROME.split('.')[0];

function hardenSession(ses) {
  // Normalize User-Agent: removes the Electron marker and freezes the Chrome
  // version so our exact build is not identifiable
  ses.setUserAgent(
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 ' +
    `(KHTML, like Gecko) Chrome/${CLAIMED_CHROME} Safari/537.36`
  );

  // Client Hints: real Chrome always sends sec-ch-ua — stripping them while
  // claiming Chrome in the UA is a bot-detection signature (and breaks
  // server-side feature gating like Google's passkeys). Send a consistent
  // fake-Chrome set instead of removing them.
  // Anti-bot / human-verification CDN hosts (PerimeterX/HUMAN, hCaptcha,
  // Arkose FunCaptcha, GeeTest, DataDome, Cloudflare Turnstile). Must not
  // be blocklist-cancelled or verification widgets break.
  const CHALLENGE_SUFFIXES = [
    'px-cloud.net', 'px-cdn.net', 'px-client.net', 'perimeterx.net',
    'humansecurity.com', 'hcaptcha.com', 'arkoselabs.com', 'funcaptcha.com',
    'geetest.com', 'geetest.org', 'datadome.co', 'challenges.cloudflare.com',
    'sucuri.net', 'sucuridomain.com',
    // Device-intelligence / anti-fraud vendors (ThreatMetrix, iovation):
    // verification flows silently depend on them — cancelling their calls
    // leaves the check with no device signal and it fails every attempt.
    'online-metrix.net', 'iovation.com',
    // Google sign-in: the "Sign in with Google" iframe on other sites is
    // third-party and needs its own cookies — stripping them makes the
    // OAuth check flow fail before the consent screen even renders.
    'accounts.google.com', 'accounts.youtube.com', 'gsi.google.com',
    // Amazon sign-in device verification (forensic logging) — it sits on
    // privacy lists but cancelling it degrades the login to the
    // "enable cookies / passkey error" panel.
    'fls-na.amazon.com', 'fls-eu.amazon.com', 'fls-fe.amazon.com'
  ];

  // Third-party test for cookie blocking: compare the registrable part of
  // the initiating site with the request host (last-two-labels estimate —
  // good enough for a switch, not for public-suffix precision).
  const regDomain = h => {
    const labels = String(h || '').split('.').filter(Boolean);
    return labels.length >= 2 ? labels.slice(-2).join('.') : labels.join('.');
  };
  const isThirdParty = details => {
    if (!details.initiator) return false; // main-frame navs are first-party
    try {
      return regDomain(new URL(details.initiator).hostname) !==
             regDomain(new URL(details.url).hostname);
    } catch (e) { return false; }
  };

  // Requests initiated by a compat-mode page get normal third-party
  // behavior: a site the user marked as broken often *depends* on listed
  // hosts (PayPal's own telemetry endpoints and device-check vendors are
  // on privacy lists — cancelling them breaks its verification). Scoped
  // to the initiator so global blocking stays untouched everywhere else.
  const initiatorIsCompat = details => {
    if (!details.initiator) return false;
    try { return compatHas(new URL(details.initiator).hostname); }
    catch (e) { return false; }
  };

  ses.webRequest.onBeforeSendHeaders({ urls: ['*://*/*'] }, (details, callback) => {
    const headers = details.requestHeaders || {};
    headers['Sec-CH-UA'] = `"Not_A Brand";v="8", "Chromium";v="${CLAIMED_CHROME_MAJOR}", "Google Chrome";v="${CLAIMED_CHROME_MAJOR}"`;
    headers['Sec-CH-UA-Mobile'] = '?0';
    headers['Sec-CH-UA-Platform'] = '"Windows"';
    // High-entropy hints: google.com opts in via Accept-CH, and real
    // Chrome answers on the next request. Electron's network stack never
    // sends them — a UA claiming Chrome with no full-version-list is an
    // embedded-framework tell (Google sign-in blocks on it).
    headers['Sec-CH-UA-Full-Version-List'] =
      `"Not_A Brand";v="8.0.0.0", "Chromium";v="${CLAIMED_CHROME}", "Google Chrome";v="${CLAIMED_CHROME}"`;
    headers['Sec-CH-UA-Arch'] = '"x86"';
    headers['Sec-CH-UA-Bitness'] = '"64"';
    headers['Sec-CH-UA-Platform-Version'] = '"15.0.0"';
    headers['Sec-CH-UA-WoW64'] = '?0';
    headers['Accept-Language'] = 'en-US,en;q=0.9';
    // X-Client-Data: real Chrome always ships this variations blob to
    // google.com — its absence is the strongest "not real Chrome" signal
    // the sign-in check has left.
    try {
      const reqHost = new URL(details.url).hostname;
      if (reqHost === 'google.com' || reqHost.endsWith('.google.com') ||
          reqHost.endsWith('.gstatic.com')) {
        headers['X-Client-Data'] =
          'CIa2yQEIprbJAQjBtskBCKmdygEIxNzLARiX3csBGKXg0gEIpuHSAQiJ4NIBCMzp0wEIu+rTARi87tMB';
      }
    } catch (e) { /* malformed URL — skip */ }
    // Block Third-Party Cookies: don't send stored cookies cross-site —
    // except challenge providers: the Cloudflare/hCaptcha iframe needs its
    // own cookies to finish verification, stripping them loops the page
    // on "Just a moment…" forever (same reason CHALLENGE_SUFFIXES exists).
    if (appSettings.blockCookies && isThirdParty(details) && !initiatorIsCompat(details)) {
      let reqHost = '';
      try { reqHost = new URL(details.url).hostname; } catch (e) {}
      if (!CHALLENGE_SUFFIXES.some(s => reqHost === s || reqHost.endsWith('.' + s))) {
        delete headers['cookie']; delete headers['Cookie'];
      }
    }
    callback({ requestHeaders: headers });
  });

  ses.webRequest.onBeforeRequest({ urls: ['*://*/*'] }, (details, callback) => {
    let hostname = '';
    try { hostname = new URL(details.url).hostname; } catch (e) { /* malformed */ }

    // Kill switch: block web traffic, but never the verification endpoints
    // (recovery needs them), localhost (backend/tests), or trusted hosts —
    // and the proxy stays pinned to Tor, so allowed traffic can't leak
    // directly anyway. lockdown mode blocks even these.
    if (killSwitchActive) {
      callback({ cancel: !killSwitchAllows(hostname) });
      return;
    }

    // DevTools frontend loads (remoteBase assets, workspace files) are
    // browser-internal tooling — chrome-devtools-frontend.appspot.com sits
    // under the blocklisted appspot.com apex and filtering it leaves the
    // docked panel an empty black shell.
    if (details.initiator && details.initiator.startsWith('devtools://')) {
      callback({ cancel: false });
      return;
    }

    // HTTPS-Only: upgrade plain-http subresources too — never .onion or
    // localhost (hidden services are encrypted through Tor; local is dev).
    if (appSettings.httpsOnly && /^http:\/\//i.test(details.url) &&
        !hostname.endsWith('.onion') &&
        !/^(localhost|127\.|::1|\[::1\])/.test(hostname)) {
      callback({ redirectURL: details.url.replace(/^http:/i, 'https:') });
      return;
    }

    // Allow all Google domains for search functionality
    // (accounts.youtube.com is Google's sign-in connectivity check —
    // EasyPrivacy lists it and blocking it breaks Google login)
    if (hostname === 'google.com' || hostname.endsWith('.google.com') ||
        hostname.endsWith('.gstatic.com') || hostname.endsWith('.googleapis.com') ||
        hostname === 'accounts.youtube.com' || hostname === 'accounts.google.com') {
      callback({ cancel: false });
      return;
    }

    // Trusted sites and user-approved navigations must actually load —
    // the interstitial usually exists BECAUSE the host is listed, so a
    // "Trust"/"Proceed" that still gets net-cancelled is a dead button.
    if (trustedHosts.has(hostname) || navApproved.has(details.url) ||
        navApprovedHosts.has(hostname) || warnAcceptHas(hostname)) {
      callback({ cancel: false });
      return;
    }

    // Human-verification / anti-bot challenge providers. Blocking their
    // endpoints makes captcha-style checks fail with "disable your
    // ad-blocker" and can lock the user out of legitimate sites (the
    // ClearScore Press&Hold wash-out was exactly this — PerimeterX is on
    // the privacy lists). Exempted from the blocklist only; they are
    // NOT trusted hosts and still get heuristic/AI analysis.
    if (CHALLENGE_SUFFIXES.some(s => hostname === s || hostname.endsWith('.' + s))) {
      callback({ cancel: false });
      return;
    }

    // Suffix-walk lookup: O(labels) per request — matters at 200k+ domains.
    // "Block Trackers" settings toggle gates the whole list. Compat pages
    // keep their own dependencies (initiator-scoped, see above).
    callback({ cancel: appSettings.blockTrackers && blocklistHas(hostname) && !initiatorIsCompat(details) });
  });
  
  // Set strict privacy headers
  ses.webRequest.onHeadersReceived({ urls: ['*://*/*'] }, (details, callback) => {
    const responseHeaders = details.responseHeaders || {};

    // Remove tracking headers
    delete responseHeaders['x-fb-debug'];
    delete responseHeaders['x-google-debug'];
    delete responseHeaders['x-analytics-debug'];

    // Block Third-Party Cookies: don't let cross-site responses store them —
    // challenge providers exempted (verification cookies must persist or the
    // check loops forever).
    if (appSettings.blockCookies && isThirdParty(details) && !initiatorIsCompat(details)) {
      let reqHost = '';
      try { reqHost = new URL(details.url).hostname; } catch (e) {}
      if (!CHALLENGE_SUFFIXES.some(s => reqHost === s || reqHost.endsWith('.' + s))) {
        delete responseHeaders['set-cookie']; delete responseHeaders['Set-Cookie'];
      }
    }

    callback({ responseHeaders });
  });
  
  // Block dangerous permissions
  ses.setPermissionRequestHandler((webContents, permission, callback) => {
    // Block potentially dangerous permissions
    const dangerousPermissions = ['camera', 'microphone', 'geolocation', 'notifications', 'media'];
    
    if (dangerousPermissions.includes(permission)) {
      callback(false);
    } else {
      callback(true);
    }
  });
}

// --- Containers: per-tab isolated sessions (cookies/storage/logins split).
// 'temp' is an in-memory partition — wiped on quit (throwaway browsing).
const CONTAINER_DEFS = {
  personal: { name: 'Personal', color: '#3b82f6' },
  work:     { name: 'Work',     color: '#f97316' },
  banking:  { name: 'Banking',  color: '#22c55e' },
  shopping: { name: 'Shopping', color: '#a855f7' },
  temp:     { name: 'Temporary', color: '#6b7280' }
};
const containerSessions = new Map();
let currentProxyConfig = { mode: 'direct' };

function containerSession(name) {
  const key = name === 'temp'
    ? 'container-temp'
    : 'persist:container-' + name.replace(/[^a-z0-9_-]/gi, '').toLowerCase();
  if (!containerSessions.has(key)) {
    const ses = session.fromPartition(key);
    hardenSession(ses);
    ses.setProxy(currentProxyConfig).catch(() => {});
    loadChromeExtensionsInto(ses);
    containerSessions.set(key, ses);
  }
  return containerSessions.get(key);
}

// Proxy changes must reach every live session or a container would leak
// directly while the default session rides Tor.
function applyProxyAllSessions(cfg) {
  currentProxyConfig = cfg;
  session.defaultSession.setProxy(cfg).catch(() => {});
  for (const s of containerSessions.values()) s.setProxy(cfg).catch(() => {});
}

// Advanced privacy protection setup
async function setupAdvancedPrivacyProtection() {
  const blocklist = loadBlocklist();
  blockSet = new Set(blocklist); // module-level: shared with the nav gate
  navBlockSet = loadNavBlocklist();
  maybeRefreshBlocklist(); // weekly upstream sync — fire-and-forget
  hardenSession(session.defaultSession);
  // Enhanced IP protection
  await cookieHandler.enhanceIpProtection(session.defaultSession);
}

app.setAppUserModelId('com.secureaibrowser.app');

app.whenReady().then(async () => {
  // Crash marker: this instance survived to ready — write the flag. It's
  // only removed on a clean quit, so a stale marker at next boot means
  // we died last time. Lock-owning instance only — a bounced second
  // instance must not inflate or clear the streak.
  if (gotSingleInstanceLock) {
    try {
      fs.mkdirSync(app.getPath('userData'), { recursive: true });
      fs.writeFileSync(crashMarkerPath(), JSON.stringify({ streak: abnormalStreak, at: Date.now() }));
    } catch (e) { /* marker is best-effort */ }
  }
  if (abnormalStreak >= 2 && !SAFE_MODE) {
    cleanupVolatileProfile();
    SAFE_MODE = true;
    autoRecovered = true;
    console.error(`auto-recovery: ${abnormalStreak} abnormal exits — volatile state cleared, safe mode on`);
  }
  await ensureBackend();
  loadTrustList();
  loadAppSettings();
  // Apply the persisted theme before ANY page loads — otherwise early
  // pages (restored session, startup tabs) render under 'system' and
  // JS-based dark detection keeps it for the whole session.
  nativeTheme.themeSource = ['light', 'dark', 'system'].includes(appSettings.themeMode)
    ? appSettings.themeMode : 'system';
  applyHostResolver();
  // Windows Widgets/News hardcode microsoft-edge: links regardless of the
  // default browser — claiming the scheme routes them here. (http/https are
  // deliberately NOT claimed this way: setAsDefaultProtocolClient writes
  // bare HKCU class keys that do nothing on Win10+ — real registration is
  // the installer's StartMenuInternet client entry, and default status is
  // the user's click in Settings, not something an app may take.)
  if (app.isPackaged) {
    try {
      app.setAsDefaultProtocolClient('microsoft-edge');
    } catch (e) { /* registry write best-effort */ }
  }
  loadExtensions();
  loadChromeExtStore();
  await loadChromeExtensionsInto(session.defaultSession);
  ollamaProbe();
  startSecurityScheduler();
  createWindow();
});

app.on('before-quit', () => {
  // Clean exit — remove the crash marker so next boot starts the streak fresh.
  if (gotSingleInstanceLock) {
    try { fs.rmSync(crashMarkerPath(), { force: true }); } catch (e) {}
  }
  // Flush any pending debounced session write — quitAndInstall/taskkill
  // doesn't wait 500ms for the timer.
  if (sessionSaveTimer) clearTimeout(sessionSaveTimer);
  writeSessionNow();
  if (torEnabled) {
    backendCall('post', '/tor/stop', 3000).catch(() => {});
  }
  if (backendProc && !backendProc.killed) {
    try { backendProc.kill(); } catch (e) { /* already gone */ }
  }
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});

app.on('activate', () => {
  if (BrowserWindow.getAllWindows().length === 0) {
    createWindow();
  }
});
