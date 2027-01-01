/**
 * Privacy preload for EXTERNAL websites.
 * Self-contained: sandboxed preloads cannot require local files.
 * Runs at document-start in the isolated world; webFrame.executeJavaScript
 * pushes the shield into the main world before page scripts run.
 * Exposes no application API to the page.
 */
const { webFrame, ipcRenderer } = require('electron');

const seedArg = process.argv.find(a => a.startsWith('--fp-seed='));
const SEED = seedArg ? seedArg.slice('--fp-seed='.length) : 'default-seed';

const script = `(function () {
  'use strict';
  const SEED = ${JSON.stringify(SEED)};

  function seedToInt(s) {
    let h = 2166136261;
    for (let i = 0; i < s.length; i++) {
      h = Math.imul(h ^ s.charCodeAt(i), 16777619) >>> 0;
    }
    return h || 1;
  }

  function mulberry32(a) {
    return function () {
      a |= 0; a = (a + 0x6D2B79F5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  const sessionSeed = seedToInt(SEED);

  // Cheap content hash so noise is stable for identical input
  function contentHash(bytes, extra) {
    let h = sessionSeed ^ (extra >>> 0);
    const step = Math.max(1, Math.floor(bytes.length / 512));
    for (let i = 0; i < bytes.length; i += step) {
      h = Math.imul(h ^ bytes[i], 2654435761) >>> 0;
    }
    return h;
  }

  function noisyPixels(data, salt) {
    const r = mulberry32(contentHash(data, salt));
    const out = new Uint8ClampedArray(data);
    for (let i = 0; i + 3 < out.length; i += 4) {
      const n = Math.floor(r() * 3) - 1; // -1, 0, +1
      out[i] += n; out[i + 1] += n; out[i + 2] += n;
    }
    return out;
  }

  // --- Canvas ---
  try {
    const origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
    CanvasRenderingContext2D.prototype.getImageData = function () {
      const img = origGetImageData.apply(this, arguments);
      return new ImageData(noisyPixels(img.data, img.width * 31 + img.height), img.width, img.height);
    };

    function noisedCanvas(canvas) {
      const c2 = document.createElement('canvas');
      c2.width = canvas.width; c2.height = canvas.height;
      const ctx = c2.getContext('2d');
      ctx.drawImage(canvas, 0, 0);
      const img = ctx.getImageData(0, 0, c2.width, c2.height);
      ctx.putImageData(new ImageData(noisyPixels(img.data, 0), img.width, img.height), 0, 0);
      return c2;
    }

    const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
    HTMLCanvasElement.prototype.toDataURL = function (mime, quality) {
      return origToDataURL.call(noisedCanvas(this), mime, quality);
    };
    const origToBlob = HTMLCanvasElement.prototype.toBlob;
    HTMLCanvasElement.prototype.toBlob = function (cb, mime, quality) {
      return origToBlob.call(noisedCanvas(this), cb, mime, quality);
    };
  } catch (e) { /* canvas APIs unavailable */ }

  // --- WebGL ---
  try {
    const glSpoof = {
      0x9245: 'Google Inc. (Intel)',
      0x9246: 'ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)'
    };
    [WebGLRenderingContext, WebGL2RenderingContext].forEach(Ctx => {
      if (!Ctx) return;
      const orig = Ctx.prototype.getParameter;
      Ctx.prototype.getParameter = function (p) {
        if (p in glSpoof) return glSpoof[p];
        return orig.call(this, p);
      };
      const origExt = Ctx.prototype.getSupportedExtensions;
      if (origExt) {
        Ctx.prototype.getSupportedExtensions = function () {
          return origExt.call(this).filter(e => e !== 'WEBGL_debug_renderer_info');
        };
      }
    });
  } catch (e) { /* WebGL unavailable */ }

  // --- Audio fingerprinting ---
  try {
    const origGetChannelData = AudioBuffer.prototype.getChannelData;
    AudioBuffer.prototype.getChannelData = function (channel) {
      const data = origGetChannelData.call(this, channel);
      const r = mulberry32(contentHash(new Uint8Array(data.buffer.slice(0, Math.min(data.length * 4, 4096))), channel + 77));
      for (let i = 0; i < data.length; i += 13) {
        data[i] += (r() - 0.5) * 1e-5;
      }
      return data;
    };
  } catch (e) { /* Audio unavailable */ }

  // --- navigator ---
  try {
    const navPatches = {
      hardwareConcurrency: 8,
      deviceMemory: 8,
      platform: 'Win32',
      language: 'en-US',
      languages: Object.freeze(['en-US', 'en'])
    };
    for (const [key, value] of Object.entries(navPatches)) {
      try {
        Object.defineProperty(Navigator.prototype, key, { get: () => value, configurable: true });
      } catch (e) { /* property not configurable */ }
    }
    try { delete Navigator.prototype.getBattery; } catch (e) {}
  } catch (e) { /* navigator unavailable */ }

  // --- screen ---
  try {
    const screenSpoof = {
      width: 1920, height: 1080,
      availWidth: 1920, availHeight: 1040,
      colorDepth: 24, pixelDepth: 24
    };
    for (const [key, value] of Object.entries(screenSpoof)) {
      try {
        Object.defineProperty(screen, key, { get: () => value, configurable: true });
      } catch (e) { /* property not configurable */ }
    }
  } catch (e) { /* screen unavailable */ }

  // --- Font enumeration ---
  try {
    // 1. FontFaceSet.check(): report only a standard font set
    if (document.fonts && typeof document.fonts.check === 'function') {
      const STANDARD_FONTS = new Set([
        'arial', 'helvetica', 'times new roman', 'times', 'courier new', 'courier',
        'verdana', 'georgia', 'palatino', 'garamond', 'bookman', 'comic sans ms',
        'trebuchet ms', 'arial black', 'impact', 'tahoma', 'segoe ui', 'calibri',
        'consolas', 'serif', 'sans-serif', 'monospace', 'cursive', 'fantasy', 'system-ui'
      ]);
      const origCheck = document.fonts.check.bind(document.fonts);
      document.fonts.check = function (fontSpec) {
        try {
          const family = String(fontSpec)
            .replace(/^[^a-zA-Z"']*/, '')
            .replace(/["']/g, '')
            .split(',')[0].trim().toLowerCase();
          if (family && !STANDARD_FONTS.has(family)) return false;
          return origCheck(fontSpec);
        } catch (e) { return origCheck(fontSpec); }
      };
    }
    // 2. measureText: add deterministic sub-pixel jitter to break metric matching
    if (window.CanvasRenderingContext2D) {
      const origMeasure = CanvasRenderingContext2D.prototype.measureText;
      CanvasRenderingContext2D.prototype.measureText = function (text) {
        const m = origMeasure.call(this, text);
        const r = mulberry32(contentHash(new TextEncoder().encode(String(text)), 31));
        const jitter = (r() - 0.5) * 0.05;
        return new Proxy(m, {
          get(t, k) {
            const v = t[k];
            return typeof v === 'number' ? v + jitter : v;
          }
        });
      };
    }
  } catch (e) { /* font protection unavailable */ }

  // --- Timezone: report UTC to hide real location ---
  try {
    Date.prototype.getTimezoneOffset = function () { return 0; };
    const origResolved = Intl.DateTimeFormat.prototype.resolvedOptions;
    Intl.DateTimeFormat.prototype.resolvedOptions = function () {
      const o = origResolved.call(this);
      o.timeZone = 'UTC';
      o.locale = 'en-US';
      return o;
    };
    // Other Intl surfaces leak the real locale too
    for (const intlCtor of [Intl.NumberFormat, Intl.Collator]) {
      if (!intlCtor) continue;
      const orig = intlCtor.prototype.resolvedOptions;
      intlCtor.prototype.resolvedOptions = function () {
        const o = orig.call(this);
        o.locale = 'en-US';
        return o;
      };
    }
  } catch (e) { /* timezone spoof unavailable */ }

  // --- WebAuthn gesture gate ---------------------------------------------
  // Spec (and real Chrome) requires a user gesture for credentials.get()/
  // create(). Without enforcement, sites pop the OS passkey prompt at page
  // load — before you've even typed an email. Conditional mediation
  // (autofill UI) stays allowed; modal prompts need a real gesture.
  try {
    let lastGesture = 0;
    for (const evt of ['pointerdown', 'keydown']) {
      window.addEventListener(evt, () => { lastGesture = Date.now(); }, true);
    }
    const notAllowed = () => {
      const e = new DOMException('The operation either timed out or was not allowed', 'NotAllowedError');
      return Promise.reject(e);
    };
    const origGet = navigator.credentials && navigator.credentials.get &&
      navigator.credentials.get.bind(navigator.credentials);
    const origCreate = navigator.credentials && navigator.credentials.create &&
      navigator.credentials.create.bind(navigator.credentials);
    const hasGesture = () =>
      (navigator.userActivation && navigator.userActivation.hasBeenActive) ||
      (Date.now() - lastGesture < 60000);
    if (origGet) {
      navigator.credentials.get = function (opts) {
        const conditional = opts && opts.mediation === 'conditional';
        if (!conditional && !hasGesture()) return notAllowed();
        return origGet(opts);
      };
    }
    if (origCreate) {
      navigator.credentials.create = function (opts) {
        if (!hasGesture()) return notAllowed();
        return origCreate(opts);
      };
    }
  } catch (e) { /* credentials API unavailable */ }

  // --- Window size: letterbox to 100px buckets (Tor Browser style) ---
  try {
    const round100 = v => Math.max(100, Math.floor(v / 100) * 100);
    const iw = round100(window.innerWidth);
    const ih = round100(window.innerHeight);
    // outerWidth/outerHeight may be 0 at document-start; derive from rounded
    // inner size plus typical chrome so inner/outer stay consistent
    const dimSpoof = {
      innerWidth: iw,
      innerHeight: ih,
      outerWidth: iw + 16,
      outerHeight: ih + 88,
      screenX: 0, screenY: 0,
      screenLeft: 0, screenTop: 0
    };
    for (const [key, value] of Object.entries(dimSpoof)) {
      try {
        Object.defineProperty(window, key, { get: () => value, configurable: true });
      } catch (e) { /* not configurable */ }
    }
  } catch (e) { /* window spoof unavailable */ }

  Object.defineProperty(window, '__fpShield', {
    value: SEED.slice(0, 8),
    configurable: false,
    writable: false
  });
})();`;

// UA Client Hints (JS side): report Google Chrome, not Chromium/Electron —
// sites gate features (e.g. passkeys) on this. Runs ALWAYS, even in compat
// mode: the claimed version must match the UA header everywhere or the
// mismatch itself is a bot tell.
const uaDataScript = `(function () {
  try {
    const full = (navigator.userAgent.match(/Chrome.([0-9.]+)/) || [0, '159.0.0.0'])[1];
    const major = full.split('.')[0];
    const brands = [
      { brand: 'Not_A Brand', version: '8' },
      { brand: 'Chromium', version: major },
      { brand: 'Google Chrome', version: major }
    ];
    // UA reduction: fullVersionList stays at x.0.0.0 — only uaFullVersion
    // carries the real build (matches desktop Chrome behavior).
    const fullVersionList = [
      { brand: 'Not_A Brand', version: '8.0.0.0' },
      { brand: 'Chromium', version: major + '.0.0.0' },
      { brand: 'Google Chrome', version: major + '.0.0.0' }
    ];
    const fakeUAData = {
      brands, mobile: false, platform: 'Windows',
      getHighEntropyValues: () => Promise.resolve({
        architecture: 'x86', bitness: '64', brands,
        fullVersionList, mobile: false, model: '',
        platform: 'Windows', platformVersion: '15.0.0',
        uaFullVersion: full, wow64: false
      }),
      toJSON: () => ({ brands, mobile: false, platform: 'Windows' })
    };
    Object.defineProperty(Navigator.prototype, 'userAgentData', {
      get: () => fakeUAData, configurable: true
    });
  } catch (e) { /* userAgentData unavailable */ }
})();`;

webFrame.executeJavaScript(uaDataScript).catch(() => {});

// Compatibility mode: hosts the user marked as needing a real fingerprint
// (anti-bot verification like PerimeterX fails under spoofing). Asked
// synchronously at document-start so page scripts never race the check.
let compatMode = false;
try { compatMode = !!ipcRenderer.sendSync('fp-shield:check', location.hostname); } catch (e) { /* fail safe: shield on */ }

if (compatMode) {
  console.log('fp-shield skipped — compatibility mode for ' + location.hostname);
} else {
  webFrame.executeJavaScript(script)
    .then(() => console.log('fp-shield injected, seed=' + SEED.slice(0, 8)))
    .catch(err => console.error('fp-shield injection failed: ' + err.message));
}

// --- Quick-login + card autofill -----------------------------------------
// Runs in the isolated world: we can see the DOM and call IPC, but the
// page itself gets no handle on any of this. Credentials only leave the
// vault into page fields on an explicit user click.
function nativeSet(el, value) {
  const setter = Object.getOwnPropertyDescriptor(
    (el instanceof HTMLTextAreaElement ? HTMLTextAreaElement : HTMLInputElement).prototype,
    'value'
  ).set;
  setter.call(el, value);
  el.dispatchEvent(new Event('input', { bubbles: true }));
  el.dispatchEvent(new Event('change', { bubbles: true }));
}

function userFieldOf(scope) {
  return scope.querySelector(
    'input[autocomplete*="username" i], input[type="email"], ' +
    'input[name*="user" i], input[id*="user" i], input[name*="email" i], ' +
    'input[name*="login" i], input[type="text"]'
  );
}

function makeBadge(text, onPick) {
  const b = document.createElement('button');
  b.type = 'button';
  b.textContent = text;
  b.style.cssText = 'position:absolute;z-index:2147483647;background:#161b22;color:#58a6ff;' +
    'border:1px solid #58a6ff;border-radius:6px;padding:2px 8px;font:12px sans-serif;cursor:pointer;';
  b.addEventListener('click', ev => { ev.preventDefault(); ev.stopPropagation(); onPick(b); });
  return b;
}

function placeNear(el, node) {
  const r = el.getBoundingClientRect();
  node.style.left = (r.left + window.scrollX) + 'px';
  node.style.top = (r.bottom + window.scrollY + 4) + 'px';
  document.body.appendChild(node);
  setTimeout(() => node.remove(), 15000);
}

let autoFillReview = true; // Settings → Autofill review (fetched below)

function fillLogin(pwField, item) {
  ipcRenderer.invoke('login:fillData', item.id).then(res => {
    if (!res.ok) return;
    const scope = pwField.form || document;
    const user = userFieldOf(scope);
    if (user) nativeSet(user, res.username);
    nativeSet(pwField, res.password);
    // Some sites (PayPal, banks…) auto-submit the instant the fields
    // validate — before the user can check a changed username. Hold the
    // first post-fill submit for ~2.5s so they can review and press
    // Log In themselves. requestSubmit/form.submit bypass the event,
    // so wrap those too.
    if (autoFillReview && pwField.form) {
      const form = pwField.form;
      const until = Date.now() + 2500;
      const held = () => {
        placeNear(pwField, makeBadge('✋ held auto-submit — check the fields, press Log In', () => {}));
      };
      const stop = e => {
        if (Date.now() >= until) return;
        e.preventDefault(); e.stopPropagation(); held();
      };
      const realSubmit = form.submit, realRequest = form.requestSubmit;
      form.submit = function () { if (Date.now() >= until) return realSubmit.call(form); held(); };
      form.requestSubmit = function (...a) { if (Date.now() >= until) return realRequest.apply(form, a); held(); };
      form.addEventListener('submit', stop, true);
      setTimeout(() => {
        form.removeEventListener('submit', stop, true);
        form.submit = realSubmit;
        form.requestSubmit = realRequest;
      }, 2600);
    }
  });
}

function initAutofill() {
  const host = location.hostname.toLowerCase();

  // Capture credentials on login-form submit → vault (if unlocked)
  document.addEventListener('submit', e => {
    const form = e.target;
    if (!form || !form.querySelector) return;
    const pw = form.querySelector('input[type="password"]');
    if (!pw || !pw.value) return;
    const user = userFieldOf(form);
    ipcRenderer.invoke('login:capture', {
      host, username: user ? user.value : '', password: pw.value
    }).catch(() => {});
  }, true);

  // Offer quick fill when the vault has credentials for this host
  const pwField = document.querySelector('input[type="password"]');
  if (pwField) {
    ipcRenderer.invoke('login:forHost', host).then(res => {
      if (!res.ok || !res.items.length) return;
      if (res.items.length === 1) {
        placeNear(pwField, makeBadge(`🔐 ${res.items[0].username}`, () => fillLogin(pwField, res.items[0])));
      } else {
        const menu = document.createElement('div');
        menu.style.cssText = 'position:absolute;z-index:2147483647;display:flex;flex-direction:column;gap:2px;';
        res.items.forEach(item => menu.appendChild(makeBadge(`🔐 ${item.username}`, () => fillLogin(pwField, item))));
        placeNear(pwField, menu);
      }
    }).catch(() => {});
  }

  // Card fields → offer wallet fill (only while wallet is unlocked)
  const ccNumber = document.querySelector(
    'input[autocomplete="cc-number"], input[name*="card" i][name*="num" i], input[id*="card" i][id*="num" i]');
  if (ccNumber) {
    ipcRenderer.invoke('wallet:list').then(res => {
      if (!res.ok || !res.items.length) return; // locked or empty — stay silent
      const scope = ccNumber.form || document;
      const fill = card => {
        nativeSet(ccNumber, card.number || '');
        const name = scope.querySelector('input[autocomplete="cc-name"], input[name*="name" i]');
        if (name && card.name) nativeSet(name, card.name);
        const exp = scope.querySelector('input[autocomplete*="cc-exp"], input[name*="exp" i], input[placeholder*="MM" i]');
        if (exp && card.expiry) nativeSet(exp, card.expiry);
        const cvv = scope.querySelector('input[autocomplete="cc-csc"], input[name*="cvv" i], input[name*="csc" i], input[name*="cvc" i]');
        if (cvv && card.cvv) nativeSet(cvv, card.cvv);
      };
      const pick = card => ipcRenderer.invoke('wallet:cardData', card.id).then(r => r.ok && fill(r.card));
      if (res.items.length === 1) {
        placeNear(ccNumber, makeBadge(`💳 ${res.items[0].brand} •••• ${res.items[0].last4}`, () => pick(res.items[0])));
      } else {
        const menu = document.createElement('div');
        menu.style.cssText = 'position:absolute;z-index:2147483647;display:flex;flex-direction:column;gap:2px;';
        res.items.forEach(c => menu.appendChild(makeBadge(`💳 ${c.brand} •••• ${c.last4}`, () => pick(c))));
        placeNear(ccNumber, menu);
      }
    }).catch(() => {});
  }
}

// Report real user gestures to main — the popup blocker allows
// window.open only within ~2.5s of one (OAuth flows) and denies
// script/timer-driven popups.
['pointerdown', 'mousedown', 'touchstart', 'keydown'].forEach(t =>
  window.addEventListener(t, () =>
    ipcRenderer.invoke('user-gesture').catch(() => {}), { capture: true, passive: true }));

// OAuth popup bridge: an allowed popup window can't get a real
// window.opener in this Electron version (BrowserView opener lives in a
// separate process). Main injects a postMessage shim there and relays the
// payload here as 'popup-msg' — re-dispatch it as a real MessageEvent so
// the page's message listeners complete the sign-in flow.
ipcRenderer.on('popup-msg', (_e, payload) => {
  try {
    const { data, targetOrigin, origin } = payload || {};
    // Deliver only when the sender's claimed target matches this page —
    // same check the browser applies to real postMessage.
    if (targetOrigin && targetOrigin !== '*' && targetOrigin !== location.origin) return;
    webFrame.executeJavaScript(
      `window.dispatchEvent(new MessageEvent('message', ${JSON.stringify({ data: data, origin: origin || '*' })}))`
    ).catch(() => {});
  } catch (e) {}
});

// Ctrl+wheel page zoom — wheel isn't a key event so before-input-event
// can't see it; ask main to zoom this webContents.
window.addEventListener('wheel', e => {
  if (!e.ctrlKey) return;
  e.preventDefault();
  ipcRenderer.invoke('zoom:adjust', e.deltaY < 0 ? 0.1 : -0.1).catch(() => {});
}, { passive: false });

// Auto-fill obeys Settings → Auto-Fill Passwords — ask main once; default
// to on if the ask fails.
ipcRenderer.invoke('app:get-settings').then(s => {
  if (s && s.autoFillReview === false) autoFillReview = false;
  if (s && s.autoFill === false) return;
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initAutofill);
  } else {
    initAutofill();
  }
}).catch(() => {
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initAutofill);
  } else {
    initAutofill();
  }
});

// DevTools-splitter drag relay: while the main process says a dock drag is
// active, pointer movement over this page reports it — the 8px strip alone
// can't see the cursor once it crosses into a different BrowserView, which
// made the dock only ever widen, never shrink.
let __dtDragOn = false;
ipcRenderer.on('dt-drag-flag', (_e, on) => { __dtDragOn = !!on; });
document.addEventListener('pointermove', (e) => {
  if (__dtDragOn && (e.buttons & 1)) ipcRenderer.send('dt-split-move');
}, true);
document.addEventListener('pointerup', () => {
  if (__dtDragOn) ipcRenderer.send('dt-split-up');
}, true);
