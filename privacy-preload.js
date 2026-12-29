/**
 * Privacy preload for EXTERNAL websites.
 * Self-contained: sandboxed preloads cannot require local files.
 * Runs at document-start in the isolated world; webFrame.executeJavaScript
 * pushes the shield into the main world before page scripts run.
 * Exposes no application API to the page.
 */
const { webFrame } = require('electron');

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

webFrame.executeJavaScript(script)
  .then(() => console.log('fp-shield injected, seed=' + SEED.slice(0, 8)))
  .catch(err => console.error('fp-shield injection failed: ' + err.message));
