const fs = require('fs');
const path = require('path');

const LIST_PATH = path.join(__dirname, '..', 'backend', 'plugin_list.json');

function loadList() {
  return JSON.parse(fs.readFileSync(LIST_PATH, 'utf8'));
}

// Replicate the main-process lookup: exact or suffix match on a Set
// of registered domains (same algorithm as blocklistHas).
function makeLookup(list) {
  const set = new Set();
  for (const domains of Object.values(list.lists || {})) {
    for (const d of domains) set.add(d);
  }
  return (hostname) => {
    const h = String(hostname || '').toLowerCase();
    let cur = h;
    while (cur) {
      if (set.has(cur)) return true;
      const dot = cur.indexOf('.');
      if (dot < 0) break;
      cur = cur.slice(dot + 1);
    }
    return false;
  };
}

describe('protection blocklist', () => {
  test('loads and is at real threat scale', () => {
    const list = loadList();
    expect(list.lists).toBeDefined();
    const total = Object.values(list.lists).reduce((n, d) => n + d.length, 0);
    // The whole point of the scale-up: tens of thousands, not a demo list
    expect(total).toBeGreaterThan(100000);
  });

  test('all entries are bare domains (no schemes, paths, or blanks)', () => {
    const list = loadList();
    for (const domains of Object.values(list.lists)) {
      for (const d of domains) {
        expect(d).toMatch(/^[a-z0-9.-]+$/);
        expect(d).toContain('.');
        expect(d.startsWith('.') || d.endsWith('.')).toBe(false);
      }
    }
  });

  test('suffix lookup blocks listed domains and their subdomains', () => {
    const list = loadList();
    const has = makeLookup(list);
    const known = Object.values(list.lists)[0][0];
    expect(has(known)).toBe(true);
    expect(has('deep.sub.' + known)).toBe(true);
    expect(has('not' + known)).toBe(false);      // no string-suffix false positives
    expect(has('clean-unrelated.example')).toBe(false);
  });

  test('suffix lookup is O(labels), not O(domains)', () => {
    const list = loadList();
    const has = makeLookup(list);
    const t0 = Date.now();
    for (let i = 0; i < 2000; i++) {
      has('a.b.c.d.e.f.example-' + i + '.com');
    }
    expect(Date.now() - t0).toBeLessThan(1000); // generous; runs in ms
  });

  test('known threat-feed categories exist', () => {
    const list = loadList();
    const groups = Object.keys(list.lists);
    expect(groups).toEqual(expect.arrayContaining(['trackers', 'ads']));
    // threat-intel group from hagezi TIF
    expect(groups.some(g => /malware|scam|tif|threat/i.test(g))).toBe(true);
  });
});
