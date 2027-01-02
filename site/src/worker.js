// Secure AI Browser site worker — static assets plus a no-account
// "report a problem" endpoint that files a GitHub issue server-side.
// GITHUB_TOKEN (fine-grained PAT, issues:write on the repo) lives in
// worker secrets — never in the repo, never returned to clients.

const REPO = 'madbit1/secure-ai-browser';
const PER_IP_LIMIT = 3;      // reports per hour per IP
const GLOBAL_LIMIT = 30;     // reports per hour total — spam fuse
const MAX_FIELD = 4000;

const PROBLEM_TYPES = new Set([
  'broken-site', 'bug', 'false-positive', 'feature', 'other'
]);

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store' }
  });
}

function clean(v, max = MAX_FIELD) {
  // Strip control chars (keep newlines/tabs), cap length, coerce to string
  return String(v == null ? '' : v)
    .replace(/[^\S\n]+/g, ' ')
    // eslint-disable-next-line no-control-regex
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '')
    .slice(0, max)
    .trim();
}

async function rateLimited(env, ip) {
  if (!env.REPORTS_RL) return false; // KV unbound (dev) — don't block
  const hour = Math.floor(Date.now() / 3600000);
  const [ipCount, gCount] = await Promise.all([
    env.REPORTS_RL.get(`v2ip:${hour}:${ip}`).then(v => Number(v) || 0),
    env.REPORTS_RL.get(`v2global:${hour}`).then(v => Number(v) || 0)
  ]);
  return ipCount >= PER_IP_LIMIT || gCount >= GLOBAL_LIMIT;
}

// Counted only after a successful filing — failed attempts (bad token,
// malformed input) must not burn a legitimate user's quota.
async function countReport(env, ip) {
  if (!env.REPORTS_RL) return;
  const hour = Math.floor(Date.now() / 3600000);
  const ipKey = `v2ip:${hour}:${ip}`;
  const gKey = `v2global:${hour}`;
  const [ipCount, gCount] = await Promise.all([
    env.REPORTS_RL.get(ipKey).then(v => Number(v) || 0),
    env.REPORTS_RL.get(gKey).then(v => Number(v) || 0)
  ]);
  await Promise.all([
    env.REPORTS_RL.put(ipKey, String(ipCount + 1), { expirationTtl: 7200 }),
    env.REPORTS_RL.put(gKey, String(gCount + 1), { expirationTtl: 7200 })
  ]);
}

async function fileIssue(env, { type, url, problem, expected, details, version, contact, ua }) {
  const host = (() => { try { return new URL(url).hostname; } catch { return ''; } })();
  const typeLabel = {
    'broken-site': 'site', 'bug': 'bug', 'false-positive': 'false positive',
    'feature': 'feature', 'other': 'report'
  }[type] || 'report';
  const title = `[${typeLabel}]: ${type === 'broken-site' && host ? host : clean(problem || details, 60) || 'user report'}`;
  const lines = [
    `**Report type:** ${typeLabel}`,
    url ? `**Page URL:** ${url}` : null,
    problem ? `**What happened:** ${problem}` : null,
    expected ? `**What should have happened:** ${expected}` : null,
    details ? `**Details:**\n${details}` : null,
    version ? `**Browser version:** ${version}` : null,
    ua ? `**User-Agent:** ${clean(ua, 200)}` : null,
    contact ? `**Contact (optional):** ${contact}` : null,
    '',
    '---',
    '_Filed via the in-browser report form — no GitHub account required._'
  ].filter(x => x !== null).join('\n');

  const post = labels => fetch(`https://api.github.com/repos/${REPO}/issues`, {
    method: 'POST',
    headers: {
      'authorization': `Bearer ${env.GITHUB_TOKEN}`,
      'accept': 'application/vnd.github+json',
      'user-agent': 'secure-ai-browser-report-worker',
      'content-type': 'application/json'
    },
    body: JSON.stringify({
      title: title.slice(0, 200),
      body: lines,
      ...(labels.length ? { labels } : {})
    })
  });
  // 'user-report' may not exist as a repo label — 422 — so retry bare
  // rather than lose the report.
  let r = await post(['user-report']);
  if (r.status === 422) r = await post([]);
  if (!r.ok) {
    const t = await r.text().catch(() => '');
    throw new Error(`github ${r.status}: ${t.slice(0, 200)}`);
  }
  const data = await r.json();
  return { number: data.number, url: data.html_url };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === '/api/report') {
      if (request.method === 'OPTIONS') {
        return new Response(null, {
          headers: {
            'access-control-allow-origin': '*',
            'access-control-allow-methods': 'POST, OPTIONS',
            'access-control-allow-headers': 'content-type'
          }
        });
      }
      if (request.method !== 'POST') return json({ error: 'method not allowed' }, 405);
      try {
        if (!env.GITHUB_TOKEN) return json({ error: 'reporting not configured yet' }, 503);

        const ip = request.headers.get('cf-connecting-ip') || 'unknown';
        if (await rateLimited(env, ip)) {
          return json({ error: 'Too many reports — please try again later.' }, 429);
        }

        let body;
        try { body = await request.json(); } catch { return json({ error: 'invalid json' }, 400); }

        // Honeypot — bots fill hidden fields, humans never see it
        if (body.website) return json({ ok: true }); // silent-drop bots

        const type = PROBLEM_TYPES.has(body.type) ? body.type : 'other';
        const report = {
          type,
          url: clean(body.url, 500),
          problem: clean(body.problem, 200),
          expected: clean(body.expected, 1000),
          details: clean(body.details, MAX_FIELD),
          version: clean(body.version, 80),
          contact: clean(body.contact, 200),
          ua: request.headers.get('user-agent') || ''
        };
        if (report.url && !/^https?:\/\//i.test(report.url)) report.url = '';
        if (!report.details && !report.problem) {
          return json({ error: 'Please describe the problem.' }, 400);
        }

        const issue = await fileIssue(env, report);
        await countReport(env, ip);
        return json({ ok: true, number: issue.number }, 200);
      } catch (e) {
        console.error('report-fail:', e.message);
        return json({ error: 'Could not file the report — please try again later.' }, 502);
      }
    }

    return env.ASSETS.fetch(request);
  }
};
