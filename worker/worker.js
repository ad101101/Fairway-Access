// Fairway Access course search proxy (Cloudflare Worker)
// Keeps the Google Maps key secret, only accepts requests from the Fairway Access site,
// and counts searches so the app never goes past Google's free monthly amount.

// Only "Pro" fields: these use Google's 5,000-free-per-month Text Search Pro.
// Do NOT add phone, website or rating: those switch every search to the pricier Enterprise level.
const FIELDS = 'places.id,places.displayName,places.shortFormattedAddress,places.location,places.googleMapsUri,places.businessStatus,places.accessibilityOptions,places.primaryType';
// (primaryType is a Pro field too, so asking for it costs nothing extra.)



// ---- Signed Pro passes ----
// The worker makes its own signing key the first time and keeps the private half in KV, which only the worker can read.
// The app has the public half built in, so it can check a pass offline, and nobody can make a pass by editing the browser.
const b64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
async function proSigner(env) {
  let jwk = await env.USAGE.get('pro-signing-jwk');
  if (!jwk) {
    const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    await env.USAGE.put('pro-signing-jwk', JSON.stringify(await crypto.subtle.exportKey('jwk', kp.privateKey)));
    jwk = await env.USAGE.get('pro-signing-jwk');
  }
  const priv = JSON.parse(jwk);
  return { priv, key: await crypto.subtle.importKey('jwk', priv, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']) };
}
// ---- One browser at a time ----
// 'prodev:<key hash>' says which browser a key is on in, as a scrambled code. It's renewed when that browser opens the app
// and runs out after 7 days without a visit, so a lost phone or cleared browser can't lock a buyer out for good.
const DEV_DAYS = 7;
const sha = async s => [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))].map(b => b.toString(16).padStart(2, '0')).join('');
const devOf = async dev => (/^[0-9a-f]{32}$/.test(String(dev || '')) ? (await sha('fa-dev:' + dev)).slice(0, 32) : '');
const unb64u = x => Uint8Array.from(atob(x.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
// Did this browser have Pro on before? True only for a pass this server signed for this key and this browser (an old one is fine).
async function hadPass(env, pass, hash, dh) {
  try {
    const [body, sig] = String(pass || '').split('.');
    const { priv } = await proSigner(env);
    const pub = await crypto.subtle.importKey('jwk', { kty: priv.kty, crv: priv.crv, x: priv.x, y: priv.y }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    if (!(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pub, unb64u(sig), new TextEncoder().encode(body)))) return false;
    const j = JSON.parse(new TextDecoder().decode(unb64u(body)));
    return j.h === hash.slice(0, 32) && (!j.d || j.d === dh);
  } catch { return false; }
}
// 'ok': this browser has the key. 'used': another browser has it. 'off': nobody has it, and it wasn't activated here.
async function proHold(env, hash, dh, activate, pass) {
  let b = null;
  try { b = JSON.parse((await env.USAGE.get('prodev:' + hash)) || 'null'); } catch (e) { if (!(e instanceof SyntaxError)) throw e; }
  if (b && b.d && b.d !== dh) return 'used';
  if (!(b && b.d) && !activate && !(await hadPass(env, pass, hash, dh))) return 'off';
  if (!(b && b.d) || Date.now() - b.t > 86400e3)
    await env.USAGE.put('prodev:' + hash, JSON.stringify({ d: dh, t: Date.now() }), { expirationTtl: DEV_DAYS * 86400 });
  return 'ok';
}
async function proPass(env, hash, dh) {
  const { key } = await proSigner(env);
  const body = b64u(new TextEncoder().encode(JSON.stringify({ h: hash.slice(0, 32), d: dh, exp: Date.now() + 7 * 86400e3 })));
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(body));
  return body + '.' + b64u(sig);
}

// Google also tags pro shops, hotels and bare street addresses at a course as "golf course".
// Keep real courses: Google's main type is golf course, or the name says golf/links/country club.
const GOLFY = /\b(golf|links|country club|course|par 3|pitch (and|&|n) putt)\b/i;
function isCourse(p) {
  const name = p.displayName?.text || '', type = p.primaryType || '';
  if (/\bpro shop\b|\bhole #?\d{1,2}$/i.test(name)) return false; // a shop, or one hole of a course
  if (/^\d+\s.*\b(dr|drive|st|street|rd|road|ave|avenue|blvd|ln|lane|way|hwy|highway|ct|pl|pkwy|cir)\.?$/i.test(name)) return false; // just a street address
  if (type === 'golf_course') return true;
  if (GOLFY.test(name)) return true;
  if (type) return false; // a hotel, store, restaurant... with no golf in its name
  return !/^\d+\s/.test(name); // no main type: drop names that are just a street address
}

export default {
  async fetch(request, env, ctx) {
    const origin = request.headers.get('Origin') || '';
    const allowed = (env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
    const okOrigin = allowed.includes(origin);
    const cors = {
      'Access-Control-Allow-Origin': okOrigin ? origin : allowed[0] || '',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'content-type',
      'Access-Control-Max-Age': '86400',
      'Vary': 'Origin',
    };
    // fallback: true tells the app to use OpenStreetMap instead
    const json = (status, body) =>
      new Response(JSON.stringify(body), { status, headers: { ...cors, 'content-type': 'application/json', 'cache-control': 'no-store' } });

    if (request.method === 'OPTIONS') return new Response(null, { status: okOrigin ? 204 : 403, headers: cors });

    // ---- Mini golf daily challenge scoreboard ----
    // GET /daily?d=YYYY-MM-DD -> that day's best scores. POST /daily {d, name, strokes} saves one.
    // "Today" is the date in California, so the challenge changes at midnight Pacific for everyone.
    // Each name keeps only its best score. Lists are kept 14 days.
    // v=2 is the par 5 holes. They have their own lists, so scores from the old, easier holes don't mix in.
    if (new URL(request.url).pathname === '/daily') {
      if (!okOrigin) return json(403, { error: 'This service only works from the Fairway Access website.' });
      if (!env.USAGE) return json(503, { error: 'The scoreboard is not set up yet.' });
      const laDay = ms => new Intl.DateTimeFormat('en-CA', { timeZone: 'America/Los_Angeles', year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date(ms));
      const today = laDay(Date.now()), yesterday = laDay(Date.now() - 86400e3);
      const url = new URL(request.url);
      let pre = url.searchParams.get('v') === '2' ? 'daily2:' : 'daily:';
      const load = async d => { try { return JSON.parse((await env.USAGE.get(pre + d)) || '[]'); } catch { return []; } };
      const sorted = l => l.sort((a, b) => a.s - b.s || a.t - b.t);
      const view = (d, l) => ({ d, count: l.length, top: sorted(l).slice(0, 25).map(e => ({ n: e.n, s: e.s })) });
      if (request.method === 'GET') {
        const d = /^\d{4}-\d{2}-\d{2}$/.test(url.searchParams.get('d') || '') ? url.searchParams.get('d') : today;
        return json(200, view(d, await load(d)));
      }
      if (request.method !== 'POST') return json(405, { error: 'Use GET or POST.' });
      const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
      if (env.PER_USER_LIMIT && !(await env.PER_USER_LIMIT.limit({ key: 'daily:' + ip })).success)
        return json(429, { error: 'Too many tries. Wait a minute, then save again.' });
      let body = {};
      try { body = await request.json(); } catch { return json(400, { error: 'Send JSON.' }); }
      pre = +body.v === 2 ? 'daily2:' : 'daily:';
      const d = String(body.d || '');
      if (d !== today && d !== yesterday) return json(400, { error: 'That daily challenge is over. Try today’s hole!' });
      const s = Math.round(+body.strokes);
      if (!(s >= 1 && s <= 99)) return json(400, { error: 'That score doesn’t look right.' });
      // Names: letters, numbers, spaces and a few marks, 1 to 16 characters, nothing rude.
      const n = String(body.name || '').normalize('NFKC').replace(/[^\p{L}\p{N} .'_-]/gu, '').replace(/\s+/g, ' ').trim().slice(0, 16);
      if (!n) return json(400, { error: 'Type a name with letters or numbers.' });
      const squash = n.toLowerCase().replace(/[^a-z]/g, '').replace(/0/g, 'o').replace(/1/g, 'i').replace(/3/g, 'e').replace(/4/g, 'a').replace(/5/g, 's');
      const RUDE = ['fuck', 'shit', 'bitch', 'cunt', 'dick', 'pussy', 'nigg', 'fag', 'slut', 'whore', 'bastard', 'asshole', 'retard', 'nazi', 'rape', 'penis', 'vagina', 'porn', 'sex'];
      if (RUDE.some(w => squash.includes(w))) return json(400, { error: 'Please pick a different name.' });
      const list = await load(d), key = n.toLowerCase(), old = list.find(e => e.n.toLowerCase() === key);
      let better = true;
      if (old) { if (s < old.s) { old.s = s; old.t = Date.now(); old.n = n; } else better = false; }
      else list.push({ n, s, t: Date.now() });
      sorted(list); list.length = Math.min(list.length, 300);
      if (better) { try { await env.USAGE.put(pre + d, JSON.stringify(list), { expirationTtl: 14 * 86400 }); } catch { return json(429, { error: 'The scoreboard is busy. Try saving again in a second.' }); } }
      const rank = list.findIndex(e => e.n.toLowerCase() === key) + 1;
      return json(200, { ...view(d, list), rank, name: n, best: (old || {}).s ?? s, improved: better });
    }

    // ---- Likes: GET /likes shows the count, POST /likes adds one (every click counts) ----
    if (new URL(request.url).pathname === '/likes') {
      if (!okOrigin) return json(403, { error: 'This service only works from the Fairway Access website.' });
      if (!env.USAGE) return json(503, { error: 'Likes are not set up yet.' });
      const count = async () => +(await env.USAGE.get('likes')) || 0;
      if (request.method === 'GET') return json(200, { likes: await count() });
      if (request.method !== 'POST') return json(405, { error: 'Use GET or POST.' });
      const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
      if (env.PER_USER_LIMIT && !(await env.PER_USER_LIMIT.limit({ key: 'like:' + ip })).success)
        return json(429, { error: 'Too many tries. Wait a minute.' });
      // Every click adds one. The rate limit above stops one person from spamming it.
      const n = (await count()) + 1;
      try { await env.USAGE.put('likes', String(n)); }
      catch { return json(429, { error: 'Too many likes at once. Try again in a second.', likes: n - 1 }); }
      return json(200, { likes: n });
    }

    // ---- Views: GET /views shows the count, POST /views adds one. The site sends one every
    // time the page opens. The rate limit stops one person from running it up by refreshing. ----
    // ---- Views in the past 7 days. GET /views shows the number, POST /views adds one. ----
    // Each day (UTC) has its own count in KV, kept for 9 days; the number shown adds up today and the 6 days before.
    if (new URL(request.url).pathname === '/views') {
      if (!okOrigin) return json(403, { error: 'This service only works from the Fairway Access website.' });
      if (!env.USAGE) return json(503, { error: 'Views are not set up yet.' });
      const day = d => 'views-d:' + new Date(Date.now() - d * 86400e3).toISOString().slice(0, 10);
      const week = async () => (await Promise.all([0, 1, 2, 3, 4, 5, 6].map(d => env.USAGE.get(day(d))))).reduce((a, v) => a + (+v || 0), 0);
      if (request.method === 'GET') return json(200, { views: await week(), days: 7 });
      if (request.method !== 'POST') return json(405, { error: 'Use GET or POST.' });
      const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
      if (env.PER_USER_LIMIT && !(await env.PER_USER_LIMIT.limit({ key: 'view:' + ip })).success)
        return json(200, { views: await week(), days: 7 });
      const today = day(0);
      try { await env.USAGE.put(today, String((+(await env.USAGE.get(today)) || 0) + 1), { expirationTtl: 9 * 86400 }); } catch {}
      return json(200, { views: await week(), days: 7 });
    }

    // ---- Fairway Access Pro: POST /pro { key, dev, activate, pass } checks a Gumroad license key -> { pro: true/false } ----
    // A key works in one browser at a time (see "One browser at a time" above): { pro: false, used: true } means another one has it.
    // The browser is never trusted: the key is checked with Gumroad here. One-time $5 purchase, so a key stays
    // good unless the sale was refunded or charged back. Answers are kept 6 hours (good) or 10 minutes (bad).
    // GET /pro-pub: the public half of the pass-signing key (safe to share; it can only check passes, not make them)
    if (new URL(request.url).pathname === '/pro-pub') {
      if (!env.USAGE) return json(503, { error: 'Not set up.' });
      const { priv } = await proSigner(env);
      return json(200, { kty: priv.kty, crv: priv.crv, x: priv.x, y: priv.y });
    }

    if (new URL(request.url).pathname === '/pro') {
      if (request.method !== 'POST') return json(405, { error: 'Use POST.' });
      if (!okOrigin) return json(403, { error: 'This service only works from the Fairway Access website.' });
      if (!env.GUMROAD_PRODUCT_ID) return json(503, { pro: false, error: 'Pro is not set up yet.' });
      let body = {};
      try { body = await request.json(); } catch { return json(400, { pro: false, error: 'Send JSON.' }); }
      const key = String(body.key || '').trim().toUpperCase();
      if (!/^[0-9A-F]{8}(-[0-9A-F]{8}){3}$/.test(key)) return json(200, { pro: false });
      const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
      const hash = [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('fa-pro:' + key)))]
        .map(b => b.toString(16).padStart(2, '0')).join('');
      // The app used to show a sample key in the key box. It must never turn on Pro.
      if (hash === '00970670ec13e78c4f7a7556c6f6b041840e413bba6950f2d7207e54e394bef2') return json(200, { pro: false });
      const cached = env.USAGE ? await env.USAGE.get('pro:' + hash) : null;
      const dh = await devOf(body.dev);
      const good = async () => {
        if (!env.USAGE || !dh) return json(200, { pro: false, error: 'Refresh the page and try again.' });
        try {
          const h = await proHold(env, hash, dh, body.activate === true, body.pass);
          return json(200, h === 'ok' ? { pro: true, pass: await proPass(env, hash, dh) } : { pro: false, used: h === 'used' });
        } catch { return json(503, { pro: false, error: "Couldn't check your key right now. Try again in a minute." }); }
      };
      if (cached === '1') return good();
      if (cached === '0') return json(200, { pro: false });
      // Asking Gumroad is limited per visitor, so nobody can use this to spam Gumroad with guessed keys.
      if (env.PER_USER_LIMIT && !(await env.PER_USER_LIMIT.limit({ key: 'pro:' + ip })).success)
        return json(429, { pro: false, error: 'Too many tries. Wait a minute and try again.' });
      let ok;
      try {
        const r = await fetch('https://api.gumroad.com/v2/licenses/verify', {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ product_id: env.GUMROAD_PRODUCT_ID, license_key: key, increment_uses_count: 'false' }),
          signal: AbortSignal.timeout(8000),
        });
        if (r.status >= 500) throw new Error('down');
        const d = await r.json().catch(() => ({}));
        const p = d.purchase || {};
        ok = d.success === true && !p.refunded && !p.chargebacked && !p.disputed;
      } catch { return json(503, { pro: false, error: "Couldn't check your key right now. Try again in a minute." }); }
      if (env.USAGE) {
        const save = env.USAGE.put('pro:' + hash, ok ? '1' : '0', { expirationTtl: ok ? 6 * 3600 : 600 }).catch(() => {});
        if (ctx && ctx.waitUntil) ctx.waitUntil(save); else await save;
      }
      return ok ? good() : json(200, { pro: false });
    }

    // ---- POST /pro-release { key, dev }: takes Pro off this browser, so the key can be activated in another one. Not a refund. ----
    // Only the browser that has the key can let it go.
    if (new URL(request.url).pathname === '/pro-release') {
      if (request.method !== 'POST') return json(405, { error: 'Use POST.' });
      if (!okOrigin) return json(403, { error: 'This service only works from the Fairway Access website.' });
      if (!env.USAGE) return json(503, { released: false, error: 'Not set up.' });
      let body = {};
      try { body = await request.json(); } catch { return json(400, { released: false, error: 'Send JSON.' }); }
      const key = String(body.key || '').trim().toUpperCase(), dh = await devOf(body.dev);
      if (!/^[0-9A-F]{8}(-[0-9A-F]{8}){3}$/.test(key) || !dh) return json(400, { released: false });
      const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
      if (env.PER_USER_LIMIT && !(await env.PER_USER_LIMIT.limit({ key: 'release:' + ip })).success)
        return json(429, { released: false, error: 'Too many tries. Wait a minute and try again.' });
      const k = 'prodev:' + (await sha('fa-pro:' + key));
      try {
        const b = JSON.parse((await env.USAGE.get(k)) || 'null');
        if (b && b.d && b.d !== dh) return json(200, { released: false, other: true });
        await env.USAGE.delete(k);
      } catch { return json(503, { released: false, error: "Couldn't remove it right now. Try again in a minute." }); }
      return json(200, { released: true });
    }

    // ---- Pro refund: POST /refund { key } refunds the $5 automatically if it was bought less than 1 hour ago ----
    // Needs the secret GUMROAD_ACCESS_TOKEN (Gumroad > Settings > Advanced > Applications). The key is the proof:
    // only the buyer has it. After 1 hour the answer is "too late" and nothing is refunded.
    if (new URL(request.url).pathname === '/refund') {
      const REFUND_WINDOW_MS = 60 * 60 * 1000;
      if (request.method !== 'POST') return json(405, { error: 'Use POST.' });
      if (!okOrigin) return json(403, { error: 'This service only works from the Fairway Access website.' });
      if (!env.GUMROAD_PRODUCT_ID || !env.GUMROAD_ACCESS_TOKEN) return json(503, { refunded: false, error: 'Automatic refunds aren’t set up yet. Email the address on your Gumroad receipt.' });
      let body = {};
      try { body = await request.json(); } catch { return json(400, { refunded: false, error: 'Send JSON.' }); }
      const key = String(body.key || '').trim().toUpperCase();
      if (!/^[0-9A-F]{8}(-[0-9A-F]{8}){3}$/.test(key)) return json(400, { refunded: false, error: 'That isn’t a Fairway Access Pro key.' });
      const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
      if (env.PER_USER_LIMIT && !(await env.PER_USER_LIMIT.limit({ key: 'refund:' + ip })).success)
        return json(429, { refunded: false, error: 'Too many tries. Wait a minute and try again.' });
      const hash = [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('fa-pro:' + key)))]
        .map(b => b.toString(16).padStart(2, '0')).join('');
      const lockPro = async () => { if (env.USAGE) await env.USAGE.put('pro:' + hash, '0', { expirationTtl: 30 * 86400 }).catch(() => {}); };
      let p;
      try {
        const r = await fetch('https://api.gumroad.com/v2/licenses/verify', {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ product_id: env.GUMROAD_PRODUCT_ID, license_key: key, increment_uses_count: 'false' }),
          signal: AbortSignal.timeout(8000),
        });
        if (r.status >= 500) throw new Error('down');
        const d = await r.json().catch(() => ({}));
        if (d.success !== true || !d.purchase) return json(200, { refunded: false, error: 'That key wasn’t found. Copy it again from your Gumroad receipt email.' });
        p = d.purchase;
      } catch { return json(503, { refunded: false, error: "Couldn't reach Gumroad right now. Try again in a minute." }); }
      if (p.refunded) { await lockPro(); return json(200, { refunded: true, already: true }); }
      if (p.chargebacked || p.disputed) return json(200, { refunded: false, error: 'This purchase is already being handled by your bank.' });
      const bought = Date.parse(p.sale_timestamp || p.created_at || '');
      if (!Number.isFinite(bought)) return json(200, { refunded: false, error: 'Couldn’t tell when this was bought. Email the address on your Gumroad receipt.' });
      if (Date.now() - bought > REFUND_WINDOW_MS)
        return json(200, { refunded: false, late: true, error: 'Refunds are only possible within 1 hour of buying, and that time has passed.' });
      try {
        const r = await fetch('https://api.gumroad.com/v2/sales/' + encodeURIComponent(p.sale_id) + '/refund', {
          method: 'PUT',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ access_token: env.GUMROAD_ACCESS_TOKEN }),
          signal: AbortSignal.timeout(10000),
        });
        const d = await r.json().catch(() => ({}));
        if (!r.ok || d.success !== true) throw new Error('refund failed');
      } catch { return json(502, { refunded: false, error: 'The refund didn’t go through. Try again in a minute, or email the address on your Gumroad receipt.' }); }
      await lockPro();
      return json(200, { refunded: true });
    }

    // ---- Feedback: POST /feedback saves a message. There is no way to read it from the web:
    // only the owner's Cloudflare account can read it. Never print messages in a GitHub workflow: the logs are public. ----
    if (new URL(request.url).pathname === '/feedback') {
      if (request.method !== 'POST') return json(405, { error: 'Use POST.' });
      if (!okOrigin) return json(403, { error: 'This service only works from the Fairway Access website.' });
      if (!env.USAGE) return json(503, { error: 'Feedback is not set up yet.' });
      const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
      if (env.PER_USER_LIMIT && !(await env.PER_USER_LIMIT.limit({ key: 'fb:' + ip })).success)
        return json(429, { error: 'Too many messages. Wait a minute.' });
      let b;
      try { b = await request.json(); } catch { return json(400, { error: 'Bad request.' }); }
      const clean = (v, n) => (typeof v === 'string' ? v : '').replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '').trim().slice(0, n);
      const text = clean(b.text, 2000), from = clean(b.from, 100);
      if (!text) return json(400, { error: 'Type your feedback first.' });
      const t = Date.now();
      try {
        await env.USAGE.put(`fb:${t}:${crypto.randomUUID().slice(0, 8)}`, JSON.stringify({ t, text, from }), { expirationTtl: 90 * 86400 });
      } catch { return json(429, { error: 'Busy right now. Try again in a minute.' }); }
      return json(200, { ok: true });
    }

    // ---- Pars: GET /pars?name=&lat=&lon= finds the course's real par for every hole ----
    // Data: OpenGolfAPI (opengolfapi.org), a free, open database of US golf courses (ODbL license).
    if (new URL(request.url).pathname === '/pars') {
      if (!okOrigin && origin) return json(403, { error: 'This service only works from the Fairway Access website.' });
      const u = new URL(request.url);
      const name = (u.searchParams.get('name') || '').trim().slice(0, 120);
      const lat = parseFloat(u.searchParams.get('lat')), lon = parseFloat(u.searchParams.get('lon'));
      const hasLoc = Number.isFinite(lat) && Number.isFinite(lon) && Math.abs(lat) <= 90 && Math.abs(lon) <= 180;
      if (!name && !hasLoc) return json(400, { error: 'Send a course name or location.' });
      const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
      if (env.PER_USER_LIMIT && !(await env.PER_USER_LIMIT.limit({ key: 'par:' + ip })).success)
        return json(429, { error: 'Too many tries. Wait a minute.' });
      // Same course asked again: answer from Cloudflare's cache (scorecards rarely change).
      const cacheKey = new Request('https://pars.cache/v2/' + encodeURIComponent(name.toLowerCase()) + '/' + (hasLoc ? lat.toFixed(3) + ',' + lon.toFixed(3) : 'any'));
      const cache = caches.default;
      const hit = await cache.match(cacheKey);
      if (hit) return json(200, await hit.json());
      const API = 'https://api.opengolfapi.org/api/v1/courses';
      let lastStatus = 0;
      const get = async url => { const r = await fetch(url, { headers: { accept: 'application/json', 'user-agent': 'FairwayAccess/1.0 (+https://fairway-access.pages.dev)' }, signal: AbortSignal.timeout(8000) }); lastStatus = r.status; if (!r.ok) throw new Error('bad status'); return r.json(); };
      const words = s => new Set(String(s || '').toLowerCase().replace(/&/g, ' and ').replace(/[^a-z0-9 ]/g, ' ')
        .replace(/\b(the|golf|course|courses|club|links|country|cc|gc|resort|and|at|of)\b/g, ' ').split(/\s+/).filter(Boolean));
      const want = words(name);
      const match = c => { const w = words(c.course_name); let n = 0; for (const x of want) if (w.has(x)) n++; return want.size ? n / want.size : 0; };
      const miles = c => hasLoc && Number.isFinite(c.lat) && Number.isFinite(c.lng) ? Math.hypot((c.lat - lat) * 69, (c.lng - lon) * 69 * Math.cos(lat * Math.PI / 180)) : null;
      let best = null, why = '';
      try {
        const lists = [];
        const failed = () => `OpenGolfAPI lookup failed (${lastStatus || 'no answer'})`;
        const soft = () => { why = failed(); return { courses: [] }; };
        if (name) lists.push(get(`${API}/search?q=${encodeURIComponent(name)}&limit=10`).catch(soft));
        if (hasLoc) lists.push(get(`${API}/search?lat=${lat}&lng=${lon}&radius_mi=3&limit=15`).catch(soft));
        const seen = new Map();
        for (const l of await Promise.all(lists)) for (const c of (l && l.courses) || []) if (c && c.id) seen.set(c.id, c);
        const scored = [...seen.values()].map(c => {
          const m = match(c), d = miles(c);
          // A good name match near the spot wins. With no location, the name has to match well.
          if (d != null && d > 3) return null;
          if (d == null && m < 0.6) return null;
          if (want.size && m === 0 && (d == null || d > 0.6)) return null;
          return { c, score: m * 10 + (d != null ? 5 - d * 2 : 0) };
        }).filter(Boolean).sort((a, b) => b.score - a.score);
        best = scored.length ? scored[0].c : null;
        if (!best && !why) why = 'no matching course (' + seen.size + ' checked)';
      } catch { best = null; why = `OpenGolfAPI lookup failed (${lastStatus || 'no answer'})`; }
      let body = { pars: null, why };
      if (best) {
        try {
          const d = await get(`${API}/${encodeURIComponent(best.id)}`);
          const holes = (d.holes_data || []).filter(h => h && h.number >= 1 && h.number <= 18 && h.par >= 3 && h.par <= 6);
          if (holes.length >= 9) {
            const n = holes.some(h => h.number > 9) ? 18 : 9;
            const pars = Array.from({ length: n }, (_, k) => (holes.find(h => h.number === k + 1) || {}).par || null);
            body = { pars: pars.map(p => p || 4), found: pars.filter(Boolean).length, name: d.course_name || best.course_name, source: 'OpenGolfAPI' };
          } else body = { pars: null, why: 'no hole data for ' + best.course_name };
        } catch { body = { pars: null, why: `OpenGolfAPI lookup failed (${lastStatus || 'no answer'})` }; }
      }
      const save = (body.pars || /no matching|no hole data/.test(body.why || '')) && cache.put(cacheKey, new Response(JSON.stringify(body), { headers: { 'cache-control': `max-age=${body.pars ? 30 * 86400 : 86400}` } }))
      if (save && ctx && ctx.waitUntil) ctx.waitUntil(save.catch(() => {}));
      return json(200, body);
    }

    if (request.method !== 'POST') return json(405, { error: 'Use POST.' });
    if (!okOrigin) return json(403, { error: 'This service only works from the Fairway Access website.' });
    if (!env.GOOGLE_MAPS_KEY || !env.USAGE) return json(503, { error: 'Google search is not set up.', fallback: true });

    const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
    if (env.PER_USER_LIMIT && !(await env.PER_USER_LIMIT.limit({ key: ip })).success)
      return json(429, { error: 'Too many searches. Wait a minute.', fallback: true });

    // ---- Check the request ----
    let b;
    try { b = await request.json(); } catch { return json(400, { error: 'Bad request.' }); }
    const q = typeof b.q === 'string' ? b.q.trim().slice(0, 100) : '';
    const lat = Number(b.lat), lon = Number(b.lon);
    const hasPlace = Number.isFinite(lat) && Number.isFinite(lon) && Math.abs(lat) <= 90 && Math.abs(lon) <= 180;
    if (!q && !hasPlace) return json(400, { error: 'Send a course name or a location.' });
    const miles = Math.min(50, Math.max(1, Number(b.miles) || 25));

    // ---- Free-use guard: stop before Google's free amount runs out ----
    // Google's month and day start at midnight Pacific time, so the counts use that clock too.
    const day = new Intl.DateTimeFormat('en-CA', { timeZone: 'America/Los_Angeles' }).format(new Date()), month = day.slice(0, 7);
    const none = () => json(429, { error: 'Free Google searches are used up for now.', fallback: true });
    // A search is counted BEFORE Google is asked. If the count can't be read or saved, Google isn't asked at all,
    // so there can never be a search that nobody counted. The app uses OpenStreetMap instead.
    try {
      const [d, m] = await Promise.all([env.USAGE.get('d:' + day), env.USAGE.get('m:' + month)]);
      const usedDay = +d || 0, usedMonth = +m || 0;
      if (usedDay >= (+env.DAILY_LIMIT || 140) || usedMonth >= (+env.MONTHLY_LIMIT || 4500)) return none();
      await Promise.all([
        env.USAGE.put('d:' + day, String(usedDay + 1), { expirationTtl: 3 * 86400 }),
        env.USAGE.put('m:' + month, String(usedMonth + 1), { expirationTtl: 40 * 86400 }),
      ]);
    } catch { return none(); }

    // ---- Ask Google for golf courses ----
    const body = { textQuery: q ? `${q} golf course` : 'golf course', includedType: 'golf_course', strictTypeFiltering: true, pageSize: 20, regionCode: 'us' };
    if (hasPlace) body.locationBias = { circle: { center: { latitude: lat, longitude: lon }, radius: Math.min(50000, miles * 1609.34) } };
    let r;
    try {
      r = await fetch('https://places.googleapis.com/v1/places:searchText', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'X-Goog-Api-Key': env.GOOGLE_MAPS_KEY, 'X-Goog-FieldMask': FIELDS },
        body: JSON.stringify(body),
      });
    } catch { return json(502, { error: 'Google did not answer.', fallback: true }); }
    // Google's own daily limit (set in Google Cloud) also lands here as 429: the app falls back.
    if (!r.ok) {
      // Pass on Google's reason (never the key) so problems like "API not enabled" are easy to spot.
      const why = await r.json().then(e => e?.error?.message || '').catch(() => '');
      return json(r.status === 429 ? 429 : 502, { error: `Google returned ${r.status}. ${String(why).slice(0, 300)}`, fallback: true });
    }
    const j = await r.json().catch(() => ({}));
    const courses = (j.places || [])
      .filter(p => p.businessStatus !== 'CLOSED_PERMANENTLY' && p.location && isCourse(p))
      .map(p => ({
        id: p.id,
        name: p.displayName?.text || '',
        address: p.shortFormattedAddress || '',
        lat: p.location.latitude,
        lon: p.location.longitude,
        maps: p.googleMapsUri || '',
        closed: p.businessStatus === 'CLOSED_TEMPORARILY',
        access: p.accessibilityOptions || {},
      }))
      .filter(c => c.name);
    return json(200, { courses, source: 'Google Maps' });
  },
};
