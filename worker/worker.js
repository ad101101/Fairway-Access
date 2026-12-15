// Fairway Access course search proxy (Cloudflare Worker)
// Keeps the Google Maps key secret, only accepts requests from the Fairway Access site,
// and counts searches so the app never goes past Google's free monthly amount.

// Only "Pro" fields: these use Google's 5,000-free-per-month Text Search Pro.
// Do NOT add phone, website or rating: those switch every search to the pricier Enterprise level.
const FIELDS = 'places.id,places.displayName,places.shortFormattedAddress,places.location,places.googleMapsUri,places.businessStatus,places.accessibilityOptions';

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

    // ---- Feedback: POST /feedback saves a message. There is no way to read it from the web:
    // only the "Read feedback" GitHub workflow (with the Cloudflare key) can read it. ----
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
      const text = clean(b.text, 2000), from = clean(b.from, 100), device = clean(b.device, 20);
      if (!text) return json(400, { error: 'Type your feedback first.' });
      const t = Date.now();
      try {
        await env.USAGE.put(`fb:${t}:${crypto.randomUUID().slice(0, 8)}`, JSON.stringify({ t, text, from, device }), { expirationTtl: 365 * 86400 });
      } catch { return json(429, { error: 'Busy right now. Try again in a minute.' }); }
      return json(200, { ok: true });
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
    const day = new Date().toISOString().slice(0, 10), month = day.slice(0, 7);
    const [d, m] = await Promise.all([env.USAGE.get('d:' + day), env.USAGE.get('m:' + month)]);
    const usedDay = +d || 0, usedMonth = +m || 0;
    if (usedDay >= (+env.DAILY_LIMIT || 140) || usedMonth >= (+env.MONTHLY_LIMIT || 4500))
      return json(429, { error: 'Free Google searches are used up for now.', fallback: true });
    // Save the new counts in the background, so the search doesn't wait for them.
    const saving = Promise.all([
      env.USAGE.put('d:' + day, String(usedDay + 1), { expirationTtl: 3 * 86400 }),
      env.USAGE.put('m:' + month, String(usedMonth + 1), { expirationTtl: 40 * 86400 }),
    ]).catch(() => {});
    if (ctx?.waitUntil) ctx.waitUntil(saving); else await saving;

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
      .filter(p => p.businessStatus !== 'CLOSED_PERMANENTLY' && p.location)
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
