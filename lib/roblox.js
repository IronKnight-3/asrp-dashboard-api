// Roblox public-API client shared by the dashboard endpoints.
//
// Roblox rate-limits its public endpoints per IP very aggressively (a single
// search can burn the budget, after which every call returns 429 for a
// while). Firing several requests in parallel for one keystroke made the
// username box look broken, so everything goes through one global queue:
//   - one request at a time, with a minimum gap between them
//   - 429s back off and retry instead of giving up
//   - the search endpoint is optional: if it is rate limited, the exact
//     username lookup (a different endpoint with its own budget) still runs
//   - results are cached for 10 minutes, and a rate-limited query is cached
//     for a minute so repeated prefixes don't burn the budget again
const cache = new Map();
let lastAt = 0;
let cooldownUntil = 0;

const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
const MIN_GAP_MS = 600;

async function queuedFetchJson(url, opts = {}, { timeoutMs = 4000 } = {}) {
  // While Roblox is cooling us down, answer instantly instead of making the
  // request (and the user) wait - the caller then falls back gracefully.
  if (Date.now() < cooldownUntil) return { data: null, error: 'ratelimited' };
  // Wait for our turn (serialised across all callers in this process).
  const wait = Math.max(0, lastAt + MIN_GAP_MS - Date.now());
  if (wait > 0) await sleep(wait);
  lastAt = Date.now();
  const r = await fetch(url, { ...opts, signal: AbortSignal.timeout(timeoutMs) }).catch(() => null);
  if (!r) return { data: null, error: 'network' };
  if (r.status === 429) {
    // Back off globally so later callers don't keep hammering too.
    cooldownUntil = Date.now() + 8000;
    return { data: null, error: 'ratelimited' };
  }
  if (!r.ok) return { data: null, error: `http ${r.status}` };
  return { data: await r.json().catch(() => null), error: null };
}

function cacheGet(key) {
  const hit = cache.get(key);
  if (!hit) return undefined;
  const ttl = hit.rows.length ? 10 * 60 * 1000 : hit.rateLimited ? 60 * 1000 : 2 * 60 * 1000;
  return Date.now() - hit.at < ttl ? hit : undefined;
}
function cacheSet(key, value) {
  if (cache.size > 500) cache.clear();
  cache.set(key, { at: Date.now(), ...value });
}

// Exact username -> account. Returns { found: true|false|null } where null
// means "Roblox couldn't answer" (rate limited / down), not "no such user".
async function lookupRobloxUsername(username) {
  const name = String(username || '').trim();
  if (!name) return { found: null, rows: [] };
  const key = `name:${name.toLowerCase()}`;
  const hit = cacheGet(key);
  if (hit) return { found: hit.found, rows: hit.rows };
  let out = { found: null, rows: [] };
  for (let i = 0; i < 2; i++) {
    const { data, error } = await queuedFetchJson('https://users.roblox.com/v1/usernames/users', {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({ usernames: [name], excludeBannedUsers: false }),
    });
    if (error === 'ratelimited') { if (i === 0) { await sleep(1200); continue; } break; }
    if (error) break;
    const rows = (data?.data || []).map((u) => ({ username: u.name, robloxId: u.id ? String(u.id) : null, displayName: u.displayName || null, exact: true }));
    out = { found: rows.length > 0, rows };
    break;
  }
  if (out.found !== null) cacheSet(key, out);
  return out;
}

// Partial username search across all Roblox accounts. Returns an array, or
// null when Roblox couldn't be queried (the caller then relies on the exact
// lookup and in-game/verified/punishment sources).
async function searchRobloxUsers(q) {
  const key = `search:${String(q || '').toLowerCase()}`;
  const hit = cacheGet(key);
  if (hit) return hit.rows;
  for (let i = 0; i < 2; i++) {
    const { data, error } = await queuedFetchJson(`https://users.roblox.com/v1/users/search?keyword=${encodeURIComponent(q)}&limit=10`, { headers: { Accept: 'application/json' } });
    if (error === 'ratelimited') { if (i === 0) { await sleep(1200); continue; } break; }
    if (error) return null;
    const rows = (data?.data || []).filter((u) => u?.name && u?.id).map((u) => ({ username: u.name, robloxId: String(u.id), displayName: u.displayName || null, exact: false }));
    cacheSet(key, { rows });
    return rows;
  }
  // Query was rate limited: remember that briefly so retyping it is free.
  cacheSet(key, { rows: [], rateLimited: true });
  return null;
}

module.exports = { lookupRobloxUsername, searchRobloxUsers, robloxCoolingDown: () => Date.now() < cooldownUntil };
