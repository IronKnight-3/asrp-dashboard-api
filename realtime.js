// Realtime invalidation bus (WebSocket).
//
// The dashboard used to poll: CAD boards/MDT every 15s, status every
// 30s, etc. Instead, this watches the few collections that change
// often (CAD calls per division, tickets, status samples) and
// broadcasts a tiny "invalidate" message the moment a fingerprint
// (document count + latest updatedAt) changes. Clients refetch
// through their normal REST endpoints, so payloads stay exactly as
// they already are - only the *timing* improves (instant vs <=15s)
// and poll volume drops (pages relax to a 60s backstop poll while
// their socket is live).
//
// Auth: logged-in clients mint a single-use 60s ticket via
// POST /api/realtime/ticket (normal JWT, through the web proxy) and
// present it as ?ticket= on the upgrade. Unauthenticated clients may
// connect too but can only subscribe to the public `status` topic
// (the public status page has no login). `tickets` requires a staff
// tier. Topics are checked again at subscribe time.
const { WebSocketServer } = require('ws');
const crypto = require('crypto');

const STAFF_TIERS = ['ownership', 'management', 'internal_affairs', 'administration', 'moderation'];
const tickets = new Map(); // ticket -> { userId, role, exp }
const clients = new Set(); // { ws, userId, role, authed, topics:Set, alive }

function mintTicket(userId, role) {
  const t = crypto.randomUUID();
  tickets.set(t, { userId, role: role || null, exp: Date.now() + 60000 });
  return t;
}

function topicAllowed(client, topic) {
  if (topic === 'status') return true;
  if (!client.authed) return false;
  if (topic.startsWith('cad:')) return true;
  // Infraction/appeal invalidations carry no data - clients refetch via
  // their normal access-checked REST endpoints. Any signed-in user may
  // subscribe (Discord Staff roster members often hold no staff tier).
  if (topic === 'infractions') return true;
  // Staff ops sections (watchdog, BOLOs, reports, logs, players):
  // the ping carries no data - clients refetch their normal
  // access-checked REST endpoints. Any signed-in user may subscribe.
  if (topic === 'staff-ops') return true;
  // Data-list topics (economy, court, loa, ...): same deal - the
  // ping carries no data, clients refetch their access-checked REST
  // endpoints, so any signed-in user may subscribe.
  if (['economy', 'court', 'loa', 'suggestions', 'giveaways', 'trainings', 'appeals', 'leaderboard', 'activity', 'highranks', 'promotions', 'audit', 'marketplace', 'partnerships', 'vc-transcripts'].includes(topic)) return true;
  if (topic === 'tickets') return STAFF_TIERS.includes(client.role || '');
  return false;
}

function broadcast(topic, payload) {
  const msg = JSON.stringify({ type: 'invalidate', topic, at: new Date().toISOString(), ...(payload || {}) });
  for (const c of clients) {
    if (c.topics.has(topic) && c.ws.readyState === 1) {
      try { c.ws.send(msg); } catch {}
    }
  }
}

async function fingerprintWatcher(deps) {
  const last = new Map();
  // Each fingerprint gets a 10s budget: one hanging query must never
  // stall the whole watcher loop (which silently killed every
  // topic's pings, staff-ops included, until the next restart).
  const check = async (topic, fpInput) => {
    let fp = null;
    try { fp = await Promise.race([Promise.resolve(fpInput).catch(() => null), new Promise((r) => setTimeout(() => r(null), 10000))]); } catch { return; }
    if (fp == null) return;
    if (last.has(topic) && last.get(topic) !== fp) broadcast(topic, {});
    last.set(topic, fp);
  };
  while (true) {
    try {
      const now = Date.now();
      for (const [t, v] of tickets) if (v.exp < now) tickets.delete(t);
      for (const div of ['le', 'fd', 'dot', 'civ']) {
        await check(`cad:${div}`, deps.cadFingerprint(div));
      }
      await check('tickets', deps.ticketFingerprint());
      await check('status', deps.statusFingerprint());
      if (deps.infractionFingerprint) await check('infractions', deps.infractionFingerprint());
      if (deps.staffOpsFingerprint) await check('staff-ops', deps.staffOpsFingerprint());
      if (deps.economyFingerprint) await check('economy', deps.economyFingerprint());
      if (deps.courtFingerprint) await check('court', deps.courtFingerprint());
      if (deps.loaFingerprint) await check('loa', deps.loaFingerprint());
      if (deps.suggestionsFingerprint) await check('suggestions', deps.suggestionsFingerprint());
      if (deps.giveawaysFingerprint) await check('giveaways', deps.giveawaysFingerprint());
      if (deps.trainingsFingerprint) await check('trainings', deps.trainingsFingerprint());
      if (deps.appealsFingerprint) await check('appeals', deps.appealsFingerprint());
      if (deps.leaderboardFingerprint) await check('leaderboard', deps.leaderboardFingerprint());
      if (deps.activityFingerprint) await check('activity', deps.activityFingerprint());
      if (deps.highranksFingerprint) await check('highranks', deps.highranksFingerprint());
      if (deps.promotionsFingerprint) await check('promotions', deps.promotionsFingerprint());
      if (deps.auditFingerprint) await check('audit', deps.auditFingerprint());
      if (deps.marketplaceFingerprint) await check('marketplace', deps.marketplaceFingerprint());
      if (deps.partnershipsFingerprint) await check('partnerships', deps.partnershipsFingerprint());
      if (deps.vcTranscriptsFingerprint) await check('vc-transcripts', deps.vcTranscriptsFingerprint());
    } catch {}
    await new Promise((r) => setTimeout(r, 3000));
  }
}

function attachRealtime(httpServer, deps) {
  const wss = new WebSocketServer({ server: httpServer, path: '/ws' });
  wss.on('connection', (ws, req) => {
    let authed = false, userId = null, role = null;
    try {
      const url = new URL(req.url, 'http://local');
      const ticket = url.searchParams.get('ticket');
      if (ticket && tickets.has(ticket)) {
        const rec = tickets.get(ticket);
        tickets.delete(ticket);
        if (rec.exp >= Date.now()) { authed = true; userId = rec.userId; role = rec.role; }
      }
    } catch {}
    const client = { ws, userId, role, authed, topics: new Set(), alive: true };
    clients.add(client);
    ws.on('pong', () => { client.alive = true; });
    ws.on('message', (raw) => {
      let msg = null;
      try { msg = JSON.parse(String(raw)); } catch { return; }
      if (msg.type === 'subscribe' && Array.isArray(msg.topics)) {
        for (const t of msg.topics.slice(0, 20)) {
          if (typeof t === 'string' && topicAllowed(client, t)) client.topics.add(t);
        }
      } else if (msg.type === 'unsubscribe' && Array.isArray(msg.topics)) {
        for (const t of msg.topics) client.topics.delete(t);
      } else if (msg.type === 'ping') {
        try { ws.send(JSON.stringify({ type: 'pong' })); } catch {}
      }
    });
    ws.on('close', () => clients.delete(client));
    ws.on('error', () => clients.delete(client));
    try { ws.send(JSON.stringify({ type: 'hello', authed })); } catch {}
  });
  // Heartbeat: terminate dead sockets (proxies/Render drop idle ones).
  setInterval(() => {
    for (const c of [...clients]) {
      if (!c.alive) { try { c.ws.terminate(); } catch {} clients.delete(c); continue; }
      c.alive = false;
      try { c.ws.ping(); } catch {}
    }
  }, 30000).unref?.();
  fingerprintWatcher(deps).catch(() => null);
  console.log('[realtime] websocket server attached at /ws');
  return wss;
}

module.exports = { attachRealtime, mintTicket, broadcast };
