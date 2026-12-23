const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const crypto = require('crypto');
const { requireRole, requireMember, getIsMember, getUserRole, getRoleFromMember, WebDeveloper, isWebDeveloper, invalidateWebDeveloperCache, getDeveloperPermissions, getWebDeveloper, DeveloperRank } = require('./middleware/auth');
const registerInvestigationRoutes = require('./routes/investigations');
const { attachRealtime, mintTicket } = require('./realtime');
const { lookupRobloxUsername, searchRobloxUsers } = require('./lib/roblox');
const jwt = require('jsonwebtoken');
const { sendChannelMessage, editChannelMessage, sendDM, addRole, removeRole, fetchChannelMessages, getLastDiscordError } = require('./utils/discord');
const C = require('./utils/components');
require('dotenv').config();
const { dashboardBase } = require("./utils/investigationNotify");

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
// CORS allowlist: production frontend origin + FRONTEND_ORIGIN env extras
// (comma list) + localhost. Unknown browser origins are rejected instead
// of the old reflect-anything fallback; set FRONTEND_ORIGIN on Render to
// add preview domains. Server-to-server calls (no Origin) always pass.
const _corsOrigins = ['https://aksrp-dashboard-frontend.vercel.app', ...String(process.env.FRONTEND_ORIGIN || '').split(',').map((s) => s.trim()).filter(Boolean)];
if (!String(process.env.FRONTEND_ORIGIN || '').trim()) console.warn('[cors] FRONTEND_ORIGIN not set - allowing only the production frontend origin + localhost. Set FRONTEND_ORIGIN on Render to add preview domains.');
app.use(cors({
  origin: (origin, cb) => {
    if (!origin) return cb(null, true);
    if (_corsOrigins.includes(origin) || /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin) || (origin && origin.endsWith(".vercel.app")) || (origin && origin.includes("prod.page"))) return cb(null, true);
    return cb(null, false); // no ACAO header - browser blocks the read; no 500s
  },
}));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Cache-Control', 'no-store');
  next();
});
app.use('/api', webControlGate); // Web Control site/module locks (defined below - hoisted)
// In-memory rate limiting (single-instance API): buckets keyed by limiter
// name + IP (or a custom key), swept periodically. Stops credential
// stuffing, upload flooding and request floods cheaply.
const _rlBuckets = new Map();
setInterval(() => { const now = Date.now(); for (const [k, b] of _rlBuckets) if (now > b.resetAt) _rlBuckets.delete(k); }, 60000).unref?.();
function rateLimit(name, windowMs, max, keyFn) {
  return (req, res, next) => {
    let key;
    try { key = (keyFn ? keyFn(req) : null) || req.ip || 'unknown'; } catch { key = req.ip || 'unknown'; }
    const bkey = `${name}:${key}`;
    const now = Date.now();
    let b = _rlBuckets.get(bkey);
    if (!b || now > b.resetAt) { b = { count: 0, resetAt: now + windowMs }; _rlBuckets.set(bkey, b); }
    b.count++;
    if (b.count > max) {
      res.setHeader('Retry-After', String(Math.max(1, Math.ceil((b.resetAt - now) / 1000))));
      return res.status(429).json({ error: 'Too many requests - please wait a moment and try again.' });
    }
    next();
  };
}
app.use(rateLimit('global', 60000, 900));
app.use(express.json({ limit: '30mb' }));

async function connectMongoWithRetry(uri, attempts = 10) {
  for (let i = 1; i <= attempts; i++) {
    try {
      await mongoose.connect(uri, { serverSelectionTimeoutMS: 15000, maxPoolSize: 20 });
      console.log('Connected to MongoDB');
      await ensureApiIndexes().catch(() => null);
      return;
    } catch (err) {
      console.error(`MongoDB attempt ${i}/${attempts}: ${err.message}`);
      if (i < attempts) await new Promise(r => setTimeout(r, 5000 * i));
    }
  }
  throw new Error('MongoDB unreachable');
}
connectMongoWithRetry(process.env.MONGO_URI).catch(err => {
  console.error('API cannot start:', err.message);
  process.exit(1);
});

// Realtime: single-use ticket clients present on the /ws upgrade.
// Minted over the normal JWT auth (via the web proxy), 60s expiry -
// the JWT itself never appears in a URL. See api/realtime.js.
app.post('/api/realtime/ticket', requireMember(), async (req, res) => {
  res.json({ ticket: mintTicket(req.userId, req.userRole), expiresInSec: 60 });
});

// Indexes for API-owned collections. The bot's own models define theirs;
// these API-side strict:false models have none, and the CAD frontend
// polls several of them every 10-15s - without indexes every poll is a
// scan that grows with total data. createIndex is idempotent/safe.
async function ensureApiIndexes() {
  const specs = [
    [CadCall, { guildId: 1, division: 1, status: 1, createdAt: -1 }],
    [CadCall, { guildId: 1, status: 1, createdAt: -1 }],
    [CadCharacter, { guildId: 1, discordId: 1 }],
    [CadCharacter, { guildId: 1, division: 1, available: 1 }],
    [CadPreference, { guildId: 1, discordId: 1 }, { unique: true }],
    [CadBolo, { guildId: 1, active: 1, createdAt: -1 }],
    [CadDeployment, { guildId: 1, status: 1, createdAt: -1 }],
    [BotDeploy, { guildId: 1, startedAt: -1 }],
    [BotUptime, { guildId: 1, date: 1 }, { unique: true }],
    [StatusSample, { at: 1 }],
    [CadWarrant, { guildId: 1, subjectName: 1 }],
    [CadSentence, { guildId: 1, subjectName: 1 }],
    [AuditLog, { timestamp: -1 }],
    [AuditLog, { action: 1, timestamp: -1 }],
    [AuditLog, { actorId: 1, timestamp: -1 }],
    [QuizAttempt, { guildId: 1, discordId: 1, createdAt: -1 }],
    [AltLink, { guildId: 1, discordId: 1 }],
    [AltLink, { guildId: 1, linkedDiscordId: 1 }],
    [MapSample, { guildId: 1, at: -1 }],
    [MapSample, { at: 1 }, { expireAfterSeconds: 7 * 86400 }],
  ];
  for (const [Model, keys, opts] of specs) {
    try { await Model.collection.createIndex(keys, opts || {}); }
    catch (e) { console.warn(`[indexes] ${Model.modelName} ${JSON.stringify(keys)} failed: ${e.message}`); }
  }
  console.log('[indexes] API-owned collection indexes ensured');
}

const GUILD_ID = process.env.DISCORD_GUILD_ID;
const ERLC_API_KEY = process.env.ERLC_API_KEY;
const DISCORD_API = 'https://discord.com/api/v10';

const STAFF_ROLES = ['moderation', 'administration', 'internal_affairs', 'management', 'ownership'];
const MGMT_ROLES = ['management', 'ownership'];
const BAN_ROLES = ['administration', 'internal_affairs', 'management', 'ownership'];

const CH = {
  ERLC_MOD_LOG: '1459609025783136389',
  BOLO_LOG: '1482048979217678419',
  STAFF_REQUEST: '1459609024507940975',
  LOA_REQUEST: '1482053386793648209',
  SHIFT_LOG: '1482052375832297635',
  SESSION: '1482039980506349598',
  // Staff infractions + promotions - same channels the Discord bot posts to
  // (utils/infractions.js / utils/promotions.js in the bot repo).
  INFRACTION: '1459609024805732369',
  INFRACTION_LOG: '1459609025783136391',
  PROMOTION: '1459609024805732368',
};
const ROLES = {
  BOLO_APPROVER: '1482029595703378031',
  LOA_REVIEWER: '1482035269480747250',
  LOA: '1459609014852784442',
  ON_DUTY: '1459609014873620795',
  ON_BREAK: '1459609014873620794',
  STAFF_ELIGIBLE: '1459609014865236034',
  SESSION_NOTIF: process.env.SESSION_NOTIFICATION_ROLE_ID || '1459609014827487417',
};
const JOIN_URL = 'https://www.roblox.com/games/start?placeId=2534724415&launchData=%7B%22psCode%22%3A%22WxBCy%22%7D';

// Escape user input before using it in a RegExp (search boxes, usernames) -
// a stray `[` or `(` would otherwise throw / hang the query.
function escapeRegExp(s) { return String(s ?? '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

function fmtDiscordTs(d) {
  const t = new Date(d).getTime();
  return Number.isFinite(t) ? `<t:${Math.floor(t / 1000)}:F>` : '-';
}

// Single ER:LC status fetch used by session status, overview, player list.
let _erlcKeyCache = { at: 0, key: null };
async function resolveErlcApiKey() {
  if (ERLC_API_KEY) return ERLC_API_KEY;
  if (_erlcKeyCache.key && Date.now() - _erlcKeyCache.at < 60e3) return _erlcKeyCache.key;
  try {
    const cfg = await GuildConfig.findOne({ guildId: GUILD_ID }).lean().catch(() => null);
    const key = cfg?.settings?.erlcApiKey || null;
    _erlcKeyCache = { at: Date.now(), key };
    return key;
  } catch { return null; }
}
// ER:LC coords arrive as numbers on the happy path, but be liberal:
// coerce numeric strings and accept the alternate key spellings so
// live-map dots / history sampling never silently drop every player
// because of one shape change upstream.
const _coord = (v) => { const n = Number(v); return Number.isFinite(n) ? n : undefined; };
// ER:LC sometimes returns collections as object maps; warn once per key
// instead of on every poll so the log stays readable.
const _erlcShapeWarned = new Set();
async function _fetchErlcStatusLive() {
  const apiKey = await resolveErlcApiKey();
  if (!apiKey) throw new Error('ER:LC API key not configured - set ERLC_API_KEY env on the API or run the bot /config ER:LC API Key setting.');
  const r = await fetch('https://api.erlc.gg/v2/server?Players=true&Queue=true&Staff=true', {
    headers: { 'server-key': apiKey },
  });
  const rawText = await r.text();
  if (!r.ok) throw new Error(`ERLC ${r.status}: ${rawText.slice(0, 200)}`);
  const d = JSON.parse(rawText);
  // ER:LC v2 returns player OBJECTS ({ Player, RobloxId, DiscordId, Team });
  // v1 returned "username:id" strings. Handle both shapes.
  // Normalise whatever shape comes back: arrays (normal), a wrapping
  // {Players:[...]} object, a username->entry map, or a bare array body.
  // (A non-array slip-through here previously crashed the player list.)
  const asArray = (v, key) => {
    if (Array.isArray(v)) return v;
    if (v && typeof v === 'object') {
      if (Array.isArray(v[key])) return v[key];
      if (Array.isArray(v[key.toLowerCase()])) return v[key.toLowerCase()];
      const entries = Object.entries(v);
      if (entries.length && entries.every(([, x]) => x && typeof x === 'object')) {
        if (!_erlcShapeWarned.has(key)) {
          _erlcShapeWarned.add(key);
          console.warn(`[ERLC] ${key} arrived as an object map - normalising ${entries.length} entries (logging once).`);
        }
        return entries.map(([k, val]) => ({ Player: val.Player || val.Username || val.username || k, ...val }));
      }
      if (!_erlcShapeWarned.has(`shape:${key}`)) {
        _erlcShapeWarned.add(`shape:${key}`);
        console.warn(`[ERLC] Unexpected ${key} shape:`, JSON.stringify(v).slice(0, 200));
      }
    }
    return [];
  };
  const root = Array.isArray(d) ? { Players: d } : (d || {});
  const _panel = await SessionPanel.findOne({ guildId: GUILD_ID }).select('statusOverride').lean().catch(() => null);
  const _sessionOverride = _panel?.statusOverride || null;
  const playersArr = asArray(root.Players ?? root.players ?? root.data?.Players, 'Players');
  const queueArr = asArray(root.Queue ?? root.queue ?? root.data?.Queue, 'Queue');
  const staffArr = asArray(root.Staff ?? root.staff ?? root.data?.Staff, 'Staff');
  const parse = (arr) => asArray(arr, 'Players').map((p) => {
    if (p && typeof p === 'object') {
      let rid = p.RobloxId ?? p.robloxId ?? p.UserId ?? p.userId ?? p.Id ?? p.id;
      let uname = p.Player || p.player || p.Username || p.username || p.Name || p.name || 'Unknown';
      // ER:LC's Player field is "Username:UserId" - split it so the
      // username is clean and the id can drive avatars/profile links.
      if ((rid === undefined || rid === null || rid === '') && typeof uname === 'string') {
        const ci = uname.lastIndexOf(':');
        if (ci > 0 && /^\d+$/.test(uname.slice(ci + 1))) { rid = uname.slice(ci + 1); uname = uname.slice(0, ci); }
      }
      return {
        username: uname,
        robloxId: rid !== undefined && rid !== null && rid !== '' ? String(rid) : undefined,
        discordId: p.DiscordId || p.discordId || undefined,
        team: p.Team || p.team || undefined,
        callsign: p.Callsign || p.callsign || undefined,
        permission: p.Permission || p.permission || undefined,
        wantedStars: Number(p.WantedStars ?? p.wantedStars ?? 0) || 0,
        x: _coord(p.Location?.LocationX ?? p.Location?.x ?? p.Location?.X ?? p.LocationX ?? p.X ?? p.x),
        z: _coord(p.Location?.LocationZ ?? p.Location?.z ?? p.Location?.Z ?? p.LocationZ ?? p.Z ?? p.z),
        postal: p.Location?.PostalCode || p.PostalCode || undefined,
        street: p.Location?.StreetName || p.StreetName || undefined,
        building: p.Location?.BuildingNumber || p.BuildingNumber || undefined,
      };
    }
    const [u, i] = String(p || '').split(':');
    return { username: u, robloxId: i || undefined };
  });
  const playerList = parse(playersArr);
  const staffList = parse(staffArr);
  // "Staff in-game" = staff entries who are actually connected as players.
  // ER:LC's Staff array can include staff who aren't in-game right now (it
  // returns entries even with no session running), which made headers show
  // e.g. Staff 3 alongside 1/50 players.
  const _pIds = new Set(playerList.map((p) => p.robloxId).filter(Boolean));
  const _pNames = new Set(playerList.map((p) => String(p.username || '').toLowerCase()));
  const staffInGame = staffList.filter((s) => (s.robloxId && _pIds.has(s.robloxId)) || _pNames.has(String(s.username || '').toLowerCase())).length;
  return {
    players: playersArr.length,
    queue: queueArr.length,
    staff: staffArr.length,
    staffInGame,
    maxPlayers: root.MaxPlayers || root.maxPlayers || 40,
    joinCode: root.JoinKey || root.joinKey || 'N/A',
    // Mirror the bot's session panel logic exactly: an explicit override
    // (Discord /session start|shutdown, or the web buttons) wins;
    // otherwise online only when players are actually in-game. The
    // ER:LC API returns JoinKey/Staff even with no session running, so
    // the old "JoinKey present = online" check was always true.
    isOnline: _sessionOverride === 'online' ? true : _sessionOverride === 'offline' ? false : playersArr.length > 0,
    playerList,
    queueList: parse(queueArr),
    staffList,
  };
}
// 5s TTL cache + in-flight dedupe: many endpoints (overview, session,
// player list, CAD matcher, live map) call fetchErlcStatus back-to-back;
// without this each one burns an ER:LC API request + a DB read.
let _erlcStatusCache = { at: 0, data: null, inflight: null };
async function fetchErlcStatus() {
  if (_erlcStatusCache.data && Date.now() - _erlcStatusCache.at < 5000) return _erlcStatusCache.data;
  if (_erlcStatusCache.inflight) return _erlcStatusCache.inflight;
  _erlcStatusCache.inflight = _fetchErlcStatusLive()
    .then((d) => { _erlcStatusCache = { at: Date.now(), data: d, inflight: null }; return d; })
    .catch((e) => { _erlcStatusCache.inflight = null; throw e; });
  return _erlcStatusCache.inflight;
}
// ER:LC server-down CAD reset: when the in-game server goes offline,
// nobody is in-game - close every open call, expire panics and stand
// down active deployments so stale incidents never linger on boards.
// The CAD frontend also blocks dispatch while serverUp === false.
let _cadServerWasUp = null;
let _cadDownSince = null;
let _cadDownStreak = 0;
// CAD up/down must key off ACTUAL players in-game, not the session-panel
// override: a stale 'offline' override (planned shutdown pressed, server
// later restarted by hand) reported isOnline=false while people were
// in-game and blocked/reset the CAD on a live server.
function cadServerIsUp(s) {
  if (!s) return null;
  return s.players > 0 || s.isOnline === true;
}
function cadServerDownConfirmed() {
  return _cadDownSince !== null && Date.now() - _cadDownSince > 20000;
}
async function resetCadForServerDown() {
  const now = new Date();
  const [callsRes, panicsRes] = await Promise.all([
    CadCall.updateMany({ guildId: GUILD_ID, status: { $ne: 'closed' } }, { $set: { status: 'closed', closedAt: now, closedReason: 'server-offline' }, $push: { timeline: { at: now, by: 'System', text: 'ER:LC server went offline - call reset.' } } }).catch(() => ({ modifiedCount: 0 })),
    CadPanic.updateMany({ guildId: GUILD_ID, status: 'active' }, { $set: { status: 'expired', expiredAt: now, expiredReason: 'server-offline' } }).catch(() => ({ modifiedCount: 0 })),
  ]);
  let depCount = 0;
  try {
    const deps = await CadDeployment.find({ guildId: GUILD_ID, status: 'active' }).lean().catch(() => []);
    for (const dep of deps || []) {
      depCount++;
      await CadDeployment.updateOne({ _id: dep._id }, { $set: { status: 'stood-down', stoodDownAt: now, updatedAt: now } }).catch(() => null);
      if (dep.discordMessageId && dep.discordChannelId) {
        await discordRest('PATCH', `/channels/${dep.discordChannelId}/messages/${dep.discordMessageId}`, { components: [cadDeploymentContainer({ ...dep, status: 'stood-down' }, dep.emojiToken || '', dep.pingedRoleIds || [])], flags: C.FLAGS_COMPONENTS_V2 }).catch((e) => console.warn('[cad] deployment stand-down edit failed:', dep._id, e.message));
      }
    }
  } catch {}
  console.log(`[cad] ER:LC server went offline - reset ${callsRes.modifiedCount} calls, expired ${panicsRes.modifiedCount} panics, stood down ${depCount} deployments`);
}
setInterval(async () => {
  try {
    const s = await fetchErlcStatus();
    const up = cadServerIsUp(s);
    if (up === true) {
      _cadDownSince = null;
      _cadDownStreak = 0;
      _cadServerWasUp = true;
    } else if (up === false) {
      if (_cadDownSince === null) _cadDownSince = Date.now();
      _cadDownStreak++;
      // Destructive reset only after ~60s of confirmed-empty readings, so
      // a transient ER:LC API blip can never wipe live calls/deployments.
      if ((_cadServerWasUp === true || _cadServerWasUp === null) && _cadDownStreak >= 2) {
        await resetCadForServerDown().catch((e) => console.error('[cad] server-down reset failed:', e.message));
        _cadServerWasUp = false;
      }
    }
  } catch {}
}, 30000);
// Spawned vehicles with license plates (ER:LC v2: GET /v2/server?Vehicles=true
// → [{ Name, Owner, Plate, Texture, ColorHex }]). Only vehicles currently
// spawned in-game appear. 30s cache - plate lookups are occasional, and this
// must not ride along on every status poll.
let _erlcVehiclesCache = { at: 0, data: null };
async function fetchErlcVehicles() {
  if (_erlcVehiclesCache.data && Date.now() - _erlcVehiclesCache.at < 30000) return _erlcVehiclesCache.data;
  const apiKey = await resolveErlcApiKey();
  if (!apiKey) throw new Error('ER:LC API key not configured.');
  const r = await fetch('https://api.erlc.gg/v2/server?Vehicles=true', { headers: { 'server-key': apiKey } });
  const rawText = await r.text();
  if (!r.ok) throw new Error(`ERLC ${r.status}: ${rawText.slice(0, 200)}`);
  const d = JSON.parse(rawText);
  const root = Array.isArray(d) ? { Vehicles: d } : (d || {});
  const arr = Array.isArray(root.Vehicles) ? root.Vehicles : (Array.isArray(root.vehicles) ? root.vehicles : []);
  const vehicles = arr.map((v) => (v && typeof v === 'object') ? {
    name: v.Name || v.name || 'Unknown vehicle',
    owner: v.Owner || v.owner || null,
    plate: v.Plate || v.plate || null,
    texture: v.Texture || v.texture || null,
    colorHex: v.ColorHex || v.colorHex || v.Color || null,
  } : null).filter(Boolean);
  _erlcVehiclesCache = { at: Date.now(), data: vehicles };
  return vehicles;
}
const cadPlateKey = (s) => String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, '');

// ─── MODELS ───
const ErlcPunishment = mongoose.model('ErlcPunishment', new mongoose.Schema({}, { strict: false }));
// Staff-only free-text notes tied to a Roblox player (alt flags,
// behaviour watch items) - shown in the punishment view/dossier.
const StaffPlayerNote = mongoose.model('StaffPlayerNote', new mongoose.Schema({}, { strict: false }));
const Shift = mongoose.model('Shift', new mongoose.Schema({}, { strict: false }));
const LeaveOfAbsence = mongoose.model('LeaveOfAbsence', new mongoose.Schema({}, { strict: false }));
const EmbedMenuResponse = mongoose.model('EmbedMenuResponse', new mongoose.Schema({}, { strict: false }));
const StaffRequest = mongoose.model('StaffRequest', new mongoose.Schema({}, { strict: false }));
const Verification = mongoose.model('Verification', new mongoose.Schema({}, { strict: false }));
const AutomationRule = mongoose.model('AutomationRule', new mongoose.Schema({}, { strict: false }));
const AutomationRun = mongoose.model('AutomationRun', new mongoose.Schema({}, { strict: false }));
const SessionPanel = mongoose.model('SessionPanel', new mongoose.Schema({}, { strict: false }));
const SessionVote = mongoose.model('SessionVote', new mongoose.Schema({}, { strict: false }));
const WatchdogAlert = mongoose.model('WatchdogAlert', new mongoose.Schema({}, { strict: false }));
// Staff infractions/promotions use the SAME collections + document shape as
// the Discord bot (models/StaffInfraction.js, models/Promotion.js there) so
// records issued here show up in the bot's /infractions list and vice versa.
// There is no "severity" anywhere in the bot system - type + typeNumber +
// status are the model.
const StaffInfraction = mongoose.model('StaffInfraction', new mongoose.Schema({}, { strict: false }));
const InfractionCounter = mongoose.model('InfractionCounter', new mongoose.Schema({}, { strict: false }));
const Promotion = mongoose.model('Promotion', new mongoose.Schema({}, { strict: false }));
const GuildConfig = mongoose.model('GuildConfig', new mongoose.Schema({}, { strict: false })); // bot guildconfigs (settings.erlcApiKey)
const Quota = mongoose.model('Quota', new mongoose.Schema({}, { strict: false }));
const AuditLog = mongoose.model('AuditLog', new mongoose.Schema({}, { strict: false }));

const Investigation = mongoose.model('Investigation', new mongoose.Schema({
  userId: { type: String, index: true },
  guildId: { type: String, index: true },
  status: { type: String, default: 'open' }, // open, closed, archived
  type: { type: String, default: 'general' }, // general, promotion-review, etc
  startedBy: { type: String, ref: 'User' },
  startedAt: { type: Date, default: Date.now },
  closedAt: { type: Date },
  closedBy: { type: String, ref: 'User' },
  // Progress status
  progress: { type: String, default: 'investigating' }, // investigating, choosing-result, on-break, resolved
  // Metadata
  title: { type: String },
  reason: { type: String },
  // Related data
  relatedPromotions: [{ type: String }], // promotion IDs
  relatedInfractions: [{ type: String }], // infraction IDs
  relatedShifts: [{ type: String }], // shift IDs
  relatedTrainings: [{ type: String }], // training IDs
  // Notes and evidence
  notes: [{ author: String, text: String, createdAt: Date }],
  evidence: [{ name: String, url: String, addedBy: String, addedAt: Date }],
  // Access control
  visibleTo: { type: String, default: 'highrank' }, // highrank, ownership, management
  // Investigation results
  result: { type: String }, // none, warning, kick, ban, unban, etc
  resultNotes: { type: String },
  // Appeal info
  appealDeadline: { type: Date },
  appealStatus: { type: String, default: 'none' } // none, pending, approved, rejected
}, { strict: false }));
const Ticket = mongoose.model('Ticket', new mongoose.Schema({}, { strict: false }));
const TicketCounter = mongoose.model('TicketCounter', new mongoose.Schema({}, { strict: false }));
// Personal settings (dashboard Settings page). Same collection name the bot
// uses (models/UserPreference.js there) so /afk can read afkDefault.
const UserPreference = mongoose.model('UserPreference', new mongoose.Schema({}, { strict: false }));
// The bot's modules-packages/sessionManagement.js store when it runs in
// Mongo mode (SESSION_STORAGE_MODE=mongo). Empty/absent in JSON mode -
// all reads below degrade gracefully.
const BotSessionStore = mongoose.model('BotSessionStore', new mongoose.Schema({}, { strict: false }), 'session_management');
// Administration panel systems (BotControl doc is shared with the bot:
// models/BotControl.js there - maintenance mode, disabled commands/
// systems/ticket types and the raid flag all live in one document).
const BotControl = mongoose.model('BotControl', new mongoose.Schema({}, { strict: false }));
// One doc per bot boot (bot models/BotDeploy.js) - deploy history +
// crash-loop detection on the Bot Control tab.
const BotDeploy = mongoose.model('BotDeploy', new mongoose.Schema({}, { strict: false }));
// ER:LC commands relayed through the bot (see runErlcCommand below). The
// bot registers the same model name, so both sides share this collection.
const ErlcCommandQueue = mongoose.model('ErlcCommandQueue', new mongoose.Schema({}, { strict: false }));
const MarketplaceAd = mongoose.model('MarketplaceAd', new mongoose.Schema({}, { strict: false }));
const DailyStats = mongoose.model('DailyStats', new mongoose.Schema({}, { strict: false }));
const UserDailyActivity = mongoose.model('UserDailyActivity', new mongoose.Schema({}, { strict: false }));
const MessageLog = mongoose.model('MessageLog', new mongoose.Schema({}, { strict: false }));
const LockdownSnapshot = mongoose.model('Lockdown', new mongoose.Schema({}, { strict: false }));
const ShiftAutoInfractionConfig = mongoose.model('ShiftAutoInfractionConfig', new mongoose.Schema({}, { strict: false }));
const TicketBlacklist = mongoose.model('TicketBlacklist', new mongoose.Schema({}, { strict: false }));
const Appeal = mongoose.model('Appeal', new mongoose.Schema({}, { strict: false }));
const ModCase = mongoose.model('ModCase', new mongoose.Schema({}, { strict: false }));
const MessageStats = mongoose.model('MessageStats', new mongoose.Schema({}, { strict: false })); // bot messagestats (per-user message counts)
const Partnership = mongoose.model('Partnership', new mongoose.Schema({}, { strict: false }));

// The Discord server owner (guild.owner_id) - the only account allowed to
// manage the bot itself from the dashboard. Cached for 10 minutes, but a
// known owner id is NEVER dropped: if Discord is unreachable (429/outage)
// fall back to the stale cache, then the GUILD_OWNER_ID env var, then the
// WebControl doc's updatedBy (only the verified owner can PATCH Web
// Control, so that value is trustworthy). Without this, a cold cache
// after a restart + a failed Discord fetch resolved the owner to null -
// locking the actual owner out of their own site (the Web Control gate
// and requireServerOwner both compare against this).
let guildOwnerCache = { ownerId: process.env.GUILD_OWNER_ID || null, fetchedAt: 0 };
// Last owner id that was ever resolved, persisted so a restart while Discord
// is unreachable still recognizes the owner instead of locking them out.
const OwnerCacheModel = mongoose.model('GuildOwnerCache', new mongoose.Schema({ guildId: { type: String, unique: true }, ownerId: String, at: Date }, { strict: false }));
async function rememberOwnerId(id) {
  if (!id) return;
  await OwnerCacheModel.updateOne({ guildId: GUILD_ID }, { $set: { ownerId: String(id), at: new Date() } }, { upsert: true }).catch(() => null);
}
async function getGuildOwnerId() {
  if (process.env.GUILD_OWNER_ID) return process.env.GUILD_OWNER_ID;
  if (guildOwnerCache.ownerId && Date.now() - guildOwnerCache.fetchedAt < 10 * 60 * 1000) return guildOwnerCache.ownerId;
  try {
    const r = await fetch(`${DISCORD_API}/guilds/${GUILD_ID}`, {
      headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` },
    });
    if (r.ok) {
      const g = await r.json();
      if (g.owner_id) {
        guildOwnerCache = { ownerId: g.owner_id, fetchedAt: Date.now() };
        rememberOwnerId(g.owner_id).catch(() => null);
        return guildOwnerCache.ownerId;
      }
      console.error('[owner] guild fetch ok but no owner_id in response');
    } else {
      console.error('[owner] guild fetch HTTP', r.status);
    }
  } catch (e) { console.error('[owner] fetch failed:', e.message); }
  if (guildOwnerCache.ownerId) return guildOwnerCache.ownerId;
  // Persisted owner from an earlier successful resolve (survives restarts).
  try {
    const saved = await OwnerCacheModel.findOne({ guildId: GUILD_ID }).lean().catch(() => null);
    if (saved?.ownerId) { guildOwnerCache = { ownerId: saved.ownerId, fetchedAt: 0 }; return saved.ownerId; }
  } catch {}
  try {
    const wc = await WebControl.findOne({ guildId: GUILD_ID }).sort({ updatedAt: -1 }).lean().catch(() => null);
    const fb = wc?.updatedBy && wc.updatedBy !== 'emergency-unlock'
      ? wc.updatedBy
      : (Array.isArray(wc?.history) ? [...wc.history].reverse().find((h) => h && h.by && h.by !== 'emergency-unlock')?.by : null);
    if (fb) { guildOwnerCache = { ownerId: fb, fetchedAt: 0 }; return fb; }
  } catch {}
  return null;
}
async function requireServerOwner(req, res, next) {
  const ownerId = await getGuildOwnerId().catch(() => null);
  if (!ownerId || (req.userId !== ownerId && !(await isWebDeveloper(req.userId).catch(() => false)))) return res.status(403).json({ error: 'Only the Discord server owner (or a granted Web Developer) can do this.' });
  next();
}

function genPunishmentId(type) {
  const prefix = { warning: 'WARN', kick: 'KICK', ban: 'BAN', bolo: 'BOLO' }[type] || 'PUN';
  const rand = Math.floor(Math.random() * 36).toString(36).toUpperCase();
  return `ERLC-${prefix}-${Date.now().toString(36).toUpperCase()}${rand}`;
}

async function resolveRobloxUsername(username) {
  try {
    const res = await fetch('https://users.roblox.com/v1/usernames/users', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ usernames: [username], excludeBannedUsers: false }),
    });
    const data = await res.json().catch(() => null);
    const m = data?.data?.[0];
    return m ? { id: String(m.id), name: m.name } : null;
  } catch { return null; }
}

// Runs an in-game command via POST /v2/server/command (docs:
// apidocs.erlc.gg - header `server-key`, body {"command": ":kick Name"}).
// MUST resolve the key the same way status does (env → bot /config
// fallback): using only the env var made every command silently fail
// whenever ERLC_API_KEY wasn't set on the API, even with a valid key.
// DM the banned player (via their linked Discord account) BEFORE the
// ER:LC ban fires, with the appeal-site link - same copy as the bot.
async function dmErlcBanNotice({ robloxUsername, robloxId, reason, caseId }) {
  try {
    if (!robloxId && !robloxUsername) return;
    let verif = robloxId ? await Verification.findOne({ robloxId: String(robloxId) }).lean().catch(() => null) : null;
    if (!verif && robloxUsername) verif = await Verification.findOne({ robloxUsername: new RegExp(`^${escapeRegExp(robloxUsername)}$`, 'i') }).lean().catch(() => null);
    if (!verif?.discordId) return;
    const url = sitePageUrl('/appeals');
    const lines = [
      '### You have been banned from the ER:LC server',
      `**Reason:** ${reason || 'No reason provided'}`,
      ...(caseId ? [`**Case ID:** \`${caseId}\``] : []),
      '',
      'If you believe this ban was a mistake, you can appeal it on our website - choose **ER:LC ban appeal**, enter your Roblox username, and explain what happened. If a High Rank+ approves it, you will be automatically unbanned.',
      ...(url ? [`Appeal here: ${url}`] : []),
    ];
    const parts = [C.text(lines.join('\n'))];
    if (url) parts.push(C.actionRow(C.button({ label: 'Appeal your ER:LC ban', style: C.BTN_STYLE.LINK, url })));
    await sendDM(verif.discordId, { components: [C.container(...parts)] }).catch(() => null);
  } catch {}
}
async function runErlcCommand(command) {
  // Primary path: relay through the Discord bot via the shared Mongo
  // queue. ER:LC only authorizes allowlisted IPs to run commands
  // (api.erlc.gg/server-owners) - the bot's IP is allowlisted (that's why
  // bot :kick/:ban work), this API host's IP is not, so direct sends get
  // "You are not authorized to perform this action on this server".
  try {
    const doc = await ErlcCommandQueue.create({ guildId: GUILD_ID, command, source: 'dashboard', status: 'pending', createdAt: new Date() });
    const readResult = async () => {
      const fresh = await ErlcCommandQueue.findById(doc._id).lean().catch(() => null);
      if (!fresh) return null;
      if (fresh.status === 'done') { await ErlcCommandQueue.deleteOne({ _id: doc._id }).catch(() => null); return { ok: true, message: fresh.resultMessage || 'Success' }; }
      if (fresh.status === 'failed') { const m = fresh.resultMessage || 'Command failed via bot.'; await ErlcCommandQueue.deleteOne({ _id: doc._id }).catch(() => null); return { ok: false, message: m }; }
      return null;
    };
    const deadline = Date.now() + 12000;
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 400));
      const result = await readResult();
      if (result) return result;
    }
    // Bot didn't finish in time. If the doc is still pending, claim it
    // ourselves (pending→direct) and send directly as a fallback; if the
    // bot claimed it meanwhile (processing), give it a few more seconds.
    const claimed = await ErlcCommandQueue.findOneAndUpdate({ _id: doc._id, status: 'pending' }, { $set: { status: 'direct' } }, { new: true }).catch(() => null);
    if (!claimed) {
      const extraDeadline = Date.now() + 5000;
      while (Date.now() < extraDeadline) {
        await new Promise((r) => setTimeout(r, 400));
        const result = await readResult();
        if (result) return result;
      }
      return { ok: false, message: 'The Discord bot did not confirm the ER:LC command in time - is the bot online and running the latest files (utils/erlcCommandQueue.js)?' };
    }
    const direct = await runErlcCommandDirect(command);
    await ErlcCommandQueue.deleteOne({ _id: doc._id }).catch(() => null);
    return direct;
  } catch (e) {
    // Queue unreachable (DB hiccup) - fall back to sending directly.
    return runErlcCommandDirect(command);
  }
}
async function runErlcCommandDirect(command) {
  const apiKey = await resolveErlcApiKey().catch(() => null);
  if (!apiKey) return { ok: false, message: 'ER:LC API key not configured - set ERLC_API_KEY env on the API or run the bot /config ER:LC API Key setting.' };
  try {
    const res = await fetch('https://api.erlc.gg/v2/server/command', {
      method: 'POST', headers: { 'server-key': apiKey, 'Content-Type': 'application/json' },
      body: JSON.stringify({ command }),
    });
    const data = await res.json().catch(() => null);
    const message = data?.message || `HTTP ${res.status}`;
    const ok = res.ok && (!data?.message || data.message === 'Success');
    if (!ok) console.error(`[ERLC] command failed (${res.status}): ${message} - command: ${command}`);
    return { ok, message, status: res.status };
  } catch (e) {
    console.error('[ERLC] command request failed:', e.message);
    return { ok: false, message: e.message };
  }
}
async function sendErlcCommand(command) {
  return (await runErlcCommand(command)).ok;
}

async function sendInGamePm(username, text) {
  const safe = String(text || '').replace(/[\r\n]+/g, ' ').slice(0, 175);
  return sendErlcCommand(`:pm ${username} ${safe}`);
}

async function isOnApprovedLOA(discordId) {
  const now = new Date();
  const loa = await LeaveOfAbsence.findOne({
    guildId: GUILD_ID, discordId, status: 'approved', startsAt: { $lte: now }, endsAt: { $gte: now },
  });
  return !!loa;
}

async function writeAudit(actorId, action, targetType, targetId, meta = {}) {
  try {
    await AuditLog.create({ guildId: GUILD_ID, actorId, action, targetType, targetId, meta, timestamp: new Date() });
  } catch (e) { console.error('audit:', e.message); }
  // Mirror into the website activity log (Web Control feed + optional webhook).
  writeWebLog(actorId, action, targetType, targetId, meta).catch(() => null);
}
// Website activity log: human-readable entries (no variable keys shown to
// readers - the detail text is built here), capped, and optionally mirrored
// to a Discord webhook as Components V2.
const ACTION_TEXT = {
  'webcontrol.update': 'changed Web Control locks', 'webcontrol.developer.add': 'added a web developer',
  'webcontrol.developer.remove': 'removed a web developer', 'infraction.create': 'logged an infraction',
  'infraction.void': 'voided an infraction', 'promotion.create': 'promoted a staff member',
  'promotion.void': 'voided a promotion', 'loa.approve': 'approved a LOA', 'loa.deny': 'denied a LOA',
  'application.decide': 'decided an application', 'appeal.decide': 'decided an appeal',
  'giveaway.create': 'created a giveaway', 'giveaway.end': 'ended a giveaway',
  'marketplace.decide': 'reviewed a marketplace ad', 'ticket.reply': 'replied to a ticket',
  'settings.update': 'changed server settings', 'botcontrol.update': 'changed Bot Control settings',
  'rank-roles.update': 'changed rank roles', 'blacklist.add': 'blacklisted a user',
  'blacklist.remove': 'removed a blacklist entry',
  'webcontrol.developer.rank': 'changed a developer rank',
  'webcontrol.rank.create': 'created a developer rank',
  'webcontrol.rank.update': 'edited a developer rank',
  'webcontrol.rank.delete': 'deleted a developer rank',
  'webcontrol.block.add': 'blocked a user from the website',
  'webcontrol.block.remove': 'unblocked a user from the website',
  'webcontrol.block.appeal.approved': 'approved a website block appeal',
  'webcontrol.block.appeal.denied': 'denied a website block appeal',
  'webcontrol.weblog.webhook': 'updated the Website logs webhook',
};
function actionText(action) {
  if (ACTION_TEXT[action]) return ACTION_TEXT[action];
  const parts = String(action || 'action').split('.');
  const [a, b, c] = parts;
  const verb = { create: 'created', update: 'updated', delete: 'deleted', add: 'added', remove: 'removed', approve: 'approved', deny: 'denied', void: 'voided', decide: 'decided', end: 'ended', reply: 'replied to', write: 'wrote', edit: 'edited', assign: 'assigned', block: 'blocked', unblock: 'unblocked', appeal: 'appealed' }[b] || (b ? b.replace(/[_-]/g, ' ') : 'changed');
  // Bot log mirrors: "bot.log.invite_log" -> "server log: invite log".
  if (a === 'bot' && b === 'log') return `posted a server log${c ? ` (${String(c).replace(/[_-]/g, ' ')})` : ''}`;
  if (a === 'bot') return `used the bot${c ? ` (${String(c).replace(/[_-]/g, ' ')})` : ''}`;
  if (a === 'erlc' && b === 'punishment') return `logged an ER:LC ${String(c || 'record').replace(/[_-]/g, ' ')}`;
  const area = String(a).replace(/[_-]/g, ' ');
  // Three-part actions (bot.log.<channel>, erlc.punishment.<type>,
  // cad.report_write) read best with the third part spelled out.
  const detail = c ? ` ${String(c).replace(/[_-]/g, ' ')}` : '';
  return `${verb} ${area}${detail}`;
}
async function writeWebLog(actorId, action, targetType, targetId, meta) {
  const actorName = await discordUsernameFor(actorId).catch(() => null);
  const entry = {
    guildId: GUILD_ID, actorId: actorId ? String(actorId) : null, actorName: actorName || null,
    action, targetType: targetType || null, targetId: targetId ? String(targetId) : null,
    meta: meta || {}, timestamp: new Date(),
  };
  await WebLog.create(entry).catch(() => null);
  // Cap the collection so it stays a recent-activity feed.
  const overflow = await WebLog.countDocuments({}) - WEB_LOG_KEEP;
  if (overflow > 0) {
    const old = await WebLog.find({}).sort({ timestamp: 1 }).limit(overflow).select('_id').lean().catch(() => []);
    if (old.length) await WebLog.deleteMany({ _id: { $in: old.map((o) => o._id) } }).catch(() => null);
  }
  sendWebLogWebhook(entry).catch(() => null);
}
async function sendWebLogWebhook(entry) {
  const cfg = await WebLogConfig.findOne({ guildId: GUILD_ID }).lean().catch(() => null);
  if (!cfg?.enabled || !cfg?.webhookUrl) return null;
  const who = entry.actorName ? '@' + entry.actorName : entry.actorId || 'Someone';
  const detail = entry.targetType ? `${entry.targetType}${entry.targetId ? ' \u00b7 ' + entry.targetId : ''}` : '';
  const when = `${new Date(entry.timestamp).toLocaleString('en-US', { timeZone: 'UTC' })} UTC`;
  const { buildWebLogMessage } = require('./utils/webLogMessage');
  const DeveloperRank = mongoose.models.DeveloperRank || mongoose.model('DeveloperRank', new mongoose.Schema({}, { strict: false }));
  const container = await buildWebLogMessage(entry, { actionText, discordUsernameFor, DeveloperRank }).catch(() => null) || {
    type: 17,
    components: [{ type: 10, content: `## Website activity\n**${who}** ${actionText(entry.action)}` }],
  };
  const post = async (url, body) => {
    const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }).catch(() => null);
    if (!r) return { ok: false, status: 0, text: 'network error' };
    return { ok: r.ok, status: r.status, text: r.ok ? '' : (await r.text().catch(() => '')).slice(0, 300) };
  };
  // Discord has shifted how webhooks accept Components V2, so try the
  // documented variants in order and stop at the first that delivers.
  // Some variants can "succeed" while Discord ignores the payload and
  // posts nothing usable, so the first success is only trusted when a
  // V2-flagged attempt delivered.
  const attempts = [
    { v2: true, body: () => ({ allowed_mentions: { parse: [] }, flags: 1 << 15, components: [container] }), url: (u) => u + '?with_components=true&wait=true' },
    { v2: true, body: () => ({ allowed_mentions: { parse: [] }, components: [container] }), url: (u) => u + '?with_components=true&wait=true' },
    { v2: true, body: () => ({ allowed_mentions: { parse: [] }, flags: 1 << 15, components: [container] }), url: (u) => u },
  ];
  let out = { ok: false, status: 0, text: 'not attempted' };
  const errors = [];
  for (const attempt of attempts) {
    const r = await post(attempt.url(cfg.webhookUrl), attempt.body());
    if (r.ok) { out = r; break; }
    errors.push(`HTTP ${r.status}: ${r.text || 'no details'}`);
    if (r.status === 401 || r.status === 403 || r.status === 404) { out = r; break; } // webhook gone - stop
    out = r;
  }
  if (!out.ok) {
    // Fallback: a plain message is better than a lost log. It is marked
    // as such so Web Control keeps showing the V2 error - a fallback is
    // NOT a working webhook.
    const plain = await post(cfg.webhookUrl, { allowed_mentions: { parse: [] }, content: `**${who}** ${actionText(entry.action)} - ${detail ? detail + ' - ' : ''}${when}` });
    if (plain.ok) out = { ...plain, fallback: true };
  }
  // Record the outcome so Web Control can show whether delivery works.
  await WebLogConfig.updateOne(
    { guildId: GUILD_ID },
    { $set: out.ok && !out.fallback ? { lastSentAt: new Date(), lastError: null } : { lastError: `Components V2 was rejected (${errors[0] || `HTTP ${out.status}`})${out.fallback ? ' - sent as a plain message instead' : ''}.`, lastErrorAt: new Date() } }
  ).catch(() => null);
  if (out.status === 404 || out.status === 401 || out.status === 403) {
    await WebLogConfig.updateOne({ guildId: GUILD_ID }, { $set: { enabled: false } }).catch(() => null);
  }
  if (!out.ok) console.error('[WebLog] webhook failed', errors.join(' | '));
  return out;
}

// ─── AUTH ───
app.get('/api/me/role', async (req, res) => {
  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith('Bearer ')) return res.status(401).json({ error: 'No token' });
  const bearer = authHeader.split(' ')[1];
  // Preferred: our own session JWT (no Discord credential involved).
  // Legacy fallback: a raw Discord access token (pre-migration frontend
  // cookies) - resolved via Discord /users/@me as before.
  let discordId = null;
  let username = null;
  let payloadRole = null;
  try {
    const p = require('jsonwebtoken').verify(bearer, process.env.JWT_SECRET);
    if (p?.sub && p.type !== 'cad') { discordId = p.sub; username = p.username || null; payloadRole = p.role || null; }
  } catch {}
  if (!discordId) {
    const meRes = await fetch(`${DISCORD_API}/users/@me`, { headers: { Authorization: `Bearer ${bearer}` } });
    if (!meRes.ok) return res.status(401).json({ error: 'Invalid token' });
    const me = await meRes.json();
    discordId = me.id;
    username = me.username;
  }
  let role = await getUserRole(discordId);
  // Transient Discord failure (429/blip): getUserRole returns undefined -
  // fall back to the JWT role claim (like requireRole) instead of demoting
  // staff to plain members, which bounced everyone off / onto /play.
  if (role === undefined) role = payloadRole || null;
  const isServerOwner = (await getGuildOwnerId().catch(() => null)) === discordId;
  const isDeveloper = !isServerOwner && await isWebDeveloper(discordId).catch(() => false);
  if (isDeveloper) role = 'ownership';
  // A developer's rank limits what they may open/change - the frontend hides
  // sections and the API enforces the same keys in requireRole.
  const devPermissions = isDeveloper ? (await getDeveloperPermissions(discordId).catch(() => null) || []) : null;
  const devRank = isDeveloper ? (await getWebDeveloper(discordId).catch(() => null)) : null;
  const memberRoles = await getMemberRoleIds(discordId).catch(() => []);
  const staffFlags = discordStaffTierFlags(memberRoles, discordId);
  const highRankAccess = await userHighRankAccess(discordId, memberRoles).catch(() => false);
  const canAccessTrainings = ['management', 'ownership'].includes(role) || memberRoles.includes(TRAINER_ROLE_ID) || memberRoles.includes(TRAINEE_ROLE_ID);
  const isTrainer = ['management', 'ownership'].includes(role) || memberRoles.includes(TRAINER_ROLE_ID);
  // Department Administration tab: holders of the Dept Admin Discord role
  // plus CAD management tiers (mirrors cadIsDeptAdmin server-side).
  const isDeptAdmin = ['ownership', 'administration', 'management'].includes(role) || memberRoles.includes(DEPT_ADMIN_ROLE_ID);
  const webBlocked = !isServerOwner && !isDeveloper && await isWebBlocked(discordId).catch(() => false);
  const _wcState = await getWebControlState().catch(() => null);
  const webControl = isServerOwner || isDeveloper || !_wcState ? { siteLocked: false, lockedModules: [] } : { siteLocked: _wcState.siteLocked, lockedModules: _wcState.siteLocked ? [] : _wcState.lockedModules };
  if (role || isServerOwner) return res.json({ role, isMember: true, isServerOwner, isDeveloper, webBlocked, devPermissions, devRankId: devRank?.rankId ? String(devRank.rankId) : null, discordId, username, ...staffFlags, highRankAccess, canAccessTrainings, isTrainer, isDeptAdmin, webControl });
  // Community member (in the guild - and holding the member role when one is
  // configured) but not staff: they get the member-facing site only.
  let isMember = await getIsMember(discordId);
  if (isMember === undefined) {
    // Transient Discord failure: retry once after a short delay.
    await new Promise(r => setTimeout(r, 500));
    isMember = await getIsMember(discordId);
  }
  if (isMember === undefined) {
    // Still failing: the bot likely lacks guilds.members.read or isn't in the server.
    // Fall back to treating the authenticated user as a member so they aren't
    // locked out of the public site. Log for debugging.
    console.error('[Auth] getIsMember returned undefined for', discordId, '- bot may lack permissions. Treating as member.');
    isMember = true;
  }
  if (isMember) return res.json({ role: 'member', isMember: true, isServerOwner, isDeveloper, webBlocked, devPermissions, devRankId: devRank?.rankId ? String(devRank.rankId) : null, discordId, username, ...staffFlags, highRankAccess, canAccessTrainings, isTrainer, isDeptAdmin, webControl });
  // Signed-in outsider (e.g. a banned user here to appeal): role stays
  // null so every staff/member page still locks them out, but the
  // identity + Discord Staff flags are reported for /appeals.
  return res.json({ role: null, isMember: false, isServerOwner, isDeveloper, webBlocked, devPermissions, devRankId: devRank?.rankId ? String(devRank.rankId) : null, discordId, username, ...staffFlags, highRankAccess, canAccessTrainings, isTrainer, isDeptAdmin, webControl });
});

// ─── UNIFIED AUDIT LOG (Administration → Audit Log, ownership tier) ───
app.get('/api/admin/audit', requireRole(['ownership']), async (req, res) => {
  try {
    const where = { guildId: GUILD_ID };
    const q = String(req.query.q || '').trim().slice(0, 100);
    const actorId = String(req.query.actorId || '').trim();
    const prefix = String(req.query.action || '').trim();
    const targetType = String(req.query.targetType || '').trim();
    if (actorId && /^\d{17,20}$/.test(actorId)) where.actorId = actorId;
    if (targetType) where.targetType = targetType;
    if (prefix) where.action = new RegExp(`^${escapeRegExp(prefix)}`);
    if (q) {
      const rx = new RegExp(escapeRegExp(q), 'i');
      const or = [{ action: rx }, { targetId: rx }, { targetType: rx }];
      if (/^\d{17,20}$/.test(q)) or.push({ actorId: q });
      where.$or = or;
    }
    const from = req.query.from ? new Date(req.query.from) : null;
    const to = req.query.to ? new Date(req.query.to) : null;
    if ((from && !isNaN(from)) || (to && !isNaN(to))) {
      where.timestamp = {};
      if (from && !isNaN(from)) where.timestamp.$gte = from;
      if (to && !isNaN(to)) where.timestamp.$lte = to;
    }
    const page = Math.max(1, parseInt(req.query.page || '1', 10) || 1);
    const limit = Math.min(200, Math.max(1, parseInt(req.query.limit || '50', 10) || 50));
    const [total, rows, allActions] = await Promise.all([
      AuditLog.countDocuments(where).catch(() => 0),
      AuditLog.find(where).sort({ timestamp: -1 }).skip((page - 1) * limit).limit(limit).lean().catch(() => []),
      AuditLog.distinct('action').catch(() => []),
    ]);
    const cache = new Map();
    const out = [];
    for (const r of rows || []) {
      let name = cache.get(r.actorId);
      if (!name) { name = await cadResolveName(r.actorId).catch(() => null); cache.set(r.actorId, name); }
      out.push({ _id: String(r._id), actorId: r.actorId, actorName: name, action: r.action, targetType: r.targetType, targetId: r.targetId, meta: r.meta || {}, timestamp: r.timestamp });
    }
    const actions = [...new Set((allActions || []).map((a) => String(a).split('.')[0]).filter(Boolean))].sort();
    res.json({ logs: out, total, page, limit, pages: Math.max(1, Math.ceil(total / limit)), actions });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── PERSONAL PREFERENCES (Settings page) ───
async function getBearerDiscordUser(req) {
  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith('Bearer ')) return null;
  const meRes = await fetch(`${DISCORD_API}/users/@me`, { headers: { Authorization: `Bearer ${authHeader.split(' ')[1]}` } });
  if (!meRes.ok) return null;
  return meRes.json();
}

function isValidTimezone(tz) {
  if (!tz || typeof tz !== 'string') return false;
  try { new Intl.DateTimeFormat('en-US', { timeZone: tz }); return true; } catch { return false; }
}

app.get('/api/me/preferences', async (req, res) => {
  // Dashboard JWT identity (the proxy forwards our JWT, not the Discord
  // token) - same fix as appeals.
  const discordId = getJwtDiscordId(req);
  if (!discordId) return res.status(401).json({ error: 'No token' });
  const role = await getUserRole(discordId);
  if (!role && !(await getIsMember(discordId))) return res.status(403).json({ error: 'Not a member' });
  const pref = await UserPreference.findOne({ discordId }).lean().catch(() => null);
  res.json(pref || { discordId, timezone: null, preferredName: '', afkDefault: '', activeStart: 10, activeEnd: 22, dmOnOutcome: true, dmShiftReminders: true, loaTemplate: '', sessionNoteTemplate: '' });
});

app.put('/api/me/preferences', async (req, res) => {
  const discordId = getJwtDiscordId(req);
  if (!discordId) return res.status(401).json({ error: 'No token' });
  const role = await getUserRole(discordId);
  if (!role && !(await getIsMember(discordId))) return res.status(403).json({ error: 'Not a member' });
  const { timezone, preferredName, afkDefault, activeStart, activeEnd, dmOnOutcome, dmShiftReminders, loaTemplate, sessionNoteTemplate } = req.body || {};
  const update = { updatedAt: new Date() };
  const du = await fetchDiscordUserById(discordId).catch(() => null);
  if (du?.username) update.discordUsername = du.username;
  if (timezone !== undefined) {
    if (timezone && !isValidTimezone(timezone)) return res.status(400).json({ error: 'Invalid timezone' });
    update.timezone = timezone || null;
  }
  if (preferredName !== undefined) update.preferredName = String(preferredName).slice(0, 32).trim();
  if (afkDefault !== undefined) {
    const v = String(afkDefault).slice(0, 200).trim();
    if (/@everyone|@here|<@&\d+>/.test(v)) return res.status(400).json({ error: 'AFK default cannot contain @everyone, @here, or role mentions' });
    update.afkDefault = v;
  }
  const clampHour = (v, min, max, def) => { const n = parseInt(v, 10); return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : def; };
  if (activeStart !== undefined) update.activeStart = clampHour(activeStart, 0, 23, 10);
  if (activeEnd !== undefined) update.activeEnd = clampHour(activeEnd, 1, 24, 22);
  // Bot/account DM preferences + quick-insert templates (Personal Settings)
  if (dmOnOutcome !== undefined) update.dmOnOutcome = dmOnOutcome === true;
  if (dmShiftReminders !== undefined) update.dmShiftReminders = dmShiftReminders === true;
  if (loaTemplate !== undefined) update.loaTemplate = String(loaTemplate).slice(0, 500);
  if (sessionNoteTemplate !== undefined) update.sessionNoteTemplate = String(sessionNoteTemplate).slice(0, 500);
  const pref = await UserPreference.findOneAndUpdate({ discordId }, { $set: update }, { upsert: true, new: true }).lean();
  res.json(pref);
});

app.post('/api/auth/exchange', rateLimit('auth', 60000, 30), async (req, res) => {
  const auth = req.headers.authorization;
  if (!auth?.startsWith('Bearer ')) return res.status(401).json({ error: 'No token' });
  const accessToken = auth.split(' ')[1];
  try {
    const meRes = await fetch(`${DISCORD_API}/users/@me`, { headers: { Authorization: `Bearer ${accessToken}` } });
    if (!meRes.ok) return res.status(401).json({ error: 'Invalid Discord token' });
    const me = await meRes.json();
    let role = await getUserRole(me.id);
    if (!role && (await getIsMember(me.id))) role = 'member';
    // Signed-in Discord users with no role/member status (e.g. banned
    // users filing an appeal at /appeals) still get a token - every
    // endpoint re-checks role/membership, so this only enables identity.
    const token = require('jsonwebtoken').sign({ sub: me.id, role }, process.env.JWT_SECRET, { expiresIn: '3d' });
    res.json({ token, role, discordId: me.id });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Session refresh: mint a fresh JWT from a current one (signature-checked
// ignoring expiry, but only within 30 days of issue). Lets the frontend
// keep a sliding our-own-session cookie instead of storing the raw Discord
// access token in a long-lived cookie.
app.post('/api/auth/refresh', rateLimit('refresh', 60000, 60), async (req, res) => {
  const auth = req.headers.authorization;
  if (!auth?.startsWith('Bearer ')) return res.status(401).json({ error: 'No token' });
  let payload;
  try { payload = require('jsonwebtoken').verify(auth.split(' ')[1], process.env.JWT_SECRET, { ignoreExpiration: true }); }
  catch { return res.status(401).json({ error: 'Invalid token' }); }
  if (!payload?.sub || payload.type === 'cad') return res.status(401).json({ error: 'Invalid token' });
  const nowSec = Math.floor(Date.now() / 1000);
  if (!payload.iat || nowSec - payload.iat > 30 * 86400) return res.status(401).json({ error: 'Session expired - sign in again' });
  let role = await getUserRole(payload.sub);
  if (!role && (await getIsMember(payload.sub))) role = 'member';
  const token = require('jsonwebtoken').sign({ sub: payload.sub, role }, process.env.JWT_SECRET, { expiresIn: '3d' });
  res.json({ token, role, discordId: payload.sub });
});

// ─── MEMBER-FACING (public /play page) ───
// Sanitized ER:LC status for community members: online/offline, player
// count, queue, staff in-game/on-duty, join code + quick-join link. No
// player lists or staff identities.
app.get('/api/member/server-status', requireMember(), async (req, res) => {
  try {
    let erlc = { isOnline: false, players: 0, maxPlayers: 40, queue: 0, staff: 0, joinCode: null };
    try { erlc = await fetchErlcStatus(); } catch (e) { console.error('[member/status] ERLC:', e.message); }
    const [staffOnDuty, staffOnBreak] = await Promise.all([
      Shift.countDocuments({ guildId: GUILD_ID, status: 'active' }).catch(() => 0),
      Shift.countDocuments({ guildId: GUILD_ID, status: 'break' }).catch(() => 0),
    ]);
    res.json({
      isOnline: !!erlc.isOnline,
      players: erlc.players ?? 0,
      maxPlayers: erlc.maxPlayers || 40,
      queue: erlc.queue ?? 0,
      staffInGame: erlc.staffInGame ?? erlc.staff ?? 0,
      staffOnDuty,
      staffOnBreak,
      joinCode: erlc.joinCode && erlc.joinCode !== 'N/A' ? erlc.joinCode : null,
      joinUrl: JOIN_URL,
      checkedAt: new Date().toISOString(),
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── DASHBOARD STATS ───
app.get('/api/stats/dashboard', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const discordRes = await fetch(`${DISCORD_API}/guilds/${GUILD_ID}?with_counts=true`, {
      headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` },
    });
    const guild = await discordRes.json();
    if (!discordRes.ok) console.error('[stats] Discord error:', guild);

    const activeShifts = await Shift.countDocuments({ guildId: GUILD_ID, status: { $in: ['active', 'break'] } });
    const today = new Date(); today.setHours(0, 0, 0, 0);
    const todayPunishments = await ErlcPunishment.countDocuments({ guildId: GUILD_ID, timestamp: { $gte: today } });
    const onlineStaff = await Shift.countDocuments({ guildId: GUILD_ID, status: 'active' });

    res.json({
      memberCount: guild.approximate_member_count ?? 0,
      onlineCount: guild.approximate_presence_count ?? 0,
      activeShifts, todayPunishments, onlineStaff,
      serverName: guild.name || 'Unknown',
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── SHIFTS ───
// Duplicate open shifts are the classic "stuck on duty" bug: bot + web
// starts (or a bot start while a web shift was open) can leave TWO active
// documents for one user. Ending/force-ending only one then leaves the
// other live, so the panels keep showing ON DUTY forever. Rule everywhere
// below: ending a shift ends ALL of that user's open shifts, and every
// read first collapses duplicates down to the newest one.
function finalizeShiftDoc(shift, now, extra = {}) {
  if (shift.status === 'break' && shift.breakStartedAt) {
    shift.totalBreakMs = (shift.totalBreakMs || 0) + Math.max(0, now.getTime() - new Date(shift.breakStartedAt).getTime());
  }
  shift.status = 'ended'; shift.endedAt = now; shift.breakStartedAt = null;
  shift.durationMs = Math.max(0, (shift.startedAt ? (now.getTime() - new Date(shift.startedAt).getTime()) : 0) - (shift.totalBreakMs || 0));
  Object.assign(shift, extra);
  return shift;
}
// Empty-schema models (strict:false, no defined paths) do NOT track
// direct-assignment changes - `doc.status = 'x'; doc.save()` silently
// persists NOTHING. This was the stuck-shift bug (and silently broke
// LOA force-end, BOLO approval, ad review, ticket close, suggestion
// votes...). Always persist via updateOne $set with persistFields().
async function persistFields(model, doc, fields) {
  try {
    await model.updateOne({ _id: doc._id }, { $set: fields });
  } catch (e) {
    // Dashboard edits previously vanished silently on DB hiccups - log it
    // (and still surface the failure to the caller).
    console.warn(`[persist] ${model.modelName} ${doc._id} update failed: ${e.message}`);
    throw e;
  }
  Object.assign(doc, fields);
  return doc;
}
async function getOpenShifts(discordId) {
  // Match BOTH id field spellings (some older/bot-created docs carry the
  // user in `userId`, not `discordId`) and tolerate a missing guildId on
  // legacy docs. A strict guildId+discordId query misses those docs
  // entirely - they still show in the guild-wide On Duty list, but End
  // can never find them, which is exactly the "stuck on duty" symptom.
  const id = String(discordId);
  return Shift.find({
    status: { $in: ['active', 'break'] },
    $and: [
      { $or: [{ discordId: id }, { userId: id }] },
      { $or: [{ guildId: GUILD_ID }, { guildId: { $exists: false } }, { guildId: null }] },
    ],
  }).sort({ startedAt: -1 });
}
async function endOpenShiftDocs(discordId, { keepId = null, keepNewest = false, extra = {} } = {}) {
  const open = await getOpenShifts(discordId);
  const now = new Date();
  const ended = [];
  for (let i = 0; i < open.length; i++) {
    const s = open[i];
    if (keepId && String(s._id) === String(keepId)) continue;
    if (!keepId && keepNewest && i === 0) continue;
    finalizeShiftDoc(s, now, extra);
    ended.push(s);
  }
  for (const s of ended) await persistFields(Shift, s, { status: 'ended', endedAt: s.endedAt, durationMs: s.durationMs, totalBreakMs: s.totalBreakMs || 0, breakStartedAt: null, ...extra });
  const kept = open.find((s) => !ended.includes(s)) || null;
  if (kept) {
    // Heal legacy field shapes on the surviving doc so every strict
    // query finds it from now on.
    let healed = false;
    if (!kept.discordId && (kept.userId || discordId)) { kept.discordId = String(kept.userId || discordId); healed = true; }
    if (!kept.guildId) { kept.guildId = GUILD_ID; healed = true; }
    if (healed) await persistFields(Shift, kept, { discordId: kept.discordId, guildId: kept.guildId }).catch(() => null);
  }
  return { open, kept, ended };
}
app.get('/api/staff/shift/me', requireRole(STAFF_ROLES), async (req, res) => {
  // Self-heal duplicates on read: keep only the newest open shift.
  let shift = null;
  try { ({ kept: shift } = await endOpenShiftDocs(req.userId, { keepNewest: true })); }
  catch { const open = await getOpenShifts(req.userId).catch(() => []); shift = open[0] || null; }
  res.json({ shift });
});

app.post('/api/staff/shift/start', requireRole(STAFF_ROLES), async (req, res) => {
  if (await isOnApprovedLOA(req.userId)) return res.status(400).json({ error: 'You are on an approved LOA.' });
  const { kept: existingKept } = await endOpenShiftDocs(req.userId, { keepNewest: true }).catch(() => ({ kept: null }));
  if (existingKept) return res.status(400).json({ error: 'Already on shift', shift: existingKept });
  const verif = await Verification.findOne({ discordId: req.userId }).catch(() => null);
  const shift = await Shift.create({
    guildId: GUILD_ID, discordId: req.userId, status: 'active', startedAt: new Date(),
    source: 'dashboard', robloxUsername: (await verifRobloxName(verif)) || null, robloxId: verif?.robloxId || null,
  });
  try {
    await addRole(req.userId, ROLES.ON_DUTY, 'Shift started via Dashboard');
    await removeRole(req.userId, ROLES.ON_BREAK, 'Shift started via Dashboard');
    await sendChannelMessage(CH.SHIFT_LOG, { components: [C.shiftLogContainer(req.userId, 'start', ['> **Source:** Dashboard'])] });
    res.status(201).json({ success: true, shift });
  } catch (error) {
    await Shift.deleteOne({ _id: shift._id });
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/staff/shift/pause', requireRole(STAFF_ROLES), async (req, res) => {
  const shift = (await getOpenShifts(req.userId).catch(() => [])).find((s) => s.status === 'active') || null;
  if (!shift) return res.status(400).json({ error: 'No active shift' });
  await endOpenShiftDocs(req.userId, { keepId: shift._id }).catch(() => null);
  if (!shift.discordId) shift.discordId = req.userId;
  await persistFields(Shift, shift, { status: 'break', breakStartedAt: new Date() });
  try {
    await addRole(req.userId, ROLES.ON_BREAK, 'Shift break via Dashboard');
    await removeRole(req.userId, ROLES.ON_DUTY, 'Shift break via Dashboard');
    await sendChannelMessage(CH.SHIFT_LOG, { components: [C.shiftLogContainer(req.userId, 'break')] });
    res.json({ success: true, shift });
  } catch (error) { res.status(500).json({ error: error.message }); }
});

app.post('/api/staff/shift/resume', requireRole(STAFF_ROLES), async (req, res) => {
  const shift = (await getOpenShifts(req.userId).catch(() => [])).find((s) => s.status === 'break') || null;
  if (!shift) return res.status(400).json({ error: 'Not on break' });
  await endOpenShiftDocs(req.userId, { keepId: shift._id }).catch(() => null);
  if (!shift.discordId) shift.discordId = req.userId;
  // breakStartedAt can be missing on shifts created by the bot - guard it.
  shift.totalBreakMs = (shift.totalBreakMs || 0) + (shift.breakStartedAt ? (Date.now() - new Date(shift.breakStartedAt).getTime()) : 0);
  await persistFields(Shift, shift, { totalBreakMs: shift.totalBreakMs || 0, breakStartedAt: null, status: 'active' });
  try {
    await addRole(req.userId, ROLES.ON_DUTY, 'Shift resumed via Dashboard');
    await removeRole(req.userId, ROLES.ON_BREAK, 'Shift resumed via Dashboard');
    await sendChannelMessage(CH.SHIFT_LOG, { components: [C.shiftLogContainer(req.userId, 'resume')] });
    res.json({ success: true, shift });
  } catch (error) { res.status(500).json({ error: error.message }); }
});

app.post('/api/staff/shift/end', requireRole(STAFF_ROLES), async (req, res) => {
  // End ALL of this user's open shifts (duplicates included) - ending
  // just the newest one is what left people stuck "on duty" forever.
  try {
  const { ended } = await endOpenShiftDocs(req.userId, {});
  if (!ended.length) return res.status(400).json({ error: 'No active shift' });
  const shift = ended[0];
  await removeRole(req.userId, ROLES.ON_DUTY, 'Shift ended via Dashboard');
  await removeRole(req.userId, ROLES.ON_BREAK, 'Shift ended via Dashboard');
  const totalSec = Math.floor(shift.durationMs / 1000);
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  let dur = '';
  if (mins >= 60) dur = `${Math.floor(mins / 60)}h ${mins % 60}m`;
  else if (mins > 0) dur = `${mins}m ${secs}s`;
  else dur = `${secs}s`;
  await sendChannelMessage(CH.SHIFT_LOG, { components: [C.shiftLogContainer(req.userId, 'end', [`> **Duration:** ${dur}`])] });
  const remaining = await getOpenShifts(req.userId).catch(() => []);
  res.json({ success: true, shift, remainingOpen: remaining.length });
  } catch (e) { console.error('[Shift] end failed:', e.message); res.status(500).json({ error: `Could not end shift: ${e.message}` }); }
});

// Personal weekly quota progress (Staff Panel progress bar). Mirrors the
// Administration quota math: ended shifts count durationMs, the live
// shift counts elapsed-minus-breaks, admin adjustments included.
app.get('/api/staff/quota/me', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const weekStart = botWeekStart();
    const now = new Date();
    const config = await getQuotaConfigDoc().catch(() => null);
    const exempt = (config?.exemptUserIds || []).map(String).includes(String(req.userId));
    const onLoa = await isOnApprovedLOA(req.userId).catch(() => false);
    // Quota is uniform for all staff - the single global target only.
    const targetMinutes = config?.weeklyQuotaMs > 0 ? Math.round(config.weeklyQuotaMs / 60000) : 120;
    const shifts = await Shift.find({
      guildId: GUILD_ID, discordId: req.userId, startedAt: { $gte: weekStart },
      status: { $in: ['ended', 'active', 'break'] },
    }).lean();
    let workedMs = 0;
    for (const s of shifts) {
      if (s.status === 'ended') {
        workedMs += Math.max(0, s.durationMs || ((s.endedAt && s.startedAt) ? new Date(s.endedAt) - new Date(s.startedAt) - (s.totalBreakMs || 0) : 0));
      } else if (s.startedAt) {
        let brk = s.totalBreakMs || 0;
        if (s.status === 'break' && s.breakStartedAt) brk += Math.max(0, now - new Date(s.breakStartedAt));
        workedMs += Math.max(0, now - new Date(s.startedAt) - brk);
      }
    }
    const workedMinutes = Math.floor(workedMs / 60000);
    const rawPercent = targetMinutes > 0 ? Math.round((workedMinutes / targetMinutes) * 100) : 0;
    res.json({
      weekStart, workedMinutes, targetMinutes,
      percent: exempt || onLoa ? 100 : Math.min(100, rawPercent), rawPercent,
      exempt, onLoa, shifts: shifts.length,
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── LOA ───
const VAGUE = new Set(['school','work','busy','personal','personal reasons','family','sick','vacation','stuff','reasons','tired','none','n/a','na','idk','other','things','life','busy irl','irl','irl stuff','no reason','because','just because','family stuff','family issues']);
function checkReasonQuality(reason) {
  const t = (reason || '').trim();
  const n = t.toLowerCase().replace(/[.,!?;:'"]+$/g, '').trim();
  const words = t.split(/\s+/).filter(Boolean).length;
  if (VAGUE.has(n)) return `"${t}" isn't specific enough - give a bit more detail.`;
  if (t.length < 20 || words < 4) return `Your reason is too short (${words} word${words === 1 ? '' : 's'}) - please explain a bit further.`;
  return null;
}

app.get('/api/staff/loa/me', requireRole(STAFF_ROLES), async (req, res) => {
  const loas = await LeaveOfAbsence.find({ guildId: GUILD_ID, discordId: req.userId }).sort({ requestedAt: -1 });
  res.json(loas);
});

// LOA coverage check for the request form: how many staff would be out
// per day over the requested window (approved + pending spans).
app.get('/api/staff/loa/coverage', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const days = Math.max(1, Math.min(60, parseInt(req.query.days, 10) || 14));
    const start = new Date(); start.setHours(0, 0, 0, 0);
    const end = new Date(start.getTime() + days * 86400000);
    const spans = await LeaveOfAbsence.find({
      guildId: GUILD_ID, status: { $in: ['approved', 'pending'] },
      startsAt: { $lt: end }, endsAt: { $gte: start },
    }).select('discordId startsAt endsAt status').lean();
    let maxOut = 0; let maxDate = null; const perDay = [];
    for (let i = 0; i < days; i++) {
      const dayStart = new Date(start.getTime() + i * 86400000);
      const dayEnd = new Date(dayStart.getTime() + 86400000);
      const ids = new Set(spans.filter((s) => new Date(s.startsAt) < dayEnd && new Date(s.endsAt) >= dayStart).map((s) => String(s.discordId)));
      perDay.push({ date: dayStart.toISOString(), out: ids.size });
      if (ids.size > maxOut) { maxOut = ids.size; maxDate = dayStart.toISOString(); }
    }
    const totalStaff = Array.isArray(staffCache.data) ? staffCache.data.length : 0;
    res.json({ days, maxOut, maxDate, totalStaff, outNow: perDay[0]?.out || 0, perDay });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/staff/loa', requireRole(STAFF_ROLES), async (req, res) => {
  const { days, reason } = req.body;
  if (!Number.isInteger(days) || days < 7) return res.status(400).json({ error: 'LOA must be at least 7 days.' });
  const q = checkReasonQuality(reason);
  if (q) return res.status(400).json({ error: q });
  const now = new Date();
  const existing = await LeaveOfAbsence.findOne({
    guildId: GUILD_ID, discordId: req.userId,
    $or: [{ status: 'pending' }, { status: 'approved', endsAt: { $gte: now } }],
  });
  if (existing) return res.status(400).json({ error: existing.status === 'pending' ? 'You already have a pending LOA.' : 'You already have an active LOA.' });
  const startsAt = new Date();
  const endsAt = new Date(startsAt.getTime() + days * 24 * 60 * 60 * 1000);
  const loa = await LeaveOfAbsence.create({
    guildId: GUILD_ID, discordId: req.userId, reason: reason.trim(), days, startsAt, endsAt,
    status: 'pending', requestedAt: new Date(),
  });
  const sent = await sendChannelMessage(CH.LOA_REQUEST, {
    components: [C.loaRequestContainer(loa)],
    mentionRoles: [ROLES.LOA_REVIEWER],
  });
  if (sent) { loa.requestChannelId = sent.channel_id; loa.requestMessageId = sent.id; await persistFields(LeaveOfAbsence, loa, { requestChannelId: sent.channel_id, requestMessageId: sent.id }); }
  await sendDM(req.userId, { components: [C.container(C.text(`# <:clock_var_2:1515840425628270653> LOA Request Submitted\nYour LOA request is pending review.\n\n> **Duration:** ${days} day${days === 1 ? '' : 's'}\n> **Reason:** ${reason.trim()}`))] });
  res.status(201).json({ success: true, loa });
});

app.get('/api/management/loa/pending', requireRole(MGMT_ROLES), async (req, res) => {
  const loas = await LeaveOfAbsence.find({ guildId: GUILD_ID, status: 'pending' }).sort({ requestedAt: -1 });
  res.json(loas);
});

app.get('/api/management/loa', requireRole(MGMT_ROLES), async (req, res) => {
  const filter = { guildId: GUILD_ID };
  if (req.query.status) filter.status = req.query.status;
  const loas = await LeaveOfAbsence.find(filter).sort({ requestedAt: -1 }).limit(100).lean();
  // Abuse-pattern stats per staff member: approved LOAs in the last 90d.
  const since90 = new Date(Date.now() - 90 * 86400000);
  const ids = [...new Set(loas.map((l) => String(l.discordId)))];
  const statsById = {};
  if (ids.length) {
    const all = await LeaveOfAbsence.find({ guildId: GUILD_ID, discordId: { $in: ids }, status: 'approved', requestedAt: { $gte: since90 } }).select('discordId days startsAt endsAt').lean().catch(() => []);
    for (const l of all) {
      const s = (statsById[String(l.discordId)] = statsById[String(l.discordId)] || { count90d: 0, days90d: 0 });
      s.count90d += 1;
      s.days90d += Math.max(0, Math.round((new Date(l.endsAt) - new Date(l.startsAt)) / 86400000) || l.days || 0);
    }
  }
  res.json(loas.map((l) => ({ ...l, loaStats: statsById[String(l.discordId)] || { count90d: 0, days90d: 0 } })));
});

// Calendar spans for a date range (Management LOA calendar stays accurate
// beyond the list's latest-100 window).
app.get('/api/management/loa/calendar', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const from = new Date(req.query.from || new Date().toISOString());
    const to = new Date(req.query.to || new Date(Date.now() + 31 * 86400000).toISOString());
    if (isNaN(from.getTime()) || isNaN(to.getTime())) return res.status(400).json({ error: 'Invalid from/to dates.' });
    const spans = await LeaveOfAbsence.find({
      guildId: GUILD_ID, status: { $in: ['approved', 'pending'] },
      startsAt: { $lt: to }, endsAt: { $gte: from },
    }).sort({ startsAt: 1 }).limit(500).lean();
    res.json(spans);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Rebuilds the Discord request message exactly like the bot does
// (bot utils/loa.js updateRequestMessage): details container + result
// footer, buttons removed. Returns true when the edit landed; throws on
// Discord errors so callers can surface requestMessageUpdated=false.
async function updateLoaRequestMessage(loa) {
  if (!loa.requestChannelId) return false;
  const fmt = (d) => { const t = Math.floor(new Date(d).getTime() / 1000); return `<t:${t}:F> (<t:${t}:R>)`; };
  const label = loa.forceEndReason ? 'Force Ended' : loa.status === 'approved' ? 'Approved' : loa.status === 'denied' ? 'Denied' : loa.status === 'cancelled' ? 'Cancelled by requester' : 'Reviewed';
  const suffix = loa.denyReason || loa.forceEndReason;
  const container = {
    type: 17,
    components: [
      { type: 10, content: `### <:clock_var_2:1515840425628270653> Leave of Absence Request` },
      { type: 10, content: `> **Staff Member:** <@${loa.discordId}>\n> **Duration:** ${loa.days} day${loa.days === 1 ? '' : 's'}\n> **Starts:** ${fmt(loa.startsAt)}\n> **Ends:** ${fmt(loa.endsAt)}\n> **Reason:** ${loa.reason}` },
      { type: 10, content: `-# **${label}** by <@${loa.reviewerId}>${suffix ? ` - ${suffix}` : ''}` },
    ],
  };
  const body = { components: [container], allowed_mentions: { parse: [] } };
  if (loa.requestMessageId) {
    try {
      await discordRest('PATCH', `/channels/${loa.requestChannelId}/messages/${loa.requestMessageId}`, body);
      return true;
    } catch (e) {
      if (!/→\s*404\b/.test(e.message || '')) {
        console.error('LOA message update failed:', e.message);
        return false;
      }
      // Request message was deleted in Discord - fall through and
      // re-post a fresh resolved copy so the decision still lands and
      // approve/deny can never be blocked by a missing message.
    }
  }
  try {
    const sent = await discordRest('POST', `/channels/${loa.requestChannelId}/messages`, body);
    if (sent?.id) {
      loa.requestMessageId = sent.id;
      await persistFields(LeaveOfAbsence, loa, { requestMessageId: sent.id }).catch(() => null);
      return true;
    }
  } catch (e) { console.error('LOA message re-post failed:', e.message); }
  return false;
}

app.post('/api/management/loa/:id/approve', requireRole(MGMT_ROLES), async (req, res) => {
  let loa = null;
  try {
    loa = await LeaveOfAbsence.findById(req.params.id).catch(() => null);
    if (!loa) return res.status(404).json({ error: 'LOA not found' });
    if (loa.status !== 'pending') return res.status(400).json({ error: `Already ${loa.status}` });
    // Atomic updateOne (not doc.save) so the decision always lands and
    // can never be double-decided; nothing after this can fail the request.
    const upd = await LeaveOfAbsence.updateOne(
      { _id: loa._id, status: 'pending' },
      { $set: { status: 'approved', reviewerId: req.userId, reviewedAt: new Date() } },
    );
    if (!upd.modifiedCount) return res.status(409).json({ error: 'This LOA was already reviewed.' });
    loa.status = 'approved'; loa.reviewerId = req.userId; loa.reviewedAt = new Date();

    let requestMessageUpdated = false;
    try { requestMessageUpdated = await updateLoaRequestMessage(loa); } catch (e) { console.error('LOA approve message update failed:', e.message); }

    await addRole(loa.discordId, ROLES.LOA, 'Approved LOA via Dashboard').catch(err => console.error('addRole LOA:', err.message));
    await sendDM(loa.discordId, { components: [C.container(C.text(`# <a:checkmark:1482036290022015014> LOA Approved\nApproved by <@${req.userId}>.\n\n> **Starts:** ${fmtDiscordTs(loa.startsAt)}\n> **Ends:** ${fmtDiscordTs(loa.endsAt)}\n\nYou're exempt from shift quota and can't clock into a shift while this is active.`))] }).catch(() => null);
    await writeAudit(req.userId, 'loa.approve', 'loa', loa._id.toString(), { staffId: loa.discordId });
    // Cancel any duplicate pendings for this person (legacy spam) so the
    // web list actually clears and no zombie requests linger.
    const dupes = await LeaveOfAbsence.updateMany(
      { guildId: GUILD_ID, discordId: loa.discordId, status: 'pending', _id: { $ne: loa._id } },
      { $set: { status: 'cancelled', reviewerId: req.userId, reviewedAt: new Date(), denyReason: 'Duplicate LOA request - superseded by a reviewed LOA for this staff member.' } },
    ).catch(() => null);
    return res.json({ success: true, loa, requestMessageUpdated, clearedDuplicates: dupes?.modifiedCount || 0 });
  } catch (err) {
    console.error('LOA approve failed:', err);
    return res.status(500).json({ error: err.message });
  }
});

app.post('/api/management/loa/:id/deny', requireRole(MGMT_ROLES), async (req, res) => {
  let loa = null;
  try {
    loa = await LeaveOfAbsence.findById(req.params.id).catch(() => null);
    if (!loa) return res.status(404).json({ error: 'LOA not found' });
    if (loa.status !== 'pending') return res.status(400).json({ error: `Already ${loa.status}` });
    const denyReason = String((req.body || {}).denyReason || '').trim().slice(0, 500) || null;
    const upd = await LeaveOfAbsence.updateOne(
      { _id: loa._id, status: 'pending' },
      { $set: { status: 'denied', reviewerId: req.userId, reviewedAt: new Date(), denyReason } },
    );
    if (!upd.modifiedCount) return res.status(409).json({ error: 'This LOA was already reviewed.' });
    loa.status = 'denied'; loa.reviewerId = req.userId; loa.reviewedAt = new Date(); loa.denyReason = denyReason;

    let requestMessageUpdated = false;
    try { requestMessageUpdated = await updateLoaRequestMessage(loa); } catch (e) { console.error('LOA deny message update failed:', e.message); }

    await sendDM(loa.discordId, { components: [C.container(C.text(`# <a:xmark:1482372774684000306> LOA Denied\nDenied by <@${req.userId}>.${loa.denyReason ? `\n\n> **Reason:** ${loa.denyReason}` : ''}`))] }).catch(() => null);
    await writeAudit(req.userId, 'loa.deny', 'loa', loa._id.toString(), { staffId: loa.discordId, denyReason: loa.denyReason });
    const dupes = await LeaveOfAbsence.updateMany(
      { guildId: GUILD_ID, discordId: loa.discordId, status: 'pending', _id: { $ne: loa._id } },
      { $set: { status: 'cancelled', reviewerId: req.userId, reviewedAt: new Date(), denyReason: 'Duplicate LOA request - superseded by a reviewed LOA for this staff member.' } },
    ).catch(() => null);
    return res.json({ success: true, loa, requestMessageUpdated, clearedDuplicates: dupes?.modifiedCount || 0 });
  } catch (err) {
    console.error('LOA deny failed:', err);
    return res.status(500).json({ error: err.message });
  }
});

// Force-end an ACTIVE approved LOA (management override). Mirrors the
// bot's endEarly semantics - endsAt pulled to now, LOA role removed -
// plus a reasoned DM and the Discord request message switched to
// "Force Ended". The role is removed here, so the bot's expiry sweep
// finds nothing to do afterwards (no duplicate welcome-back DM).
app.post('/api/management/loa/:id/force-end', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const reason = String(req.body?.reason || '').trim().slice(0, 500);
    if (reason.length < 3) return res.status(400).json({ error: 'A reason (at least 3 characters) is required to force-end an LOA.' });
    const loa = await LeaveOfAbsence.findById(req.params.id).catch(() => null);
    if (!loa) return res.status(404).json({ error: 'LOA not found.' });
    if (loa.status !== 'approved') return res.status(400).json({ error: 'Only an approved, active LOA can be force-ended.' });
    if (new Date(loa.endsAt) < new Date()) return res.status(400).json({ error: 'This LOA has already ended.' });
    const originalEndsAt = loa.endsAt;
    await persistFields(LeaveOfAbsence, loa, { endsAt: new Date(), forceEndedBy: req.userId, forceEndedAt: new Date(), forceEndReason: reason, reviewerId: req.userId });
    await removeRole(loa.discordId, ROLES.LOA, 'LOA force ended via Dashboard').catch(() => null);
    let requestMessageUpdated = false;
    try { requestMessageUpdated = await updateLoaRequestMessage(loa); } catch (e) { console.error('LOA force-end message update failed:', e.message); }
    await sendDM(loa.discordId, { components: [C.container(C.text(`# <:clock_var_2:1515840425628270653> LOA Force Ended\nYour Leave of Absence has been ended early by <@${req.userId}>.\n\n> **Reason:** ${reason}\n> **Was due to end:** ${fmtDiscordTs(originalEndsAt)}\n\nQuota tracking resumes as normal.`))] }).catch(() => null);
    await writeAudit(req.userId, 'loa.force_end', 'loa', loa._id.toString(), { staffId: loa.discordId, reason });
    res.json({ success: true, loa, requestMessageUpdated });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Self-service early return: staff on an approved LOA end it themselves
// (removes the LOA role + updates the Discord request message, like a
// force-end but initiated by the LOA holder).
app.post('/api/staff/loa/:id/end', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const loa = await LeaveOfAbsence.findById(req.params.id).catch(() => null);
    if (!loa || String(loa.discordId) !== String(req.userId)) return res.status(404).json({ error: 'Active LOA not found.' });
    if (loa.status !== 'approved') return res.status(400).json({ error: 'Only an approved, active LOA can be ended early.' });
    if (new Date(loa.endsAt) < new Date()) return res.status(400).json({ error: 'This LOA has already ended.' });
    const originalEndsAt = loa.endsAt;
    await persistFields(LeaveOfAbsence, loa, { endsAt: new Date(), earlyReturnedAt: new Date(), earlyReturnedBy: req.userId });
    await removeRole(loa.discordId, ROLES.LOA, 'LOA ended early by staff via Dashboard').catch(() => null);
    let requestMessageUpdated = false;
    try { requestMessageUpdated = await updateLoaRequestMessage(loa); } catch (e) { console.error('LOA early-return message update failed:', e.message); }
    await sendDM(loa.discordId, { components: [C.container(C.text(`# <:clock_var_2:1515840425628270653> LOA Ended Early\nYou've ended your Leave of Absence early - welcome back.\n\n> **Was due to end:** ${fmtDiscordTs(originalEndsAt)}\n\nQuota tracking resumes as normal.`))] }).catch(() => null);
    await writeAudit(req.userId, 'loa.early_return', 'loa', loa._id.toString(), {});
    res.json({ success: true, loa, requestMessageUpdated });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── BOLO ───
app.post('/api/erlc/bolo', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const { targetUsername, reason } = req.body;
    const resolved = await resolveRobloxUsername(targetUsername);
    const robloxUsername = resolved?.name || targetUsername;
    const robloxId = resolved?.id || null;
    const existing = await ErlcPunishment.findOne({ guildId: GUILD_ID, type: 'bolo', status: 'pending', robloxUsername: new RegExp(`^${escapeRegExp(robloxUsername)}$`, 'i') });
    if (existing) return res.status(400).json({ error: `A BOLO for ${robloxUsername} is already pending (${existing.punishmentId}).` });
    const doc = await ErlcPunishment.create({
      punishmentId: genPunishmentId('bolo'), guildId: GUILD_ID, type: 'bolo', robloxUsername, robloxId, reason,
      loggedByUsername: 'Dashboard', loggedById: req.userId, status: 'pending', timestamp: new Date(),
    });
    await sendChannelMessage(CH.ERLC_MOD_LOG, { components: [C.punishmentLogContainer(doc)] });
    const reviewMsg = await sendChannelMessage(CH.BOLO_LOG, { components: [C.boloApprovalContainer(doc, ROLES.BOLO_APPROVER)] });
    if (reviewMsg?.id) {
      await ErlcPunishment.updateOne({ _id: doc._id }, { $set: { boloReviewChannelId: CH.BOLO_LOG, boloReviewMessageId: reviewMsg.id } });
      doc.boloReviewMessageId = reviewMsg.id;
    }
    res.status(201).json({ success: true, doc });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/management/bolo/pending', requireRole(BAN_ROLES), async (req, res) => {
  const bolos = await ErlcPunishment.find({ guildId: GUILD_ID, type: 'bolo', status: 'pending' }).sort({ timestamp: -1 });
  res.json(bolos);
});

app.post('/api/management/bolo/:id/approve', requireRole(BAN_ROLES), async (req, res) => {
  const doc = await ErlcPunishment.findOneAndUpdate(
    { punishmentId: req.params.id, guildId: GUILD_ID, type: 'bolo', status: 'pending' },
    { $set: { status: 'processing', discordApproverId: req.userId } }, { new: true },
  );
  if (!doc) return res.status(404).json({ error: 'BOLO not found' });
  await dmErlcBanNotice({ robloxUsername: doc.robloxUsername, robloxId: doc.robloxId, reason: doc.reason, caseId: doc.punishmentId });
  const _banRun = await runErlcCommand(`:ban ${doc.robloxUsername}`);
  if (!_banRun.ok) {
    await ErlcPunishment.updateOne({ punishmentId: doc.punishmentId }, { $set: { status: 'pending', discordApproverId: null } });
    return res.status(500).json({ error: `ER:LC ban failed: ${_banRun.message} BOLO remains pending.` });
  }
  await persistFields(ErlcPunishment, doc, { status: 'approved' });
  const banDoc = await ErlcPunishment.create({
    punishmentId: genPunishmentId('ban'), guildId: GUILD_ID, type: 'ban', robloxUsername: doc.robloxUsername,
    robloxId: doc.robloxId, reason: `BOLO approved: ${doc.reason}`, loggedByUsername: doc.loggedByUsername,
    loggedById: doc.loggedById, status: 'active', timestamp: new Date(),
  });
  await sendChannelMessage(CH.ERLC_MOD_LOG, { components: [C.punishmentLogContainer(banDoc)] });
  const reviewMessageUpdated = await updateBoloReviewMessage(doc, req.userId, true);
  res.json({ success: true, doc, banDoc, reviewMessageUpdated });
});

// Find the Discord BOLO review card for this case (stored id first;
// fall back to scanning recent channel history for the case ID - covers
// BOLOs created by the bot, which don't store the message id).
async function resolveBoloReviewMessage(doc) {
  if (doc.boloReviewChannelId && doc.boloReviewMessageId) {
    return { channelId: doc.boloReviewChannelId, messageId: doc.boloReviewMessageId };
  }
  const msgs = await fetchChannelMessages(CH.BOLO_LOG, 100).catch(() => []);
  const hit = (Array.isArray(msgs) ? msgs : []).find(m => JSON.stringify(m.components || []).includes(doc.punishmentId));
  return hit ? { channelId: CH.BOLO_LOG, messageId: hit.id } : null;
}

// Switch the Discord BOLO review card to its Approved/Denied state (buttons
// removed) after a dashboard decision, so the case can't be re-decided
// from Discord. Best-effort: the DB decision already landed.
async function updateBoloReviewMessage(doc, approverId, approved) {
  try {
    const target = await resolveBoloReviewMessage(doc);
    if (!target) return false;
    const edited = await editChannelMessage(target.channelId, target.messageId, { components: [C.boloResolvedContainer(doc, approverId, approved)] });
    if (edited && !doc.boloReviewMessageId) {
      await ErlcPunishment.updateOne({ _id: doc._id }, { $set: { boloReviewChannelId: target.channelId, boloReviewMessageId: target.messageId } }).catch(() => null);
    }
    return !!edited;
  } catch (e) {
    console.error('BOLO review message update failed:', e.message);
    return false;
  }
}

app.post('/api/management/bolo/:id/deny', requireRole(BAN_ROLES), async (req, res) => {
  const doc = await ErlcPunishment.findOneAndUpdate(
    { punishmentId: req.params.id, guildId: GUILD_ID, type: 'bolo', status: 'pending' },
    { $set: { status: 'denied', discordApproverId: req.userId } }, { new: true },
  );
  if (!doc) return res.status(404).json({ error: 'BOLO not found' });
  const reviewMessageUpdated = await updateBoloReviewMessage(doc, req.userId, false);
  res.json({ success: true, doc, reviewMessageUpdated });
});

// ─── PUNISHMENTS ───
app.get('/api/erlc/punishments', requireRole(STAFF_ROLES), async (req, res) => {
  const logs = await ErlcPunishment.find({ guildId: GUILD_ID, status: { $ne: 'voided' } }).sort({ timestamp: -1 }).limit(100);
  res.json(logs);
});

// ─── EDIT & VOID PUNISHMENTS (High Rank+) ───
app.patch('/api/erlc/punishments/:id', requireRole(BAN_ROLES), async (req, res) => {
  try {
    const { reason, status } = req.body;
    const existing = await ErlcPunishment.findById(req.params.id).catch(() => null);
    if (!existing) return res.status(404).json({ error: 'Punishment not found' });
    if (existing.status === 'voided') return res.status(400).json({ error: 'This punishment was voided and cannot be edited' });
    const updates = { updatedBy: req.userId, updatedAt: new Date() };
    if (typeof reason === 'string' && reason.trim()) updates.reason = reason.trim();
    // Only allow status changes to known states - editing a reason must never
    // silently flip a pending BOLO to active (the old code $set `status`
    // straight from the body, and the dashboard sent status:'active').
    const ALLOWED_STATUS = ['active', 'pending', 'approved', 'denied', 'processing'];
    if (status !== undefined) {
      if (!ALLOWED_STATUS.includes(status)) return res.status(400).json({ error: `Invalid status: ${status}` });
      updates.status = status;
    }
    const doc = await ErlcPunishment.findByIdAndUpdate(req.params.id, { $set: updates }, { new: true });
    if (!doc) return res.status(404).json({ error: 'Punishment not found' });
    
    await writeAudit(req.userId, 'punishment.edit', 'punishment', req.params.id, { reason: updates.reason ?? existing.reason, status: updates.status ?? existing.status, previousStatus: existing.status });
    res.json({ success: true, doc });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/erlc/punishments/:id', requireRole(BAN_ROLES), async (req, res) => {
  try {
    const existing = await ErlcPunishment.findById(req.params.id).catch(() => null);
    if (!existing) return res.status(404).json({ error: 'Punishment not found' });
    if (existing.status === 'voided') return res.status(400).json({ error: 'This punishment is already voided' });
    const doc = await ErlcPunishment.findByIdAndUpdate(
      req.params.id,
      { $set: { status: 'voided', voidedBy: req.userId, voidedAt: new Date() } },
      { new: true }
    );
    if (!doc) return res.status(404).json({ error: 'Punishment not found' });
    // Voiding an active ban must also unban the player in ER:LC -
    // otherwise the record says voided but they're still banned in-game.
    // Skipped when another active ban for the same player remains.
    let unbanned = false, unbanError = null, otherActiveBan = false;
    if (existing.type === 'ban' && existing.status === 'active' && existing.robloxUsername) {
      const others = await ErlcPunishment.countDocuments({
        guildId: GUILD_ID, type: 'ban', status: 'active', _id: { $ne: existing._id },
        $or: [{ robloxUsername: existing.robloxUsername }, ...(existing.robloxId ? [{ robloxId: existing.robloxId }] : [])],
      }).catch(() => 0);
      if (others > 0) otherActiveBan = true;
      else {
        const r = await runErlcCommand(`:unban ${existing.robloxUsername}`).catch(() => null);
        if (r?.ok) unbanned = true;
        else unbanError = r?.message || 'ER:LC unban command failed';
      }
    }
    await writeAudit(req.userId, 'punishment.void', 'punishment', req.params.id, { type: existing.type, previousStatus: existing.status, unbanned, otherActiveBan, unbanError });
    res.json({ success: true, doc, unbanned, otherActiveBan, unbanError });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/erlc/punish', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const { targetUsername, action, reason } = req.body;
    const notes = String(req.body?.notes || "").trim().slice(0, 1000);
    // Optional evidence screenshots (data URLs or links), same storage
    // pattern as staff-infraction evidence - never required.
    const evUrls = (Array.isArray(req.body?.evidenceUrls) ? req.body.evidenceUrls.filter((u) => typeof u === 'string' && u.trim()) : []).slice(0, 3);
    if (evUrls.reduce((a, u) => a + u.length, 0) > 12 * 1024 * 1024) return res.status(400).json({ error: 'Evidence images are too large (12MB total max). Use smaller screenshots.' });
    const type = action === 'warn' ? 'warning' : action;
    if (type === 'ban' && !BAN_ROLES.includes(req.userRole)) {
      return res.status(403).json({ error: 'Only Administration+ can log bans' });
    }
    const resolved = await resolveRobloxUsername(targetUsername);
    const robloxUsername = resolved?.name || targetUsername;
    const robloxId = resolved?.id || null;
    if (type === 'kick' || type === 'ban') {
      if (type === 'ban') await dmErlcBanNotice({ robloxUsername, robloxId, reason });
      const _run = await runErlcCommand(`:${type} ${robloxUsername} ${reason}`);
      if (!_run.ok) return res.status(500).json({ error: `ER:LC rejected the ${type}: ${_run.message}` });
    }
    const doc = await ErlcPunishment.create({
      punishmentId: genPunishmentId(type), guildId: GUILD_ID, type, robloxUsername, robloxId, reason, notes,
      loggedByUsername: 'Dashboard', loggedById: req.userId, status: 'active', timestamp: new Date(),
      evidenceUrls: evUrls, evidenceRef: evUrls[0] || null,
    });
    await sendChannelMessage(CH.ERLC_MOD_LOG, { components: [C.punishmentLogContainer(doc)] });
    if (type === 'warning') {
      await sendInGamePm(robloxUsername, `Staff notice: a warning was logged for your account. Reason: ${reason}. Please review the server rules.`);
    }
    res.json({ success: true, doc });
  } catch (err) {
    console.error('Punish Error:', err);
    res.status(500).json({ error: err.message });
  }
});

// Quick in-game actions from the Players In-Game context menu (Staff
// Panel): teleport / kill / jail via ER:LC commands. Allowlisted verbs
// only, target must currently be in-game, kill/jail are written to the
// punishment log like normal punishments.
const playerActionCooldown = new Map();
const RecentPlayerTarget = mongoose.model('RecentPlayerTarget', new mongoose.Schema({ guildId: String, staffId: String, robloxUsername: String, robloxId: String, action: String, at: Date }, { strict: false }));
app.post('/api/erlc/player-action', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const action = String(req.body?.action || '');
    const rawName = String(req.body?.username || '').split(':')[0].trim();
    if (!['teleport', 'kill', 'jail'].includes(action)) return res.status(400).json({ error: 'Unknown action.' });
    if (!/^[A-Za-z0-9_.\- ]{1,32}$/.test(rawName)) return res.status(400).json({ error: 'Invalid player name.' });
    const last = playerActionCooldown.get(req.userId) || 0;
    if (Date.now() - last < 3000) return res.status(429).json({ error: 'Slow down - wait a moment between quick actions.' });
    playerActionCooldown.set(req.userId, Date.now());
    const status = await fetchErlcStatus().catch(() => null);
    const inGame = (status?.playerList || []).some((p) => {
      const n = String(p.username || p.Player || p.player || p.name || '').split(':')[0].trim();
      return n.toLowerCase() === rawName.toLowerCase();
    });
    if (!inGame) return res.status(400).json({ error: `${rawName} is not currently in-game.` });
    const resolved = await resolveRobloxUsername(rawName).catch(() => null);
    const robloxUsername = resolved?.name || rawName;
    const robloxId = resolved?.id || null;
    // ER:LC docs: :kill [Player] / :jail [Player] take one player, but
    // :tp takes TWO - :tp [Player1] [Player2] teleports Player1 to
    // Player2. "Teleport to them" therefore moves the clicking staff
    // member's own character (their linked Roblox name) to the target.
    let commandText;
    if (action === 'teleport') {
      const verif = await Verification.findOne({ discordId: req.userId }).catch(() => null);
      const staffName = await verifRobloxName(verif);
      if (!staffName) return res.status(400).json({ error: 'No verified Roblox account found for you, so we don\'t know which character to teleport. Verify with the bot first (or link your account on the Play page).' });
      commandText = `:tp ${staffName} ${robloxUsername}`;
    } else {
      commandText = `:${action} ${robloxUsername}`;
    }
    const _run = await runErlcCommand(commandText);
    if (!_run.ok) return res.status(500).json({ error: `ER:LC rejected the ${action} command: ${_run.message}` });
    let doc = null;
    if (action === 'kill' || action === 'jail') {
      doc = await ErlcPunishment.create({
        punishmentId: genPunishmentId(action), guildId: GUILD_ID, type: action, robloxUsername, robloxId,
        reason: String(req.body?.reason || '').trim().slice(0, 500) || `Quick ${action} from the dashboard`,
        loggedByUsername: 'Dashboard', loggedById: req.userId, status: 'active', timestamp: new Date(),
      });
      await sendChannelMessage(CH.ERLC_MOD_LOG, { components: [C.punishmentLogContainer(doc.toObject())] });
    }
    await writeAudit(req.userId, `erlc.${action}`, 'erlcPlayer', robloxUsername, { robloxId }).catch(() => null);
    // Remember who this staff member last teleported to / acted on, so the
    // Create Log username field can suggest them first.
    await RecentPlayerTarget.updateOne(
      { guildId: GUILD_ID, staffId: req.userId, robloxId: robloxId || robloxUsername },
      { $set: { robloxUsername, robloxId: robloxId || null, action, at: new Date() } },
      { upsert: true }
    ).catch(() => null);
    await RecentPlayerTarget.deleteMany({ guildId: GUILD_ID, staffId: req.userId, at: { $lt: new Date(Date.now() - 30 * 24 * 3600 * 1000) } }).catch(() => null);
    res.json({ success: true, action, robloxUsername, doc });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── SESSIONS ───
app.get('/api/admin/session/status', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    res.json(await fetchErlcStatus());
  } catch (err) {
    console.error('[ERLC] fetch failed:', err.message);
    res.status(502).json({ error: err.message });
  }
});

// Live player list (used by the Moderation page - this route didn't exist,
// so that page always showed "No players found")
app.get('/api/erlc/players', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const s = await fetchErlcStatus();
    const rawPlayers = await enrichPlayerIds(s.playerList).catch(() => s.playerList);
    const [players, staff] = await Promise.all([withAvatarUrls(rawPlayers), withAvatarUrls(s.staffList)]);
    res.json({ players, queue: s.queueList, staff, staffInGame: s.staffInGame, isOnline: s.isOnline, joinCode: s.joinCode, maxPlayers: s.maxPlayers });
  } catch (err) {
    console.error('[ERLC players]', err.message);
    res.json({ players: [], queue: [], staff: [], isOnline: false, error: err.message });
  }
});

// Anyone player search (in-game or not) + punishment history for
// the staff Players panel. Search matches live players first, then
// linked Verifications and punishment-log usernames.
app.get('/api/erlc/player-search', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const q = String(req.query.q || '').trim();
    if (q.length < 2) return res.json({ results: [] });
    const rx = new RegExp(escapeRegExp(q), 'i');
    const byKey = new Map();
    const add = (r) => {
      const key = String(r.robloxId || r.username || '').trim().toLowerCase();
      if (!key || !r.username) return;
      const prev = byKey.get(key);
      byKey.set(key, { ...(prev || {}), ...r, inGame: !!(prev?.inGame || r.inGame), punishmentCount: Math.max(prev?.punishmentCount || 0, r.punishmentCount || 0) });
    };
    const s = await fetchErlcStatus().catch(() => null);
    // Cap the ER:LC fetch so a slow game server can't hang the search.
    if (s?.playerList) {
      const enriched = await Promise.race([
        enrichPlayerIds(s.playerList).catch(() => s.playerList),
        new Promise((ok) => setTimeout(() => ok(s.playerList), 2500)),
      ]);
      for (const p of enriched) {
        const name = p.username || p.player || p.name || '';
        if (name && rx.test(name)) add({ username: name, robloxId: p.robloxId || p.id || null, inGame: true, team: p.team || null });
      }
    }
    const [vers, punNames] = await Promise.all([
      Verification.find({ guildId: GUILD_ID, robloxUsername: rx }).select('robloxUsername robloxId').limit(15).lean().catch(() => []),
      ErlcPunishment.aggregate([
        { $match: { guildId: GUILD_ID, robloxUsername: rx } },
        { $group: { _id: { u: '$robloxUsername', id: '$robloxId' }, count: { $sum: 1 } } },
        { $limit: 15 },
      ]).catch(() => []),
    ]);
    for (const v of vers) add({ username: v.robloxUsername, robloxId: v.robloxId || null, inGame: false });
    for (const g of punNames) add({ username: g._id.u, robloxId: g._id.id || null, inGame: false, punishmentCount: g.count });
    // Every Roblox player, not just in-game ones. The exact lookup runs
    // first: if it finds the account there is nothing to search for (and one
    // less request against Roblox's tiny budget). Otherwise fall back to the
    // typo-tolerant search. Hard-capped so a rate-limited Roblox never stalls
    // the in-game/verified/punishment results that are already known.
    const exact = await Promise.race([
      lookupRobloxUsername(q),
      new Promise((ok) => setTimeout(() => ok({ found: null, rows: [] }), 3000)),
    ]);
    const robloxRows = exact.found === true ? [] : await Promise.race([
      searchRobloxUsers(q),
      new Promise((ok) => setTimeout(() => ok(null), 2500)),
    ]);
    // null means every Roblox attempt failed; [] means Roblox searched and
    // found nothing. Only the latter is a real "no such player".
    const robloxSearchOk = robloxRows !== null || exact.found !== null;
    for (const r of exact.rows || []) add({ username: r.username, robloxId: r.robloxId, inGame: false, displayName: r.displayName });
    for (const r of robloxRows || []) add({ username: r.username, robloxId: r.robloxId, inGame: false, displayName: r.displayName });
    // In-game players first, then everyone else (verified links, past
    // punishments, Roblox search) - the person you're looking for is most
    // likely the one who is on the server right now.
    let results = [...byKey.values()].sort((a, b) => Number(!!b.inGame) - Number(!!a.inGame)).slice(0, 20);
    // Avatars are cosmetic - cap them so they can't delay the response.
    results = await Promise.race([
      withAvatarUrls(results).catch(() => results),
      new Promise((ok) => setTimeout(() => ok(results), 2000)),
    ]);
    // Recently teleported-to / acted-on players by THIS staff member, first.
    const recents = await RecentPlayerTarget.find({ guildId: GUILD_ID, staffId: req.userId }).sort({ at: -1 }).limit(5).lean().catch(() => []);
    res.json({
      // robloxSearchOk=false means Roblox couldn't be queried (rate limit/
      // outage) - the UI then says "using the typed name" instead of
      // claiming the player doesn't exist.
      robloxSearchOk: robloxSearchOk,
      results: results.map((r) => ({ username: r.username, robloxId: r.robloxId || null, inGame: !!r.inGame, team: r.team || null, punishmentCount: r.punishmentCount || 0, displayName: r.displayName || null, avatarUrl: r.avatarUrl || null })),
      recents: recents.map((v) => ({ username: v.robloxUsername, robloxId: v.robloxId || null, action: v.action || null, at: v.at || null })),
    });
  } catch (err) { console.error('[player-search]', err.message); res.status(500).json({ error: err.message, results: [] }); }
});
// Recently acted-on players (teleport/kill/jail) for the Create Log
// username suggestions.
app.get('/api/erlc/player-recents', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const recents = await RecentPlayerTarget.find({ guildId: GUILD_ID, staffId: req.userId }).sort({ at: -1 }).limit(5).lean().catch(() => []);
    const withAvatars = await withAvatarUrls(recents.map((v) => ({ username: v.robloxUsername, robloxId: v.robloxId || null }))).catch(() => []);
    res.json({
      recents: recents.map((v, i) => ({ username: v.robloxUsername, robloxId: v.robloxId || null, action: v.action || null, at: v.at || null, avatarUrl: withAvatars[i]?.avatarUrl || null })),
    });
  } catch (err) { res.json({ recents: [] }); }
});
app.get('/api/erlc/player-punishments', requireRole(STAFF_ROLES), async (req, res) => {  try {
    const username = String(req.query.username || '').trim();
    const robloxId = String(req.query.robloxId || '').trim();
    if (!username && !robloxId) return res.status(400).json({ error: 'username or robloxId required' });
    const conds = [];
    if (robloxId) conds.push({ robloxId });
    if (username) conds.push({ robloxUsername: new RegExp(`^${escapeRegExp(username)}$`, 'i') });
    const punishments = await ErlcPunishment.find({ guildId: GUILD_ID, status: { $ne: 'voided' }, $or: conds }).sort({ timestamp: -1 }).limit(100).lean();
    const counts = {};
    for (const p of punishments) { const t = p.type || 'warning'; counts[t] = (counts[t] || 0) + 1; }
    res.json({ punishments, total: punishments.length, counts, username: punishments[0]?.robloxUsername || username, robloxId: punishments[0]?.robloxId || robloxId || null });
  } catch (err) { console.error('[player-punishments]', err.message); res.status(500).json({ error: err.message }); }
});

// Recent path trail for a player (last N minutes of per-minute map
// samples) - drawn on the staff live-location map.
app.get('/api/erlc/player-trail', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const username = String(req.query.username || '').trim();
    const minutes = Math.min(60, Math.max(1, Math.round(Number(req.query.minutes) || 10)));
    if (!username) return res.status(400).json({ error: 'username required', points: [] });
    const since = new Date(Date.now() - minutes * 60000);
    const rows = await MapSample.find({ guildId: GUILD_ID, at: { $gte: since } }).sort({ at: 1 }).limit(300).lean().catch(() => []);
    const points = [];
    for (const s of rows || []) {
      const p = (s.points || []).find((x) => String(x.n || '').toLowerCase() === username.toLowerCase());
      if (p && !(Number(p.x) === 0 && Number(p.z) === 0)) points.push({ x: Number(p.x), z: Number(p.z), at: s.at });
    }
    res.json({ points, username });
  } catch (err) { console.error('[player-trail]', err.message); res.status(500).json({ error: err.message, points: [] }); }
});

// Staff notes + merged dossier timeline for a Roblox player.
app.get('/api/erlc/player-notes', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const username = String(req.query.username || '').trim();
    const robloxId = String(req.query.robloxId || '').trim();
    if (!username && !robloxId) return res.status(400).json({ error: 'username or robloxId required', notes: [] });
    const conds = [];
    if (robloxId) conds.push({ robloxId });
    if (username) conds.push({ robloxUsername: new RegExp(`^${escapeRegExp(username)}$`, 'i') });
    const notes = await StaffPlayerNote.find({ guildId: GUILD_ID, $or: conds }).sort({ createdAt: -1 }).limit(100).lean();
    res.json({ notes });
  } catch (err) { console.error('[player-notes]', err.message); res.status(500).json({ error: err.message, notes: [] }); }
});
app.post('/api/erlc/player-notes', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const username = String(req.body?.username || '').trim().slice(0, 64);
    const robloxId = String(req.body?.robloxId || '').trim().slice(0, 32);
    const note = String(req.body?.note || '').trim().slice(0, 1000);
    if (!username && !robloxId) return res.status(400).json({ error: 'username or robloxId required' });
    if (!note) return res.status(400).json({ error: 'Note text is required.' });
    const authorName = await discordUsername(String(req.userId)).catch(() => null);
    const doc = await StaffPlayerNote.create({
      guildId: GUILD_ID, robloxUsername: username || null, robloxId: robloxId || null,
      authorId: String(req.userId), authorName: authorName || null, note, createdAt: new Date(),
    });
    res.json({ success: true, note: doc });
  } catch (err) { console.error('[player-notes create]', err.message); res.status(500).json({ error: err.message }); }
});
app.delete('/api/erlc/player-notes/:id', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const doc = await StaffPlayerNote.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!doc) return res.status(404).json({ error: 'Note not found.' });
    if (String(doc.authorId) !== String(req.userId) && !MGMT_ROLES.includes(req.userRole)) return res.status(403).json({ error: 'Only the note author or Management can delete notes.' });
    await StaffPlayerNote.deleteOne({ _id: doc._id });
    res.json({ success: true });
  } catch (err) { console.error('[player-notes delete]', err.message); res.status(500).json({ error: err.message }); }
});
app.get('/api/erlc/player-timeline', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const username = String(req.query.username || '').trim();
    const robloxId = String(req.query.robloxId || '').trim();
    if (!username && !robloxId) return res.status(400).json({ error: 'username or robloxId required', events: [] });
    const exactRx = username ? new RegExp(`^${escapeRegExp(username)}$`, 'i') : null;
    const punConds = [];
    if (robloxId) punConds.push({ robloxId });
    if (exactRx) punConds.push({ robloxUsername: exactRx });
    const wdConds = [];
    if (robloxId) wdConds.push({ targetRobloxId: robloxId });
    if (exactRx) wdConds.push({ targetUsername: exactRx });
    const arrestConds = [];
    if (exactRx) arrestConds.push({ subjectName: exactRx }, { robloxUsername: exactRx });
    const courtConds = [];
    if (robloxId) courtConds.push({ defendantRobloxId: robloxId });
    if (exactRx) courtConds.push({ defendantName: exactRx });
    const [puns, wds, arrests, courts] = await Promise.all([
      punConds.length ? ErlcPunishment.find({ guildId: GUILD_ID, $or: punConds }).select('type reason status timestamp loggedByUsername punishmentId').sort({ timestamp: -1 }).limit(50).lean().catch(() => []) : [],
      wdConds.length ? WatchdogAlert.find({ guildId: GUILD_ID, $or: wdConds }).select('alertType aiReason suggestedPunishment status createdAt').sort({ createdAt: -1 }).limit(50).lean().catch(() => []) : [],
      arrestConds.length ? CadArrest.find({ guildId: GUILD_ID, $or: arrestConds }).select('subjectName charge minutes arrestedByName createdAt').sort({ createdAt: -1 }).limit(50).lean().catch(() => []) : [],
      courtConds.length ? CourtCase.find({ guildId: GUILD_ID, $or: courtConds }).select('caseNumber defendantName charges status verdict hearingAt createdAt').sort({ createdAt: -1 }).limit(50).lean().catch(() => []) : [],
    ]);
    const events = [];
    for (const p of puns || []) events.push({ kind: 'punishment', at: p.timestamp, title: `${String(p.type || 'warning').toUpperCase()}${p.punishmentId ? ` · ${p.punishmentId}` : ''}${p.status === 'voided' ? ' (voided)' : ''}`, detail: p.reason || '', meta: p.loggedByUsername ? `Logged by ${p.loggedByUsername}` : '' });
    for (const w of wds || []) events.push({ kind: 'watchdog', at: w.createdAt, title: w.alertType || 'Watchdog alert', detail: w.aiReason || '', meta: `${w.status || 'pending'}${w.suggestedPunishment ? ` · suggested ${w.suggestedPunishment}` : ''}` });
    for (const a of arrests || []) events.push({ kind: 'arrest', at: a.createdAt, title: `Arrest - ${a.charge || 'No charge listed'}`, detail: `${Number(a.minutes) || 0} min sentence`, meta: a.arrestedByName ? `By ${a.arrestedByName}` : '' });
    for (const c of courts || []) events.push({ kind: 'court', at: c.createdAt, title: `Court case ${c.caseNumber || ''} - ${c.status || ''}`.trim(), detail: [c.charges, c.verdict ? `Verdict: ${c.verdict}` : ''].filter(Boolean).join(' · '), meta: c.hearingAt ? `Hearing ${new Date(c.hearingAt).toLocaleString()}` : '' });
    events.sort((x, y) => new Date(y.at) - new Date(x.at));
    const counts = {};
    for (const e of events) counts[e.kind] = (counts[e.kind] || 0) + 1;
    res.json({ events: events.slice(0, 100), counts });
  } catch (err) { console.error('[player-timeline]', err.message); res.status(500).json({ error: err.message, events: [] }); }
});

// Session announcements sent from the web mirror the bot's session
// containers (modules-packages/sessionManagement.js): top banner
// (startup / shutdown / boost) + footer banner, delivered as file
// attachments so they never expire like the bot's signed CDN URLs.
const SESSION_STARTUP_BANNER_URL = 'https://cdn.discordapp.com/attachments/1459609025254527205/1576575037979369614/Arkansas-startup.png?ex=6b0d6b6c&is=6b0c19ec&hm=b6db799f635803f5cacdd4087ee9c0ddadcc756d6a1df5173625bf138ff8f1f0&';
const SESSION_SHUTDOWN_BANNER_URL = 'https://cdn.discordapp.com/attachments/1459609025254527205/1576575036905627779/Arkansas-shutdown.png?ex=6b0d6b6c&is=6b0c19ec&hm=8270478aaf91ae5306ef5ad5de18e7a02d17c7f4caaceecdd22ca557161874a2&';
const SESSION_BOOST_BANNER_URL = 'https://cdn.discordapp.com/attachments/1459609025254527205/1576575037274587236/Arkansas-boost.png?ex=6b0d6b6c&is=6b0c19ec&hm=7122b6878f7c3ea0be39dc6bd8d35b2b9545226ae678a75fdc3fc0ef169ed833&';
async function sessionBannerContainer(topUrl, filename, innerComponents) {
  const top = await usableBannerUrl(topUrl, filename).catch(() => null);
  const bottom = await usableBannerUrl(FOOTER_BANNER_URL, 'Arkansas-footer.png').catch(() => null);
  const comps = [];
  if (top) comps.push({ type: 12, items: [{ media: { url: top } }] }, sepComp(1));
  comps.push(...innerComponents);
  if (bottom) comps.push(sepComp(1), { type: 12, items: [{ media: { url: bottom } }] });
  const container = { type: 17, components: comps };
  const prep = await prepareBannerFiles([container]).catch(() => null);
  return prep ? { components: prep.components, files: prep.files } : { components: [container], files: [] };
}
app.post('/api/admin/session/start', requireRole(MGMT_ROLES), async (req, res) => {
  await sendErlcCommand(':hint Session Starting! Join now!');
  await SessionPanel.findOneAndUpdate({ guildId: GUILD_ID }, { statusOverride: 'online', updatedAt: new Date() }, { upsert: true });
  const _b = await sessionBannerContainer(SESSION_STARTUP_BANNER_URL, 'Arkansas-startup.png', [C.actionRow(C.button({ label: 'Quick Join', style: C.BTN_STYLE.LINK, url: JOIN_URL }))]);
  await sendChannelMessage(CH.SESSION, {
    content: `<@&${ROLES.SESSION_NOTIF}> @here\n\nA server start-up has been initiated! Please ensure you have read and understood our regulations prior to joining.\n\n**Game Information**\n> **Server Name**: Arkansas State Roleplay\n> **Server Owner**: Mxvrstan1\n> **Join Code**: WxBCy`,
    components: _b.components, files: _b.files,
    mentionRoles: [ROLES.SESSION_NOTIF], mentionEveryone: true,
  });
  res.json({ success: true });
});

app.post('/api/admin/session/shutdown', requireRole(MGMT_ROLES), async (req, res) => {
  await sendErlcCommand(':shutdown');
  await SessionPanel.findOneAndUpdate({ guildId: GUILD_ID }, { statusOverride: 'offline', updatedAt: new Date() }, { upsert: true });
  const _b = await sessionBannerContainer(SESSION_SHUTDOWN_BANNER_URL, 'Arkansas-shutdown.png', [C.text('## Session Shutdown\n> The in-game server is currently on shutdown. Please refrain from attempting to join during this time.')]);
  await sendChannelMessage(CH.SESSION, { components: _b.components, files: _b.files });
  setTimeout(async () => {
    const open = await Shift.find({ guildId: GUILD_ID, status: { $in: ['active', 'break'] } });
    for (const s of open) {
      s.status = 'ended'; s.endedAt = new Date(); s.source = 'admin_force_end'; s.adjustedBy = 'dashboard';
      await persistFields(Shift, s, { status: 'ended', endedAt: s.endedAt, source: 'admin_force_end', adjustedBy: 'dashboard', adjustedReason: 'Auto-ended: Session shutdown' });
      await removeRole(s.discordId, ROLES.ON_DUTY, 'Auto-end shift');
      await removeRole(s.discordId, ROLES.ON_BREAK, 'Auto-end shift');
    }
  }, 15 * 60 * 1000);
  res.json({ success: true });
});

app.post('/api/admin/session/boost', requireRole(MGMT_ROLES), async (req, res) => {
  await sendErlcCommand(':hint Low player count! Join to skip queue!');
  const _b = await sessionBannerContainer(SESSION_BOOST_BANNER_URL, 'Arkansas-boost.png', [C.actionRow(C.button({ label: 'Quick Join', style: C.BTN_STYLE.LINK, url: JOIN_URL }))]);
  await sendChannelMessage(CH.SESSION, {
    content: `<@&${ROLES.SESSION_NOTIF}> @here\n\nThe in-game server count is currently **low**. Join up to skip the queue!`,
    components: _b.components, files: _b.files,
    mentionRoles: [ROLES.SESSION_NOTIF], mentionEveryone: true,
  });
  res.json({ success: true });
});

// ─── SESSION INSIGHTS (Management → Sessions tab) ───
function localHourInTz(date, tz) {
  try {
    const parts = new Intl.DateTimeFormat('en-US', { timeZone: tz, hour: 'numeric', hourCycle: 'h23' }).formatToParts(date);
    const h = parts.find((p) => p.type === 'hour');
    const n = h ? parseInt(h.value, 10) : NaN;
    return Number.isFinite(n) ? n % 24 : null;
  } catch { return null; }
}
function localTimeInTz(date, tz) {
  try { return new Intl.DateTimeFormat('en-US', { timeZone: tz, hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).format(date); }
  catch { return '-'; }
}
function withinActiveWindow(hour, start, end) {
  if (hour === null) return false;
  if (start === end) return true;
  return end > start ? (hour >= start && hour < end) : (hour >= start || hour < end);
}

// ─── SESSION VOTE (dashboard-created; the bot handles the button
// presses from the SessionVote Mongo collection, so votes work the
// same however they were created and survive bot restarts) ───
const SESSION_VOTE_DEFAULT_TITLE = '## Session Vote';
const SESSION_VOTE_DEFAULT_BODY = '<@&[notification_role_id]> @here\n\n> Please cast your vote below for the upcoming session. We require **[required_votes] votes** to start a session and if you vote, you are committing to join. Failure to participate after voting will result in moderation.';
function renderSessionVoteTemplate(tpl, values) {
  let out = String(tpl || '');
  for (const [k, v] of Object.entries(values || {})) out = out.replaceAll(`[${k}]`, String(v ?? ''));
  return out;
}
app.post('/api/management/session-vote', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const requiredVotes = Math.min(500, Math.max(1, Math.round(Number(req.body?.requiredVotes) || 0)));
    if (!requiredVotes) return res.status(400).json({ error: 'Enter how many votes are required (1-500).' });
    // The vote embed AND ping role are presets (bot .env
    // SESSION_NOTIFICATION_ROLE_ID, mirrored in ROLES.SESSION_NOTIF) -
    // the only dashboard config here is the required vote count.
    const pingRoles = ROLES.SESSION_NOTIF ? [ROLES.SESSION_NOTIF] : [];
    const pingRole = pingRoles[0] || '';
    const existing = await SessionVote.findOne({ guildId: GUILD_ID, active: true }).lean().catch(() => null);
    if (existing) return res.status(409).json({ error: 'There is already an active session vote.' });
    const sessionId = require('crypto').randomBytes(6).toString('hex');
    const bodyText = renderSessionVoteTemplate(SESSION_VOTE_DEFAULT_BODY, { notification_role_id: pingRole, required_votes: requiredVotes });
    const titleText = SESSION_VOTE_DEFAULT_TITLE;
    const actionRow = C.actionRow(
      C.button({ customId: `session:vote:${sessionId}`, label: `0/${requiredVotes}`, style: C.BTN_STYLE.SECONDARY, emoji: { id: '1515840437091303557', name: 'plane' } }),
      C.button({ customId: `session:view-voters:${sessionId}`, label: 'View Voters', style: C.BTN_STYLE.SECONDARY, emoji: { id: '1509563971190001764', name: 'members' } }),
    );
    const banner = await sessionBannerContainer(FOOTER_BANNER_URL, 'Arkansas-footer.png', [C.text(titleText), C.text(bodyText), sepComp(1), actionRow]).catch(() => null);
    const payload = banner ? { components: banner.components, files: banner.files } : { components: [C.container(C.text(titleText), C.text(bodyText), sepComp(1), actionRow)] };
    const sent = await sendChannelMessage(CH.SESSION, { ...payload, mentionRoles: pingRoles, mentionEveryone: true }).catch(() => null);
    if (!sent?.id) return res.status(502).json({ error: 'Failed to post the session vote in Discord - check the bot can post in the sessions channel.' });
    const doc = await SessionVote.create({
      guildId: GUILD_ID, sessionId, channelId: CH.SESSION, messageId: sent.id,
      requiredVotes, voters: [], active: true,
      title: '', body: '', notificationRoleId: pingRole, notificationRoleIds: pingRoles,
      createdById: req.userId, createdByUsername: req.username || '',
    }).catch(() => null);
    if (!doc) return res.status(500).json({ error: 'Vote posted but could not be saved - close it and try again.' });
    await writeAudit(req.userId, 'session.vote_create', 'session_vote', sessionId, { requiredVotes }).catch(() => null);
    res.json({ success: true, vote: { sessionId, requiredVotes, voters: [], active: true, createdAt: doc.createdAt } });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/management/session-vote/:sessionId/close', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const doc = await SessionVote.findOne({ guildId: GUILD_ID, sessionId: req.params.sessionId, active: true }).lean().catch(() => null);
    if (!doc) return res.status(404).json({ error: 'No active session vote with that ID.' });
    await SessionVote.updateOne({ _id: doc._id }, { $set: { active: false } }).catch(() => null);
    if (doc.channelId && doc.messageId) {
      await fetch(`https://discord.com/api/v10/channels/${doc.channelId}/messages/${doc.messageId}`, { method: 'DELETE', headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` } }).catch(() => null);
    }
    await writeAudit(req.userId, 'session.vote_close', 'session_vote', doc.sessionId, { voters: (doc.voters || []).length }).catch(() => null);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/management/session-insights', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const fourteenDaysAgo = new Date(Date.now() - 14 * 864e5);
    const [erlc, panel, botPanel, activeVote, prefs, recentShifts, onDutyNow, recentVoteCount] = await Promise.all([
      fetchErlcStatus().catch((e) => ({ isOnline: false, error: e.message })),
      SessionPanel.findOne({ guildId: GUILD_ID }).lean().catch(() => null),
      BotSessionStore.findOne({ _id: `panel:${GUILD_ID}` }).lean().catch(() => null),
      SessionVote.findOne({ guildId: GUILD_ID, active: true }).sort({ createdAt: -1 }).lean().catch(() => null),
      UserPreference.find({ timezone: { $ne: null } }).lean().catch(() => []),
      Shift.find({ guildId: GUILD_ID, startedAt: { $gte: fourteenDaysAgo } }).lean().catch(() => []),
      Shift.countDocuments({ guildId: GUILD_ID, status: { $in: ['active', 'break'] } }).catch(() => 0),
      SessionVote.countDocuments({ guildId: GUILD_ID, createdAt: { $gte: new Date(Date.now() - 30 * 864e5) } }).catch(() => 0),
    ]);

    // ── Timezone availability: for each UTC hour today, how many staff are
    // inside their usual active window (their local time)? ──
    const now = new Date();
    const staffRows = (prefs || [])
      .filter((p) => p.discordId && isValidTimezone(p.timezone))
      .map((p) => ({
        discordId: p.discordId,
        username: p.discordUsername || p.discordId,
        preferredName: p.preferredName || '',
        timezone: p.timezone,
        activeStart: Number.isFinite(p.activeStart) ? p.activeStart : 10,
        activeEnd: Number.isFinite(p.activeEnd) ? p.activeEnd : 22,
        localNow: localTimeInTz(now, p.timezone),
        localHour: localHourInTz(now, p.timezone),
      }))
      .sort((a, b) => a.username.localeCompare(b.username));

    // Label each row staff vs community member (member timezones submitted
    // from the /play page are included in the same calculation).
    const kinds = await Promise.all(staffRows.map(async (s) => ((await getUserRole(s.discordId).catch(() => null)) ? 'staff' : 'member')));
    staffRows.forEach((s, i) => { s.kind = kinds[i]; });
    const staffCount = kinds.filter((k) => k === 'staff').length;

    const hourlyCounts = Array.from({ length: 24 }, (_, h) => {
      const ref = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), h));
      return staffRows.filter((s) => withinActiveWindow(localHourInTz(ref, s.timezone), s.activeStart, s.activeEnd)).length;
    });

    let bestWindow = null;
    for (let s = 0; s < 24; s++) {
      let total = 0, max = 0;
      for (let k = 0; k < 3; k++) { const c = hourlyCounts[(s + k) % 24]; total += c; max = Math.max(max, c); }
      if (!bestWindow || total > bestWindow.total) bestWindow = { startUtcHour: s, endUtcHour: (s + 3) % 24, hours: 3, total, avgCount: Math.round((total / 3) * 10) / 10, maxCount: max };
    }

    const tzCounts = {};
    for (const s of staffRows) tzCounts[s.timezone] = (tzCounts[s.timezone] || 0) + 1;
    const byTimezone = Object.entries(tzCounts).map(([timezone, count]) => ({ timezone, count })).sort((a, b) => b.count - a.count);

    // ── Shift activity (last 14 days, UTC buckets) ──
    const byDayMap = new Map();
    for (let i = 13; i >= 0; i--) {
      const d = new Date(Date.now() - i * 864e5);
      byDayMap.set(d.toISOString().slice(0, 10), { date: d.toISOString().slice(0, 10), shifts: 0, minutes: 0 });
    }
    let last7Minutes = 0, last7Shifts = 0;
    const sevenDaysAgo = Date.now() - 7 * 864e5;
    for (const s of recentShifts || []) {
      const started = new Date(s.startedAt || 0);
      if (!Number.isFinite(started.getTime()) || started <= fourteenDaysAgo) continue;
      const durMs = Number.isFinite(s.durationMs) && s.durationMs > 0 ? s.durationMs : Math.max(0, (s.endedAt ? new Date(s.endedAt) : now) - started);
      const bucket = byDayMap.get(started.toISOString().slice(0, 10));
      if (bucket) { bucket.shifts++; bucket.minutes += Math.round(durMs / 60000); }
      if (started.getTime() >= sevenDaysAgo) { last7Shifts++; last7Minutes += Math.round(durMs / 60000); }
    }

    res.json({
      erlc,
      panel: panel ? { statusOverride: panel.statusOverride || null, updatedAt: panel.updatedAt || null } : null,
      botPanel: botPanel ? { statusOverride: botPanel.statusOverride ?? null, channelId: botPanel.channelId || null, updatedAt: botPanel.updatedAt ? new Date(botPanel.updatedAt) : null } : null,
      activeVote: activeVote ? { voters: activeVote.voters || [], requiredVotes: activeVote.requiredVotes || null, createdAt: activeVote.createdAt || null, sessionId: activeVote.sessionId || null, title: activeVote.title || null, messageId: activeVote.messageId || null } : null,
      recentBotVotes: recentVoteCount,
      shiftActivity: { byDay: [...byDayMap.values()], last7DaysMinutes: last7Minutes, last7DaysShifts: last7Shifts, onDutyNow },
      timezone: { total: staffRows.length, staffCount, memberCount: staffRows.length - staffCount, hourlyCounts, bestWindow, byTimezone, staff: staffRows },
    });
  } catch (err) {
    console.error('[session-insights]', err.message);
    res.status(500).json({ error: err.message });
  }
});

// ─── SHIFT ADMIN ───
app.get('/api/management/shifts/active', requireRole(MGMT_ROLES), async (req, res) => {
  const shifts = await Shift.find({ guildId: GUILD_ID, status: { $in: ['active', 'break'] } }).sort({ startedAt: -1 });
  res.json(shifts);
});

// Staff-tier on-duty list (Staff page "On Duty Now" panel), enriched with
// Discord username + avatar. Management has /api/management/shifts/active.
app.get('/api/shifts/on-duty', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const rawShifts = await Shift.find({ guildId: GUILD_ID, status: { $in: ['active', 'break'] } }).sort({ startedAt: -1 });
    // Collapse duplicates per user (newest wins) so nobody shows twice /
    // stays stuck on duty from a leftover duplicate document.
    const _seenUsers = new Set(); const _now = new Date();
    for (const s of rawShifts) {
      const uid = s.discordId || s.userId;
      if (!uid) continue;
      if (_seenUsers.has(uid)) { finalizeShiftDoc(s, _now); await persistFields(Shift, s, { status: 'ended', endedAt: s.endedAt, durationMs: s.durationMs, totalBreakMs: s.totalBreakMs || 0, breakStartedAt: null }).catch(() => null); }
      else { _seenUsers.add(uid); if (!s.discordId || !s.guildId) { await persistFields(Shift, s, { discordId: s.discordId || uid, guildId: s.guildId || GUILD_ID }).catch(() => null); } }
    }
    const shifts = rawShifts.filter((s) => s.status !== 'ended').map((s) => s.toObject());
    const enriched = await Promise.all(shifts.map(async (sh) => {
      const uid = sh.discordId || sh.userId;
      const user = await fetchDiscordUserById(uid).catch(() => null);
      return {
        _id: sh._id, userId: uid, discordId: uid,
        username: user?.username || sh.username || null,
        avatarUrl: await getDiscordAvatarUrl(uid).catch(() => null),
        status: sh.status, startedAt: sh.startedAt, type: sh.type || null,
      };
    }));
    res.json(enriched);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/management/shifts/:id/force-end', requireRole(MGMT_ROLES), async (req, res) => {
  const shift = await Shift.findById(req.params.id);
  if (!shift || !['active', 'break'].includes(shift.status)) return res.status(404).json({ error: 'Shift not found or ended' });
  // Force-ending also ends every sibling duplicate open shift for this
  // user - otherwise the leftover duplicate keeps them "on duty".
  const _reason = req.body.reason || 'Force ended via Dashboard';
  const { ended: _siblings } = await endOpenShiftDocs(shift.discordId || shift.userId, { keepId: shift._id, extra: { source: 'admin_force_end', adjustedBy: req.userId, adjustedReason: _reason } }).catch(() => ({ ended: [] }));
  finalizeShiftDoc(shift, new Date(), { source: 'admin_force_end', adjustedBy: req.userId, adjustedReason: _reason });
  await persistFields(Shift, shift, { status: 'ended', endedAt: shift.endedAt, durationMs: shift.durationMs, totalBreakMs: shift.totalBreakMs || 0, breakStartedAt: null, source: 'admin_force_end', adjustedBy: req.userId, adjustedReason: _reason });
  await removeRole(shift.discordId, ROLES.ON_DUTY, 'Force end');
  await removeRole(shift.discordId, ROLES.ON_BREAK, 'Force end');
  await sendChannelMessage(CH.SHIFT_LOG, { components: [C.shiftLogContainer(shift.discordId, 'end', [`> **Duration:** ${Math.floor(shift.durationMs / 60000)}m`, `> (force-ended by <@${req.userId}>)`])] });
  await writeAudit(req.userId, 'shift.force_end', 'shift', shift._id.toString(), { reason: shift.adjustedReason, endedSiblings: _siblings.length });
  res.json({ success: true, shift, endedSiblings: _siblings.length });
});

app.patch('/api/management/shifts/:id', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const { startedAt, endedAt, status, reason } = req.body;
    const shift = await Shift.findById(req.params.id);
    if (!shift) return res.status(404).json({ error: 'Not found' });
    const _fields = { adjustedBy: req.userId, adjustedReason: reason || 'Edited via Dashboard' };
    if (startedAt) _fields.startedAt = new Date(startedAt);
    if (endedAt) _fields.endedAt = new Date(endedAt);
    if (status) _fields.status = status;
    const _st = _fields.startedAt || shift.startedAt; const _en = _fields.endedAt || shift.endedAt;
    if (_en && _st) _fields.durationMs = Math.max(0, new Date(_en).getTime() - new Date(_st).getTime() - (shift.totalBreakMs || 0));
    await persistFields(Shift, shift, _fields);
    await writeAudit(req.userId, 'shift.edit', 'shift', shift._id.toString(), { startedAt, endedAt, status, reason });
    res.json({ success: true, shift });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── ADMINISTRATION (Ownership only) ───
async function countStaffTiers() {
  const tally = (list) => {
    const counts = {};
    for (const s of list) counts[s.role] = (counts[s.role] || 0) + 1;
    return counts;
  };
  if (Array.isArray(staffCache.data)) return tally(staffCache.data);
  // Cold cache: page through guild members exactly like GET /api/management/staff
  // (and warm that cache while we're at it).
  const all = [];
  let after = '0';
  for (let i = 0; i < 10; i++) {
    const r = await fetch(`${DISCORD_API}/guilds/${GUILD_ID}/members?limit=1000&after=${after}`, {
      headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` },
    });
    if (!r.ok) break;
    const batch = await r.json();
    if (!Array.isArray(batch) || batch.length === 0) break;
    all.push(...batch);
    if (batch.length < 1000) break;
    after = batch[batch.length - 1].user.id;
  }
  const staff = [];
  for (const m of all) {
    if (m.user.bot) continue;
    const role = getRoleFromMember(m);
    if (!role) continue;
    staff.push({ discordId: m.user.id, username: m.user.global_name || m.user.username, avatar: m.user.avatar, role, joinedAt: m.joined_at });
  }
  staff.sort((a, b) => a.username.localeCompare(b.username));
  staffCache = { data: staff, fetchedAt: Date.now() };
  return tally(staff);
}

app.get('/api/admin/overview', requireRole(['ownership']), async (req, res) => {
  try {
    const [counts, staffTiers] = await Promise.all([
      Promise.all([
        Shift.countDocuments({ guildId: GUILD_ID, status: { $in: ['active', 'break'] } }),
        Ticket.countDocuments({ guildId: GUILD_ID, status: { $in: ['open', 'claimed', 'pending'] } }),
        StaffInfraction.countDocuments({ guildId: GUILD_ID, status: 'active' }),
        LeaveOfAbsence.countDocuments({ guildId: GUILD_ID, status: 'pending' }),
        ErlcPunishment.countDocuments({ guildId: GUILD_ID, type: 'bolo', status: 'pending' }),
      ]),
      countStaffTiers().catch(() => ({})),
    ]);
    const [activeShifts, openTickets, activeInfractions, pendingLOA, pendingBOLO] = counts;

    let guild = null;
    try {
      const gRes = await fetch(`${DISCORD_API}/guilds/${GUILD_ID}?with_counts=true`, { headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` } });
      if (gRes.ok) {
        const g = await gRes.json();
        guild = {
          name: g.name || 'Unknown',
          icon: g.icon ? `https://cdn.discordapp.com/icons/${g.id}/${g.icon}.png?size=128` : null,
          memberCount: g.approximate_member_count ?? 0,
          onlineCount: g.approximate_presence_count ?? 0,
          ownerId: g.owner_id || null,
        };
      }
    } catch (e) { console.error('[admin/overview] guild:', e.message); }

    let bot = null;
    try {
      const bRes = await fetch(`${DISCORD_API}/users/@me`, { headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` } });
      if (bRes.ok) { const b = await bRes.json(); bot = { username: b.username, id: b.id }; }
    } catch (e) { console.error('[admin/overview] bot:', e.message); }

    res.json({
      guild,
      bot,
      system: {
        uptimeSec: Math.floor(process.uptime()),
        memoryMB: Math.round(process.memoryUsage().rss / 1048576),
        node: process.version,
        mongo: mongoose.connection.readyState === 1 ? 'connected' : `state ${mongoose.connection.readyState}`,
      },
      counts: { activeShifts, openTickets, activeInfractions, pendingLOA, pendingBOLO },
      staffTiers,
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/admin/shifts/end-all', requireRole(['ownership']), async (req, res) => {
  try {
    const shifts = await Shift.find({ guildId: GUILD_ID, status: { $in: ['active', 'break'] } });
    const now = new Date();
    let ended = 0;
    for (const shift of shifts) {
      if (shift.status === 'break' && shift.breakStartedAt) {
        shift.totalBreakMs = (shift.totalBreakMs || 0) + (now.getTime() - new Date(shift.breakStartedAt).getTime());
      }
      shift.status = 'ended';
      shift.endedAt = now;
      shift.durationMs = Math.max(0, (shift.startedAt ? (now.getTime() - new Date(shift.startedAt).getTime()) : 0) - (shift.totalBreakMs || 0));
      shift.source = 'admin_force_end';
      shift.adjustedBy = req.userId;
      await persistFields(Shift, shift, { status: 'ended', endedAt: shift.endedAt, durationMs: shift.durationMs, totalBreakMs: shift.totalBreakMs || 0, source: 'admin_force_end', adjustedBy: req.userId, adjustedReason: 'Ended all shifts via Administration panel' });
      await removeRole(shift.discordId, ROLES.ON_DUTY, 'All shifts ended by Ownership').catch(() => {});
      await removeRole(shift.discordId, ROLES.ON_BREAK, 'All shifts ended by Ownership').catch(() => {});
      ended++;
    }
    if (ended > 0) {
      await sendChannelMessage(CH.SHIFT_LOG, { components: [C.shiftLogContainer(req.userId, 'end', [`> **All active shifts were ended by Ownership** (${ended} shift${ended === 1 ? '' : 's'})`])] });
    }
    await writeAudit(req.userId, 'shift.end_all', 'shift', 'all', { ended });
    res.json({ success: true, ended });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/admin/cache/clear', requireRole(['ownership']), async (req, res) => {
  try {
    staffCache = { data: null, fetchedAt: 0 };
    try { guildRolesCache = { data: null, fetchedAt: 0 }; } catch (e) { /* defined below; always set by the time this runs */ }
    await writeAudit(req.userId, 'cache.clear', 'system', 'api', {});
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── ADMINISTRATION: BOT CONTROL (server owner only) ───
// One BotControl document per guild, shared with the bot. The bot reads it
// (cached, refreshed every 30s) and blocks disabled commands/systems/
// ticket types, shows the maintenance embed, and honours the raid flag.
const BOT_CONTROL_SYSTEMS = {
  tickets: { label: 'Tickets', commands: ['ticket'], prefixes: ['ticket_'] },
  marketplace: { label: 'Marketplace & Ads', commands: ['marketplace', 'ad'], prefixes: ['mp_'] },
  sessions: { label: 'Sessions', commands: [], prefixes: ['session_'] },
  watchdog: { label: 'Watchdog (AI automod)', commands: [], prefixes: ['watchdog_'] },
  erlc: { label: 'ER:LC Tools', commands: ['erlc-command', 'erlc-info'], prefixes: ['erlc_'] },
  giveaways: { label: 'Giveaways', commands: ['giveaway'], prefixes: ['giveaway_'] },
  applications: { label: 'Applications & Partners', commands: ['partner'], prefixes: ['application_', 'app_'] },
  suggestions: { label: 'Suggestions', commands: ['suggestion'], prefixes: ['suggestion_'] },
  activities: { label: 'Activity Checks', commands: ['activity-check', 'activity-graph', 'activity-report'], prefixes: ['activitycheck_', 'activity_'] },
  // Staff management - separate from moderation (infractions, promotions...).
  staff: { label: 'Staff Management', commands: ['infract', 'infraction', 'infraction-wipe', 'autoinfractions', 'promote', 'promotion', 'loa', 'staff-request', 'hr-approval', 'mod-stats', 'reset-modstats', 'feedback'], prefixes: ['infraction_', 'promotion_', 'hr_approval_', 'loa_', 'staff_request_'] },
  announcements: { label: 'Announcements', commands: ['announcement'], prefixes: ['ann_'] },
};
const BOT_COMMAND_NAMES = ['about','activity-check','activity-graph','activity-report','ad','afk','ai','announcement','ask','autoinfractions','backup','backup-load','ban','ban-request','botconfig','clearcase','config','debug','embed','erlc-command','erlc-info','feedback','giveaway','help','history','hr-approval','infract','infraction','infraction-wipe','kick','loa','lockdown','marketplace','mod-stats','nick','partner','ping','promote','promotion','punishment','purge','quarantine','ranksync','reload','report-panel','reset-modstats','roblox-info','role','roleall','rolemembers','roleplay','say','serverinfo','setup-metrics','shift','shutdown','slowmode','staff-request','sticky','suggestion','ticket','timeout','timeout-remove','topic','training','unban','userinfo','vc','verification','warn'];
const TICKET_TYPE_KEYS = ['general', 'highrank', 'partnership', 'management', 'directive', 'ingamereports'];
const APPLICATION_TYPE_KEYS = ['erlc_staff', 'discord_staff', 'partnership_manager'];

function botHeaders(extra = {}) { return { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}`, 'Content-Type': 'application/json', ...extra }; }
async function discordRest(method, path, body) {
  const r = await fetch(`${DISCORD_API}${path}`, { method, headers: botHeaders(), body: body ? JSON.stringify(body) : undefined });
  if (!r.ok) throw new Error(`Discord ${method} ${path} → ${r.status}: ${(await r.text().catch(() => '')).slice(0, 200)}`);
  return r.status === 204 ? null : r.json().catch(() => null);
}
async function getBotControlDoc() {
  return BotControl.findOne({ guildId: GUILD_ID }).lean().catch(() => null);
}
function sanitiseBotControl(body) {
  const arr = (v) => (Array.isArray(v) ? v.filter(x => typeof x === 'string') : []);
  const m = (body && body.maintenance) || {};
  return {
    disabledCommands: arr(body?.disabledCommands).filter(c => BOT_COMMAND_NAMES.includes(c)),
    disabledSystems: arr(body?.disabledSystems).filter(s => BOT_CONTROL_SYSTEMS[s]),
    disabledTicketTypes: arr(body?.disabledTicketTypes).filter(t => TICKET_TYPE_KEYS.includes(t)),
    maintenance: {
      enabled: !!m.enabled,
      eta: String(m.eta || '').slice(0, 200),
      message: String(m.message || '').slice(0, 500),
    },
    applications: {
      enabled: body?.applications?.enabled === undefined ? true : !!body.applications.enabled,
      disabledTypes: arr(body?.applications?.disabledTypes).filter(t => APPLICATION_TYPE_KEYS.includes(t)),
    },
  };
}
app.get('/api/admin/bot-control', requireRole(['ownership']), requireServerOwner, async (req, res) => {
  try {
    const doc = await getBotControlDoc();
    const [watchdogPending, appealsPending, loaPending, ticketsUnclaimed, deploys] = await Promise.all([
      WatchdogAlert.countDocuments({ guildId: GUILD_ID, status: 'pending' }).catch(() => 0),
      Appeal.countDocuments({ guildId: GUILD_ID, status: 'pending' }).catch(() => 0),
      LeaveOfAbsence.countDocuments({ guildId: GUILD_ID, status: 'pending' }).catch(() => 0),
      Ticket.countDocuments({ guildId: GUILD_ID, status: 'open' }).catch(() => 0),
      BotDeploy.find({ guildId: GUILD_ID }).sort({ startedAt: -1 }).limit(10).lean().catch(() => []),
    ]);
    const deployList = (deploys || []).map(d => ({ commit: d.commit || null, version: d.version || null, buildSeq: d.buildSeq || null, startedAt: d.startedAt || null }));
    let crashLoop = false; let longestGapMs = null;
    if (deployList.length >= 2) {
      const times = deployList.map(d => new Date(d.startedAt).getTime()).filter(Boolean).sort((a, b) => b - a);
      if (times.length >= 5) crashLoop = (times[0] - times[4]) < 30 * 60000;
      longestGapMs = Math.max(...times.slice(0, -1).map((t, i) => t - times[i + 1]));
    }
    res.json({
      control: {
        disabledCommands: doc?.disabledCommands || [],
        disabledSystems: doc?.disabledSystems || [],
        disabledTicketTypes: doc?.disabledTicketTypes || [],
        maintenance: doc?.maintenance || { enabled: false, eta: '', message: '' },
        raidMode: doc?.raidMode || { active: false },
        applications: doc?.applications || { enabled: true, disabledTypes: [] },
      },
      bot: {
        version: doc?.botVersion || null,
        startedAt: doc?.botStartedAt || null,
        heartbeatAt: doc?.botHeartbeatAt || null,
      },
      backlog: { watchdogPending, appealsPending, loaPending, ticketsUnclaimed },
      deploys: deployList,
      crashLoop,
      longestGapMs,
      systems: BOT_CONTROL_SYSTEMS,
      commands: BOT_COMMAND_NAMES,
      ticketTypes: TICKET_TYPE_KEYS,
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.put('/api/admin/bot-control', requireRole(['ownership']), requireServerOwner, async (req, res) => {
  try {
    if (!(await requestOwnerPasswordOk(req, req.body?.password))) return res.status(401).json({ error: 'Invalid owner password.' });
    const clean = sanitiseBotControl(req.body || {});
    const doc = await BotControl.findOneAndUpdate(
      { guildId: GUILD_ID },
      { $set: { ...clean, updatedBy: req.userId, updatedAt: new Date() } },
      { upsert: true, new: true }
    );
    await writeAudit(req.userId, 'botcontrol.update', 'bot', 'control', {
      disabledCommands: clean.disabledCommands.length, disabledSystems: clean.disabledSystems,
      disabledTicketTypes: clean.disabledTicketTypes, maintenance: clean.maintenance.enabled,
    });
    res.json({ success: true, control: clean, doc });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// ─── WIPE EVERYTHING (physical server owner + owner password only) ───
// Starts all staff/moderation history from 0: infractions (+ appeals,
// blacklist, counters), ER:LC punishment logs, ban appeals, player
// reports, promotions, sessions/shifts + quota, LOA, watchdog alerts,
// dossier notes, moderation cases, and ALL CAD data (characters,
// money ledger, businesses, bounties, warrants, court, calls, bodycam,
// duty spans), tickets + applications, CAD structure/settings/roster,
// training/marketplace/partnership records and stats - everything
// except core settings (GuildConfig/BotControl/WebControl, AI/
// marketplace/metrics/sticky config, automation rules, handbook
// content) and member verification links. The audit log itself is
// wiped too; the wipe is then audit-logged as the first new entry.
// The bot build/version counter is also reset (botBuildSeq -> 0), so
// the next bot restart starts again at version 1.1.1.
// Same owner password as emergency
// unlock / Web Developers - SHA-256 hash compare, never plaintext.
app.post('/api/admin/wipe-everything', rateLimit('wipe-everything', 60000, 3), requirePhysicalOwner, async (req, res) => {
  try {
    const pw = typeof req.body?.password === 'string' ? req.body.password : '';
    if (!pw) return res.status(400).json({ error: 'Owner password required.' });
    const expected = process.env.WEBCONTROL_EMERGENCY_PASSWORD ? _wcEmergencyHash(process.env.WEBCONTROL_EMERGENCY_PASSWORD) : WC_EMERGENCY_PASSWORD_SHA256;
    const got = Buffer.from(_wcEmergencyHash(pw), 'hex');
    const want = Buffer.from(expected, 'hex');
    if (got.length !== want.length || !require('crypto').timingSafeEqual(got, want)) {
      return res.status(401).json({ error: 'Invalid owner password.' });
    }
    const dynModel = (name) => mongoose.models[name] || mongoose.model(name, new mongoose.Schema({}, { strict: false }));
    const targets = [
      ['Investigations', Investigation],
      ['Staff infractions', StaffInfraction],
      ['Discord Staff infractions', DiscordStaffInfraction],
      ['Staff infraction appeals', StaffInfractionAppeal],
      ['Discord Staff infraction appeals', DiscordStaffInfractionAppeal],
      ['Staff blacklist', StaffBlacklist],
      ['Infraction approvals', InfractionApproval],
      ['ER:LC punishment logs', ErlcPunishment],
      ['Ban appeals', Appeal],
      ['Player reports', PlayerReport],
      ['Promotions', Promotion],
      ['Staff sessions/shifts', Shift],
      ['Quota streaks', StaffQuotaStreak],
      ['Weekly quota logs', dynModel('ShiftWeekLog')],
      ['Quota infraction logs', dynModel('ShiftQuotaInfractionLog')],
      ['Shift reminder logs', dynModel('ShiftReminderLog')],
      ['LOA records', LeaveOfAbsence],
      ['Watchdog alerts', WatchdogAlert],
      ['Dossier notes', StaffNote],
      ['Staff player notes', StaffPlayerNote],
      ['CAD duty spans', CadDutySpan],
      ['CAD characters', CadCharacter],
      ['CAD money ledger', CivLedger],
      ['CAD businesses', CadBusiness],
      ['CAD warrants', CadWarrant],
      ['CAD court cases', CourtCase],
      ['Court sentences', CadSentence],
      ['CAD arrests', CadArrest],
      ['CAD BOLOs', CadBolo],
      ['CAD calls', CadCall],
      ['CAD vehicles', CadVehicle],
      ['CAD call reports', CadCallReport],
      ['CAD bounties', Bounty],
      ['CAD bodycam recordings', CadBodycam],
      ['CAD live sessions', CadLiveSession],
      ['CAD panics', CadPanic],
      ['CAD deployments', CadDeployment],
      ['Expungement requests', ExpungementRequest],
      ['Moderation cases', ModCase],
      ['Discord Staff promotions', DiscordStaffPromotion],
      ['Tickets', Ticket],
      ['Ticket blacklist', TicketBlacklist],
      ['Ticket counter', TicketCounter],
      ['Applications', ApplicationSubmission],
      ['Job applications', JobApplication],
      ['License applications', LicenseApplication],
      ['CAD settings', CadConfig],
      ['CAD department heads', CadDeptHead],
      ['CAD dispatchers', CadDispatcher],
      ['CAD ranks', CadRank],
      ['CAD roster', CadRosterEntry],
      ['CAD preferences', CadPreference],
      ['Training records', StaffTraining],
      ['Quiz attempts', QuizAttempt],
      ['Training cooldowns', TrainingRequestCooldown],
      ['Marketplace listings', MarketplaceAd],
      ['Partnerships', Partnership],
      ['Suggestions', Suggestion],
      ['Staff requests', StaffRequest],
      ['Staff feedback', StaffFeedback],
      ['Changelog entries', ChangelogEntry],
      ['Giveaways', Giveaway],
      ['Premium VCs', PremiumVC],
      ['Alt links', AltLink],
      ['Message logs', MessageLog],
      ['Message stats', MessageStats],
      ['Daily stats', DailyStats],
      ['User daily activity', UserDailyActivity],
      ['Status samples', StatusSample],
      ['Map samples', MapSample],
      ['ER:LC hints', ErlcHint],
      ['ER:LC command queue', ErlcCommandQueue],
      ['Lockdowns', dynModel('Lockdown')],
      ['Embed menu responses', EmbedMenuResponse],
      ['Session panels', SessionPanel],
      ['Session votes', SessionVote],
      ['User preferences', UserPreference],
      ['Quota records', Quota],
      ['Bot deploys', BotDeploy],
      ['Bot uptime', BotUptime],
      ['Bot login sessions', BotSessionStore],
      ['Automation runs', AutomationRun],
      ['Activity checks', dynModel('ActivityCheck')],
      ['AFK records', dynModel('Afk')],
      ['Automod cases', dynModel('AutomodCase')],
      ['High-rank approvals', dynModel('HRApproval')],
      ['Auto-backup logs', dynModel('AutoBackupLog')],
      ['Moderation retention runs', dynModel('ModerationRetentionRun')],
      ['Web Developer grants', dynModel('WebDeveloper')],
      ['Audit log', AuditLog],
      ['Infraction case counters', InfractionCounter],
      ['Discord Staff case counters', DsInfractionCounter],
    ];
    const counts = {};
    // Some bot-created docs omit guildId (single-guild bot schemas like
    // StaffFeedback) - match those too or they survive the wipe.
    const wipeFilter = { $or: [{ guildId: GUILD_ID }, { guildId: { $exists: false } }] };
    for (const [label, Model] of targets) {
      const r = await Model.deleteMany(wipeFilter).catch(() => null);
      counts[label] = r?.deletedCount ?? 0;
    }
    // Reset the bot build/version counter too: BotControl itself is
    // kept (core settings), but botBuildSeq goes back to 0 so the next
    // bot restart starts the three-part version again at 1.1.1.
    await BotControl.updateOne({ guildId: GUILD_ID }, { $set: { botBuildSeq: 0, botVersion: '1.1.1' } }, { upsert: true }).catch(() => null);
    counts['Bot version counter reset'] = 1;
    await writeAudit(req.userId, 'admin.wipe_everything', 'guild', GUILD_ID, counts).catch(() => null);
    res.json({ success: true, counts });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── ADMINISTRATION: DISCORD MANAGEMENT ───
const LOCKDOWN_EXCLUDED_CATEGORY_ID = '1459609025783136392';
const SEND_MESSAGES_BIT = (1 << 11).toString();
async function fetchGuildChannels() {
  const channels = await discordRest('GET', `/guilds/${GUILD_ID}/channels`);
  return (Array.isArray(channels) ? channels : []).filter(c => [0, 5].includes(c.type) && c.parent_id !== LOCKDOWN_EXCLUDED_CATEGORY_ID);
}
async function performRestLockdown(action) {
  const everyoneRoleId = GUILD_ID; // @everyone role id equals the guild id
  const channels = await fetchGuildChannels();
  let modified = 0;
  if (action === 'lock') {
    for (const ch of channels) {
      const overwrites = (ch.permission_overwrites || []).map(o => ({ id: o.id, type: o.type, allow: String(o.allow), deny: String(o.deny) }));
      // $setOnInsert: NEVER overwrite an existing snapshot - it holds the
      // channel's original pre-lock permissions. (The old $set upsert meant
      // re-locking with a leftover snapshot destroyed that channel's one
      // true backup, replacing it with the already-locked state.)
      let snapOk = true;
      await LockdownSnapshot.findOneAndUpdate({ channelId: ch.id }, { $setOnInsert: { channelId: ch.id, overwrites } }, { upsert: true }).catch(e => { snapOk = false; console.error('[lockdown] snapshot failed', ch.id, e.message); });
      if (!snapOk) continue; // never lock a channel we couldn't back up
      const cur = (ch.permission_overwrites || []).find(o => o.id === everyoneRoleId);
      const allow = cur ? String(cur.allow) : '0';
      const deny = (BigInt(cur?.deny || '0') | BigInt(SEND_MESSAGES_BIT)).toString();
      try { await discordRest('PUT', `/channels/${ch.id}/permissions/${everyoneRoleId}`, { allow, deny, type: 0 }); modified++; }
      catch (e) { console.error('[lockdown]', e.message); }
    }
    return modified;
  }
  // Unlock: ONLY channels with a snapshot are touched (restored + cleaned
  // up). Channels without a snapshot were never locked by lockdown - the
  // old code deleted their @everyone overwrite, destroying legitimate
  // manual permissions. Snapshots for channels that no longer exist are
  // simply discarded.
  const byId = new Map(channels.map(c => [c.id, c]));
  const snapshots = await LockdownSnapshot.find({}).lean().catch(() => []);
  for (const snap of snapshots) {
    const ch = byId.get(snap.channelId);
    if (!ch) { await LockdownSnapshot.deleteOne({ channelId: snap.channelId }).catch(() => {}); continue; }
    try {
      if (Array.isArray(snap.overwrites) && snap.overwrites.length) {
        for (const o of snap.overwrites) {
          await discordRest('PUT', `/channels/${ch.id}/permissions/${o.id}`, { allow: String(o.allow), deny: String(o.deny), type: o.type });
        }
        // Lock added an @everyone deny; if the original had no @everyone
        // overwrite, remove the one lock created (old code left it behind,
        // keeping the channel locked after "unlock").
        if (!snap.overwrites.some(o => o.id === everyoneRoleId)) {
          await discordRest('DELETE', `/channels/${ch.id}/permissions/${everyoneRoleId}`).catch(() => {});
        }
      } else {
        await discordRest('DELETE', `/channels/${ch.id}/permissions/${everyoneRoleId}`).catch(() => {});
      }
      await LockdownSnapshot.deleteOne({ channelId: snap.channelId }).catch(() => {});
      modified++;
    } catch (e) {
      // Keep the snapshot so the restore can be retried.
      console.error('[lockdown] unlock restore failed', ch.id, e.message);
    }
  }
  return modified;
}
app.get('/api/admin/discord/status', requireRole(['ownership']), async (req, res) => {
  try {
    const [lockedChannels, control, guild] = await Promise.all([
      LockdownSnapshot.countDocuments({}).catch(() => 0),
      getBotControlDoc(),
      discordRest('GET', `/guilds/${GUILD_ID}`).catch(() => null),
    ]);
    res.json({
      lockedChannels,
      verificationLevel: guild?.verification_level ?? null,
      joinsLocked: (guild?.verification_level ?? 0) >= 3,
      joinLockPrior: control?.joinLock?.priorLevel ?? null,
      raidMode: control?.raidMode || { active: false },
      maintenance: control?.maintenance || { enabled: false },
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// Watchdog alerts channel (GuildConfig channels.watchdogChannelId):
// the bot reads it first when posting watchdog alerts; null = env /
// bot default / a channel named like "watchdog".
app.get('/api/admin/discord/watchdog-channel', requireRole(['ownership']), async (req, res) => {
  try {
    const doc = await GuildConfig.findOne({ guildId: GUILD_ID }).select('channels.watchdogChannelId').lean().catch(() => null);
    res.json({ channelId: doc?.channels?.watchdogChannelId || null });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/admin/discord/watchdog-channel', requireRole(['ownership']), async (req, res) => {
  try {
    const channelId = String(req.body?.channelId || '').trim() || null;
    if (channelId && !/^\d{17,20}$/.test(channelId)) return res.status(400).json({ error: 'Invalid channel ID.' });
    await GuildConfig.findOneAndUpdate({ guildId: GUILD_ID }, { $set: { 'channels.watchdogChannelId': channelId } }, { upsert: true });
    await writeAudit(req.userId, 'discord.watchdog_channel', 'guild_config', GUILD_ID, { channelId });
    res.json({ success: true, channelId });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/admin/discord/lockdown', requireRole(['ownership']), async (req, res) => {
  try {
    const action = req.body?.action;
    if (!['lock', 'unlock'].includes(action)) return res.status(400).json({ error: 'action must be lock or unlock' });
    const modified = await performRestLockdown(action);
    await writeAudit(req.userId, `discord.lockdown_${action}`, 'discord', 'lockdown', { modified });
    res.json({ success: true, action, modified });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/admin/discord/raid', requireRole(['ownership']), requireServerOwner, async (req, res) => {
  try {
    const active = !!req.body?.active;
    const modified = await performRestLockdown(active ? 'lock' : 'unlock').catch(e => { console.error('[raid]', e.message); return 0; });
    const raidMode = { active, since: active ? Date.now() : null, by: req.userId, reason: String(req.body?.reason || 'Set via dashboard').slice(0, 300) };
    await BotControl.findOneAndUpdate({ guildId: GUILD_ID }, { $set: { raidMode, updatedBy: req.userId, updatedAt: new Date() } }, { upsert: true });
    await writeAudit(req.userId, active ? 'discord.raid_on' : 'discord.raid_off', 'discord', 'raid', { modified });
    res.json({ success: true, raidMode, modified });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/admin/discord/lock-joins', requireRole(['ownership']), async (req, res) => {
  try {
    const locked = !!req.body?.locked;
    const guild = await discordRest('GET', `/guilds/${GUILD_ID}`);
    const current = guild?.verification_level ?? 2;
    let deletedInvites = 0;
    if (locked) {
      const prior = current >= 3 ? (await getBotControlDoc())?.joinLock?.priorLevel ?? 2 : current;
      await discordRest('PATCH', `/guilds/${GUILD_ID}`, { verification_level: 3 });
      const invites = await discordRest('GET', `/guilds/${GUILD_ID}/invites`).catch(() => []);
      for (const inv of (Array.isArray(invites) ? invites : [])) {
        await discordRest('DELETE', `/channels/${inv.channel?.id}/invites/${inv.code}`).then(() => deletedInvites++).catch(() => {});
      }
      await BotControl.findOneAndUpdate({ guildId: GUILD_ID }, { $set: { joinLock: { locked: true, priorLevel: prior }, updatedBy: req.userId, updatedAt: new Date() } }, { upsert: true });
      await writeAudit(req.userId, 'discord.joins_locked', 'discord', 'joins', { prior, deletedInvites });
      return res.json({ success: true, locked: true, priorLevel: prior, deletedInvites });
    }
    const prior = (await getBotControlDoc())?.joinLock?.priorLevel ?? 2;
    await discordRest('PATCH', `/guilds/${GUILD_ID}`, { verification_level: prior });
    await BotControl.findOneAndUpdate({ guildId: GUILD_ID }, { $set: { 'joinLock.locked': false, updatedBy: req.userId, updatedAt: new Date() } }, { upsert: true });
    await writeAudit(req.userId, 'discord.joins_unlocked', 'discord', 'joins', { restoredLevel: prior });
    res.json({ success: true, locked: false, verificationLevel: prior });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// Post an announcement message to a chosen channel (replaces the old
// Raid Mode card in Administration → Discord; raid toggling lives in the
// bot's merged /lockdown command now). ping: none | here | everyone.
app.post('/api/admin/discord/announce', requireRole(['ownership']), async (req, res) => {
  try {
    const channelId = String(req.body?.channelId || '');
    const message = String(req.body?.message || '').trim().slice(0, 2000);
    const ping = ['none', 'here', 'everyone'].includes(req.body?.ping) ? req.body.ping : 'none';
    if (!/^\d{17,20}$/.test(channelId)) return res.status(400).json({ error: 'Pick a channel first.' });
    if (!message) return res.status(400).json({ error: 'Write an announcement message first.' });
    const pingContent = ping === 'here' ? '@here' : ping === 'everyone' ? '@everyone' : '';
    const allowed = { parse: ping === 'none' ? [] : ['everyone'] };
    // If the announcement contains a link (e.g. the dashboard URL), send it
    // as a Components V2 preview card with a link button instead of a raw
    // URL in plain text.
    const urlMatch = message.match(/https?:\/\/[^\s)]+/);
    let sent;
    if (urlMatch) {
      const url = urlMatch[0].replace(/[.,!?]+$/, '');
      const isSite = !process.env.FRONTEND_ORIGIN || url.startsWith(process.env.FRONTEND_ORIGIN);
      const bareLink = message === url;
      const body = bareLink
        ? '## AKSRP Web Dashboard\nYour one-stop panel for staff activity, shifts, tickets, infractions, appeals and more. Sign in with Discord to continue.'
        : message;
      const container = C.container(
        C.text(body.slice(0, 3900)),
        C.separator(),
        C.section(
          C.text(isSite ? '**AKSRP Web Dashboard**\nSign in with Discord - shifts, tickets, infractions, appeals & staff tools.' : '**Open link**\nExternal link from the dashboard announcement.'),
          C.button({ label: isSite ? 'Open Dashboard' : 'Open Link', style: C.BTN_STYLE.LINK, url }),
        ),
      );
      sent = await discordRest('POST', '/channels/' + channelId + '/messages', {
        content: pingContent || undefined,
        flags: 32768,
        components: [container],
        allowed_mentions: allowed,
      });
    } else {
      const content = ping === 'here' ? '@here ' + message : ping === 'everyone' ? '@everyone ' + message : message;
      sent = await discordRest('POST', '/channels/' + channelId + '/messages', { content, allowed_mentions: allowed });
    }
    await writeAudit(req.userId, 'discord.announce', 'channel', channelId, { ping, length: message.length, v2Preview: !!urlMatch });
    res.json({ success: true, messageId: sent?.id || null, v2Preview: !!urlMatch });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// Embed Editor (Administration): build a Discord embed in the dashboard
// (Discohook-style) and post it through the bot to any text/announcement
// channel. Mirrors the announcement sender's Ownership gate.
// Build a Components V2 message payload from the dashboard component
// tree (Discohook-style): text / container / section / gallery / file /
// separator / row(+buttons). Validates Discord's V2 limits.
function dcIsSnow(v) { const t = String(v || ''); return t.length >= 17 && t.length <= 20 && [...t].every((c) => c >= '0' && c <= '9'); }
function dcButton(b) {
  const u = String(b?.url || '');
  const hasUrl = u.toLowerCase().startsWith('http://') || u.toLowerCase().startsWith('https://');
  const st = [1, 2, 3, 4].includes(parseInt(b?.style, 10)) ? parseInt(b?.style, 10) : 2;
  const out = { type: 2, style: hasUrl ? 5 : st, label: String(b?.label || 'Button').slice(0, 80) };
  if (hasUrl) out.url = u.slice(0, 512);
  else out.custom_id = String(b?.customId || '').slice(0, 100) || ('v2btn_' + Math.random().toString(36).slice(2, 10));
  return out;
}
function dcSelect(s) {
  const typeMap = { string: 3, user: 5, role: 6, mentionable: 7, channel: 8 };
  const type = typeMap[s?.selectType] || 3;
  const _cid = String(s?.customId || '').trim().slice(0, 100); const _finalCid = (_cid.length >= 5 ? _cid : ('v2sel_' + Math.random().toString(36).slice(2, 10))); if (s && !_cid) s.customId = _finalCid; const out = { type, custom_id: _finalCid };
  const ph = String(s?.placeholder || '').slice(0, 150); if (ph) out.placeholder = ph;
  let minV = parseInt(s?.minValues, 10); if (!Number.isInteger(minV) || minV < 1) minV = 1;
  let maxV = parseInt(s?.maxValues, 10); if (!Number.isInteger(maxV) || maxV < 1) maxV = 1;
  minV = Math.min(25, minV); maxV = Math.max(minV, Math.min(25, maxV));
  out.min_values = minV; out.max_values = maxV;
  if (s?.disabled === true) out.disabled = true;
  if (type === 3) {
    const opts = (Array.isArray(s.options) ? s.options : []).slice(0, 25)
      .map((o) => { const label = String(o?.label || '').slice(0, 100); const value = String((o?.customId && o.customId.length >= 5 ? o.customId : null) || o?.value || label).slice(0, 100); if (!label || !value) return null; const oo = { label, value }; const d = String(o?.description || '').slice(0, 100); if (d) oo.description = d; if (o?.default === true) oo.default = true; return oo; })
      .filter(Boolean);
    if (!opts.length) throw new Error('String select menus need at least one option with a label.');
    out.options = opts;
  } else if (type === 8) {
    const allowed = [0, 2, 4, 5, 13, 15];
    const cts = [...new Set((Array.isArray(s.channelTypes) ? s.channelTypes : []).map(Number).filter((n) => allowed.includes(n)))];
    out.channel_types = cts.length ? cts : [0, 5, 2];
    if (dcIsSnow(s?.defaultChannelId)) out.default_values = [{ id: String(s.defaultChannelId), type: 'channel' }];
  } else {
    const did = String(type === 5 ? (s?.defaultUserId || '') : (s?.defaultRoleId || ''));
    if (dcIsSnow(did)) out.default_values = [{ id: did, type: type === 5 ? 'user' : 'role' }];
  }
  return out;
}
function buildV2Message(nodes, content) {
  let total = 0;
  const urlOk = (v) => /^https?:\/\//i.test(String(v || ''));
  const text = (c) => { const s = String(c ?? '').slice(0, 4000); total += s.length; return s; };
  const btnStyle = (s) => [1, 2, 3, 4].includes(parseInt(s, 10)) ? parseInt(s, 10) : 2;
  function button(b) {
    const out = { type: 2, style: urlOk(b?.url) ? 5 : btnStyle(b?.style), label: String(b?.label || 'Button').slice(0, 80) };
    if (urlOk(b?.url)) out.url = String(b.url).slice(0, 512);
    else { const _cid = String(b?.customId || '').trim().slice(0, 100); const _final = (_cid.length >= 5 ? _cid : ('v2btn_' + Math.random().toString(36).slice(2, 10))); if (b && !_cid) b.customId = _final; out.custom_id = _final; }
    return out;
  }
  function node(n, inContainer) {
    if (!n || typeof n !== 'object') return null;
    switch (n.type) {
      case 'text': { const c = text(n.content); return c.trim() ? { type: 10, content: c } : null; }
      case 'separator': return { type: 14, divider: n.divider !== false, spacing: n.spacing === 'large' ? 2 : 1 };
      case 'gallery': {
        const items = (Array.isArray(n.items) ? n.items : []).filter((it) => urlOk(it?.url)).slice(0, 10).map((it) => ({ media: { url: String(it.url).slice(0, 512) }, ...(it.spoiler ? { spoiler: true } : {}) }));
        return items.length ? { type: 12, items } : null;
      }
      case 'file': return urlOk(n.url) ? { type: 15, file: { url: String(n.url).slice(0, 512) }, ...(n.spoiler ? { spoiler: true } : {}) } : null;
      case 'select': return { type: 1, components: [dcSelect(n)] };
      case 'row': {
        const comps = (Array.isArray(n.buttons) ? n.buttons : []).slice(0, 5).map(button);
        return comps.length ? { type: 1, components: comps } : null;
      }
      case "section": {
        const texts = (Array.isArray(n.texts) ? n.texts : []).slice(0, 3).map((t) => text(t?.content)).filter((c) => c.trim());
        if (!texts.length) return null;
        const acc = n.accessory || {};
        let accessory = null;
        if (acc.kind === "thumbnail" && urlOk(acc.url)) accessory = { type: 13, media: { url: String(acc.url).slice(0, 512) } };
        else if (acc.kind === "gallery") { const items = (Array.isArray(acc.items) ? acc.items : []).filter((it) => urlOk(it?.url)).slice(0, 10).map((it) => ({ media: { url: String(it.url).slice(0, 512) } })); if (items.length) accessory = { type: 12, items }; }
        else if (acc.kind === "button") accessory = button(acc.button || {});
        if (!accessory) return { type: 10, content: texts.join("\n\n") };
        const sec = { type: 9, components: texts.map((c) => ({ type: 10, content: c })) };
        sec.accessory = accessory;
        return sec;
      }
      case 'container': {
        if (inContainer) return null;
        const kids = (Array.isArray(n.children) ? n.children : []).map((c) => node(c, true)).filter(Boolean);
        if (!kids.length) return null;
        const hex = String(n.accent || '').trim().replace(/^#/, '');
        const cont = { type: 17, components: kids };
        if (/^[0-9a-fA-F]{6}$/.test(hex)) cont.accent_color = parseInt(hex, 16);
        if (n.spoiler) cont.spoiler = true;
        return cont;
      }
      default: return null;
    }
  }
  const components = [];
  if (String(content || '').trim()) components.push({ type: 10, content: text(content) });
  for (const n of (Array.isArray(nodes) ? nodes : []).slice(0, 40)) { const built = node(n, false); if (built) components.push(built); }
  const countAll = (o) => { let c = 0; if (Array.isArray(o)) o.forEach((x) => { c += countAll(x); }); else if (o && typeof o === 'object') { if ([1, 2, 3, 5, 6, 7, 8, 9, 10, 12, 13, 14, 15, 17].includes(o.type)) c++; Object.values(o).forEach((v) => { c += countAll(v); }); } return c; };
  if (countAll(components) > 40) throw new Error('Too many components - Discord allows 40 per message, counting nested ones. Remove some inside containers/sections.');
  if (total > 4000) throw new Error('Text is too long - Discord allows 4000 characters across all text displays in a V2 message.');
  if (!components.length) throw new Error('Add at least one component with content first.');
  return { flags: 32768, components, allowed_mentions: { parse: [] } };
}

// Embed Editor select-menu responses: options can carry a V2 message that
// the bot shows when that option is picked. Saved (as ready-to-send Discord
// components) keyed by the menu's Custom ID whenever a V2 embed with such
// options is sent; the bot's generic select handler reads them.
async function saveEmbedMenuResponses(components) {
  const found = [];
  const walk = (nodes) => {
    for (const n of (Array.isArray(nodes) ? nodes : [])) {
      if (!n || typeof n !== 'object') continue;
      if (n.type === 'select') found.push(n);
      if (Array.isArray(n.children)) walk(n.children);
    }
  };
  walk(components);
  for (const sel of found) {
    const customId = String(sel.customId || '').trim().slice(0, 100) || ('v2sel_' + Math.random().toString(36).slice(2, 10));
    if (!customId || (sel.selectType || 'string') !== 'string') continue;
    const responses = {};
    for (const o of (Array.isArray(sel.options) ? sel.options : [])) {
      const val = String((o?.customId && o.customId.length >= 5 ? o.customId : null) || o?.value || o?.label || '').trim();
      if (!val || !Array.isArray(o?.response?.components) || !o.response.components.length) continue;
      try { responses[val] = buildV2Message(o.response.components, '').components; } catch {}
    }
    if (!Object.keys(responses).length) continue;
    await EmbedMenuResponse.updateOne(
      { guildId: GUILD_ID, customId },
      { $set: { guildId: GUILD_ID, customId, ephemeral: sel.ephemeral !== false, responses, updatedAt: new Date() }, $setOnInsert: { createdAt: new Date() } },
      { upsert: true }
    ).catch(() => null);
  }
}
async function saveEmbedButtonResponses(components) {
  const found = [];
  const walk = (nodes) => {
    for (const n of (Array.isArray(nodes) ? nodes : [])) {
      if (!n || typeof n !== 'object') continue;
      if (n.type === 'row' && Array.isArray(n.buttons)) found.push(...n.buttons);
      if (n.type === 'section' && n.accessory?.kind === 'button' && n.accessory.button) found.push(n.accessory.button);
      if (Array.isArray(n.children)) walk(n.children);
    }
  };
  walk(components);
  for (const btn of found) {
    const customId = String(btn.customId || '').trim().slice(0, 100);
    if (!customId || !Array.isArray(btn.response?.components) || !btn.response.components.length) continue;
    const comps = buildV2Message(btn.response.components, '').components;
    if (!comps || !comps.length) continue;
    await EmbedMenuResponse.updateOne(
      { guildId: GUILD_ID, customId },
      { $set: { guildId: GUILD_ID, customId, type: 'button', ephemeral: btn.ephemeral !== false, responses: { _button: comps }, updatedAt: new Date() }, $setOnInsert: { createdAt: new Date() } },
      { upsert: true }
    ).catch(() => null);
  }
}

app.get('/api/admin/discord/bot-identity', requireRole(['ownership']), async (req, res) => {
  try {
    const me = await discordRest('GET', '/users/@me');
    const avatarUrl = me.avatar ? `https://cdn.discordapp.com/avatars/${me.id}/${me.avatar}.png?size=128` : `https://cdn.discordapp.com/embed/avatars/${Number((BigInt(me.id) >> BigInt(22)) % BigInt(6))}.png`;
    res.json({ id: me.id, username: me.global_name || me.username, avatarUrl });
  } catch (err) { res.status(502).json({ error: err.message }); }
});
app.post('/api/admin/discord/embed', requireRole(['ownership']), async (req, res) => {
  try {
    const channelId = String(req.body?.channelId || '');
    if (!/^\d{17,20}$/.test(channelId)) return res.status(400).json({ error: 'Pick a channel first.' });
    const content = String(req.body?.content || '').slice(0, 2000);
    const str = (v, n) => String(v ?? '').slice(0, n);
    const urlOk = (v) => { const t = String(v || '').toLowerCase(); return t.startsWith('http://') || t.startsWith('https://'); };
    function buildOneEmbed(raw) {
      const embed = {};
      const title = str(raw.title, 256); if (title) embed.title = title;
      const description = str(raw.description, 4096); if (description) embed.description = description;
      if (raw.url && urlOk(raw.url)) embed.url = str(raw.url, 512);
      const colorHex = String(raw.color || '').trim().replace(/^#/, '');
      if (/^[0-9a-fA-F]{6}$/.test(colorHex)) embed.color = parseInt(colorHex, 16);
      if (String(raw.authorName || '').trim()) {
        embed.author = { name: str(raw.authorName, 256) };
        if (raw.authorUrl && urlOk(raw.authorUrl)) embed.author.url = str(raw.authorUrl, 512);
        if (raw.authorIconUrl && urlOk(raw.authorIconUrl)) embed.author.icon_url = str(raw.authorIconUrl, 512);
      }
      if (raw.thumbnailUrl && urlOk(raw.thumbnailUrl)) embed.thumbnail = { url: str(raw.thumbnailUrl, 512) };
      if (raw.imageUrl && urlOk(raw.imageUrl)) embed.image = { url: str(raw.imageUrl, 512) };
      if (String(raw.footerText || '').trim()) {
        embed.footer = { text: str(raw.footerText, 2048) };
        if (raw.footerIconUrl && urlOk(raw.footerIconUrl)) embed.footer.icon_url = str(raw.footerIconUrl, 512);
      }
      if (raw.timestamp === true) embed.timestamp = new Date().toISOString();
      if (Array.isArray(raw.fields)) {
        embed.fields = raw.fields.slice(0, 25)
          .map((f) => ({ name: str(f?.name, 256), value: str(f?.value, 1024), inline: f?.inline === true }))
          .filter((f) => f.name.trim() && f.value.trim());
        if (!embed.fields.length) delete embed.fields;
      }
      return embed;
    }
    const rawList = Array.isArray(req.body?.embeds) && req.body.embeds.length ? req.body.embeds : [req.body?.embed || {}];
    const embeds = rawList.slice(0, 10).map((r) => buildOneEmbed(r || {})).filter((e) => Object.keys(e).length);
    const embed = embeds[0] || {};
    const totalChars = content.length + embeds.reduce((a, e) => a + (e.title?.length || 0) + (e.description?.length || 0) + (e.author?.name?.length || 0) + (e.footer?.text?.length || 0) + (e.fields || []).reduce((x, f) => x + f.name.length + f.value.length, 0), 0);
    if (totalChars > 6000) return res.status(400).json({ error: 'Embeds are too large - Discord allows 6000 characters total (including message content).' });
    if (!embeds.length && !content && !(Array.isArray(req.body?.components) && req.body.components.length)) return res.status(400).json({ error: 'Add some embed content first.' });
    const ch = await discordRest('GET', `/channels/${channelId}`).catch(() => null);
    if (!ch) return res.status(404).json({ error: 'Channel not found - the bot may not have access to it. Check the bot role can view + send messages there.' });
    if (![0, 5].includes(ch.type)) return res.status(400).json({ error: 'That channel type cannot receive embeds - pick a text or announcement channel.' });
    const isV2 = String(req.body?.format || 'v2') !== 'embed';
    let sent;
    try {
      if (isV2 && Array.isArray(req.body?.components)) {
        let v2payload;
        try { v2payload = buildV2Message(req.body.components, content); } catch (ve) { return res.status(400).json({ error: ve.message }); }
        sent = await discordRest('POST', `/channels/${channelId}/messages`, v2payload);
        await saveEmbedMenuResponses(req.body.components).catch(() => null);
        await saveEmbedButtonResponses(req.body.components).catch(() => null);
      } else if (isV2) {
        // Components V2 (legacy embed-form conversion): container with accent-colour sidebar bar.
        const td = (c) => ({ type: 10, content: c });
        const kids = [];
        const topLines = [];
        if (embed.author) topLines.push(embed.author.url ? `**[${embed.author.name}](${embed.author.url})**` : `**${embed.author.name}**`);
        if (embed.title) topLines.push(embed.url ? `## [${embed.title}](${embed.url})` : `## ${embed.title}`);
        if (embed.description) topLines.push(embed.description);
        const accUrl = embed.thumbnail?.url || embed.author?.icon_url;
        if (accUrl && topLines.length) {
          kids.push({ type: 9, components: [td(topLines.join('\n\n'))], accessory: { type: 13, media: { url: accUrl }, description: embed.title || 'image' } });
        } else if (topLines.length) kids.push(td(topLines.join('\n\n')));
        for (const f of (embed.fields || [])) kids.push(td(`**${f.name}**\n${f.value}`));
        if (embed.image) kids.push({ type: 12, items: [{ media: { url: embed.image.url } }] });
        const footBits = [];
        if (embed.footer?.text) footBits.push(embed.footer.text);
        if (embed.timestamp) footBits.push(new Date().toLocaleString('en-US', { month: 'short', day: 'numeric', year: 'numeric' }));
        if (footBits.length) { kids.push({ type: 14, divider: true }); kids.push(td(`-# ${footBits.join(' • ')}`)); }
        if (!kids.length && !content) return res.status(400).json({ error: 'Add some embed content first.' });
        const components = [];
        if (content) components.push(td(content));
        const container = { type: 17, components: kids };
        if (embed.color != null) container.accent_color = embed.color;
        components.push(container);
        sent = await discordRest('POST', `/channels/${channelId}/messages`, { flags: 32768, components, allowed_mentions: { parse: [] } });
      } else {
        const payload = { content: content || undefined, allowed_mentions: { parse: [] } };
        if (embeds.length) payload.embeds = embeds;
        if (Array.isArray(req.body?.components) && req.body.components.length) {
          try {
            const rows = [];
            for (const r of req.body.components.slice(0, 5)) {
              if (r?.kind === 'select') rows.push({ type: 1, components: [dcSelect(r.select || {})] });
              else if (Array.isArray(r?.buttons) && r.buttons.length) rows.push({ type: 1, components: r.buttons.slice(0, 5).map(dcButton) });
            }
            if (rows.length) payload.components = rows;
          } catch (ve) { return res.status(400).json({ error: ve.message }); }
        }
        sent = await discordRest('POST', `/channels/${channelId}/messages`, payload);
      }
    } catch (e) { return res.status(502).json({ error: `Discord rejected the post: ${e.message}` }); }
    await writeAudit(req.userId, 'discord.embed.send', 'channel', channelId, { title: embed.title || null, fields: embed.fields?.length || 0, embeds: embeds.length, format: isV2 ? 'v2' : 'embed' }).catch(() => {});
    res.json({ success: true, messageId: sent?.id || null, url: sent?.id ? `https://discord.com/channels/${GUILD_ID}/${channelId}/${sent.id}` : null });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/admin/discord/channels', requireRole(['ownership']), async (req, res) => {
  try {
    const channels = await discordRest('GET', `/guilds/${GUILD_ID}/channels`);
    // Text (0) + Announcement (5) channels - announcement channels must
    // show in pickers too, they accept bot posts like text channels.
    const list = (Array.isArray(channels) ? channels : []).filter(c => [0, 5].includes(c.type)).map(c => ({ id: c.id, name: c.name, parentId: c.parent_id, type: c.type })).sort((a, b) => a.name.localeCompare(b.name));
    res.json({ channels: list });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
const AUDIT_ACTION_LABELS = { 1: 'Server Update', 10: 'Channel Created', 11: 'Channel Updated', 12: 'Channel Deleted', 13: 'Channel Overwrites Created', 14: 'Channel Overwrites Updated', 15: 'Channel Overwrites Deleted', 16: 'Channel Position Updated', 20: 'Member Updated', 21: 'Member Roles Updated', 22: 'Members Pruned', 23: 'Member Banned', 24: 'Member Unbanned', 25: 'Member Kicked', 26: 'Member Disconnected', 27: 'Member Moved', 28: 'Bot Added', 30: 'Role Created', 31: 'Role Updated', 32: 'Role Deleted', 33: 'Role Position Updated', 40: 'Invite Created', 41: 'Invite Updated', 42: 'Invite Deleted', 50: 'Webhook Created', 51: 'Webhook Updated', 52: 'Webhook Deleted', 60: 'Emoji Created', 61: 'Emoji Updated', 62: 'Emoji Deleted', 72: 'Message Deleted', 73: 'Messages Bulk Deleted', 74: 'Message Pinned', 75: 'Message Unpinned', 80: 'Integration Created', 81: 'Integration Updated', 82: 'Integration Deleted', 110: 'Thread Created', 111: 'Thread Updated', 112: 'Thread Deleted', 140: 'AutoMod Rule Created', 141: 'AutoMod Rule Updated', 142: 'AutoMod Rule Deleted', 143: 'AutoMod Blocked Message', 144: 'AutoMod Flagged to Channel', 145: 'AutoMod User Timeout', 146: 'AutoMod User Quarantined' };
app.get('/api/admin/discord/audit-logs', requireRole(['ownership']), async (req, res) => {
  try {
    const limit = Math.min(parseInt(req.query.limit, 10) || 25, 50);
    const type = req.query.type ? `&action_type=${encodeURIComponent(req.query.type)}` : '';
    const data = await discordRest('GET', `/guilds/${GUILD_ID}/audit-logs?limit=${limit}${type}`);
    const users = Object.fromEntries((data?.users || []).map(u => [u.id, u.global_name || u.username]));
    const entries = (data?.audit_log_entries || []).map(e => ({
      id: e.id, action: e.action_type, actionLabel: AUDIT_ACTION_LABELS[e.action_type] || `Action ${e.action_type}`,
      userId: e.user_id, username: users[e.user_id] || e.user_id,
      targetId: e.target_id, reason: e.reason || null,
      timestamp: Number((BigInt(e.id) >> BigInt(22)) + BigInt(1420070400000)),
    }));
    res.json({ entries });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/admin/discord/message-logs', requireRole(['ownership']), async (req, res) => {
  try {
    const filter = { guildId: GUILD_ID };
    if (req.query.channelId) filter.channelId = String(req.query.channelId);
    if (req.query.q) filter.content = { $regex: String(req.query.q).slice(0, 100), $options: 'i' };
    const limit = Math.min(parseInt(req.query.limit, 10) || 100, 200);
    const logs = await MessageLog.find(filter).sort({ createdAt: -1 }).limit(limit).lean();
    res.json({ logs });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── ADMINISTRATION: MARKETPLACE ───
const MP_AD_LOG_CHANNEL = '1459609025783136397'; // bot's marketplace ad-review log (utils/marketplace)
const MARKETPLACE_TIERS = {
  '1900140583': { name: 'No Ping Ad', ping: 'none', type: 'ad' },
  '1899559532': { name: '@here Ping Ad', ping: 'here', type: 'ad' },
  '1900255554': { name: '@everyone Ping Ad', ping: 'everyone', type: 'ad' },
  '1899127503': { name: 'Sponsored Giveaway', ping: 'everyone', type: 'giveaway' },
  '1899247606': { name: 'AKSRP Plus', roleId: '1459609014840328385', type: 'role' },
  '1899571639': { name: 'AKSRP Premium', roleId: '1459609014840328386', type: 'role' },
};
function staffNameMap() {
  const map = {};
  if (Array.isArray(staffCache.data)) for (const s of staffCache.data) map[s.discordId] = s.username;
  return map;
}
function enrichAd(ad, names) {
  const tier = MARKETPLACE_TIERS[String(ad.gamepassId)] || {};
  return { ...ad, tierName: tier.name || 'Unknown item', tierType: tier.type || null, ping: tier.ping || null, ownerName: names[ad.userId] || null };
}
app.get('/api/admin/marketplace/ads', requireRole(['ownership']), async (req, res) => {
  try {
    const statuses = String(req.query.status || 'queued,pending_review').split(',').map(s => s.trim()).filter(Boolean);
    const ads = await MarketplaceAd.find({ guildId: GUILD_ID, status: { $in: statuses } }).sort({ priority: -1, queuedAt: 1 }).limit(200).lean();
    const names = staffNameMap();
    res.json({ ads: ads.map(a => enrichAd(a, names)), tiers: MARKETPLACE_TIERS });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// Gift an ad/giveaway tier, mirroring bot /marketplace give: DM a Claim
// Asset button (mp_claim_gift_<guild>_<tier>). On claim the bot creates
// an 'awaiting_dm' MarketplaceAd (Roblox ID from their Verification) and
// the member submits the advertisement text / giveaway prize themselves
// via the DM modal - staff never write or queue the ad for them. Their
// submission lands in Pending Review above like any bot submission.
app.post('/api/admin/marketplace/grant-ad', requireRole(['ownership']), async (req, res) => {
  try {
    const { discordId, gamepassId } = req.body || {};
    const reason = String(req.body?.reason || '').trim().slice(0, 500);
    const tier = MARKETPLACE_TIERS[String(gamepassId)];
    if (!tier || tier.type === 'role') return res.status(400).json({ error: 'Pick an ad/giveaway item (role items are gifted in Role mode).' });
    if (!/^\d{17,20}$/.test(String(discordId || ''))) return res.status(400).json({ error: 'A valid Discord user ID is required.' });
    const container = C.container(
      C.text(`<a:checkmark:1482036290022015014> **You have been gifted a ${tier.name} for free!**\n> **Reason:** ${reason || 'Gifted by the staff team'}\n\nClick the button below to claim your asset.`),
      C.actionRow(C.button({ customId: `mp_claim_gift_${GUILD_ID}_${String(gamepassId)}`, label: 'Claim Asset', style: C.BTN_STYLE.SUCCESS })),
    );
    const sent = await sendDM(String(discordId), { components: [container] }).catch(() => null);
    if (!sent?.id) return res.status(502).json({ error: 'Could not DM the user (their DMs may be closed). Nothing was granted - ask them to open their DMs and try again.' });
    await writeAudit(req.userId, 'marketplace.ad_grant_dm', 'marketplace', String(discordId), { gamepassId: String(gamepassId), reason: reason || null });
    res.json({ success: true, dmSent: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/admin/marketplace/ads/:id', requireRole(['ownership']), async (req, res) => {
  try {
    const ad = await MarketplaceAd.findOne({ _id: req.params.id, guildId: GUILD_ID });
    if (!ad) return res.status(404).json({ error: 'Advertisement not found' });
    const { priority, status, denyReason } = req.body || {};
    const fields = {};
    if (typeof priority === 'boolean') fields.priority = priority;
    const prevStatus = ad.status;
    if (status) {
      if (!['queued', 'revoked', 'denied', 'posted'].includes(status)) return res.status(400).json({ error: 'Invalid status.' });
      if (status === 'queued' && ad.status === 'pending_review') fields.queuedAt = new Date();
      fields.status = status;
      if (status === 'posted') fields.postedAt = new Date();
    }
    if (typeof denyReason === 'string') fields.denyReason = denyReason.slice(0, 500);
    if (fields.status === 'denied') {
      const reason = String(fields.denyReason || '').trim();
      if (reason.length < 3) return res.status(400).json({ error: 'A denial reason (at least 3 characters) is required.' });
      fields.denyReason = reason;
    }
    if (fields.status && prevStatus === 'pending_review' && ['queued', 'denied'].includes(fields.status)) {
      fields.reviewedBy = req.userId; fields.reviewedAt = new Date();
    }
    await persistFields(MarketplaceAd, ad, fields);
    // Mirror the review into Discord like LOA decisions: edit the bot's
    // review card in the marketplace log channel (buttons gone) and DM
    // the member the outcome (approve = queued for posting).
    if (fields.status && prevStatus === 'pending_review' && ['queued', 'denied'].includes(fields.status)) {
      const approved = fields.status === 'queued';
      const tierName = MARKETPLACE_TIERS[String(ad.gamepassId)]?.name || 'advertisement';
      if (ad.logMessageId) {
        const body = approved
          ? `## <a:checkmark:1482036290022015014> Ad Approved\n\nApproved by <@${req.userId}> and added to the posting queue.\n\n> **User:** <@${ad.userId}>`
          : `## <a:xmark:1482372774684000306> Ad Denied\n\nDenied by <@${req.userId}>.\n\n> **Reason:** ${fields.denyReason}\n> **User:** <@${ad.userId}>`;
        await editChannelMessage(MP_AD_LOG_CHANNEL, ad.logMessageId, { components: [C.container(C.text(body))] }).catch(() => null);
      }
      const dm = approved
        ? `# <a:checkmark:1482036290022015014> Advertisement Approved\nYour ${tierName} advertisement was approved and added to the posting queue - it will post to the marketplace channel in turn.`
        : `# <a:xmark:1482372774684000306> Advertisement Denied\nYour ${tierName} advertisement was denied by staff.\n\n> **Reason:** ${fields.denyReason}\n\n**Resubmit ad:** edit your ad with the marketplace command and submit it again - it goes back into the review queue.`;
      const dmRes = await sendDM(ad.userId, { components: [C.container(C.text(dm))] }).catch((e) => { console.error("[marketplace] deny DM failed:", e?.message || e); return null; });
      if (!dmRes) console.warn("[marketplace] deny DM not delivered to", ad.userId);
    }
    await writeAudit(req.userId, 'marketplace.ad_update', 'marketplace_ad', ad._id.toString(), { priority: ad.priority, status: ad.status });
    res.json({ success: true, ad: enrichAd(ad.toObject(), staffNameMap()) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/admin/marketplace/ads/:id/move', requireRole(['ownership']), async (req, res) => {
  try {
    const direction = req.body?.direction === 'down' ? 1 : -1;
    const queued = await MarketplaceAd.find({ guildId: GUILD_ID, status: 'queued' }).sort({ priority: -1, queuedAt: 1 });
    const idx = queued.findIndex(a => a._id.toString() === req.params.id);
    if (idx === -1) return res.status(404).json({ error: 'Ad is not in the queue.' });
    const otherIdx = idx + direction;
    if (otherIdx < 0 || otherIdx >= queued.length) return res.status(400).json({ error: 'Already at the edge of the queue.' });
    const a = queued[idx]; const b = queued[otherIdx];
    const t = a.queuedAt; a.queuedAt = b.queuedAt; b.queuedAt = t;
    if (a.priority !== b.priority) { const p = a.priority; a.priority = b.priority; b.priority = p; }
    await persistFields(MarketplaceAd, a, { queuedAt: a.queuedAt, priority: a.priority }); await persistFields(MarketplaceAd, b, { queuedAt: b.queuedAt, priority: b.priority });
    await writeAudit(req.userId, 'marketplace.ad_move', 'marketplace_ad', a._id.toString(), { direction });
    const names = staffNameMap();
    res.json({ success: true, ads: queued.map(x => enrichAd(x.toObject(), names)) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// Mirrors bot /marketplace give: DM a Claim Asset button (custom_id
// mp_claim_gift_<guild>_<tier>); the bot's claim handler assigns the
// role on click (+ Premium VC setup DM for Premium). No instant role.
app.post('/api/admin/marketplace/grant-role', requireRole(['ownership']), async (req, res) => {
  try {
    const { discordId, gamepassId } = req.body || {};
    const reason = String(req.body?.reason || '').trim().slice(0, 500);
    const tier = MARKETPLACE_TIERS[String(gamepassId)];
    if (!tier || tier.type !== 'role') return res.status(400).json({ error: 'Pick a role item (AKSRP Plus / Premium).' });
    if (!/^\d{17,20}$/.test(String(discordId || ''))) return res.status(400).json({ error: 'A valid Discord user ID is required.' });
    const container = C.container(
      C.text(`<a:checkmark:1482036290022015014> **You have been gifted a ${tier.name} for free!**\n> **Reason:** ${reason || 'Gifted by the staff team'}\n\nClick the button below to claim your asset.`),
      C.actionRow(C.button({ customId: `mp_claim_gift_${GUILD_ID}_${String(gamepassId)}`, label: 'Claim Asset', style: C.BTN_STYLE.SUCCESS })),
    );
    const sent = await sendDM(String(discordId), { components: [container] }).catch(() => null);
    if (!sent?.id) return res.status(502).json({ error: 'Could not DM the user (their DMs may be closed). Nothing was granted - ask them to open their DMs and try again.' });
    await writeAudit(req.userId, 'marketplace.role_grant_dm', 'marketplace', String(discordId), { gamepassId: String(gamepassId), roleId: tier.roleId, reason: reason || null });
    res.json({ success: true, dmSent: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// Mirrors bot /marketplace revoke (role path): remove role, delete
// their Premium VC if Premium, and DM a plain-text revocation notice.
app.post('/api/admin/marketplace/revoke-role', requireRole(['ownership']), async (req, res) => {
  try {
    const { discordId, gamepassId } = req.body || {};
    const reason = String(req.body?.reason || '').trim().slice(0, 500);
    const tier = MARKETPLACE_TIERS[String(gamepassId)];
    if (!tier || tier.type !== 'role') return res.status(400).json({ error: 'Pick a role item (AKSRP Plus / Premium).' });
    if (!/^\d{17,20}$/.test(String(discordId || ''))) return res.status(400).json({ error: 'A valid Discord user ID is required.' });
    await removeRole(String(discordId), tier.roleId, `Marketplace ${tier.name} revoked via dashboard by ${req.userId}`);
    if (tier.roleId === '1459609014840328386') {
      const vc = await PremiumVC.findOne({ guildId: GUILD_ID, userId: String(discordId) }).lean().catch(() => null);
      if (vc?.channelId) {
        await discordRest('DELETE', `/channels/${vc.channelId}`).catch(() => null);
        await PremiumVC.deleteOne({ _id: vc._id }).catch(() => null);
      }
    }
    // V2 container DM - same card style as every other dashboard DM
    try {
      const dm = await discordRest('POST', '/users/@me/channels', { recipient_id: String(discordId) });
      if (dm?.id) await discordRest('POST', `/channels/${dm.id}/messages`, { components: [C.container(C.text(`<a:xmark:1482372774684000306> **Your ${tier.name} role has been revoked.**\n> **Reason:** ${reason || 'Revoked by the staff team'}`))], flags: C.FLAGS_COMPONENTS_V2 });
    } catch {}
    await writeAudit(req.userId, 'marketplace.role_revoke', 'marketplace', String(discordId), { gamepassId: String(gamepassId), roleId: tier.roleId, reason: reason || null });
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── ADMINISTRATION: QUOTAS + STAFF ACTIVITY ───
function botWeekStart(date = new Date()) {
  const d = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate()));
  const day = d.getUTCDay();
  const diff = (day === 0 ? -6 : 1) - day;
  d.setUTCDate(d.getUTCDate() + diff);
  return d;
}
async function getAllStaffCached() {
  if (Array.isArray(staffCache.data) && staffCache.data.length) return staffCache.data;
  await countStaffTiers().catch(() => {});
  return Array.isArray(staffCache.data) ? staffCache.data : [];
}
async function getQuotaConfigDoc() {
  return ShiftAutoInfractionConfig.findOne({ guildId: GUILD_ID }).lean().catch(() => null);
}
app.get('/api/admin/quotas', requireRole(['ownership']), async (req, res) => {
  try {
    const [staff, config] = await Promise.all([getAllStaffCached(), getQuotaConfigDoc()]);
    const weekStart = botWeekStart();
    const now = new Date();
    const targetMinutes = config?.weeklyQuotaMs > 0 ? Math.round(config.weeklyQuotaMs / 60000) : 120;
    const exempt = new Set((config?.exemptUserIds || []).map(String));
    const ids = staff.map(s => s.discordId);
    const shifts = ids.length ? await Shift.find({ guildId: GUILD_ID, discordId: { $in: ids }, startedAt: { $gte: weekStart }, status: { $in: ['ended', 'active', 'break'] } }).lean() : [];
    const byId = {};
    for (const s of shifts) {
      const row = (byId[s.discordId] = byId[s.discordId] || { minutes: 0, count: 0, lastShiftAt: null });
      let ms = 0;
      if (s.status === 'ended') ms = s.durationMs || ((s.endedAt && s.startedAt) ? new Date(s.endedAt) - new Date(s.startedAt) - (s.totalBreakMs || 0) : 0);
      else if (s.startedAt) {
        let brk = s.totalBreakMs || 0;
        if (s.status === 'break' && s.breakStartedAt) brk += Math.max(0, now - new Date(s.breakStartedAt));
        ms = Math.max(0, now - new Date(s.startedAt) - brk);
      }
      row.minutes += Math.max(0, ms) / 60000;
      row.count++;
      if (!row.lastShiftAt || new Date(s.startedAt) > new Date(row.lastShiftAt)) row.lastShiftAt = s.startedAt;
    }
    const daysElapsed = (now - weekStart) / 86400000;
    const rows = staff.map(s => {
      const r = byId[s.discordId] || { minutes: 0, count: 0, lastShiftAt: null };
      const minutes = Math.round(r.minutes);
      const percent = targetMinutes > 0 ? Math.min(100, Math.round((minutes / targetMinutes) * 100)) : 0;
      let flag = 'behind';
      if (exempt.has(s.discordId)) flag = 'exempt';
      else if (percent >= 100) flag = 'met';
      else if (percent < 50 && daysElapsed >= 4) flag = 'at-risk';
      return { discordId: s.discordId, username: s.username, role: s.role, minutes, shifts: r.count, lastShiftAt: r.lastShiftAt, percent, flag };
    }).sort((a, b) => a.percent - b.percent);
    res.json({
      config: {
        enabled: config?.enabled ?? null,
        weeklyQuotaHours: targetMinutes / 60,
        trainerWeeklyQuota: config?.trainerWeeklyQuota ?? 1,
        exemptUserIds: [...exempt],
      },
      targetMinutes, weekStart, rows,
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/admin/quotas/config', requireRole(['ownership']), async (req, res) => {
  try {
    const { enabled, weeklyQuotaHours, trainerWeeklyQuota, exemptUserIds } = req.body || {};
    const $set = { guildId: GUILD_ID, updatedAt: new Date() };
    if (typeof enabled === 'boolean') $set.enabled = enabled;
    if (typeof weeklyQuotaHours === 'number' && weeklyQuotaHours >= 0.5 && weeklyQuotaHours <= 24) $set.weeklyQuotaMs = Math.round(weeklyQuotaHours * 3600 * 1000);
    if (typeof trainerWeeklyQuota === 'number' && trainerWeeklyQuota >= 0 && trainerWeeklyQuota <= 20) $set.trainerWeeklyQuota = Math.floor(trainerWeeklyQuota);
    if (Array.isArray(exemptUserIds)) $set.exemptUserIds = [...new Set(exemptUserIds.map(String).filter(id => /^\d{17,20}$/.test(id)))];
    const doc = await ShiftAutoInfractionConfig.findOneAndUpdate({ guildId: GUILD_ID }, { $set }, { upsert: true, new: true });
    await writeAudit(req.userId, 'quota.config_update', 'quota', 'config', { hours: weeklyQuotaHours, trainer: trainerWeeklyQuota, exempt: $set.exemptUserIds?.length });
    res.json({ success: true, config: doc });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/admin/staff-activity', requireRole(['ownership']), async (req, res) => {
  try {
    const staff = await getAllStaffCached();
    const ids = staff.map(s => s.discordId);
    const since = new Date(Date.now() - 14 * 24 * 3600 * 1000);
    const todayKey = new Date().toISOString().slice(0, 10);
    const [shiftAgg, activity, verifications] = await Promise.all([
      ids.length ? Shift.aggregate([
        { $match: { guildId: GUILD_ID, discordId: { $in: ids }, startedAt: { $gte: since } } },
        { $group: { _id: '$discordId', shifts: { $sum: 1 }, minutes: { $sum: { $divide: [{ $ifNull: ['$durationMs', 0] }, 60000] } }, lastAt: { $max: '$startedAt' } } },
      ]).catch(() => []) : [],
      ids.length ? UserDailyActivity.find({ guildId: GUILD_ID, discordId: { $in: ids }, dateString: { $gte: since.toISOString().slice(0, 10) } }).lean().catch(() => []) : [],
      ids.length ? Verification.find({ discordId: { $in: ids } }).select('discordId robloxId').lean().catch(() => []) : [],
    ]);
    const shiftById = Object.fromEntries(shiftAgg.map(s => [s._id, s]));
    const actById = {};
    for (const a of activity) {
      const r = (actById[a.discordId] = actById[a.discordId] || { messages: 0, vcMinutes: 0, lastDay: null });
      r.messages += a.messages || 0;
      r.vcMinutes += a.vcMinutes || 0;
      if (!r.lastDay || a.dateString > r.lastDay) r.lastDay = a.dateString;
    }
    const robloxByDiscord = Object.fromEntries(verifications.map(v => [v.discordId, String(v.robloxId)]));
    let inGameRoblox = new Set();
    try { const erlc = await fetchErlcStatus(); inGameRoblox = new Set((erlc.staffList || []).map(p => String(p.robloxId))); } catch {}
    const weekAgo = Date.now() - 7 * 24 * 3600 * 1000;
    const rows = staff.map(s => {
      const sh = shiftById[s.discordId] || { shifts: 0, minutes: 0, lastAt: null };
      const ac = actById[s.discordId] || { messages: 0, vcMinutes: 0, lastDay: null };
      const lastShiftMs = sh.lastAt ? new Date(sh.lastAt).getTime() : 0;
      const lastMsgMs = ac.lastDay ? Date.parse(ac.lastDay + 'T23:59:59Z') : 0;
      const robloxId = robloxByDiscord[s.discordId] || null;
      const inactive = lastShiftMs < weekAgo && lastMsgMs < weekAgo;
      return {
        discordId: s.discordId, username: s.username, role: s.role,
        shifts14d: sh.shifts, shiftMinutes14d: Math.round(sh.minutes || 0), lastShiftAt: sh.lastAt,
        messages14d: ac.messages, vcMinutes14d: Math.round(ac.vcMinutes), lastMessageDay: ac.lastDay,
        robloxId, inGameNow: !!(robloxId && inGameRoblox.has(robloxId)), inactive,
      };
    });
    rows.sort((a, b) => (b.inactive - a.inactive) || (a.shiftMinutes14d - b.shiftMinutes14d));
    res.json({ rows, since, todayKey, activityAvailable: activity.length > 0 });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── ADMINISTRATION: TICKETS + ANALYTICS ───
app.get('/api/admin/tickets/analytics', requireRole(['ownership']), async (req, res) => {
  try {
    const names = staffNameMap();
    const since180 = new Date(Date.now() - 180 * 24 * 3600 * 1000);
    const tickets = await Ticket.find({ guildId: GUILD_ID, createdAt: { $gte: since180 } }).lean();
    const byType = {};
    for (const t of tickets) {
      const key = t.typeKey || 'general';
      const r = (byType[key] = byType[key] || { typeKey: key, total: 0, open: 0, claimed: 0, closed: 0, unclaimedOpen: 0, claimMinutes: [], ratings: [] });
      r.total++;
      if (t.status === 'open') { r.open++; r.unclaimedOpen++; }
      else if (t.status === 'claimed') r.claimed++;
      else if (t.status === 'closed') r.closed++;
      if (t.claimedAt && t.createdAt) r.claimMinutes.push((new Date(t.claimedAt) - new Date(t.createdAt)) / 60000);
      if (t.rating && Number(t.rating) > 0) r.ratings.push(Number(t.rating));
    }
    const avg = (xs) => xs.length ? Math.round(xs.reduce((a, b) => a + b, 0) / xs.length * 10) / 10 : null;
    const types = Object.values(byType).map(r => ({
      typeKey: r.typeKey, total: r.total, open: r.open, claimed: r.claimed, closed: r.closed,
      unclaimedOpen: r.unclaimedOpen, avgClaimMinutes: avg(r.claimMinutes), avgRating: r.ratings.length ? avg(r.ratings) : null,
    })).sort((a, b) => b.total - a.total);
    const weekStart = botWeekStart();
    const claimsById = {};
    for (const t of tickets) {
      if (t.claimedBy && t.claimedAt && new Date(t.claimedAt) >= weekStart) claimsById[t.claimedBy] = (claimsById[t.claimedBy] || 0) + 1;
    }
    // Resolve names for claimers missing from the staff snapshot (e.g.
    // the guild owner) via the cached Discord user resolver instead of
    // falling back to raw user IDs.
    const claimRows = await Promise.all(Object.entries(claimsById).map(async ([discordId, count]) => ({
      discordId,
      username: names[discordId] || await discordUsernameFor(discordId).catch(() => null) || discordId,
      count,
    })));
    const claimsThisWeek = claimRows.sort((a, b) => b.count - a.count).slice(0, 10);
    const unclaimed = tickets.filter(t => t.status === 'open')
      .sort((a, b) => new Date(a.createdAt) - new Date(b.createdAt)).slice(0, 20)
      .map(t => ({ ticketNumber: t.ticketNumber, typeKey: t.typeKey || 'general', openerUsername: t.openerUsername, openerId: t.openerId, channelId: t.channelId, channelName: t.channelName, createdAt: t.createdAt }));
    res.json({ types, claimsThisWeek, unclaimed, weekStart });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/admin/tickets/blacklist', requireRole(['ownership']), async (req, res) => {
  try {
    const list = await TicketBlacklist.find({ guildId: GUILD_ID }).sort({ blacklistedAt: -1 }).limit(100).lean();
    res.json({ blacklist: list });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/admin/tickets/blacklist', requireRole(['ownership']), async (req, res) => {
  try {
    const { discordId, reason } = req.body || {};
    if (!/^\d{17,20}$/.test(String(discordId || ''))) return res.status(400).json({ error: 'A valid Discord user ID is required.' });
    const entry = await TicketBlacklist.findOneAndUpdate(
      { guildId: GUILD_ID, discordId: String(discordId) },
      { $set: { guildId: GUILD_ID, discordId: String(discordId), reason: String(reason || '').slice(0, 500) || null, blacklistedBy: req.userId, blacklistedAt: new Date() } },
      { upsert: true, new: true }
    );
    await writeAudit(req.userId, 'ticket.blacklist_add', 'ticket_blacklist', String(discordId), { reason: entry.reason });
    res.json({ success: true, entry });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.delete('/api/admin/tickets/blacklist/:discordId', requireRole(['ownership']), async (req, res) => {
  try {
    await TicketBlacklist.deleteOne({ guildId: GUILD_ID, discordId: String(req.params.discordId) });
    await writeAudit(req.userId, 'ticket.blacklist_remove', 'ticket_blacklist', String(req.params.discordId), {});
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/admin/analytics', requireRole(['ownership']), async (req, res) => {
  try {
    const days = parseInt(req.query.days, 10) || 14;
    const since = new Date(Date.now() - days * 24 * 3600 * 1000).toISOString().slice(0, 10);
    const rows = await DailyStats.find({ guildId: GUILD_ID, dateString: { $gte: since } }).sort({ dateString: 1 }).lean();
    res.json({ days: rows.map(r => ({ date: r.dateString, messages: r.messages || 0, joins: r.joins || 0, vcMinutes: r.vcMinutes || 0 })) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── APPEALS + DISCORD STAFF + PARTNERSHIPS ─────────────────────────────────
// Appeals: anyone signed in with Discord can file one at /appeals (banned
// users included - that's the point). Submissions post into the appeal-logs
// channel and land in the Appeal collection for review on /discord-staff.
// That page needs the Administration tier OR the Discord Staff role
// (1459609014865236030); only Ownership + the three reviewer roles below
// can approve/deny. Approving a ban appeal unbans the user; approving a
// ticket-blacklist appeal removes the blacklist entry.
const APPEAL_LOG_CHANNEL_ID = '1525513570219987095';
const USER_REPORTS_CHANNEL_ID = process.env.USER_REPORTS_CHANNEL_ID || '1581276393038291007'; // Discord user reports (appeal type 'other') - NOT the appeals log
const DISCORD_STAFF_ROLE_ID = '1459609014865236030';
const APPEAL_REVIEWER_ROLE_IDS = ['1482018691439923374', '1482018254158565416', '1482018777347395766'];
// Discord Staff rank ladder (highest → lowest). Only these ranks may be
// selected for Discord Staff promotions, and only holders of the team
// role or one of these ladder roles appear on the Discord Staff roster
// used for infractions/promotions.
const DS_RANK_LADDER = [
  { id: '1482018777347395766', name: 'Manager' },
  { id: '1482018691439923374', name: 'Head Administrator' },
  { id: '1482018254158565416', name: 'Administrator' },
  { id: '1459609014865236032', name: 'Head Moderator' },
  { id: '1459609014865236031', name: 'Moderator' },
  { id: '1482017095117176873', name: 'Helper' },
];
const DS_LADDER_ROLE_IDS = DS_RANK_LADDER.map((r) => r.id);
const DS_DIVISION_ROLE_IDS = [DISCORD_STAFF_ROLE_ID, ...DS_LADDER_ROLE_IDS];
function dsLadderRankForRoles(roleIds) {
  return DS_RANK_LADDER.find((r) => (roleIds || []).includes(r.id)) || null;
}
function dsIsDivisionMember(roleIds) {
  return (roleIds || []).some((id) => DS_DIVISION_ROLE_IDS.includes(id));
}
const APPEAL_TYPES = { ban: 'Ban Appeal', erlc_ban: 'ER:LC Ban Appeal', ticket_blacklist: 'Ticket Blacklist Appeal', other: 'Report a Discord User' };

const memberRolesCache = new Map();
async function getMemberRoleIds(discordId) {
  const hit = memberRolesCache.get(discordId);
  if (hit && Date.now() - hit.at < 5 * 60 * 1000) return hit.roles;
  try {
    const r = await fetch(`${DISCORD_API}/guilds/${GUILD_ID}/members/${discordId}`, { headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` } });
    if (r.ok) {
      const roles = (await r.json()).roles || [];
      memberRolesCache.set(discordId, { roles, at: Date.now() });
      return roles;
    }
    if (r.status === 404) { memberRolesCache.set(discordId, { roles: [], at: Date.now() }); return []; }
  } catch {}
  // Transient failure (429/blip): never cache the empty result - serve stale.
  return hit ? hit.roles : [];
}
function discordStaffTierFlags(roles, userId) {
  const tier = getRoleFromMember({ roles: roles || [], user: { id: userId } });
  return {
    canViewDiscordStaff: tier === 'administration' || tier === 'ownership' || (roles || []).includes(DISCORD_STAFF_ROLE_ID),
    canReviewAppeals: tier === 'ownership' || (roles || []).some((id) => APPEAL_REVIEWER_ROLE_IDS.includes(id)),
    // Discord Staff high ranks (the appeal reviewer roles), Administration
    // and Ownership can issue Discord Staff infractions/promotions.
    canManageDiscordStaff: tier === 'administration' || tier === 'ownership' || (roles || []).some((id) => APPEAL_REVIEWER_ROLE_IDS.includes(id)),
  };
}
async function requireDiscordStaff(req, res, next) {
  const jwt = require('jsonwebtoken');
  const header = req.headers.authorization;
  if (!header?.startsWith('Bearer ')) return res.status(401).json({ error: 'Not authenticated' });
  try {
    const payload = jwt.verify(header.slice(7), process.env.JWT_SECRET);
    if (payload.type === 'cad') return res.status(401).json({ error: 'Invalid token' });
    req.userId = payload.sub;
    req.userRole = payload.role;
    req.role = payload.role;
    req.memberRoles = await getMemberRoleIds(payload.sub);
    if (discordStaffTierFlags(req.memberRoles, req.userId).canViewDiscordStaff) return next();
    return res.status(403).json({ error: 'Discord Staff access required' });
  } catch {
    return res.status(401).json({ error: 'Invalid token' });
  }
}
// VC transcripts live on the Discord Staff page, so the search endpoint
// accepts staff tiers OR Discord Staff viewers (canViewDiscordStaff).
async function requireVcTranscriptsAccess(req, res, next) {
  const jwt = require('jsonwebtoken');
  const header = req.headers.authorization;
  if (!header?.startsWith('Bearer ')) return res.status(401).json({ error: 'Not authenticated' });
  try {
    const payload = jwt.verify(header.slice(7), process.env.JWT_SECRET);
    if (payload.type === 'cad') return res.status(401).json({ error: 'Invalid token' });
    req.userId = payload.sub;
    req.userRole = payload.role;
    req.role = payload.role;
    req.memberRoles = await getMemberRoleIds(payload.sub);
    if (STAFF_ROLES.includes(payload.role || '') || discordStaffTierFlags(req.memberRoles, req.userId).canViewDiscordStaff) return next();
    return res.status(403).json({ error: 'Staff or Discord Staff access required' });
  } catch {
    return res.status(401).json({ error: 'Invalid token' });
  }
}
function sitePageUrl(path) {
  const origin = process.env.FRONTEND_ORIGIN || '';
  return /^https?:\/\//.test(origin) ? `${origin.replace(/\/+$/, '')}${path}` : null;
}
// Appeals identity: the dashboard JWT (sub = Discord ID) - NOT the Discord
// OAuth token. Signed-in users who are no longer in the guild (banned) can
// still file, because identity only needs a valid Discord login + our JWT.
function getJwtDiscordId(req) {
  const header = req.headers.authorization;
  if (!header?.startsWith('Bearer ')) return null;
  try {
    const p = require('jsonwebtoken').verify(header.slice(7), process.env.JWT_SECRET);
    return p.type === 'cad' ? null : (p.sub || null);
  } catch {
    return null;
  }
}
async function fetchDiscordUserById(discordId) {
  try {
    const r = await fetch(`${DISCORD_API}/users/${discordId}`, { headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` } });
    return r.ok ? await r.json() : null;
  } catch {
    return null;
  }
}
function snowflakeCreatedAt(discordId) {
  try {
    return new Date(Number(BigInt(discordId) >> 22n) + 1420070400000);
  } catch {
    return null;
  }
}
// Latest bot ModCase relevant to this appeal type (why they were banned /
// kicked), falling back to the most recent case of any kind.
async function getLatestModCase(discordId, type) {
  const preferred = type === 'kick' ? ['kick'] : ['ban', 'ban-request'];
  const pick = async (actions) => {
    const filter = actions ? { userId: discordId, action: { $in: actions } } : { userId: discordId };
    const doc = await ModCase.findOne(filter).sort({ timestamp: -1 }).lean().catch(() => null);
    return doc ? { caseId: doc.caseId, action: doc.action, reason: doc.reason, moderatorId: doc.moderatorId || null, timestamp: doc.timestamp } : null;
  };
  return (await pick(preferred)) || (await pick(null));
}
function appealContainer(appeal) {
  const label = APPEAL_TYPES[appeal.type] || 'Appeal';
  const isReport = appeal.type === 'other';
  const created = appeal.discordAccountCreatedAt ? Math.floor(new Date(appeal.discordAccountCreatedAt).getTime() / 1000) : null;
  const mc = appeal.latestModCase;
  const reportedRaw = String(appeal.reportedUser || '').trim();
  const reportedIsId = /^\d{17,20}$/.test(reportedRaw);
  const reportedCreatedTs = reportedIsId ? Math.floor((Number(BigInt(reportedRaw) >> 22n) + 1420070400000) / 1000) : null;
  const lines = [
    `## ${appeal.status === 'pending' ? (isReport ? '<:hazard:1516053028258451456> New User Report' : 'New Appeal') : isReport ? `Report ${appeal.status === 'approved' ? 'Actioned' : 'Dismissed'}` : `Appeal ${appeal.status === 'approved' ? 'Approved' : 'Denied'}`}`,
    `**Type:** ${label}`,
    `**${isReport ? 'Reported by' : 'Appellant'}:** <@${appeal.discordId}> (${appeal.discordUsername})`,
    `**Discord ID:** ${appeal.discordId}${created ? ` · **Account created:** <t:${created}:D>` : ''}`,
    ...(reportedRaw ? [`**Reported user:** ${reportedIsId ? `<@${reportedRaw}>` : reportedRaw}${reportedCreatedTs ? ` · account created <t:${reportedCreatedTs}:D>` : ''}`] : []),
    ...(appeal.robloxUsername ? [`**Roblox username:** ${appeal.robloxUsername}`] : []),
    ...(appeal.caseNumber ? [`**Related case:** #${appeal.caseNumber}`] : []),
    `**Submitted:** <t:${Math.floor(new Date(appeal.createdAt).getTime() / 1000)}:R>`,
    '',
    ...(isReport ? [] : [
      '**Mod case on record:**',
      mc
        ? `Case \`${mc.caseId}\` (${mc.action})${mc.moderatorId ? ` by <@${mc.moderatorId}>` : ''}${mc.timestamp ? ` · <t:${Math.floor(new Date(mc.timestamp).getTime() / 1000)}:D>` : ''}\n> ${mc.reason}`
        : '*No matching mod case found for this user.*',
      '',
    ]),
    `**${isReport ? 'What happened?' : 'Why were you banned?'}**`,
    `> ${String(appeal.whyBanned || '').split('\n').join('\n> ')}`,
    `**${isReport ? 'When did it happen?' : 'When were you banned?'}** ${appeal.bannedWhen || 'Not specified'}`,
    ...(isReport ? [] : [
      '**What would you do if somebody else does it?**',
      `> ${String(appeal.whatWouldYouDo || '').split('\n').join('\n> ')}`,
    ]),
  ];
  if (appeal.statement) {
    lines.push('', '**Anything else:**', `> ${String(appeal.statement).split('\n').join('\n> ')}`);
  }
  if (appeal.status !== 'pending') {
    lines.push('', `**Reviewed by:** <@${appeal.reviewedBy}>`);
    if (appeal.reviewNote) lines.push(`**Review note:** ${appeal.reviewNote}`);
  } else {
    lines.push('', `Only ${APPEAL_REVIEWER_ROLE_IDS.map((id) => `<@&${id}>`).join(' ')} may ${isReport ? 'action this report - you pick Warn, Timeout, Kick or Ban - or dismiss it' : 'approve or deny this appeal'} - or review it on the Discord Staff page.`);
  }
  const parts = [C.text(lines.join('\n').slice(0, 3900))];
  const appealEvidence = [...new Set((Array.isArray(appeal.evidenceUrls) ? appeal.evidenceUrls : []).filter((u) => /^https:\/\//i.test(String(u || ''))))].slice(0, 5);
  if (appealEvidence.length) parts.push(C.mediaGallery(appealEvidence.map((u) => ({ url: u, spoiler: true }))));
  if (appeal.status === 'pending') {
    parts.push(C.actionRow(
      C.button({ customId: `appeal_approve_${appeal._id}`, label: isReport ? 'Action Report' : 'Approve Appeal', style: C.BTN_STYLE.SUCCESS }),
      C.button({ customId: `appeal_deny_${appeal._id}`, label: isReport ? 'Dismiss Report' : 'Deny Appeal', style: C.BTN_STYLE.DANGER }),
    ));
  }
  const reviewUrl = sitePageUrl('/discord-staff');
  if (reviewUrl) parts.push(C.actionRow(C.button({ label: 'Review on the dashboard', style: C.BTN_STYLE.LINK, url: reviewUrl })));
  return C.container(...parts);
}

// Eligibility gate: only real cases can be appealed. Ban appeals need an
// actual ban on record (a Discord ban entry, a ban ModCase with no later
// unban, or an active ER:LC ban for the Roblox name given); blacklist
// appeals need an active blacklist entry. 'Other' stays open for
// general help requests.
async function appealEligibility(discordId, type, robloxUsername) {
  if (type === 'ban') {
    try {
      const b = await discordRest('GET', `/guilds/${GUILD_ID}/bans/${discordId}`);
      if (b?.user) return { ok: true };
    } catch {}
    const latest = await ModCase.findOne({ userId: discordId }).sort({ timestamp: -1 }).lean().catch(() => null);
    if (latest && ['ban', 'ban-request'].includes(latest.action)) return { ok: true };
    const name = String(robloxUsername || '').trim();
    if (name) {
      const erlcBan = await ErlcPunishment.findOne({
        guildId: GUILD_ID, type: 'ban', status: 'active',
        robloxUsername: new RegExp(`^${escapeRegExp(name)}$`, 'i'),
      }).lean().catch(() => null);
      if (erlcBan) return { ok: true };
    }
    return { ok: false, error: "We couldn't find an active ban for your account, so a ban appeal isn't available. If you need help with a ban, open a support ticket in the Discord - or use 'Report a Discord user' below if someone broke the rules." };
  }
  if (type === 'erlc_ban') {
    const name = String(robloxUsername || '').trim();
    if (!name) return { ok: false, error: 'Enter your Roblox username exactly as it was banned in the ER:LC server, so we can find your ban.' };
    const b = await ErlcPunishment.findOne({
      guildId: GUILD_ID, type: 'ban', status: 'active',
      robloxUsername: new RegExp(`^${escapeRegExp(name)}$`, 'i'),
    }).lean().catch(() => null);
    if (b) return { ok: true };
    return { ok: false, error: "We couldn't find an active ER:LC ban for that Roblox username. Double-check the spelling, or open a support ticket in the Discord for help." };
  }
  if (type === 'ticket_blacklist') {
    const bl = await TicketBlacklist.findOne({ guildId: GUILD_ID, $or: [{ userId: discordId }, { discordId }] }).lean().catch(() => null);
    if (bl) return { ok: true };
    return { ok: false, error: "You're not currently on the ticket blacklist, so that appeal type isn't available. If you need to report a Discord user, choose 'Report a Discord user' below." };
  }
  return { ok: true };
}

// What the appeals form shows the appellant about themselves before they
// submit: their Discord identity + the mod case we have on record. Works
// for banned users (not in the guild) - identity comes from the JWT +
// bot-token user lookup, case from the shared ModCase collection.
app.get('/api/appeals/context', async (req, res) => {
  try {
    const discordId = getJwtDiscordId(req);
    if (!discordId) return res.status(401).json({ error: 'Sign in with Discord first.' });
    const [me, latestCase, banEligibility, erlcEligibility, blacklistEligibility] = await Promise.all([
      fetchDiscordUserById(discordId),
      getLatestModCase(discordId, 'ban').catch(() => null),
      appealEligibility(discordId, 'ban').catch(() => ({ ok: true })),
      (async () => {
        const verif = await Verification.findOne({ discordId }).lean().catch(() => null);
        const rbxName = await verifRobloxName(verif);
        return rbxName ? appealEligibility(discordId, 'erlc_ban', rbxName).catch(() => ({ ok: true })) : { ok: false };
      })(),
      appealEligibility(discordId, 'ticket_blacklist').catch(() => ({ ok: true })),
    ]);
    const created = snowflakeCreatedAt(discordId);
    res.json({
      discordId,
      username: me?.username || null,
      avatar: me?.avatar || null,
      accountCreatedAt: created ? created.toISOString() : null,
      latestCase,
      eligibility: { ban: banEligibility.ok !== false, erlc_ban: erlcEligibility.ok !== false, ticket_blacklist: blacklistEligibility.ok !== false },
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/appeals', rateLimit('appeal', 600000, 10, (req) => `${req.ip}|${String(req.body?.username || '').toLowerCase()}`), async (req, res) => {
  try {
    const discordId = getJwtDiscordId(req);
    if (!discordId) return res.status(401).json({ error: 'Sign in with Discord to file an appeal.' });
    const { type, robloxUsername, caseNumber, whyBanned, bannedWhen, whatWouldYouDo, statement, reportedUser } = req.body || {};
    if (!APPEAL_TYPES[type]) return res.status(400).json({ error: 'Choose what kind of appeal this is.' });
    const why = String(whyBanned || '').trim();
    const wouldDo = String(whatWouldYouDo || '').trim();
    if (why.length < 10) return res.status(400).json({ error: type === 'other' ? 'Please describe what happened (at least 10 characters).' : 'Please tell us why you were banned (at least 10 characters).' });
    if (why.length > 2000) return res.status(400).json({ error: 'Your answer is too long (max 2000 characters).' });
    if (type !== 'other' && wouldDo.length < 10) return res.status(400).json({ error: 'Please tell us what you would do if somebody else did the same (at least 10 characters).' });
    if (type === 'other' && String(reportedUser || '').trim().length < 2) return res.status(400).json({ error: 'Please tell us who you are reporting - their Discord username or user ID.' });
    if (wouldDo.length > 2000) return res.status(400).json({ error: 'Your answer is too long (max 2000 characters).' });
    const when = String(bannedWhen || '').trim().slice(0, 100) || null;
    const extra = String(statement || '').trim().slice(0, 4000);
    const appealEvidenceUrls = [...new Set((Array.isArray(req.body?.evidenceUrls) ? req.body.evidenceUrls : []).map((u) => String(u || '').trim()).filter((u) => /^https:\/\//i.test(u)).slice(0, 5))];
    const me = await fetchDiscordUserById(discordId);
    const discordUsername = me?.username || 'unknown-user';

    // One pending appeal at a time + a short cooldown after a denial, so
    // the queue can't be spammed. Approved users unbanned can re-offend
    // later - only a *pending* one blocks, plus 7 days after a denial.
    // Reports ('other') get their own pending slot and don't trigger the
    // 7-day appeal cooldown (and vice versa) - reporting a user shouldn't
    // block a real ban appeal, and a denied appeal shouldn't block a report.
    const isReport = type === 'other';
    const pending = await Appeal.findOne({ discordId, status: 'pending', type: isReport ? 'other' : { $ne: 'other' } }).lean().catch(() => null);
    if (pending) return res.status(409).json({ error: isReport ? 'You already have a user report pending review. Discord Staff will DM you the outcome - please wait for that decision before filing another.' : 'You already have an appeal pending review. Discord Staff will DM you the outcome - please wait for that decision before filing again.' });
    const lastDenied = isReport ? null : await Appeal.findOne({ discordId, status: 'denied', type: { $ne: 'other' } }).sort({ reviewedAt: -1, createdAt: -1 }).lean().catch(() => null);
    if (lastDenied) {
      const decidedAt = new Date(lastDenied.reviewedAt || lastDenied.createdAt).getTime();
      if (Date.now() - decidedAt < 7 * 24 * 60 * 60 * 1000) {
        return res.status(400).json({ error: 'Your last appeal was denied recently. Please wait 7 days from that decision before appealing again.' });
      }
    }

    const eligibility = await appealEligibility(discordId, type, robloxUsername);
    if (!eligibility.ok) return res.status(400).json({ error: eligibility.error });

    let latestModCase = type === 'other' ? null : await getLatestModCase(discordId, type).catch(() => null);
    if (type === 'erlc_ban' && robloxUsername) {
      const eb = await ErlcPunishment.findOne({ guildId: GUILD_ID, type: 'ban', status: 'active', robloxUsername: new RegExp(`^${escapeRegExp(String(robloxUsername).trim())}$`, 'i') }).sort({ timestamp: -1 }).lean().catch(() => null);
      if (eb) latestModCase = { caseId: eb.punishmentId, action: 'ban', reason: eb.reason, timestamp: eb.timestamp, moderatorId: eb.loggedById || null };
    }
    let blacklistSnapshot = null;
    if (type === 'ticket_blacklist') {
      const bl = await TicketBlacklist.findOne({ guildId: GUILD_ID, $or: [{ userId: discordId }, { discordId }] }).lean().catch(() => null);
      if (bl) blacklistSnapshot = { reason: bl.reason || null, blacklistedBy: bl.blacklistedBy || null, blacklistedAt: bl.blacklistedAt || bl.createdAt || null };
    }

    const appeal = await Appeal.create({
      guildId: GUILD_ID,
      discordId,
      discordUsername,
      discordAccountCreatedAt: snowflakeCreatedAt(discordId),
      type,
      robloxUsername: type === 'other' ? null : (String(robloxUsername || '').trim().slice(0, 64) || null),
      reportedUser: type === 'other' ? (String(reportedUser || '').trim().slice(0, 200) || null) : null,
      caseNumber: type === 'erlc_ban' ? (String(caseNumber || '').trim().slice(0, 64) || null) : (/^\d{1,8}$/.test(String(caseNumber || '').trim()) ? String(caseNumber).trim() : null),
      whyBanned: why,
      bannedWhen: when,
      whatWouldYouDo: wouldDo || null,
      statement: extra || null,
      evidenceUrls: appealEvidenceUrls,
      latestModCase,
      blacklistSnapshot,
      status: 'pending',
      logChannelId: type === 'other' ? USER_REPORTS_CHANNEL_ID : APPEAL_LOG_CHANNEL_ID,
      createdAt: new Date(),
    });
    try {
      const _logCh = type === 'other' ? USER_REPORTS_CHANNEL_ID : APPEAL_LOG_CHANNEL_ID;
      const msg = await sendChannelMessage(_logCh, { components: [appealContainer(appeal.toObject())], mentionRoles: type === 'other' ? [DISCORD_STAFF_ROLE_ID] : APPEAL_REVIEWER_ROLE_IDS });
      if (msg) { await persistFields(Appeal, appeal, { logMessageId: msg.id }); }
    } catch (e) { console.error('[Appeals] log post failed:', e.message); }
    await writeAudit(discordId, 'appeal.create', 'appeal', String(appeal._id), { type });
    res.status(201).json({ success: true, appealId: appeal._id.toString() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/appeals/mine', async (req, res) => {
  try {
    const discordId = getJwtDiscordId(req);
    if (!discordId) return res.status(401).json({ error: 'Not authenticated' });
    const rows = await Appeal.find({ discordId }).sort({ createdAt: -1 }).limit(50).lean();
    res.json(rows);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── WEBSITE SUPPORT CHATBOT ──────────────────────────────────────────────
// Little help widget ("Support" bubble). Answers basic website questions:
// uses Groq AI when GROQ_API_KEY is set on the API (same key the bot uses
// works), otherwise falls back to a built-in FAQ matcher. If it still
// can't help, it redirects the user to a human support ticket.
const SUPPORT_KB = [
  { keys: ['sign in', 'login', 'log in', 'discord login', 'cant login', "can't login", 'sign-in'], answer: "To sign in, use the \"Sign in with Discord\" button. Make sure:\n1) You're signing in with the Discord account you use for the server.\n2) Popup/redirect blockers are off for this site.\n3) You accept the Discord authorization screen.\nAfter login, staff roles are detected automatically - if you still land on the wrong page, tell support which page you see." },
  { keys: ['appeal', 'banned appeal', 'unban', 'submit appeal'], answer: "You can appeal from the Appeals page - while signed in it's in the left sidebar under Community → Appeals & User Reports (path: /appeals on this dashboard). You don't need to be in the Discord anymore, just sign in with Discord. The form types are exactly: Ban appeal, ER:LC ban appeal, Ticket blacklist appeal, and Report a Discord user (use that to report a Discord user - it goes to the Discord Staff team for review). Ban appeals: if approved, you're unbanned automatically and DM'd. One pending appeal at a time (reports have their own slot), and 7 days between a denied appeal and the next one." },
  { keys: ['banned', 'ban appeal status', 'my appeal', 'pending appeal'], answer: "Your appeal status is shown under \"Your appeals\" on the Appeals page, and you'll get a DM when Discord Staff reviews it. Reviews can take a few days - please don't file duplicates, it slows things down." },
  { keys: ['play', 'join', 'server status', 'session', 'timezone'], answer: "The Play page (in the sidebar, for server members) shows live ER:LC server status and a Quick Join link. Session times are calculated from member timezones - set yours in Personal Settings (gear icon) so we schedule sessions at good times." },
  { keys: ['afk'], answer: "Your default AFK reason is set in Personal Settings (gear icon next to your profile) under \"Default AFK reason\". /afk in Discord uses it when you don't type a reason." },
  { keys: ['ticket', 'support ticket', 'modcall', 'blacklist'], answer: "Tickets are opened from the panels in Discord. If you're ticket-blacklisted, open an appeal on the Appeals page (type: Ticket blacklist appeal). General problems that aren't appeals: open a support ticket in Discord - if you're banned and can't, submit an \"Other\" appeal describing the issue." },
  { keys: ['quota', 'shift', 'duty hours'], answer: "Shift quotas and your hours are visible to staff in Management → Quotas and on your Staff Panel. If your hours look wrong, ask in Management - quota exemptions and configs are managed in Administration → Quotas." },
  { keys: ['page', 'see', 'access', 'permission', 'role', '404', 'blank', 'error', 'not working', 'broken'], answer: "Pages are role-gated: Play is for server members, Staff/Management/Administration need the matching Discord staff roles, and Discord Staff needs Administration or the Discord Staff role. If everything looks blank, hard-refresh (Ctrl+Shift+R) and sign in again. If a specific page errors, note the page name and tell support - a screenshot helps." },
  { keys: ['partnership', 'marketplace', 'ad'], answer: "Marketplace ads are managed in Administration → Marketplace (Ownership). Partnerships you've posted via /partner are tracked in Administration → Partnerships, where you can jump straight to the ad message." },
];
const chatRateMap = new Map();
function chatRateLimited(key) {
  const now = Date.now();
  const hits = (chatRateMap.get(key) || []).filter((t) => now - t < 60000);
  if (hits.length >= 10) return true;
  hits.push(now);
  chatRateMap.set(key, hits);
  return false;
}
function kbAnswer(message) {
  const lower = message.toLowerCase();
  let best = null;
  let bestScore = 0;
  for (const entry of SUPPORT_KB) {
    let score = 0;
    for (const k of entry.keys) if (lower.includes(k)) score += k.length > 6 ? 2 : 1;
    if (score > bestScore) { bestScore = score; best = entry; }
  }
  return bestScore >= 2 ? best.answer : null;
}
async function officialAppealsLink() {
  const fromEnv = sitePageUrl('/appeals');
  if (fromEnv) return fromEnv;
  try { const cfg = await banRequestConfig(); if (cfg?.appealUrl) return cfg.appealUrl; } catch {}
  return 'https://appeal.gg/BgPTxgPsPd';
}
function chatReplyHasInventedUrl(text, allowedUrl) {
  if (!text || !allowedUrl) return false;
  const urls = String(text).match(/https?:\/\/[^\s`<>\])]+/g) || [];
  return urls.some((u) => u.replace(/[.。,]+$/, '') !== allowedUrl);
}
async function aiChatAnswer(message, history, appealsUrl) {
  const key = process.env.GROQ_API_KEY;
  if (!key) return null;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 9000);
  try {
    const appealsFact = appealsUrl ? `Official appeals link (use exactly this if you give a direct link): ${appealsUrl}` : 'No configured appeals URL is available right now; refer only to the in-dashboard Appeals page and do not invent a domain.';
    const system = [
      'You are the friendly help assistant for the AKSRP (Arkansas State Roleplay) Discord server website/dashboard. Answer ONLY basic questions about using this website: signing in with Discord, the Appeals page, the Play page (ER:LC server status/quick join), Personal Settings (timezone, default AFK reason), tickets, and general page access/roles. Keep answers short (2-5 sentences), steps numbered when helpful.',
      'GROUNDING RULES (strict): Do not invent/guess URLs, domains, page names, sidebar/menu locations, button labels, form fields, appeal types, counts, times, or features. Only state facts listed below. Never output a full URL/domain unless it is the official appeals link listed below. If a detail is not listed, say you cannot verify that and direct the user to a human support ticket - or, if banned and unable to access Discord, to a "Report a Discord user" submission describing the problem.',
      'FACTS YOU MAY USE:',
      `- Appeals are filed on this dashboard at the /appeals path. ${appealsFact}`,
      '- While signed in, Appeals is in the LEFT SIDEBAR under the Community section, labelled "Appeals & User Reports" (not a top navigation bar).',
      '- The appeal/report form types are exactly: Ban appeal; ER:LC ban appeal; Ticket blacklist appeal; Report a Discord user (for reporting a Discord user to the Discord Staff team). There is NO Kick appeal type, NO Mute appeal type, and NO "Something else" type. For rule-breaking users, tell the user to choose "Report a Discord user" and describe what happened.',
      '- Banned users do not need to be in the Discord to appeal; signing in with Discord is enough. Ban appeal approved = unbanned automatically and DM\'d. One pending appeal at a time; 7 days after a denial before filing again.',
      '- Play is in the left sidebar labelled "Play" for server members and shows ER:LC status/quick join. Personal Settings is the gear icon by the profile in the sidebar bottom.',
      'Never invent staff-only information, never discuss moderation decisions, punishments, or specific users. If the question is about a specific punishment/appeal outcome or anything outside basic website help, use the cannot-verify/support-ticket direction above.',
    ].join('\n');
    const msgs = [{ role: 'system', content: system }];
    for (const h of (Array.isArray(history) ? history.slice(-6) : [])) {
      if (h && (h.role === 'user' || h.role === 'assistant') && typeof h.content === 'string') msgs.push({ role: h.role, content: h.content.slice(0, 1000) });
    }
    msgs.push({ role: 'user', content: message });
    const r = await fetch('https://api.groq.com/openai/v1/chat/completions', {
      method: 'POST',
      signal: controller.signal,
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${key}` },
      body: JSON.stringify({ model: process.env.GROQ_MODEL || 'openai/gpt-oss-120b', max_tokens: 400, messages: msgs }),
    });
    if (!r.ok) return null;
    const data = await r.json();
    return data.choices?.[0]?.message?.content?.trim() || null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}
app.post('/api/chat/support', rateLimit('chat', 60000, 30), async (req, res) => {
  try {
    const discordId = getJwtDiscordId(req);
    if (!discordId) return res.status(401).json({ error: 'Sign in first.' });
    if (chatRateLimited(discordId)) return res.status(429).json({ error: 'You are sending messages too quickly - wait a moment and try again.' });
    const message = String(req.body?.message || '').trim().slice(0, 500);
    if (!message) return res.status(400).json({ error: 'Ask a question first.' });
    const appealsUrl = await officialAppealsLink().catch(() => sitePageUrl('/appeals') || 'https://appeal.gg/BgPTxgPsPd');
    const aiRaw = await aiChatAnswer(message, req.body?.history, appealsUrl).catch(() => null);
    const ai = aiRaw && !chatReplyHasInventedUrl(aiRaw, appealsUrl) ? aiRaw : null;
    if (ai) return res.json({ reply: ai, source: 'ai' });
    const kb = kbAnswer(message);
    if (kb) return res.json({ reply: kb, source: 'faq' });
    return res.json({
      reply: "I couldn't figure that one out - sorry! A human can help:\n• In the Discord server: open a support ticket (ticket panels / #support).\n• Banned and can't get in? Submit an appeal on the Appeals page with type \"Other\" and describe the problem - Discord Staff will pick it up.\nPlease include a screenshot of the error/page if you can.",
      source: 'support-redirect',
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/discord-staff/appeals', requireDiscordStaff, async (req, res) => {
  try {
    const status = String(req.query.status || 'pending');
    const filter = { guildId: GUILD_ID };
    if (['pending', 'approved', 'denied'].includes(status)) filter.status = status;
    const rows = await Appeal.find(filter).sort({ createdAt: -1 }).limit(100).lean();
    const [cPending, cApproved, cDenied] = await Promise.all([
      Appeal.countDocuments({ guildId: GUILD_ID, status: 'pending' }).catch(() => 0),
      Appeal.countDocuments({ guildId: GUILD_ID, status: 'approved' }).catch(() => 0),
      Appeal.countDocuments({ guildId: GUILD_ID, status: 'denied' }).catch(() => 0),
    ]).catch(() => [0, 0, 0]);
    const _isOwner = req.userId === (await getGuildOwnerId().catch(() => null));
    res.json({ appeals: rows, counts: { pending: cPending, approved: cApproved, denied: cDenied, total: cPending + cApproved + cDenied }, canReviewAppeals: _isOwner || discordStaffTierFlags(req.memberRoles, req.userId).canReviewAppeals, canReviewErlcAppeals: _isOwner || discordStaffTierFlags(req.memberRoles, req.userId).canReviewAppeals || await userHighRankAccess(req.userId).catch(() => false) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Resolve a free-text "reported user" (@name, name, ID or <@id> mention)
// to a Discord user ID via guild member search. Exact match only.
async function resolveReportedUserId(raw) {
  const v = String(raw || '').trim();
  const direct = v.match(/^<@!?(\d{17,20})>$/) || v.match(/^(\d{17,20})$/);
  if (direct) return direct[1];
  const uname = v.replace(/^@+/, '').trim().toLowerCase().slice(0, 32);
  if (!uname) return null;
  try {
    const res = await discordRest('GET', `/guilds/${GUILD_ID}/members/search?query=${encodeURIComponent(uname)}&limit=10`);
    const list = Array.isArray(res) ? res : (res?.members || []);
    const hit = list.find((m) => { const u = m?.user || {}; return String(u.username || '').toLowerCase() === uname || String(u.global_name || '').toLowerCase() === uname; });
    if (hit?.user?.id) return String(hit.user.id);
  } catch {}
  return null;
}
app.patch('/api/discord-staff/appeals/:id', requireDiscordStaff, async (req, res) => {
  try {
    const _isOwner = req.userId === (await getGuildOwnerId().catch(() => null));
    const _canReview = _isOwner || discordStaffTierFlags(req.memberRoles, req.userId).canReviewAppeals;
    // ER:LC ban appeals may also be decided by High Rank+ (they own
    // ER:LC bans); everything else stays reviewer-roles-only.
    const _peek = await Appeal.findOne({ _id: req.params.id, guildId: GUILD_ID }).select('type').lean().catch(() => null);
    const _canErlc = _peek?.type === 'erlc_ban' && await userHighRankAccess(req.userId).catch(() => false);
    if (!_canReview && !_canErlc) {
      return res.status(403).json({ error: 'Only Ownership and the appeal reviewer roles can approve or deny appeals.' });
    }
    const status = String(req.body?.status || '');
    if (!['approved', 'denied'].includes(status)) return res.status(400).json({ error: 'Status must be approved or denied.' });
    // Approving a user report applies the chosen punishment (bot token +
    // a real ModCase punishment log) - see effects below.
    const reportPunishment = _peek?.type === 'other' && status === 'approved' ? String(req.body?.punishment || 'warn') : null;
    if (reportPunishment && !['warn', 'timeout', 'kick', 'ban'].includes(reportPunishment)) return res.status(400).json({ error: 'Punishment must be warn, timeout, kick or ban.' });
    const punishmentDurationMs = Math.min(Math.max(parseInt(req.body?.durationMs, 10) || 86400000, 60000), 28 * 24 * 60 * 60 * 1000);
    // Atomic pending→decided claim (same pattern as the bot handler), so
    // a web deny + Discord deny at the same time can't double-decide or
    // silently overwrite each other.
    const appeal = await Appeal.findOneAndUpdate(
      { _id: req.params.id, guildId: GUILD_ID, status: 'pending' },
      { $set: { status, reviewedBy: req.userId, reviewedAt: new Date(), reviewNote: String(req.body?.note || '').trim().slice(0, 1000) || null } },
      { new: true },
    );
    if (!appeal) {
      const existing = await Appeal.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
      if (!existing) return res.status(404).json({ error: 'Appeal not found' });
      return res.status(409).json({ error: `This appeal was already ${existing.status}${existing.reviewedBy ? ` (by <@${existing.reviewedBy}>)` : ''}.` });
    }

    const effects = [];
    if (status === 'approved' && appeal.type === 'ban') {
      await discordRest('DELETE', `/guilds/${GUILD_ID}/bans/${appeal.discordId}`).then(() => effects.push('unbanned')).catch(() => {});
      // Remove the ban record entirely (ModCase + ER:LC ban docs).
      const caseKey = appeal.caseNumber || appeal.latestModCase?.caseId;
      if (caseKey) {
        const del = await ModCase.deleteOne({ caseId: String(caseKey) }).catch(() => null);
        if (del?.deletedCount) effects.push('ban record removed');
      }
      if (appeal.robloxUsername) {
        const del2 = await ErlcPunishment.deleteMany({ guildId: GUILD_ID, robloxUsername: appeal.robloxUsername, type: 'ban' }).catch(() => null);
        if (del2?.deletedCount && !effects.includes('ban record removed')) effects.push('ban record removed');
      }
    }
    if (status === 'approved' && appeal.type === 'erlc_ban') {
      // Lift the in-game ER:LC ban and remove its record.
      if (appeal.robloxUsername) {
        const r = await runErlcCommand(`:unban ${appeal.robloxUsername}`).catch(() => null);
        if (r?.ok) effects.push('ER:LC unbanned');
        const del = await ErlcPunishment.deleteMany({ guildId: GUILD_ID, robloxUsername: appeal.robloxUsername, type: 'ban' }).catch(() => null);
        if (del?.deletedCount) effects.push('ban record removed');
      }
      const caseKey = appeal.caseNumber || appeal.latestModCase?.caseId;
      if (caseKey && !String(caseKey).startsWith('PUN')) {
        const del = await ModCase.deleteOne({ caseId: String(caseKey) }).catch(() => null);
        if (del?.deletedCount && !effects.includes('ban record removed')) effects.push('ban record removed');
      }
    }
    if (status === 'approved' && appeal.type === 'kick') {
      const caseKey = appeal.caseNumber || appeal.latestModCase?.caseId;
      if (caseKey) {
        const del = await ModCase.deleteOne({ caseId: String(caseKey) }).catch(() => null);
        if (del?.deletedCount) effects.push('kick record removed');
      }
    }
    if (status === 'approved' && appeal.type === 'ticket_blacklist') {
      await TicketBlacklist.deleteOne({ guildId: GUILD_ID, $or: [{ userId: appeal.discordId }, { discordId: appeal.discordId }] }).then(() => effects.push('blacklist removed')).catch(() => {});
    }
    if (status === 'approved' && appeal.type === 'other' && reportPunishment) {
      const targetId = await resolveReportedUserId(appeal.reportedUser).catch(() => null);
      if (!targetId) {
        effects.push('reported user not found on Discord - punishment not applied');
      } else {
        const pun = reportPunishment;
        const reason = `User report approved: ${String(appeal.whyBanned || '').trim().slice(0, 300) || 'No details provided'}`;
        const durLabel = punishmentDurationMs % 86400000 === 0 ? `${punishmentDurationMs / 86400000}d` : `${Math.round(punishmentDurationMs / 3600000)}h`;
        // DM first (bot parity: notice before the action lands where possible)
        const dmText = pun === 'warn'
          ? `### You have been warned\n**Reason:** ${reason}`
          : pun === 'timeout'
            ? `### You have been timed out\n**Duration:** ${durLabel}\n**Reason:** ${reason}`
            : pun === 'kick'
              ? `### You have been kicked\n**Reason:** ${reason}`
              : `### You have been banned\n**Reason:** ${reason}`;
        await sendDM(targetId, { components: [C.container(C.text(dmText.slice(0, 3900)))] }).catch(() => null);
        let applied = pun === 'warn';
        try {
          if (pun === 'timeout') { await discordRest('PATCH', `/guilds/${GUILD_ID}/members/${targetId}`, { communication_disabled_until: new Date(Date.now() + punishmentDurationMs).toISOString() }); applied = true; }
          else if (pun === 'kick') { await discordRest('DELETE', `/guilds/${GUILD_ID}/members/${targetId}`); applied = true; }
          else if (pun === 'ban') { await discordRest('PUT', `/guilds/${GUILD_ID}/bans/${targetId}`, { delete_message_seconds: 0, reason: reason.slice(0, 500) }); applied = true; }
        } catch (e) { console.error('[Appeals] report punishment failed:', e.message); }
        // Real punishment log - same ModCase shape the bot writes, so it
        // shows in mod history / Recent Discord Moderations everywhere.
        const caseId = `${{ warn: 'WARN', timeout: 'TIMEOUT', kick: 'KICK', ban: 'BAN' }[pun]}-${Math.random().toString(36).substring(2, 7).toUpperCase()}`;
        const caseDoc = await ModCase.create({ guildId: GUILD_ID, userId: targetId, caseId, moderatorId: req.userId, action: pun, reason, timestamp: new Date() }).catch((e) => { console.error('[Appeals] ModCase create failed:', e.message); return null; });
        try {
          const logLines = [
            `## User Report ${pun === 'warn' ? 'Warning' : pun[0].toUpperCase() + pun.slice(1)}`,
            `**Reported user:** <@${targetId}>`,
            `**Reported as:** ${appeal.reportedUser || 'unknown'}`,
            `**Reported by:** <@${appeal.discordId}> (${appeal.discordUsername})`,
            `**Actioned by:** <@${req.userId}>`,
            `**Case:** \`${caseId}\`${caseDoc ? '' : ' (not saved)'}`,
            '',
            `> ${reason}`,
          ];
          await sendChannelMessage(USER_REPORTS_CHANNEL_ID, { components: [C.container(C.text(logLines.join('\n').slice(0, 3900)))] }).catch(() => null);
        } catch {}
        effects.push(applied ? `${pun} applied to <@${targetId}>${caseDoc ? ` (case ${caseId})` : ''}` : `could not apply ${pun} to <@${targetId}>`);
        if (caseDoc && !applied) effects.push('logged in mod history');
      }
    }

    if (appeal.logChannelId && appeal.logMessageId) {
      await editChannelMessage(appeal.logChannelId, appeal.logMessageId, { components: [appealContainer(appeal.toObject())] }).catch(() => {});
    }
    const isReport = appeal.type === 'other';
    const dmLines = [
      isReport
        ? (status === 'approved' ? '### Report actioned' : '### Report dismissed')
        : (status === 'approved' ? '### Appeal approved' : '### Appeal denied'),
      isReport
        ? (status === 'approved' ? 'Thanks for reporting - Discord Staff reviewed your report and took action.' : 'Discord Staff reviewed your report and closed it without action.')
        : (status === 'approved' ? 'Your appeal was approved by the Discord Staff team.' : 'Your appeal was reviewed and denied by the Discord Staff team.'),
      ...(effects.length ? [`Action taken: ${effects.join(', ')}.`] : []),
      ...(appeal.reviewNote ? [`Note from staff: ${appeal.reviewNote}`] : []),
      '',
      isReport ? 'You can view your reports any time on the dashboard.' : 'You can view your appeals any time on the dashboard.',
    ];
    const dmParts = [C.text(dmLines.join('\n'))];
    const appealsUrl = sitePageUrl('/appeals');
    if (appealsUrl) dmParts.push(C.actionRow(C.button({ label: isReport ? 'View my reports' : 'View my appeals', style: C.BTN_STYLE.LINK, url: appealsUrl })));
    // Respect the appellant/reporter's DM preference (Personal Settings)
    const _dmPref = await UserPreference.findOne({ discordId: appeal.discordId }).lean().catch(() => null);
    if (_dmPref?.dmOnOutcome !== false) await sendDM(appeal.discordId, { components: [C.container(...dmParts)] }).catch(() => {});

    await writeAudit(req.userId, 'appeal.review', 'appeal', String(appeal._id), { status, type: appeal.type, effects });
    res.json({ success: true, appeal, effects });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/discord-staff/moderations', requireDiscordStaff, async (req, res) => {
  try {
    const out = [];
    let auditError = null;
    const auditUsers = new Map();
    // Discord audit log (needs the bot's View Audit Log permission).
    // Types: 23 = member ban add, 24 = member ban remove, 25 = member kick,
    // 20 = member update (timeouts show as communication_disabled_until).
    try {
      const qs = [23, 24, 25, 20].map((t) => `action_type=${t}`).join('&');
      const data = await discordRest('GET', `/guilds/${GUILD_ID}/audit-logs?limit=100&${qs}`);
      for (const u of data?.users || []) if (u?.id) auditUsers.set(u.id, u.global_name || u.username);
      for (const e of data?.audit_log_entries || []) {
        let kind = null;
        if (e.action_type === 23) kind = 'ban';
        else if (e.action_type === 24) kind = 'unban';
        else if (e.action_type === 25) kind = 'kick';
        else if (e.action_type === 20) {
          const ch = (e.changes || []).find((c) => c.key === 'communication_disabled_until');
          if (!ch) continue;
          kind = ch.new_value ? 'timeout' : 'timeout_removed';
        }
        if (!kind) continue;
        const atMs = e.id ? Number((BigInt(e.id) >> 22n) + 1420070400000n) : 0;
        out.push({ id: String(e.id), source: 'audit', action: kind, reason: e.reason || null, targetId: e.target_id, executorId: e.user_id, at: atMs ? new Date(atMs).toISOString() : null, _ts: atMs });
      }
    } catch (err) { auditError = err.message; }
    // Bot ModCase records merged in (and used as fallback when the audit
    // log is unavailable): /ban, unban, kicks and bot timeouts write these.
    try {
      const cases = await ModCase.find({ action: { $in: ['ban', 'unban', 'kick', 'timeout', 'timeout-remove', 'timeout_removed'] } }).sort({ timestamp: -1 }).limit(50).lean();
      for (const c of cases) {
        const kind = (c.action === 'timeout-remove' || c.action === 'timeout_removed') ? 'timeout_removed' : c.action;
        const ts = c.timestamp ? new Date(c.timestamp).getTime() : 0;
        const dupe = out.some((r) => r.targetId === c.userId && r.action === kind && ts && Math.abs((r._ts || 0) - ts) < 180000);
        if (dupe) continue;
        out.push({ id: `case-${c._id}`, source: 'bot', action: kind, reason: c.reason || null, targetId: c.userId, executorId: c.moderatorId || null, at: c.timestamp ? new Date(c.timestamp).toISOString() : null, _ts: ts });
      }
    } catch {}
    if (!out.length && auditError) return res.status(502).json({ error: `Discord audit log unavailable: ${auditError}` });
    out.sort((a, b) => (b._ts || 0) - (a._ts || 0));
    const nameCache = new Map(auditUsers);
    const nameFor = async (id) => {
      if (!id || id === GUILD_ID) return 'Discord';
      if (nameCache.has(id)) return nameCache.get(id);
      let name = id;
      try {
        const r = await fetch(`${DISCORD_API}/users/${id}`, { headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` } });
        if (r.ok) name = (await r.json()).username || id;
      } catch {}
      nameCache.set(id, name);
      return name;
    };
    const rows = out.slice(0, 50);
    const needIds = [...new Set(rows.flatMap((r) => [r.targetId, r.executorId]).filter((id) => id && id !== GUILD_ID && !nameCache.has(id)))];
    for (let i = 0; i < needIds.length; i += 25) {
      await Promise.all(needIds.slice(i, i + 25).map((id) => nameFor(id))).catch(() => null);
    }
    for (const row of rows) {
      row.targetName = !row.targetId ? null : row.targetId === GUILD_ID ? 'Discord' : (nameCache.get(row.targetId) || row.targetId);
      row.executorName = !row.executorId ? null : row.executorId === GUILD_ID ? 'Discord' : (nameCache.get(row.executorId) || row.executorId);
      delete row._ts;
    }
    res.json(rows);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Discord Staff: user lookup - one card with everything staff need before
// deciding an appeal or acting: Discord account + membership/roles, bot
// mod-case history, prior appeals, ticket-blacklist and active ER:LC ban.
app.get('/api/discord-staff/lookup', requireDiscordStaff, async (req, res) => {
  try {
    const userId = String(req.query.userId || '').trim().replace(/^<@!?/, '').replace(/>$/, '').trim();
    if (!/^\d{17,20}$/.test(userId)) return res.status(400).json({ error: 'Enter a valid Discord user ID (or paste a mention like <@123...>).' });
    const [me, member, modCases, appealRows, blacklist, verification, messageStats] = await Promise.all([
      fetchDiscordUserById(userId).catch(() => null),
      discordRest('GET', `/guilds/${GUILD_ID}/members/${userId}`).catch(() => null),
      ModCase.find({ guildId: GUILD_ID, userId }).sort({ timestamp: -1 }).limit(25).select('caseId action reason moderatorId timestamp').lean().catch(() => []),
      Appeal.find({ discordId: userId }).sort({ createdAt: -1 }).limit(10).select('type status caseNumber createdAt reviewedAt').lean().catch(() => []),
      TicketBlacklist.findOne({ guildId: GUILD_ID, $or: [{ userId }, { discordId: userId }] }).lean().catch(() => null),
      Verification.findOne({ discordId: userId }).select('robloxId robloxUsername verifiedAt').lean().catch(() => null),
      MessageStats.findOne({ userId, guildId: GUILD_ID }).select('count').lean().catch(() => null),
    ]);
    let roleNames = [];
    if (member && Array.isArray(member.roles) && member.roles.length) {
      const rolesMap = await guildRolesMap().catch(() => new Map());
      roleNames = member.roles.map((id) => rolesMap.get(id)?.name).filter(Boolean);
    }
    // Bot Verification docs are { discordId, robloxId, verifiedAt } only -
    // no guildId, no robloxUsername. Resolve the name from the ID instead.
    if (verification?.robloxId) await robloxNamesForIds([verification.robloxId]).catch(() => null);
    const linkedRobloxUsername = verification ? (_robloxNameCache.get(String(verification.robloxId)) || verification.robloxUsername || null) : null;
    let erlcBans = [];
    if (linkedRobloxUsername) {
      erlcBans = await ErlcPunishment.find({ guildId: GUILD_ID, type: 'ban', status: 'active', robloxUsername: new RegExp(`^${escapeRegExp(String(linkedRobloxUsername).trim())}$`, 'i') }).select('punishmentId reason loggedById timestamp').lean().catch(() => []);
    }
    res.json({
      userId,
      accountCreatedAt: snowflakeCreatedAt(userId),
      user: me ? { username: me.username || null, globalName: me.global_name || null, avatar: me.avatar || null, bot: !!me.bot } : null,
      member: member ? { inGuild: true, joinedAt: member.joined_at || null, roleNames } : { inGuild: false },
      isDiscordStaff: !!(member && Array.isArray(member.roles) && dsIsDivisionMember(member.roles)),
      messageCount: Number(messageStats?.count) || 0,
      modCases: (modCases || []).map((c) => ({ caseId: c.caseId, action: c.action, reason: c.reason || '', moderatorId: c.moderatorId || null, timestamp: c.timestamp || null })),
      appeals: (appealRows || []).map((a) => ({ _id: String(a._id), type: a.type, status: a.status, caseNumber: a.caseNumber || null, createdAt: a.createdAt || null, reviewedAt: a.reviewedAt || null })),
      blacklist: blacklist ? { reason: blacklist.reason || null, blacklistedBy: blacklist.blacklistedBy || null, at: blacklist.createdAt || blacklist.blacklistedAt || null } : null,
      verification: verification ? { robloxId: verification.robloxId || null, robloxUsername: linkedRobloxUsername } : null,
      erlcBans: (erlcBans || []).map((b) => ({ punishmentId: b.punishmentId, reason: b.reason || '', loggedById: b.loggedById || null, timestamp: b.timestamp || null })),
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── Discord Staff infractions, promotions & ban requests ───
// Mirrors of the normal staff systems for the Discord Staff division:
// same infraction types/rules and promotion mechanics (7-day cooldown,
// role swap), but banner-less embeds posted to the Discord Staff log
// channel, records kept in their own collections, and the log living
// on the website. Ban requests mirror the bot's /ban-request pipeline
// (ModCase action 'ban-request' + the request channel embed): reviewer
// roles approve (DM with the appeals link first, then the ban) or deny
// (case removed, bot parity) and the Discord embed is edited to match.
const DS_LOG_CHANNEL_ID = process.env.DISCORD_STAFF_LOG_CHANNEL_ID || '1488880095358881963';
const DiscordStaffInfraction = mongoose.model('DiscordStaffInfraction', new mongoose.Schema({}, { strict: false }));
const DiscordStaffPromotion = mongoose.model('DiscordStaffPromotion', new mongoose.Schema({}, { strict: false }));
const DsInfractionCounter = mongoose.model('DsInfractionCounter', new mongoose.Schema({}, { strict: false })); // own DC- sequence for Discord Staff cases
// DS_DIVISION_ROLE_IDS is defined with the Discord Staff rank ladder
// near DISCORD_STAFF_ROLE_ID above (team role + full Manager→Helper ladder).

async function requireDiscordStaffManager(req, res, next) {
  try {
    const roles = req.memberRoles || await getMemberRoleIds(req.userId).catch(() => []);
    req.memberRoles = roles;
    if (!discordStaffTierFlags(roles, req.userId).canManageDiscordStaff) {
      return res.status(403).json({ error: 'Discord Staff high ranks (appeal reviewers), Administration or Ownership only.' });
    }
    req.userRole = getRoleFromMember({ roles, user: { id: req.userId } }) || req.userRole;
    req.role = req.userRole;
    return next();
  } catch (err) { return res.status(500).json({ error: err.message }); }
}
async function requireBanRequestReviewer(req, res, next) {
  const roles = req.memberRoles || await getMemberRoleIds(req.userId).catch(() => []);
  if (discordStaffTierFlags(roles, req.userId).canReviewAppeals) return next();
  return res.status(403).json({ error: 'Only Discord Staff high ranks (appeal reviewers) and Ownership can review ban requests.' });
}
// Banner-less announcement container for the Discord Staff channel:
// same text/buttons as the staff announcement, plus spoilered evidence.
function dsInfractionContainer(doc, avatarUrl) {
  const base = buildInfractionAnnouncement(doc, avatarUrl, { top: null, bottom: null }, {
    heading: 'Discord Staff Infraction',
    casePrefix: 'DC',
    teamLabel: 'Discord Staff Team',
    investigationText: '> Your Discord Staff permissions are suspended while this investigation is active. A Discord Staff high rank will contact you about the case.',
  });
  const evidence = [...new Set([infractionEvidenceRef(doc), ...(Array.isArray(doc.evidenceUrls) ? doc.evidenceUrls : [])].filter(Boolean))].slice(0, 5);
  if (!evidence.length) return base;
  // Discord Staff evidence files are stored on the dashboard only (data
  // URLs) and must never be posted to Discord - only external http(s)
  // proof links go into the log/DM media gallery.
  const webEvidence = evidence.filter((u) => /^https?:\/\//i.test(u));
  if (!webEvidence.length) return C.container(...base.components, C.separator(), C.text('-# Evidence is attached to this case on the dashboard (not posted to Discord).'));
  return C.container(...base.components, C.separator(), C.mediaGallery(webEvidence.map((u) => ({ url: u, spoiler: true }))));
}
const dsCaseLabel = (n) => `DC-${n}`;
async function nextDsInfractionCaseNumber() {
  // Discord Staff cases use their OWN sequence (DC-1, DC-2, ...), separate
  // from the guild-wide staff infraction counter. First run renumbers the
  // existing Discord Staff cases to a clean 1..N in creation order (they
  // previously shared the staff sequence) and seeds the DC counter at N.
  let counter = await DsInfractionCounter.findOne({ guildId: GUILD_ID }).lean().catch(() => null);
  if (!counter) {
    const docs = await DiscordStaffInfraction.find({ guildId: GUILD_ID }).sort({ createdAt: 1, _id: 1 }).select('_id caseNumber').lean().catch(() => []);
    for (let i = 0; i < docs.length; i++) {
      if (docs[i].caseNumber !== i + 1) await DiscordStaffInfraction.updateOne({ _id: docs[i]._id }, { $set: { caseNumber: i + 1 } }).catch(() => {});
    }
    try { counter = await DsInfractionCounter.create({ guildId: GUILD_ID, seq: docs.length }); }
    catch { counter = await DsInfractionCounter.findOne({ guildId: GUILD_ID }).lean().catch(() => null); }
    if (!counter) { // fallback: never block infractions on counter trouble
      const c = await InfractionCounter.findOneAndUpdate({ guildId: GUILD_ID }, { $inc: { seq: 1 } }, { upsert: true, new: true });
      return c.seq;
    }
  }
  const updated = await DsInfractionCounter.findOneAndUpdate({ guildId: GUILD_ID }, { $inc: { seq: 1 } }, { new: true });
  return updated.seq;
}
async function dsRestoreStrippedRoles(doc) {
  if (!Array.isArray(doc.savedRoleIds) || !doc.savedRoleIds.length) return false;
  const remainingDoc = await DiscordStaffInfraction.findOne({
    guildId: GUILD_ID, userId: doc.userId, _id: { $ne: doc._id },
    type: { $in: INFRACTION_STRIP_TYPES }, status: 'active',
  }).sort({ createdAt: 1 }).lean().catch(() => null);
  if (remainingDoc) {
    const merged = [...new Set([...(remainingDoc.savedRoleIds || []), ...doc.savedRoleIds])];
    await DiscordStaffInfraction.findByIdAndUpdate(remainingDoc._id, { $set: { savedRoleIds: merged } }).catch(() => {});
    return false;
  }
  for (const roleId of doc.savedRoleIds) {
    await addRole(doc.userId, roleId, `Discord Staff ${doc.type} ended - Case ${dsCaseLabel(doc.caseNumber)}`).catch(() => {});
  }
  return true;
}
async function refreshDsInfractionEmbed(plain) {
  try {
    if (plain.announcementChannelId && plain.announcementMessageId) {
      const avatarUrl = await getDiscordAvatarUrl(plain.userId).catch(() => null);
      await editChannelMessage(plain.announcementChannelId, plain.announcementMessageId, { components: [dsInfractionContainer(plain, avatarUrl)] }).catch(() => {});
    }
  } catch {}
}
let _dsExpiryRunning = false;
async function completeExpiredDsSuspensions() {
  if (_dsExpiryRunning) return;
  _dsExpiryRunning = true;
  try {
    const expired = await DiscordStaffInfraction.find({
      guildId: GUILD_ID, type: 'suspension', status: 'active', endsAt: { $lt: new Date() },
    }).lean().catch(() => []);
    for (const row of expired || []) {
      const claimed = await DiscordStaffInfraction.findOneAndUpdate(
        { _id: row._id, status: 'active' },
        { $set: { status: 'completed', endedAt: new Date(), endedById: 'system' } },
        { new: true },
      ).catch(() => null);
      if (!claimed) continue;
      await dsRestoreStrippedRoles(claimed).catch(() => {});
      await refreshDsInfractionEmbed(claimed.toObject ? claimed.toObject() : claimed).catch(() => {});
      await writeAudit('system', 'discordstaff.infraction.end', 'infraction', String(claimed._id), { status: 'completed', auto: true }).catch(() => {});
    }
  } finally { _dsExpiryRunning = false; }
}
app.get('/api/discord-staff/infractions', requireDiscordStaff, async (req, res) => {
  try {
    await completeExpiredDsSuspensions().catch(() => {});
    const rows = await DiscordStaffInfraction.find({ guildId: GUILD_ID }).sort({ createdAt: -1 }).limit(200).lean().catch(() => []);
    const ids = [...new Set((rows || []).flatMap((r) => [r.userId, r.issuedById]).filter(Boolean))];
    await Promise.all(ids.map((id) => discordUsernameFor(id))).catch(() => {});
    const byType = {};
    const stats = { total: (rows || []).length, active: 0, completed: 0, lifted: 0, voided: 0, byType };
    for (const r of rows || []) { if (stats[r.status] !== undefined) stats[r.status]++; byType[r.type] = (byType[r.type] || 0) + 1; }
    res.json({
      infractions: (rows || []).map((r) => ({ ...r, userName: _discordNameCache.get(String(r.userId)) || null, issuerName: _discordNameCache.get(String(r.issuedById)) || null })),
      stats,
      canManage: discordStaffTierFlags(req.memberRoles || [], req.userId).canManageDiscordStaff,
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/discord-staff/infractions', requireDiscordStaff, requireDiscordStaffManager, async (req, res) => {
  try {
    const { staffId, type, reason, durationDays, evidenceUrls } = req.body || {};
    if (!/^\d{17,20}$/.test(String(staffId || ''))) return res.status(400).json({ error: 'Select a Discord Staff member first.' });
    if (!INFRACTION_TYPES[type]) return res.status(400).json({ error: 'Invalid infraction type.' });
    if (!String(reason || '').trim()) return res.status(400).json({ error: 'A reason is required.' });
    const targetRoleIds = await fetchMemberRoleIds(String(staffId)).catch(() => []);
    if (!dsIsDivisionMember(targetRoleIds)) return res.status(400).json({ error: 'That user is not on the Discord Staff roster. Only the Discord Staff team role and the Manager → Helper rank ladder can receive Discord Staff infractions.' });
    await completeExpiredDsSuspensions().catch(() => {});
    let durationMs = null; let endsAt = null;
    if (type === 'suspension') {
      const days = Math.min(30, Math.max(1, parseInt(durationDays, 10) || 3));
      durationMs = days * 24 * 60 * 60 * 1000;
      endsAt = new Date(Date.now() + durationMs);
    }
    // Same rules as normal staff infractions: one active investigation /
    // suspension per member at a time.
    if (type === 'investigation') {
      const existing = await DiscordStaffInfraction.findOne({ guildId: GUILD_ID, userId: String(staffId), type: 'investigation', status: 'active' }).lean().catch(() => null);
      if (existing) return res.status(400).json({ error: `They're already under investigation (Case ${dsCaseLabel(existing.caseNumber)}).` });
    }
    if (type === 'suspension') {
      const existing = await DiscordStaffInfraction.findOne({ guildId: GUILD_ID, userId: String(staffId), type: 'suspension', status: 'active' }).lean().catch(() => null);
      if (existing) return res.status(400).json({ error: `They're already suspended (Case ${dsCaseLabel(existing.caseNumber)}).` });
    }
    // Demotion parity with normal staff infractions, on the Discord
    // Staff ladder: a real ladder rank below their current one, and no
    // demotions while suspended/under investigation.
    let demotionInfo = null;
    if (type === 'demotion') {
      const newRankId = String(req.body?.newRankId || '');
      const newIndex = DS_RANK_LADDER.findIndex((x) => x.id === newRankId);
      const newEntry = newIndex >= 0 ? DS_RANK_LADDER[newIndex] : null;
      if (!newEntry) return res.status(400).json({ error: 'Choose a valid Discord Staff rank for the demotion.' });
      const activeStrip = await DiscordStaffInfraction.findOne({ guildId: GUILD_ID, userId: String(staffId), type: { $in: INFRACTION_STRIP_TYPES }, status: 'active' }).lean().catch(() => null);
      if (activeStrip) return res.status(400).json({ error: 'They have an active suspension or investigation. End it before changing their rank.' });
      const oldEntry = dsLadderRankForRoles(targetRoleIds);
      if (!oldEntry) return res.status(400).json({ error: 'That Discord Staff member has no current rank to demote.' });
      const oldIndex = DS_RANK_LADDER.findIndex((x) => x.id === oldEntry.id);
      if (newIndex <= oldIndex) return res.status(400).json({ error: `The new rank must be below their current rank (${oldEntry.name}).` });
      demotionInfo = { oldEntry, newEntry };
    }
    const evUrls = Array.isArray(evidenceUrls) ? evidenceUrls.filter((u) => typeof u === 'string' && u.trim()).slice(0, 5) : [];
    if (evUrls.reduce((a, u) => a + u.length, 0) > 12 * 1024 * 1024) return res.status(400).json({ error: 'Those evidence files are too large to store on the dashboard (Discord Staff evidence is never uploaded to Discord). Use smaller screenshots (2MB each) or paste external links.' });
    const caseNumber = await nextDsInfractionCaseNumber();
    const typeNumber = (await DiscordStaffInfraction.countDocuments({
      guildId: GUILD_ID, userId: String(staffId), type, status: { $ne: 'voided' },
    })) + 1;
    const now = new Date();
    let doc = await DiscordStaffInfraction.create({
      guildId: GUILD_ID, division: 'discordstaff', caseNumber,
      userId: String(staffId), issuedById: req.userId, type, typeNumber, status: 'active',
      reason: String(reason).trim().slice(0, 2000), durationMs, endsAt, blacklisted: false,
      oldRankId: demotionInfo ? demotionInfo.oldEntry.id : null,
      oldRankName: demotionInfo ? demotionInfo.oldEntry.name : null,
      newRankId: demotionInfo ? demotionInfo.newEntry.id : null,
      newRankName: demotionInfo ? demotionInfo.newEntry.name : null,
      evidenceUrls: evUrls,
      evidenceRef: evUrls[0] || null,
      source: 'dashboard', timestamp: now, createdAt: now,
    });
    const delivered = { announcement: false, dm: false };
    const deliveryErrors = [];
    const updates = {};
    // Demotion: swap their Discord Staff ladder rank (team role stays).
    // If Discord rejects it, delete the case like the bot does.
    if (type === 'demotion' && demotionInfo) {
      try {
        await applyDsRankApi(doc.userId, demotionInfo.newEntry, `Discord Staff demotion - Case ${dsCaseLabel(caseNumber)}`);
      } catch (e) {
        await DiscordStaffInfraction.deleteOne({ _id: doc._id }).catch(() => null);
        return res.status(502).json({ error: `Discord rejected the rank change: ${e.message}` });
      }
    }
    // Strip-type parity (suspension/investigation/termination): remove
    // Discord Staff division roles (saved for restore when the case ends).
    if (INFRACTION_STRIP_TYPES.includes(type)) {
      try {
        const stripped = await stripStaffRolesApi(doc.userId, new Set(DS_DIVISION_ROLE_IDS));
        updates.savedRoleIds = stripped.removed;
        updates.skippedRoleIds = stripped.skipped;
        if (stripped.skipped.length) deliveryErrors.push(`roles not removable: ${stripped.skipped.length}`);
      } catch (e) { console.error('[DS Infractions] role strip failed:', e.message); deliveryErrors.push('role strip'); }
    }
    const avatarUrl = await getDiscordAvatarUrl(doc.userId).catch(() => null);
    const container = dsInfractionContainer(doc.toObject(), avatarUrl);
    try {
      let msg = await sendChannelMessage(DS_LOG_CHANNEL_ID, { components: [container], mentionUsers: [doc.userId] });
      if (!msg) msg = await sendChannelMessage(DS_LOG_CHANNEL_ID, { components: stripMediaGalleries([container]), mentionUsers: [doc.userId] });
      if (!msg) msg = await sendChannelMessage(DS_LOG_CHANNEL_ID, { components: [container] });
      if (!msg) deliveryErrors.push(`announcement (${getLastDiscordError() || 'unknown'})`);
      if (msg) { delivered.announcement = true; updates.announcementChannelId = DS_LOG_CHANNEL_ID; updates.announcementMessageId = msg.id; }
    } catch (e) { console.error('[DS Infractions] announcement failed:', e.message); }
    try {
      let dm = await sendDM(doc.userId, { components: [container] });
      if (!dm) dm = await sendDM(doc.userId, { components: stripMediaGalleries([container]) });
      if (!dm) deliveryErrors.push(`dm (${getLastDiscordError() || 'unknown'})`);
      if (dm) { delivered.dm = true; updates.dmDelivered = true; }
    } catch (e) { console.error('[DS Infractions] DM failed:', e.message); }
    if (Object.keys(updates).length) doc = await DiscordStaffInfraction.findByIdAndUpdate(doc._id, { $set: updates }, { new: true });
    await writeAudit(req.userId, 'discordstaff.infraction.create', 'infraction', doc._id.toString(), { staffId, type, caseNumber, typeNumber }).catch(() => {});
    res.status(201).json({ success: true, infraction: doc, delivered, deliveryErrors });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/discord-staff/infractions/:id', requireDiscordStaff, requireDiscordStaffManager, async (req, res) => {
  try {
    const status = (req.body || {}).status;
    if (!INFRACTION_END_STATUSES.includes(status)) return res.status(400).json({ error: 'Invalid status.' });
    const doc = await DiscordStaffInfraction.findOne({ _id: req.params.id, guildId: GUILD_ID }).catch(() => null);
    if (!doc) return res.status(404).json({ error: 'Not found' });
    if (doc.status === 'voided') return res.status(400).json({ error: 'This infraction is already voided.' });
    // Same guard as the bot: you can't void an infraction issued to yourself.
    if (status === 'voided' && doc.userId === req.userId) return res.status(400).json({ error: "You can't void an infraction issued to yourself." });
    if (status === 'lifted' && doc.status !== 'active') return res.status(400).json({ error: 'This infraction is not active.' });
    if (status === 'completed' && doc.status !== 'active') return res.status(400).json({ error: 'This infraction is not active.' });
    const wasActive = doc.status === 'active';
    const reason = String((req.body || {}).endReason || '').slice(0, 500);
    await persistFields(DiscordStaffInfraction, doc, { status, endedAt: new Date(), endedById: req.userId, endReason: reason || null });
    let rolesRestored = false;
    if (wasActive && INFRACTION_STRIP_TYPES.includes(doc.type)) rolesRestored = await dsRestoreStrippedRoles(doc).catch(() => false);
    // Voiding a demotion puts their old Discord Staff rank back (bot
    // releaseDemotion parity); lifting leaves the demotion in place.
    if (wasActive && status === 'voided' && doc.type === 'demotion' && doc.oldRankId) {
      const oldEntry = DS_RANK_LADDER.find((x) => x.id === doc.oldRankId);
      if (oldEntry) rolesRestored = await applyDsRankApi(doc.userId, oldEntry, `Discord Staff demotion Case ${dsCaseLabel(doc.caseNumber)} voided by ${req.userId}`).then(() => true).catch(() => false);
    }
    const fresh = await DiscordStaffInfraction.findById(doc._id).lean().catch(() => null);
    await refreshDsInfractionEmbed(fresh || doc).catch(() => {});
    await writeAudit(req.userId, 'discordstaff.infraction.end', 'infraction', doc._id.toString(), { status, caseNumber: doc.caseNumber }).catch(() => {});
    res.json({ success: true, infraction: fresh, rolesRestored });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
let _dsRosterCache = { at: 0, data: null };
app.get('/api/discord-staff/roster', requireDiscordStaff, async (req, res) => {
  try {
    if (_dsRosterCache.data && Date.now() - _dsRosterCache.at < 60000) return res.json({ members: _dsRosterCache.data });
    const rolesMap = await guildRolesMap().catch(() => new Map());
    const byId = new Map();
    let fetched = 0;
    for (const roleId of DS_DIVISION_ROLE_IDS) {
      let members = [];
      try {
        const data = await discordRest('GET', `/guilds/${GUILD_ID}/members?role=${roleId}&limit=1000`);
        if (!Array.isArray(data)) throw new Error('Unexpected Discord roster response');
        members = data;
        fetched++;
      } catch (e) {
        try {
          const users = await discordRest('GET', `/guilds/${GUILD_ID}/roles/${roleId}/members`);
          members = (Array.isArray(users) ? users : []).map((u) => ({ user: u?.user || u, roles: [roleId] }));
          fetched++;
        } catch (e2) { console.error('[DS Roster] role lookup failed:', roleId, e2.message); }
      }
      for (const m of members || []) {
        const u = m?.user || {};
        const id = String(u.id || m?.id || '');
        if (!id) continue;
        const roleIds = Array.isArray(m?.roles) ? m.roles.map(String) : [];
        if (roleIds.length && !dsIsDivisionMember(roleIds)) continue;
        const effectiveRoleIds = roleIds.length ? roleIds : [roleId];
        const existing = byId.get(id);
        const mergedRoleIds = [...new Set([...(existing?.roleIds || []), ...effectiveRoleIds])];
        const username = u.username || existing?.username || null;
        const globalName = u.global_name || u.globalName || existing?.globalName || null;
        const avatar = u.avatar || existing?.avatar || null;
        byId.set(id, {
          ...(existing || {}), userId: id, roleIds: mergedRoleIds, username, globalName, avatar,
          user: { id, username, global_name: globalName, globalName, avatar },
        });
      }
    }
    if (!fetched) return res.status(502).json({ error: 'Discord roster lookup failed.' });
    const members = [...byId.values()].map((m) => {
      const rank = dsLadderRankForRoles(m.roleIds);
      return {
        ...m,
        rankId: rank?.id || null,
        rankName: rank ? (rolesMap.get(rank.id)?.name || rank.name) : null,
        isTeamRole: m.roleIds.includes(DISCORD_STAFF_ROLE_ID),
        isDiscordStaff: true,
      };
    }).sort((a, b) => {
      const ai = a.rankId ? DS_RANK_LADDER.findIndex((r) => r.id === a.rankId) : DS_RANK_LADDER.length;
      const bi = b.rankId ? DS_RANK_LADDER.findIndex((r) => r.id === b.rankId) : DS_RANK_LADDER.length;
      if (ai !== bi) return ai - bi;
      return String(a.globalName || a.username || a.userId).localeCompare(String(b.globalName || b.username || b.userId));
    });
    _dsRosterCache = { at: Date.now(), data: members };
    res.json({ members });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/discord-staff/rank-roles', requireDiscordStaff, async (req, res) => {
  try {
    let roles = [];
    try { roles = await fetchGuildRoles(); } catch { roles = []; }
    const byId = new Map((roles || []).map((r) => [String(r.id), r]));
    const ladder = DS_RANK_LADDER.map((entry) => {
      const live = byId.get(entry.id);
      if (live) return { ...live, name: live.name || entry.name };
      return roles.length ? null : { ...entry, color: 0, position: 0 };
    }).filter(Boolean);
    res.json(ladder);
  }
  catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/discord-staff/promotions', requireDiscordStaff, async (req, res) => {
  try {
    const rows = await DiscordStaffPromotion.find({ guildId: GUILD_ID }).sort({ timestamp: -1 }).limit(50).lean().catch(() => []);
    const ids = [...new Set((rows || []).flatMap((r) => [r.discordId, r.promotedById]).filter(Boolean))];
    await Promise.all(ids.map((id) => discordUsernameFor(id))).catch(() => {});
    res.json((rows || []).map((r) => ({ ...r, staffName: _discordNameCache.get(String(r.discordId)) || null, promoterName: _discordNameCache.get(String(r.promotedById)) || null })));
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/discord-staff/promotions', requireDiscordStaff, requireDiscordStaffManager, async (req, res) => {
  try {
    const { discordId, newRankId, oldRankId, reason, notes } = req.body || {};
    if (!/^\d{17,20}$/.test(String(discordId || ''))) return res.status(400).json({ error: 'Select a Discord Staff member first.' });
    if (!String(reason || '').trim()) return res.status(400).json({ error: 'A reason is required.' });
    const memberRoleIds = await fetchMemberRoleIds(String(discordId)).catch(() => []);
    if (!dsIsDivisionMember(memberRoleIds)) return res.status(400).json({ error: 'That user is not on the Discord Staff roster. Only the Discord Staff team role and the Manager → Helper rank ladder can be promoted.' });
    const roles = await fetchGuildRoles();
    const roleById = new Map((roles || []).map((r) => [String(r.id), r]));
    const newRankIdStr = String(newRankId || '');
    if (!DS_LADDER_ROLE_IDS.includes(newRankIdStr)) return res.status(400).json({ error: 'Pick a Discord Staff ladder rank (Manager to Helper).' });
    const newRank = roleById.get(newRankIdStr) || DS_RANK_LADDER.find((r) => r.id === newRankIdStr) || null;
    if (!newRank) return res.status(400).json({ error: 'Pick a valid new rank role.' });
    let oldRank = null;
    if (oldRankId) {
      const suppliedId = String(oldRankId);
      if (!DS_LADDER_ROLE_IDS.includes(suppliedId)) return res.status(400).json({ error: 'Previous rank must be a Discord Staff ladder rank (Manager to Helper).' });
      oldRank = roleById.get(suppliedId) || DS_RANK_LADDER.find((r) => r.id === suppliedId) || null;
      if (!oldRank) return res.status(400).json({ error: 'Pick a valid previous rank role.' });
    } else {
      // Auto-detect their current rank by ladder order (Manager first).
      const detected = dsLadderRankForRoles(memberRoleIds);
      oldRank = detected ? (roleById.get(detected.id) || detected) : null;
    }
    if (oldRank && oldRank.id === newRank.id) return res.status(400).json({ error: 'That is already their rank.' });
    const last = await DiscordStaffPromotion.findOne({ guildId: GUILD_ID, discordId: String(discordId) }).sort({ timestamp: -1 }).lean().catch(() => null);
    let cooldownOverridden = false;
    if (last?.timestamp && (Date.now() - new Date(last.timestamp).getTime()) < 7 * 24 * 60 * 60 * 1000) {
      if (req.userRole === 'ownership') cooldownOverridden = true;
      else return res.status(400).json({ error: 'This member was promoted less than 7 days ago - the promotion cooldown is still active. Ownership can override it.' });
    }
    // Role swap first (abort if Discord rejects it), mirroring staff promotions.
    try { await addRole(String(discordId), newRank.id, `Promoted to ${newRank.name} via Dashboard`); }
    catch (e) { return res.status(502).json({ error: `Discord rejected the role change: ${e.message}` }); }
    if (oldRank) await removeRole(String(discordId), oldRank.id, 'Promoted via Dashboard').catch(() => {});
    let doc = await DiscordStaffPromotion.create({
      guildId: GUILD_ID, division: 'discordstaff',
      discordId: String(discordId),
      oldRankId: oldRank?.id || null, oldRankName: oldRank?.name || null,
      newRankId: newRank.id, newRankName: newRank.name,
      promotedById: req.userId,
      reason: String(reason).trim().slice(0, 2000),
      notes: notes ? String(notes).slice(0, 2000) : null,
      cooldownOverridden, source: 'dashboard', timestamp: new Date(),
    });
    const container = promotionContainer(doc.toObject ? doc.toObject() : doc, { top: null, bottom: null }, { heading: 'Discord Staff Promotion' });
    const delivered = { announcement: false, dm: false };
    const deliveryErrors = [];
    const updates = {};
    try {
      let msg = await sendChannelMessage(DS_LOG_CHANNEL_ID, { components: [container], mentionUsers: [doc.discordId, doc.promotedById] });
      if (!msg) msg = await sendChannelMessage(DS_LOG_CHANNEL_ID, { components: stripMediaGalleries([container]), mentionUsers: [doc.discordId, doc.promotedById] });
      if (!msg) msg = await sendChannelMessage(DS_LOG_CHANNEL_ID, { components: [container] });
      if (!msg) deliveryErrors.push(`announcement (${getLastDiscordError() || 'unknown'})`);
      if (msg) { delivered.announcement = true; updates.announcementChannelId = DS_LOG_CHANNEL_ID; updates.announcementMessageId = msg.id; }
    } catch (e) { console.error('[DS Promotions] announcement failed:', e.message); deliveryErrors.push(`announcement (${e.message})`); }
    try {
      let dm = await sendDM(doc.discordId, { components: [container] });
      if (!dm) dm = await sendDM(doc.discordId, { components: stripMediaGalleries([container]) });
      if (!dm) deliveryErrors.push(`dm (${getLastDiscordError() || 'unknown'})`);
      if (dm) delivered.dm = true;
    } catch (e) { console.error('[DS Promotions] DM failed:', e.message); deliveryErrors.push(`dm (${e.message})`); }
    if (Object.keys(updates).length) doc = await DiscordStaffPromotion.findByIdAndUpdate(doc._id, { $set: updates }, { new: true });
    await writeAudit(req.userId, 'discordstaff.promotion.create', 'infraction', doc._id.toString(), { discordId: doc.discordId, from: doc.oldRankName, to: doc.newRankName }).catch(() => {});
    res.status(201).json({ success: true, promotion: doc, announced: delivered.announcement, dmDelivered: delivered.dm, deliveryErrors });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// ── Ban requests (mirror of the bot /ban-request pipeline) ──
async function banRequestConfig() {
  const cfg = await GuildConfig.findOne({ guildId: GUILD_ID }).lean().catch(() => null);
  return {
    channelId: cfg?.channels?.banRequestChannel || '1502006601043673259',
    appealUrl: cfg?.settings?.banAppealUrl || 'https://appeal.gg/BgPTxgPsPd',
  };
}
let _guildNameCache = { at: 0, name: null };
async function dsGuildName() {
  if (_guildNameCache.name && Date.now() - _guildNameCache.at < 3600e3) return _guildNameCache.name;
  try { const g = await discordRest('GET', `/guilds/${GUILD_ID}`); if (g?.name) { _guildNameCache = { at: Date.now(), name: g.name }; return g.name; } } catch {}
  return 'AKSRP';
}
function collectComponentUrls(node, out) {
  if (!node || typeof node !== 'object') return;
  if (typeof node.url === 'string' && /^https?:\/\//.test(node.url)) out.push(node.url);
  for (const v of Object.values(node)) collectComponentUrls(v, out);
}
let _banReqScan = { at: 0, byCase: new Map() };
async function scanBanRequestMessages(force = false) {
  if (!force && _banReqScan.byCase.size && Date.now() - _banReqScan.at < 60 * 1000) return _banReqScan;
  const byCase = new Map();
  try {
    const { channelId } = await banRequestConfig();
    let before = null;
    for (let page = 0; page < 3; page++) {
      const msgs = await discordRest('GET', `/channels/${channelId}/messages?limit=100${before ? `&before=${before}` : ''}`).catch(() => null);
      if (!Array.isArray(msgs) || !msgs.length) break;
      for (const m of msgs) {
        const raw = JSON.stringify(m.components || []);
        const cm = raw.match(/ban_req_approve_([A-Z0-9]{7})_/) || raw.match(/Case ID:\*\* `([A-Z0-9]{7})`/) || raw.match(/Case ID `([A-Z0-9]{7})`/);
        if (!cm) continue;
        const caseId = cm[1];
        if (byCase.has(caseId)) continue; // newest message wins (pages go backwards)
        const urls = [];
        collectComponentUrls(m.components || [], urls);
        const evidenceUrl = urls.find((u) => !u.includes('/avatars/') && !u.includes('embed/avatars')) || null;
        const reqBy = raw.match(/Requested By:\*\* <@!?(\d+)>/);
        byCase.set(caseId, {
          caseId, messageId: m.id, channelId,
          status: raw.includes('Pending Ban Request') ? 'pending' : raw.includes('Ban Request Approved') ? 'approved' : raw.includes('Ban Request Denied') ? 'denied' : 'unknown',
          evidenceUrl, requestedById: reqBy ? reqBy[1] : null,
        });
      }
      before = msgs[msgs.length - 1].id;
      if (msgs.length < 100) break;
    }
  } catch {}
  _banReqScan = { at: Date.now(), byCase };
  return _banReqScan;
}
app.get('/api/discord-staff/ban-requests', requireDiscordStaff, requireBanRequestReviewer, async (req, res) => {
  try {
    const docs = await ModCase.find({ action: 'ban-request' }).sort({ timestamp: -1 }).limit(100).lean().catch(() => []);
    const scan = await scanBanRequestMessages();
    const hasScan = scan.byCase.size > 0;
    const pending = [];
    for (const d of docs || []) {
      const entry = scan.byCase.get(d.caseId);
      if (hasScan) { if (!entry || entry.status !== 'pending') continue; }
      else if (d.active === false || d.decision) continue;
      pending.push({ doc: d, entry: entry || null });
    }
    const userIds = [...new Set(pending.flatMap((p) => [p.doc.userId, p.entry?.requestedById]).filter(Boolean))];
    const usersById = new Map();
    await Promise.all(userIds.map(async (id) => {
      const [u, name] = await Promise.all([fetchDiscordUserById(id).catch(() => null), discordUsernameFor(id).catch(() => null)]);
      usersById.set(String(id), { user: u, name });
    })).catch(() => {});
    const requests = pending.map(({ doc: d, entry }) => {
      const t = usersById.get(String(d.userId)) || {};
      const avatar = t.user?.avatar ? `https://cdn.discordapp.com/avatars/${d.userId}/${t.user.avatar}.png?size=128` : `https://cdn.discordapp.com/embed/avatars/${Number(BigInt(d.userId || '0') % 6n)}.png`;
      return {
        caseId: d.caseId, userId: d.userId,
        targetName: t.name || t.user?.username || null, targetAvatar: avatar,
        requestedById: entry?.requestedById || d.moderatorId || null,
        requestedByName: (entry?.requestedById && usersById.get(String(entry.requestedById))?.name) || null,
        reason: d.reason || '', timestamp: d.timestamp || null,
        messageId: entry?.messageId || null, channelId: entry?.channelId || null,
        evidenceUrl: entry?.evidenceUrl || null, messageFound: !!entry,
      };
    });
    res.json({ requests, pendingCount: requests.length });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
const _banReqDeciding = new Set();
app.post('/api/discord-staff/ban-requests/:caseId/decide', requireDiscordStaff, requireBanRequestReviewer, async (req, res) => {
  const caseId = String(req.params.caseId || '').toUpperCase();
  try {
    const decision = (req.body || {}).decision;
    const reason = String((req.body || {}).reason || '').trim().slice(0, 2000);
    if (!['approve', 'deny'].includes(decision)) return res.status(400).json({ error: 'Pick approve or deny.' });
    if (!reason) return res.status(400).json({ error: 'A final reason is required (same as the bot modal).' });
    if (_banReqDeciding.has(caseId)) return res.status(409).json({ error: 'This ban request is already being decided - please wait.' });
    _banReqDeciding.add(caseId);
    try {
      const doc = await ModCase.findOne({ caseId, action: 'ban-request' }).catch(() => null);
      if (!doc) return res.status(404).json({ error: 'Ban request not found - it may have already been denied and removed.' });
      const scan = await scanBanRequestMessages(true);
      const entry = scan.byCase.get(caseId);
      if (entry && entry.status !== 'pending') return res.status(409).json({ error: 'This ban request has already been decided.' });
      if (!entry) return res.status(409).json({ error: 'Could not locate its Discord request message in the ban request channel - decide this one in Discord instead.' });
      const userId = doc.userId;
      if (decision === 'approve') {
        const { appealUrl } = await banRequestConfig();
        const guildName = await dsGuildName();
        const dmContainer = C.container(
          C.text(`# <:hazard:1516053028258451456> Notice of Server Ban\nYou have been banned from **${guildName}** following a formal incident review.\n\n* **<:folder:1509564562322751719> Reference Case ID:** \`${caseId}\`\n* **<:document:1515840428996562946> Reason:** ${reason}` + (appealUrl ? `\n\nIf you believe this administrative sanction was carried out incorrectly, click the button below to file an appeal.` : '')),
          ...(appealUrl ? [C.actionRow(C.button({ label: 'Submit Appeal', style: C.BTN_STYLE.LINK, url: appealUrl }))] : []),
        );
        // DM first with the appeals link, then ban - exactly like the bot.
        await sendDM(userId, { components: [dmContainer] }).catch(() => null);
        try {
          await discordRest('PUT', `/guilds/${GUILD_ID}/bans/${userId}`, { delete_message_days: 0, reason: `Approved Ban Request: Case ID ${caseId} - ${reason}`.slice(0, 512) });
        } catch (e) {
          return res.status(502).json({ error: `Discord rejected the ban: ${e.message}` });
        }
        await persistFields(ModCase, doc, { reason, active: false, decision: 'approved', decidedById: req.userId, decidedAt: new Date() }).catch(() => {});
        await editChannelMessage(entry.channelId, entry.messageId, { components: [C.container(C.text(`### <a:checkmark:1482036290022015014> Ban Request Approved\nCase ID \`${caseId}\` has been finalized. Target user <@${userId}> banned by <@${req.userId}>.\n\n> **Reason:** ${reason}`))] }).catch(() => {});
        await writeAudit(req.userId, 'discordstaff.banrequest.approve', 'banrequest', caseId, { userId, reason }).catch(() => {});
      } else {
        // Deny: bot deletes the case, then edits the embed.
        await ModCase.deleteOne({ _id: doc._id }).catch(() => {});
        await editChannelMessage(entry.channelId, entry.messageId, { components: [C.container(C.text(`### <a:xmark:1482372774684000306> Ban Request Denied\nCase ID \`${caseId}\` regarding <@${userId}> has been formally dismissed by <@${req.userId}>.\n\n> **Reason:** ${reason}`))] }).catch(() => {});
        await writeAudit(req.userId, 'discordstaff.banrequest.deny', 'banrequest', caseId, { userId, reason }).catch(() => {});
      }
      _banReqScan.at = 0;
      return res.json({ success: true, decision, caseId });
    } finally { _banReqDeciding.delete(caseId); }
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// ─── CAD (Computer Aided Dispatch) ───
// One system, four boards: Law Enforcement, Fire/EMS, DOT, Civilian.
// Access = Discord login + that division's CAD whitelist role(s)
// (below; env-overridable) or management tier, which oversees every
// board. Members log in with an RP character (Anchor-
// style: character + PIN -> CAD token). Civilians file calls;
// dispatch assigns and moves them Pending -> Dispatched -> Enroute ->
// On Scene -> Closed. AI Dispatch = server-side triage: call-type /
// keyword division routing, keyword priority, auto-assignment of the
// least-busy available unit. ER:LC emergency calls sync in by polling
// /v2/server?EmergencyCalls=true (event webhook replaces this later).
const CadCharacter = mongoose.model('CadCharacter', new mongoose.Schema({}, { strict: false }));
// Per-user CAD memory (last board + character signed into), so the CAD
// page reopens where the user left off. PIN is still required each login.
const CadPreference = mongoose.model('CadPreference', new mongoose.Schema({}, { strict: false }));
const CadCall = mongoose.model('CadCall', new mongoose.Schema({}, { strict: false }));
const CadVehicle = mongoose.model('CadVehicle', new mongoose.Schema({}, { strict: false }));
// Voice transcripts + VC chat written by the bot (vcDispatch STT +
// voice text chat); 30-day TTL lives on the bot-side schema.
const VcTranscript = mongoose.model('VcTranscript', new mongoose.Schema({}, { strict: false }));
let _cadStaleSweepRunning = false;
const CAD_DIVISIONS = ['le', 'fd', 'dot', 'civ'];
const CAD_DIVISION_LABELS = { le: 'Law Enforcement', fd: 'Fire / EMS', dot: 'DOT', civ: 'Civilian' };
const CAD_MGMT_TIERS = ['ownership', 'administration', 'management'];
function cadEnvRoles(envName, fallback) {
  const v = String(process.env[envName] || '').split(',').map((s) => s.trim()).filter(Boolean);
  return v.length ? v : fallback;
}
// Per-division CAD access roles (defaults = this server's whitelist
// roles; override via CAD_LE_ROLE_IDS / CAD_FD_ROLE_IDS /
// CAD_DOT_ROLE_IDS / CAD_CIV_ROLE_IDS env vars, comma-separated).
const CAD_DIVISION_ROLE_IDS = {
  le: cadEnvRoles('CAD_LE_ROLE_IDS', ['1459609014823424072', '1459609014823424073', '1490235411954401290']),
  fd: cadEnvRoles('CAD_FD_ROLE_IDS', ['1459609014823424071']),
  dot: cadEnvRoles('CAD_DOT_ROLE_IDS', ['1459609014823424074']),
  civ: cadEnvRoles('CAD_CIV_ROLE_IDS', ['1581053012632404079']),
};
const CAD_STATUSES = ['pending', 'dispatched', 'enroute', 'onscene', 'closed'];
const CAD_STATUS_LABELS = { pending: 'Pending', dispatched: 'Dispatched', enroute: 'Enroute', onscene: 'On Scene', closed: 'Closed' };
// Arkansas State Police 10-codes (RadioReference ASP listing).
const CAD_CODES = [
  { code: '10-1', meaning: 'Receiving poorly', divs: ['le', 'fd', 'dot'] },
  { code: '10-2', meaning: 'Receiving well', divs: ['le', 'fd', 'dot'] },
  { code: '10-3', meaning: 'Negative / No', divs: ['le', 'fd', 'dot'] },
  { code: '10-4', meaning: 'Affirmative / Yes - acknowledged', divs: ['le', 'fd', 'dot'] },
  { code: '10-6', meaning: 'Busy', divs: ['le', 'fd', 'dot'] },
  { code: '10-7', meaning: 'Out of service', divs: ['le', 'fd', 'dot'] },
  { code: '10-8', meaning: 'In service', divs: ['le', 'fd', 'dot'] },
  { code: '10-9', meaning: 'Repeat last transmission', divs: ['le', 'fd', 'dot'] },
  { code: '10-11', meaning: 'Send wrecker', divs: ['dot', 'le'] },
  { code: '10-13', meaning: 'Weather / road report', divs: ['dot', 'le', 'fd'] },
  { code: '10-14', meaning: 'Escort / convoy', divs: ['le'] },
  { code: '10-15', meaning: 'Prisoner in custody', divs: ['le'] },
  { code: '10-16', meaning: 'Send ambulance', divs: ['fd', 'le'] },
  { code: '10-19', meaning: 'Enroute to (location)', divs: ['le', 'fd', 'dot'] },
  { code: '10-20', meaning: 'What is your location?', divs: ['le', 'fd', 'dot'] },
  { code: '10-22', meaning: 'Disregard last information', divs: ['le', 'fd', 'dot'] },
  { code: '10-23', meaning: 'Stand by', divs: ['le', 'fd', 'dot'] },
  { code: '10-24', meaning: 'Traffic stop', divs: ['le'] },
  { code: '10-25', meaning: 'Intoxicated driver (DWI)', divs: ['le'] },
  { code: '10-26', meaning: 'Reckless driver', divs: ['le'] },
  { code: '10-27', meaning: 'Armed person', divs: ['le'] },
  { code: '10-28', meaning: 'Vehicle registration check (plate)', divs: ['le'] },
  { code: '10-29', meaning: 'Local warrant check (person)', divs: ['le'] },
  { code: '10-30', meaning: 'Driver license check', divs: ['le'] },
  { code: '10-33', meaning: 'Emergency traffic - officer needs help', divs: ['le', 'fd'] },
  { code: '10-37', meaning: 'Pursuit in progress', divs: ['le'] },
  { code: '10-38', meaning: 'Accident - property damage, road NOT blocked', divs: ['le', 'dot', 'fd'] },
  { code: '10-39', meaning: 'Accident - property damage, road IS blocked', divs: ['le', 'dot', 'fd'] },
  { code: '10-41', meaning: 'Beginning tour of duty', divs: ['le', 'fd', 'dot'] },
  { code: '10-42', meaning: 'Ending tour of duty', divs: ['le', 'fd', 'dot'] },
  { code: '10-53', meaning: 'Road blocked / hazard', divs: ['dot', 'le', 'fd'] },
  { code: '10-57', meaning: 'Fight in progress', divs: ['le'] },
  { code: '10-65', meaning: 'Hit and run - no injury', divs: ['le'] },
  { code: '10-98', meaning: 'Finished with last assignment', divs: ['le', 'fd', 'dot'] },
];
const CAD_CALL_TYPES = [
  { type: 'Traffic Stop', division: 'le', code10: '10-24' },
  { type: 'Reckless / DWI Driver', division: 'le', code10: '10-26' },
  { type: 'Vehicle Accident - Road Clear', division: 'le', code10: '10-38' },
  { type: 'Vehicle Accident - Road Blocked', division: 'le', code10: '10-39' },
  { type: 'Hit and Run', division: 'le', code10: '10-65' },
  { type: 'Pursuit in Progress', division: 'le', code10: '10-37' },
  { type: 'Disturbance / Fight', division: 'le', code10: '10-57' },
  { type: 'Armed Person / Weapon', division: 'le', code10: '10-27' },
  { type: 'Prisoner Transport', division: 'le', code10: '10-15' },
  { type: 'Escort / Convoy', division: 'le', code10: '10-14' },
  { type: 'Structure Fire', division: 'fd', code10: null },
  { type: 'Vehicle Fire', division: 'fd', code10: null },
  { type: 'Medical Emergency - Ambulance Needed', division: 'fd', code10: '10-16' },
  { type: 'Fire Alarm / Smoke Investigation', division: 'fd', code10: null },
  { type: 'Hazmat / Fuel Spill', division: 'fd', code10: null },
  { type: 'Disabled Vehicle / Stuck', division: 'dot', code10: '10-11' },
  { type: 'Wrecker / Tow Request', division: 'dot', code10: '10-11' },
  { type: 'Road Blocked / Debris', division: 'dot', code10: '10-53' },
  { type: 'Road Hazard / Weather Report', division: 'dot', code10: '10-13' },
  { type: 'Other', division: 'le', code10: null },
];
// "Paris" was removed from CAD places entirely: scrub it from call
// locations on the way in and out so datalist picks / old calls never show it.
function cadCleanLocation(loc) {
  const s = String(loc || '').slice(0, 180).replace(/\bParis\b/gi, '').replace(/\s{2,}/g, ' ').replace(/,\s*,/g, ',').replace(/^[\s,·\-]+|[\s,·\-]+$/g, '').trim();
  return s || 'Unknown location';
}
function cadHashPin(pin) {
  const salt = crypto.randomBytes(8).toString('hex');
  return `${salt}:${crypto.scryptSync(String(pin), salt, 32).toString('hex')}`;
}
function cadVerifyPin(pin, stored) {
  if (!stored || !String(stored).includes(':')) return false;
  const [salt, h] = String(stored).split(':');
  try {
    const cand = crypto.scryptSync(String(pin), salt, 32);
    const orig = Buffer.from(h, 'hex');
    return cand.length === orig.length && crypto.timingSafeEqual(cand, orig);
  } catch { return false; }
}
function cadPublicChar(c) { if (!c) return c; const { pinHash, ...rest } = c; return rest; }
// Characters were created without a Roblox username (the signup form
// never asked and the handler never copied it from the Discord
// verification record), so duty characters showed "Roblox: \u2014" forever
// and username-based lookups (record checks, live-map self-dot, fines)
// missed them. Fill it from the person's Verification record \u2014 at
// creation (POST /api/cad/characters) and lazily here for
// pre-existing characters whenever their character list loads.
async function cadBackfillRobloxUsernames(chars) {
  try {
    const missing = (chars || []).filter((c) => c && !c.robloxUsername && c.discordId);
    if (!missing.length) return;
    const dids = [...new Set(missing.map((c) => String(c.discordId)))];
    const vers = await Verification.find({ discordId: { $in: dids } }).select('discordId robloxId').lean().catch(() => []);
    if (!vers.length) return;
    await robloxNamesForIds(vers.map((v) => v.robloxId)).catch(() => null);
    const nameByDiscord = new Map();
    for (const v of vers) { const n = _robloxNameCache.get(String(v.robloxId)); if (n) nameByDiscord.set(String(v.discordId), n); }
    for (const c of missing) {
      const uname = nameByDiscord.get(String(c.discordId));
      if (uname) {
        c.robloxUsername = uname;
        CadCharacter.updateOne({ _id: c._id }, { $set: { robloxUsername: uname } }).catch(() => null);
      }
    }
  } catch {}
}
async function cadIsMgmt(req) { return CAD_MGMT_TIERS.includes(req.userRole || ''); }
// Department Administration access: CAD management tiers, or holders of
// the Department Administration Discord role (1459609014823424075) - for
// the Department Administration tab (CAD admin panel + rosters). NOT a
// staff tier: the role alone grants nothing outside CAD admin.
async function cadIsDeptAdmin(req) {
  if (await cadIsMgmt(req)) return true;
  const roles = await getMemberRoleIds(req.userId).catch(() => []);
  return (roles || []).map(String).includes(DEPT_ADMIN_ROLE_ID);
}
async function cadHasDivisionRole(discordId, division) {
  const allowed = CAD_DIVISION_ROLE_IDS[division] || [];
  if (!allowed.length) return false;
  const roles = await getMemberRoleIds(discordId).catch(() => []);
  return roles.some((r) => allowed.includes(String(r)));
}
async function cadGateDivision(req, res, division) {
  if (await cadIsMgmt(req)) return true;
  if (await cadHasDivisionRole(req.userId, division)) return true;
  res.status(403).json({ error: `You need the ${CAD_DIVISION_LABELS[division] || 'CAD'} access role to use this board.` });
  return false;
}
// Department heads: one per division, assigned by staff (management)
// in the CAD admin panel. Heads manage ranks + roster for their own
// division and act as dispatch on their board. Ranks and roster
// entries are per-division; a roster entry is a person's department
// membership + rank + status (optionally linked to their character).
const CadRank = mongoose.model('CadRank', new mongoose.Schema({}, { strict: false }));
const CadRosterEntry = mongoose.model('CadRosterEntry', new mongoose.Schema({}, { strict: false }));
const CadDeptHead = mongoose.model('CadDeptHead', new mongoose.Schema({}, { strict: false }));
const CadDutySpan = mongoose.model('CadDutySpan', new mongoose.Schema({}, { strict: false }));
// CAD shift expectations (mirrors normal staff quota): a CAD duty span
// only counts toward the weekly expectation when it meets the minimum
// shift length, and Department Administration/management can force-end
// a stuck span at any time. Stored on the CadConfig 'global' doc.
async function cadShiftSettings() {
  const c = await CadConfig.findOne({ guildId: GUILD_ID, division: 'global' }).lean().catch(() => null);
  const rawMin = c?.cadMinShiftMinutes != null ? Number(c.cadMinShiftMinutes) : NaN;
  const rawWeek = c?.cadWeeklyMinMinutes != null ? Number(c.cadWeeklyMinMinutes) : NaN;
  return {
    minShiftMinutes: Number.isFinite(rawMin) ? Math.min(1440, Math.max(0, rawMin)) : 30,
    weeklyMinMinutes: Number.isFinite(rawWeek) ? Math.min(10080, Math.max(0, rawWeek)) : 120,
  };
}
async function closeCadDutySpan(ch, endedBy, actorId) {
  if (!ch?.availableSince || !ch?.discordId || ch.division === 'civ') return null;
  const startedAt = new Date(ch.availableSince);
  const endedAt = new Date();
  const durationMs = Math.max(0, endedAt - startedAt);
  if (durationMs < 1000) return null;
  const { minShiftMinutes } = await cadShiftSettings();
  return CadDutySpan.create({
    guildId: GUILD_ID, discordId: String(ch.discordId), characterId: String(ch._id),
    division: ch.division, startedAt, endedAt, durationMs,
    counted: durationMs >= minShiftMinutes * 60000,
    endedBy: endedBy || 'self', forcedById: endedBy === 'admin' && actorId ? String(actorId) : null,
    createdAt: endedAt,
  }).catch(() => null);
}
const CAD_ROSTER_STATUSES = ['active', 'leave', 'suspended', 'terminated'];
async function cadHeadsMap() {
  const rows = await CadDeptHead.find({ guildId: GUILD_ID }).lean().catch(() => []);
  const m = {};
  for (const h of rows) m[h.division] = h.discordId;
  return m;
}
async function cadCanManageDivision(req, division) {
  if (await cadIsDeptAdmin(req)) return true;
  const heads = await cadHeadsMap();
  return heads[division] === req.userId;
}
const CadDispatcher = mongoose.model('CadDispatcher', new mongoose.Schema({}, { strict: false }));
const CadConfig = mongoose.model('CadConfig', new mongoose.Schema({}, { strict: false }));
const CadBodycam = mongoose.model('CadBodycam', new mongoose.Schema({}, { strict: false }));
async function cadDispatchersMap() {
  const rows = await CadDispatcher.find({ guildId: GUILD_ID }).lean().catch(() => []);
  const m = {};
  for (const d of rows) { (m[d.division] = m[d.division] || []).push(d.discordId); }
  return m;
}
async function cadIsDispatcherOf(req, division) {
  const map = await cadDispatchersMap();
  return (map[division] || []).includes(req.userId);
}
async function cadViewerRankLevel(req, division) {
  const e = await CadRosterEntry.findOne({ guildId: GUILD_ID, discordId: req.userId, division }).lean().catch(() => null);
  if (!e || e.status === 'terminated' || e.status === 'suspended') return null;
  if (!e.rankId) return 0;
  const r = await CadRank.findById(e.rankId).lean().catch(() => null);
  return r ? Number(r.level) || 0 : 0;
}
async function cadBodycamMinLevel(division) {
  const c = await CadConfig.findOne({ guildId: GUILD_ID, division }).lean().catch(() => null);
  return c ? (c.bodycamMinLevel ?? null) : null;
}
async function cadCanViewBodycam(req, division) {
  if (await cadCanManageDivision(req, division)) return true;
  // Rank permission (set by the department head on the rank): grants
  // bodycam viewing even below the level floor.
  const rp = await cadRankPermsForUser(req, division);
  if (rp.perms.has('viewBodycam')) return true;
  const min = await cadBodycamMinLevel(division);
  if (min == null) return false;
  const lvl = await cadViewerRankLevel(req, division);
  return lvl != null && lvl >= min;
}
// ─── CAD rank permissions (checked by department heads on each rank) ───
// A person's permissions come from the rank on their roster entry for
// that division. Legacy ranks created before permissions existed have
// no permissions array: they keep the old behaviour (reports readable,
// deployments head/management only) until a head saves the rank once.
const CAD_RANK_PERMISSIONS = ['readReports', 'viewBodycam', 'manageDeployments'];
function cadSanitizeRankPerms(v) {
  if (!Array.isArray(v)) return null;
  return CAD_RANK_PERMISSIONS.filter((p) => v.includes(p));
}
async function cadRankPermsForUser(req, division) {
  const empty = { explicit: false, perms: new Set(), entry: null, rank: null };
  const e = await CadRosterEntry.findOne({ guildId: GUILD_ID, discordId: req.userId, division }).lean().catch(() => null);
  if (!e || e.status === 'terminated' || e.status === 'suspended') return { ...empty, entry: e };
  if (!e.rankId) return { ...empty, entry: e };
  const r = await CadRank.findById(e.rankId).lean().catch(() => null);
  if (!r) return { ...empty, entry: e };
  if (Array.isArray(r.permissions)) return { explicit: true, perms: new Set(r.permissions), entry: e, rank: r };
  return { explicit: false, perms: new Set(), entry: e, rank: r };
}
async function cadUserPermissions(req, division) {
  const mgmt = await cadIsMgmt(req);
  const heads = await cadHeadsMap();
  const isHead = heads[division] === req.userId;
  const rp = await cadRankPermsForUser(req, division);
  const has = (p) => mgmt || isHead || rp.perms.has(p);
  return {
    isMgmt: mgmt,
    isHead,
    // Legacy ranks (no explicit permissions saved yet) keep reading.
    readReports: has('readReports') || !rp.explicit,
    viewBodycam: has('viewBodycam'),
    manageDeployments: has('manageDeployments'),
    explicit: rp.explicit,
  };
}
async function cadBoardAccess(req, division) {
  if (await cadIsMgmt(req)) return true;
  const heads = await cadHeadsMap();
  if (heads[division] === req.userId) return true;
  if (await cadIsDispatcherOf(req, division)) return true;
  // Whitelist role required - owning a character alone grants nothing once
  // the role is removed.
  return cadHasDivisionRole(req.userId, division);
}
// ─── CAD call reports + deployments ───
const CadCallReport = mongoose.model('CadCallReport', new mongoose.Schema({}, { strict: false }));
const CadDeployment = mongoose.model('CadDeployment', new mongoose.Schema({}, { strict: false }));
const CAD_REPORT_OUTCOMES = ['Cleared', 'Arrest', 'Citation', 'Warning', 'Medical aid', 'Vehicle tow', 'No action', 'Other'];
const CAD_DEPLOYMENT_CHANNEL_ID = '1459609016043835407';
function cadDeploymentChannelId() {
  return cadSanitizeChannelId(process.env.CAD_DEPLOYMENT_CHANNEL_ID) || CAD_DEPLOYMENT_CHANNEL_ID;
}
function cadStripMentions(s) {
  return String(s || '').replace(/<@[!&]?\d+>/g, '').replace(/@everyone/gi, '').replace(/@here/gi, '').trim();
}
let _cadEmojiCache = { at: 0, list: null };
async function cadGuildEmojis() {
  if (_cadEmojiCache.list && Date.now() - _cadEmojiCache.at < 5 * 60 * 1000) return _cadEmojiCache.list;
  const list = await discordRest('GET', `/guilds/${GUILD_ID}/emojis`).catch(() => null);
  if (Array.isArray(list)) _cadEmojiCache = { at: Date.now(), list };
  return Array.isArray(list) ? list : (_cadEmojiCache.list || []);
}
function cadPickServerEmoji(list, division) {
  const kws = {
    le: ['police', 'sheriff', 'badge', 'siren', 'leo', 'trooper', 'cop'],
    fd: ['fire', 'emt', 'ambulance', 'medic'],
    dot: ['tow', 'truck', 'wrench', 'mechanic'],
  }[division] || [];
  const general = ['megaphone', 'alert', 'deployment', 'radio', 'siren'];
  const find = (words) => list.find((e) => words.some((w) => String(e.name || '').toLowerCase().includes(w)));
  const e = find(kws) || find(general);
  if (!e || !e.id) return '';
  return e.animated ? `<a:${e.name}:${e.id}>` : `<:${e.name}:${e.id}>`;
}
async function cadDeploymentPingRoles(division) {
  try {
    const c = await CadConfig.findOne({ guildId: GUILD_ID, division: 'global' }).lean().catch(() => null);
    const configured = (c?.deploymentPingRoleIds || {})[division];
    if (Array.isArray(configured)) {
      const clean = configured.map((r) => String(r)).filter((r) => /^\d{17,20}$/.test(r)).slice(0, 10);
      if (clean.length) return clean;
    }
  } catch {}
  return (CAD_DIVISION_ROLE_IDS[division] || []).slice(0, 10);
}
const CAD_DEPLOYMENT_COLORS = { le: 0x2563eb, fd: 0xdc2626, dot: 0xd97706 };
const CAD_DEPLOYMENT_STATUS_LABELS = { active: 'Active', 'stood-down': 'Stood down', completed: 'Completed' };
function cadDeploymentContainer(dep, emojiToken, pingRoles = []) {
  const created = dep.createdAt ? new Date(dep.createdAt) : new Date();
  const unix = Math.floor(created.getTime() / 1000);
  const divLabel = CAD_DIVISION_LABELS[dep.division] || dep.division;
  const statusLabel = CAD_DEPLOYMENT_STATUS_LABELS[dep.status] || dep.status;
  // Server emoji only - never a unicode fallback in the heading.
  const emoji = emojiToken || '';
  const active = dep.status === 'active';
  const body = [
    `**Issued by**\n<@${dep.issuedById}>${dep.issuedByCallsign ? ` (${dep.issuedByCallsign})` : ''}`,
    dep.location ? `**Location**\n${String(dep.location).slice(0, 1024)}` : null,
    dep.details ? `**Details**\n> ${String(dep.details).slice(0, 1024).split('\n').join('\n> ')}` : null,
    Number(dep.requestedCount) > 0 ? `**Units requested:** ${dep.requestedCount}` : null,
  ].filter(Boolean).join('\n\n');
  const ccLine = (pingRoles || []).filter((r) => /^\d{17,20}$/.test(String(r))).map((r) => `<@&${r}>`).join(' ');
  const cont = C.container(
    C.text(`## ${emoji ? `${emoji} ` : ''}${active ? 'DEPLOYMENT' : dep.status === 'completed' ? 'DEPLOYMENT - COMPLETED' : 'DEPLOYMENT - STOOD DOWN'} - ${String(dep.title || 'Deployment').slice(0, 200)}`),
    ...(ccLine ? [C.text(`-# CC: ${ccLine}`)] : []),
    C.text(`-# ${divLabel} · ${statusLabel} · issued <t:${unix}:R>`),
    C.separator(),
    C.text(body.slice(0, 3000)),
    C.separator(false),
    C.text(`-# AKSRP CAD Deployment · <t:${unix}:F>`),
  );
  return cont;
}
// Bodycam storage channel: DB override (set in CAD Admin, stored on the
// 'global' CadConfig doc) wins over env. Env accepts the canonical name
// plus common variants, and values are sanitized to the first snowflake
// so pasted-with-quotes/whitespace values still work.
function cadSanitizeChannelId(raw) {
  const m = String(raw || '').match(/\d{17,20}/);
  return m ? m[0] : '';
}
function cadBodycamChannelIdFromEnv() {
  return cadSanitizeChannelId(process.env.CAD_BODYCAM_CHANNEL_ID)
    || cadSanitizeChannelId(process.env.CAD_BODY_CAM_CHANNEL_ID)
    || cadSanitizeChannelId(process.env.BODYCAM_CHANNEL_ID)
    || cadSanitizeChannelId(process.env.CAD_BODY_CAM_CHANNEL)
    || '';
}
async function cadBodycamChannelId() {
  try {
    const c = await CadConfig.findOne({ guildId: GUILD_ID, division: 'global' }).lean().catch(() => null);
    const fromDb = cadSanitizeChannelId(c?.bodycamChannelId);
    if (fromDb) return fromDb;
  } catch {}
  return cadBodycamChannelIdFromEnv();
}
const _bodycamUploads = new Map();
async function cadResolveName(id) {
  try {
    const r = await fetch(`${DISCORD_API}/users/${id}`, { headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` } });
    if (r.ok) return (await r.json()).username || id;
  } catch {}
  return id;
}
async function cadEnrichEntry(e, nameCache) {
  let username = nameCache.get(e.discordId);
  if (!username) { username = await cadResolveName(e.discordId); nameCache.set(e.discordId, username); }
  let ch = e.characterId ? await CadCharacter.findById(e.characterId).lean().catch(() => null) : null;
  if (!ch) ch = await CadCharacter.findOne({ guildId: GUILD_ID, discordId: e.discordId, division: e.division }).lean().catch(() => null);
  return { ...e, username, characterName: ch?.name || null, characterCallsign: ch?.callsign || null };
}
async function cadAuth(req, res, next) {
  const tok = req.headers['x-cad-token'];
  if (!tok) return res.status(401).json({ error: 'Log your CAD character in first.' });
  try {
    const p = jwt.verify(tok, process.env.JWT_SECRET);
    if (p.type !== 'cad') throw new Error('bad token');
    const ch = await CadCharacter.findOne({ _id: p.cid, guildId: GUILD_ID }).lean();
    if (!ch) throw new Error('character gone');
    req.cadChar = ch;
    return next();
  } catch { return res.status(401).json({ error: 'CAD session expired - log your character in again.' }); }
}
function cadClassifyDivision(text) {
  const t = String(text || '').toLowerCase();
  if (/(fire|smoke|burn|alarm|medical|ambulance|injured|unconscious|hazmat|spill|overdose|cardiac)/.test(t)) return 'fd';
  if (/(tow|wrecker|stuck|disabled vehicle|road ?block|debris|closure|construction|spike|flat tire|out of gas|highway hazard)/.test(t)) return 'dot';
  return 'le';
}
function cadSuggestPriority(text, explicit) {
  if ([1, 2, 3].includes(Number(explicit))) return Number(explicit);
  const t = String(text || '').toLowerCase();
  if (/(gun|weapon|shots|shooting|armed|stab|fight|pursuit|structure fire|explosion|hostage|robber)/.test(t)) return 1;
  if (/(accident|crash|injured|medical|suspicious|disturbance|alarm)/.test(t)) return 2;
  return 3;
}
async function cadTimeline(callId, by, text) {
  await CadCall.updateOne({ _id: callId }, { $push: { timeline: { at: new Date(), by, text } }, $set: { updatedAt: new Date() } }).catch(() => null);
}
// Is a CAD character actually in the ER:LC game right now? "available"
// (10-8) is Discord-side duty status only, so auto-dispatch must also
// cross-check the live player list - otherwise units get dispatched to
// calls while the server is down / empty. Matcher is null when the
// ER:LC status check can't be determined (callers keep old behaviour).
async function cadInGameMatcher() {
  try {
    const st = await fetchErlcStatus();
    const list = st.playerList || [];
    if (!st.isOnline || !list.length) return { down: true };
    const pos = (p) => (typeof p.x === 'number' && typeof p.z === 'number')
      ? { x: p.x, z: p.z, street: String(p.street || ''), postal: String(p.postal || '') }
      : null;
    return {
      byDiscord: new Set(list.map((p) => p.discordId).filter(Boolean).map(String)),
      byCallsign: new Set(list.map((p) => String(p.callsign || '').trim().toUpperCase()).filter(Boolean)),
      byRoblox: new Set(list.map((p) => String(p.username || '').trim().toLowerCase()).filter(Boolean)),
      posByDiscord: new Map(list.filter((p) => p.discordId && pos(p)).map((p) => [String(p.discordId), pos(p)])),
      posByCallsign: new Map(list.filter((p) => p.callsign && pos(p)).map((p) => [String(p.callsign).trim().toUpperCase(), pos(p)])),
      posByRoblox: new Map(list.filter((p) => p.username && pos(p)).map((p) => [String(p.username).split(':')[0].trim().toLowerCase(), pos(p)])),
    };
  } catch { return null; }
}
async function cadRobloxMapForChars(chars) {
  try {
    const vers = await Verification.find({ discordId: { $in: (chars || []).map((c) => String(c.discordId || '')) } }).select('discordId robloxId').lean();
    await robloxNamesForIds((vers || []).map((v) => v.robloxId)).catch(() => null);
    return new Map((vers || []).map((v) => [String(v.discordId), String(_robloxNameCache.get(String(v.robloxId)) || '').trim().toLowerCase()]));
  } catch { return new Map(); }
}
async function cadUnitMatchesInGame(char, matcher, robloxByDiscord) {
  if (!matcher) return null;
  if (matcher.down) return false;
  if (char?.discordId && matcher.byDiscord.has(String(char.discordId))) return true;
  if (char?.callsign && matcher.byCallsign.has(String(char.callsign).trim().toUpperCase())) return true;
  const rn = robloxByDiscord?.get(String(char?.discordId || ''));
  if (rn && matcher.byRoblox.has(rn)) return true;
  return false;
}
function cadCharPosition(char, matcher, robloxByDiscord) {
  if (!matcher || matcher.down) return null;
  if (char?.discordId && matcher.posByDiscord?.get(String(char.discordId))) return matcher.posByDiscord.get(String(char.discordId));
  const rn = robloxByDiscord?.get(String(char?.discordId || ''));
  if (rn && matcher.posByRoblox?.get(rn)) return matcher.posByRoblox.get(rn);
  if (char?.callsign && matcher.posByCallsign?.get(String(char.callsign).trim().toUpperCase())) return matcher.posByCallsign.get(String(char.callsign).trim().toUpperCase());
  return null;
}
// AI assignment scoring: fewest active calls first, then nearest unit to
// the call origin (creator's in-game position when known; otherwise a
// street/postal match against the call's location text). Falls back to
// pure least-busy when no positions are available.
async function cadLeastBusyUnit(division, opts = {}) {
  const units = await CadCharacter.find({ guildId: GUILD_ID, division, available: true }).lean().catch(() => []);
  if (!units.length) return null;
  let pool = units;
  const matcher = await cadInGameMatcher().catch(() => null);
  let robloxByDiscord = new Map();
  if (matcher) {
    if (matcher.down) return null; // ER:LC down/empty: nobody can be dispatched in-game
    robloxByDiscord = await cadRobloxMapForChars(units).catch(() => new Map());
    pool = [];
    for (const u of units) { if (await cadUnitMatchesInGame(u, matcher, robloxByDiscord)) pool.push(u); }
    if (!pool.length) return null; // on duty in Discord, but none in-game right now
  }
  let origin = null;
  if (matcher && !matcher.down && opts.fromChar) {
    const fromRoblox = await cadRobloxMapForChars([opts.fromChar]).catch(() => new Map());
    origin = cadCharPosition(opts.fromChar, matcher, fromRoblox);
  }
  const locText = String(opts.locationText || '').toLowerCase();
  let best = null;
  for (const u of pool) {
    const active = await CadCall.countDocuments({ guildId: GUILD_ID, assignedCharacterId: String(u._id), status: { $ne: 'closed' } }).catch(() => 0);
    const pos = matcher && !matcher.down ? cadCharPosition(u, matcher, robloxByDiscord) : null;
    const dist = origin && pos ? Math.round(Math.hypot(origin.x - pos.x, origin.z - pos.z)) : null;
    const streetMatch = locText && pos && ((pos.street && locText.includes(pos.street.toLowerCase())) || (pos.postal && locText.includes(String(pos.postal).toLowerCase()))) ? 0 : 1;
    const cand = { ...u, _active: active, _dist: dist, _streetMatch: streetMatch, _nearest: dist !== null || streetMatch === 0 };
    if (!best
      || cand._active < best._active
      || (cand._active === best._active && cand._streetMatch < best._streetMatch)
      || (cand._active === best._active && cand._streetMatch === best._streetMatch && cand._dist !== null && (best._dist === null || cand._dist < best._dist))) {
      best = cand;
    }
  }
  return best;
}
function cadAssignWhy(unit, div) {
  const label = CAD_DIVISION_LABELS[div] || div;
  if (unit?._dist != null) return `nearest available ${label} unit (~${unit._dist}u away, ${unit._active || 0} active call(s))`;
  if (unit?._streetMatch === 0) return `nearest available ${label} unit (same street, ${unit._active || 0} active call(s))`;
  return `least-busy available ${label} unit (${unit?._active || 0} active call(s))`;
}
app.get('/api/cad/access', requireMember(), async (req, res) => {
  const mgmt = await cadIsMgmt(req);
  const divisionAccess = {};
  for (const div of CAD_DIVISIONS) divisionAccess[div] = mgmt || await cadHasDivisionRole(req.userId, div);
  const headsMap = await cadHeadsMap();
  const headOf = Object.entries(headsMap).filter(([, id]) => id === req.userId).map(([d]) => d);
  const dispMap = await cadDispatchersMap();
  const dispatchOf = CAD_DIVISIONS.filter((d) => (dispMap[d] || []).includes(req.userId));
  let chars = await CadCharacter.find({ guildId: GUILD_ID, discordId: req.userId }).sort({ createdAt: 1 }).lean().catch(() => []);
  // Backfill merged civilian mirrors for pre-existing LEO/FD/DOT characters.
  const needsMirror = (chars || []).filter((c) => c.division !== 'civ' && !c.linkedCharacterId);
  if (needsMirror.length) {
    for (const c of needsMirror) await ensureCivilianMirror(c).catch(() => null);
    chars = await CadCharacter.find({ guildId: GUILD_ID, discordId: req.userId }).sort({ createdAt: 1 }).lean().catch(() => chars);
  }
  await cadBackfillRobloxUsernames(chars);
  const myPermissions = {};
  for (const d of CAD_DIVISIONS) {
    const p = await cadUserPermissions(req, d);
    myPermissions[d] = { readReports: p.readReports, viewBodycam: p.viewBodycam || await cadCanViewBodycam(req, d), manageDeployments: p.manageDeployments };
  }
  const prefs = await CadPreference.findOne({ guildId: GUILD_ID, discordId: req.userId }).lean().catch(() => null);
  const charIds = new Set(chars.map((c) => String(c._id)));
  res.json({ configured: true, hasAccess: mgmt || Object.values(divisionAccess).some(Boolean) || headOf.length > 0 || dispatchOf.length > 0, isMgmt: mgmt, divisionAccess, headOf, dispatchOf, heads: headsMap, characters: chars.map(cadPublicChar), myPermissions, lastBoard: prefs?.lastBoard || null, lastCharacterId: prefs?.lastCharacterId && charIds.has(String(prefs.lastCharacterId)) ? String(prefs.lastCharacterId) : null });
});
app.patch('/api/cad/me/preferences', requireMember(), async (req, res) => {
  try {
    const { lastBoard, lastCharacterId } = req.body || {};
    const $set = { updatedAt: new Date() };
    if (lastBoard !== undefined) {
      if (lastBoard !== null && !CAD_DIVISIONS.includes(lastBoard)) return res.status(400).json({ error: 'Invalid board.' });
      $set.lastBoard = lastBoard;
    }
    if (lastCharacterId !== undefined) {
      if (lastCharacterId !== null) {
        const mine = await CadCharacter.findOne({ _id: lastCharacterId, guildId: GUILD_ID, discordId: req.userId }).select('_id').lean().catch(() => null);
        if (mine) $set.lastCharacterId = String(lastCharacterId);
      } else $set.lastCharacterId = null;
    }
    await CadPreference.updateOne(
      { guildId: GUILD_ID, discordId: req.userId },
      { $set, $setOnInsert: { guildId: GUILD_ID, discordId: req.userId } },
      { upsert: true }
    );
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/cad/codes', requireMember(), async (req, res) => {
  res.json({ codes: CAD_CODES, callTypes: CAD_CALL_TYPES, divisions: CAD_DIVISION_LABELS, statuses: CAD_STATUS_LABELS });
});
// Merged identities: an LEO/FD/DOT character IS the same person on the
// Civilian board, with their department as their civilian job. Creating
// a division character auto-creates (or links) a civilian mirror with
// the same name + PIN and job law_enforcement/firefighter/dot_worker.
// Mirrors carry isMirror + linkedCharacterId (both ways) and don't count
// toward the 3-character limit or earn civilian wages (duty wages pay
// via the primary character instead).
const DIVISION_CIV_JOB = { le: 'law_enforcement', fd: 'firefighter', dot: 'dot_worker' };
async function ensureCivilianMirror(primary) {
  if (!primary || primary.division === 'civ') return null;
  const job = DIVISION_CIV_JOB[primary.division];
  if (!job) return null;
  const nameRe = new RegExp(`^${escapeRegExp(primary.name)}$`, 'i');
  let mirror = await CadCharacter.findOne({ guildId: GUILD_ID, discordId: primary.discordId, division: 'civ', name: nameRe }).lean().catch(() => null);
  if (!mirror) {
    let callsign = String(primary.callsign || 'CIV').toUpperCase().slice(0, 20);
    for (let i = 0; i < 20; i++) {
      const taken = await CadCharacter.findOne({ guildId: GUILD_ID, division: 'civ', callsign }).select('_id').lean().catch(() => null);
      if (!taken) break;
      callsign = `${String(primary.callsign || 'CIV').toUpperCase().slice(0, 16)}-${i + 2}`.slice(0, 20);
    }
    mirror = await CadCharacter.create({
      guildId: GUILD_ID, discordId: primary.discordId, division: 'civ', name: primary.name, callsign,
      pinHash: primary.pinHash, robloxUsername: primary.robloxUsername || undefined,
      job, isMirror: true, linkedCharacterId: String(primary._id), available: false, createdAt: new Date(),
    }).then((d) => d.toObject()).catch(() => null);
    if (!mirror) return null;
  } else {
    await CadCharacter.updateOne({ _id: mirror._id }, { $set: { job, isMirror: true, linkedCharacterId: String(primary._id), pinHash: primary.pinHash } }).catch(() => null);
    mirror = { ...mirror, job, isMirror: true, linkedCharacterId: String(primary._id), pinHash: primary.pinHash };
  }
  await CadCharacter.updateOne({ _id: primary._id }, { $set: { linkedCharacterId: String(mirror._id) } }).catch(() => null);
  return mirror;
}
app.post('/api/cad/characters', requireMember(), async (req, res) => {
  const { division, name, callsign, pin } = req.body || {};
  if (!CAD_DIVISIONS.includes(division)) return res.status(400).json({ error: 'Pick a division.' });
  if (!(await cadGateDivision(req, res, division))) return;
  try {
    if (!String(name || '').trim()) return res.status(400).json({ error: 'Character name is required.' });
    if (!String(callsign || '').trim()) return res.status(400).json({ error: 'Callsign / unit number is required.' });
    if (!/^\d{4,8}$/.test(String(pin || ''))) return res.status(400).json({ error: 'PIN must be 4-8 digits.' });
    const mine = await CadCharacter.countDocuments({ guildId: GUILD_ID, discordId: req.userId, isMirror: { $ne: true } });
    if (mine >= 3) return res.status(400).json({ error: 'Maximum of 3 CAD characters per person.' });
    const cs = String(callsign).trim().toUpperCase().slice(0, 20);
    const dupe = await CadCharacter.findOne({ guildId: GUILD_ID, division, callsign: cs });
    if (dupe) return res.status(409).json({ error: `Callsign ${cs} is already taken in ${CAD_DIVISION_LABELS[division]}.` });
    const cleanName = String(name).trim().replace(/\s+/g, ' ').slice(0, 60);
    const dupeName = await CadCharacter.findOne({ guildId: GUILD_ID, division, name: new RegExp(`^${escapeRegExp(cleanName)}$`, 'i') }).select('_id callsign').lean().catch(() => null);
    if (dupeName) return res.status(409).json({ error: `A character named "${cleanName}" already exists in ${CAD_DIVISION_LABELS[division]} (callsign ${dupeName.callsign}) - character names must be unique per division.` });
    let robloxUsername = String(req.body?.robloxUsername || '').trim().slice(0, 60) || null;
    if (!robloxUsername) {
      const verif = await Verification.findOne({ discordId: req.userId }).select('robloxId').lean().catch(() => null);
      if (verif?.robloxId) {
        await robloxNamesForIds([verif.robloxId]).catch(() => null);
        robloxUsername = _robloxNameCache.get(String(verif.robloxId)) || null;
      }
    }
    const ch = await CadCharacter.create({ guildId: GUILD_ID, discordId: req.userId, division, name: cleanName, callsign: cs, pinHash: cadHashPin(String(pin)), robloxUsername: robloxUsername || undefined, available: false, createdAt: new Date() });
    const out = cadPublicChar(ch.toObject());
    if (division !== 'civ') {
      const mirror = await ensureCivilianMirror(ch.toObject()).catch(() => null);
      if (mirror) { out.linkedCharacterId = String(mirror._id); out.civilianMirror = cadPublicChar(mirror); }
    }
    res.status(201).json({ success: true, character: out });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.delete('/api/cad/characters/:id', requireMember(), async (req, res) => {
  const ch = await CadCharacter.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
  if (!ch) return res.status(404).json({ error: 'Character not found' });
  if (ch.discordId !== req.userId && !(await cadIsMgmt(req))) return res.status(403).json({ error: 'Not your character' });
  if (ch.linkedCharacterId) {
    const linked = await CadCharacter.findOne({ _id: ch.linkedCharacterId, guildId: GUILD_ID }).lean().catch(() => null);
    if (linked) {
      const clearJob = linked.division === 'civ' && ch.division !== 'civ' && Object.values(DIVISION_CIV_JOB).includes(linked.job);
      await CadCharacter.updateOne({ _id: linked._id }, { $set: { linkedCharacterId: null, isMirror: false, ...(clearJob ? { job: null } : {}) } }).catch(() => null);
    }
  }
  await CadCharacter.deleteOne({ _id: ch._id });
  res.json({ success: true });
});
app.post('/api/cad/character/login', requireMember(), async (req, res) => {
  const { characterId, pin } = req.body || {};
  const ch = await CadCharacter.findOne({ _id: characterId, guildId: GUILD_ID, discordId: req.userId }).lean().catch(() => null);
  if (!(await cadGateDivision(req, res, ch?.division))) return;
  if (!ch || !cadVerifyPin(String(pin || ''), ch.pinHash)) return res.status(401).json({ error: 'Wrong PIN or character not found.' });
  await cadBackfillRobloxUsernames([ch]);
  const token = jwt.sign({ cid: String(ch._id), div: ch.division, sub: req.userId, type: 'cad' }, process.env.JWT_SECRET, { expiresIn: '12h' });
  res.json({ success: true, token, character: cadPublicChar(ch) });
});
// One character per person: a department character counts as their
// civilian self whenever they are NOT on duty (available !== true) -
// civilian call routing/source, bounties, expungement. On duty they
// are forced to their own board as before. The linked civilian mirror
// doc still exists back-end (wages/job identity) but is never shown
// or logged into directly.
function cadIsCivActor(ch) {
  return !!ch && (ch.division === 'civ' || ch.available !== true);
}
app.post('/api/cad/calls', requireMember(), cadAuth, async (req, res) => {
  try {
    const ch = req.cadChar;
    if (cadServerDownConfirmed()) return res.status(503).json({ error: 'ER:LC server is offline - CAD is paused until it is back.' });
    const { callType, type, location, description, priority, division } = req.body || {};
    const typeName = String(callType || type || 'Other').trim().slice(0, 80) || 'Other';
    const known = CAD_CALL_TYPES.find((t) => t.type.toLowerCase() === typeName.toLowerCase());
    let div = known?.division || (CAD_DIVISIONS.includes(division) && division !== 'civ' ? division : null) || cadClassifyDivision(`${typeName} ${description || ''}`);
    if (!cadIsCivActor(ch)) div = ch.division;
    const call = await CadCall.create({
      guildId: GUILD_ID, division: div, type: typeName, code10: known?.code10 || null,
      location: String(location || '').trim() ? cadCleanLocation(location) : 'Not provided',
      description: String(description || '').trim().slice(0, 1000),
      priority: cadSuggestPriority(`${typeName} ${description || ''} ${location || ''}`, priority),
      status: 'pending', subjectName: String(req.body?.subjectName || '').trim().slice(0, 80) || null, source: cadIsCivActor(ch) ? 'civilian' : 'manual',
      createdByCharacterId: String(ch._id), createdByName: `${ch.callsign} · ${ch.name}`,
      timeline: [{ at: new Date(), by: `${ch.callsign} · ${ch.name}`, text: `Call created (${CAD_STATUS_LABELS.pending})` }],
      createdAt: new Date(), updatedAt: new Date(),
    });
    // AI Dispatch: auto-assign the least-busy / nearest available unit.
    let aiAssigned = null;
    const unit = await cadLeastBusyUnit(div, { fromChar: ch, locationText: location });
    if (unit) {
      await CadCall.updateOne({ _id: call._id }, { $set: { assignedCharacterId: String(unit._id), assignedCallsign: unit.callsign, assignedName: unit.name, status: 'dispatched', updatedAt: new Date() } });
      await cadTimeline(call._id, 'AI Dispatch', `Auto-assigned ${unit.callsign} · ${unit.name} (${cadAssignWhy(unit, div)})`);
      aiAssigned = unit.callsign;
    }
    const out = await CadCall.findById(call._id).lean();
    res.status(201).json({ success: true, call: out, aiAssigned });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
let _locCache = { at: 0, data: null };
app.get('/api/cad/locations', requireMember(), async (req, res) => {
  try {
    const mgmt = await cadIsMgmt(req).catch(() => false);
    const mine = await CadCharacter.find({ guildId: GUILD_ID, discordId: req.userId }).select('_id').lean().catch(() => []);
    if (!mgmt && !mine.length) return res.status(403).json({ error: 'CAD access required' });
    if (_locCache.data && Date.now() - _locCache.at < 5000) return res.json(_locCache.data);
    const st = await fetchErlcStatus();
    const players = (st.playerList || [])
      .filter((p) => Number.isFinite(p.x) && Number.isFinite(p.z))
      .map((p) => ({ username: String(p.username || '').split(':')[0], x: p.x, z: p.z, postal: p.postal || '', street: p.street || '', building: p.building || '', team: p.team || '', callsign: p.callsign || '', wantedStars: p.wantedStars || 0, permission: p.permission || '' }));
    const data = { players, total: (st.playerList || []).length, at: Date.now() };
    _locCache = { at: Date.now(), data };
    res.json(data);
  } catch (e) { res.status(500).json({ error: e.message }); }
});
app.get('/api/cad/calls', requireMember(), async (req, res) => {
  try {
    const mgmt = await cadIsMgmt(req);
    const mine = await CadCharacter.find({ guildId: GUILD_ID, discordId: req.userId }).select('division _id').lean().catch(() => []);
    // Board access comes from the whitelist roles, not from owning a character.
    const myDivs = new Set();
    for (const d of CAD_DIVISIONS) if (d !== 'civ' && await cadHasDivisionRole(req.userId, d)) myDivs.add(d);
    const heads = await cadHeadsMap();
    const headDivs = Object.entries(heads).filter(([, id]) => id === req.userId).map(([d]) => d);
    const isHeadDiv = (d) => headDivs.includes(d);
    const dispMap = await cadDispatchersMap();
    const dispDivs = CAD_DIVISIONS.filter((d) => (dispMap[d] || []).includes(req.userId));
    const isDispDiv = (d) => dispDivs.includes(d);
    const filter = { guildId: GUILD_ID };
    if (req.query.mine === '1') {
      filter.createdByCharacterId = { $in: mine.map((c) => String(c._id)) };
    } else if (req.query.division) {
      const div = String(req.query.division);
      if (!CAD_DIVISIONS.includes(div) || div === 'civ') return res.status(400).json({ error: 'Invalid division board.' });
      if (!mgmt && !myDivs.has(div) && !isHeadDiv(div) && !isDispDiv(div)) return res.status(403).json({ error: `You have no ${CAD_DIVISION_LABELS[div]} character on this board.` });
      filter.division = div;
      if (req.query.includeClosed !== '1') filter.status = { $ne: 'closed' };
    } else if (!mgmt) {
      filter.division = { $in: [...new Set([...myDivs, ...headDivs, ...dispDivs])].filter((d) => d !== 'civ') };
    }
    // Stale-call sweep: non-closed calls with zero timeline activity for
    // over 2 hours auto-close (old ER:LC-sync/dispatch calls otherwise sit
    // on boards forever - e.g. 15h-old calls while the server is empty).
    if (!_cadStaleSweepRunning) {
      _cadStaleSweepRunning = true;
      try {
        const cutoff = Date.now() - 2 * 60 * 60 * 1000;
        const openCalls = await CadCall.find({ guildId: GUILD_ID, status: { $ne: 'closed' } }).select('_id createdAt timeline').lean().catch(() => []);
        for (const c of openCalls || []) {
          let last = new Date(c.createdAt || 0).getTime() || 0;
          for (const t of c.timeline || []) { const ta = new Date(t.at || 0).getTime(); if (ta > last) last = ta; }
          if (last && last < cutoff) {
            await CadCall.updateOne({ _id: c._id }, { $set: { status: 'closed', closedAt: new Date(), closedReason: 'auto-stale' }, $push: { timeline: { text: 'Auto-closed \u2014 no activity for over 2 hours', by: 'System', at: new Date() } } }).catch(() => null);
          }
        }
      } catch {}
      _cadStaleSweepRunning = false;
    }
    const callsRaw = await CadCall.find(filter).sort({ createdAt: -1 }).limit(100).lean();
    const calls = callsRaw.map((c) => ({ ...c, location: cadCleanLocation(c.location) }));
    let serverUp = null;
    try {
      const _up = cadServerIsUp(await fetchErlcStatus());
      if (_up === true) _cadDownSince = null;
      else if (_up === false && _cadDownSince === null) _cadDownSince = Date.now();
      serverUp = !cadServerDownConfirmed();
    } catch {}
    res.json({ calls, isMgmt: mgmt, myDivisions: [...myDivs], serverUp });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/cad/calls/:id/assign-nearest', requireMember(), async (req, res) => {
  try {
    const call = await CadCall.findOne({ _id: req.params.id, guildId: GUILD_ID });
    if (!call) return res.status(404).json({ error: 'Call not found' });
    if (call.status === 'closed') return res.status(400).json({ error: 'That call is closed.' });
    const mgmt = await cadIsMgmt(req).catch(() => false);
    let ch = null;
    const tok = req.headers['x-cad-token'];
    if (tok) { try { const p = jwt.verify(tok, process.env.JWT_SECRET); if (p.type === 'cad') ch = await CadCharacter.findOne({ _id: p.cid, guildId: GUILD_ID }).lean(); } catch {} }
    const heads = await cadHeadsMap().catch(() => ({}));
    const isHead = heads[call.division] === req.userId || await cadIsDispatcherOf(req, call.division).catch(() => false);
    const sameDiv = !!ch && ch.division === call.division && !cadIsCivActor(ch);
    if (!mgmt && !isHead && !sameDiv) return res.status(403).json({ error: 'Only dispatch (management, department head) or same-division units can AI-assign.' });
    const unit = await cadLeastBusyUnit(call.division, { locationText: call.location, fromChar: ch && !cadIsCivActor(ch) && ch.division === call.division ? ch : null });
    if (!unit) return res.status(400).json({ error: 'No available in-game unit to assign right now (ER:LC may be offline or empty).' });
    const by = ch ? `${ch.callsign} \u00b7 ${ch.name}` : 'Management';
    await CadCall.updateOne({ _id: call._id }, { $set: { assignedCharacterId: String(unit._id), assignedCallsign: unit.callsign, assignedName: unit.name, status: call.status === 'pending' ? 'dispatched' : call.status, updatedAt: new Date() } });
    await cadTimeline(call._id, by, `AI-assigned ${unit.callsign} \u00b7 ${unit.name} (${cadAssignWhy(unit, call.division)})`).catch(() => null);
    await writeAudit(req.userId, 'cad.call_assign_nearest', 'cad_call', String(call._id), { unit: unit.callsign });
    const out = await CadCall.findById(call._id).lean();
    res.json({ success: true, call: out, assigned: unit.callsign });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/cad/calls/:id', requireMember(), async (req, res) => {
  try {
    const call = await CadCall.findOne({ _id: req.params.id, guildId: GUILD_ID });
    if (!call) return res.status(404).json({ error: 'Call not found' });
    const mgmt = await cadIsMgmt(req);
    let ch = null;
    const tok = req.headers['x-cad-token'];
    if (tok) { try { const p = jwt.verify(tok, process.env.JWT_SECRET); if (p.type === 'cad') ch = await CadCharacter.findOne({ _id: p.cid, guildId: GUILD_ID }).lean(); } catch {} }
    const heads = await cadHeadsMap();
    const isHead = heads[call.division] === req.userId || await cadIsDispatcherOf(req, call.division);
    if (!mgmt && !ch && !isHead) return res.status(401).json({ error: 'Log your CAD character in first.' });
    const sameDiv = !!ch && ch.division === call.division;
    const isAssigned = !!ch && call.assignedCharacterId && String(ch._id) === String(call.assignedCharacterId);
    if (!mgmt && !sameDiv && !isAssigned && !isHead) return res.status(403).json({ error: 'You cannot act on this call.' });
    const by = ch ? `${ch.callsign} · ${ch.name}` : 'Management';
    const { status, assignedCharacterId, note, attach, detach } = req.body || {};
    const fields = {};
    const pushes = [];
    if (note && String(note).trim()) pushes.push({ at: new Date(), by, text: String(note).trim().slice(0, 1000) });
    if (assignedCharacterId !== undefined) {
      if (!mgmt && !sameDiv && !isHead) return res.status(403).json({ error: 'Only dispatch (management, department head) or same-division units can assign.' });
      if (assignedCharacterId) {
        const unit = await CadCharacter.findOne({ _id: assignedCharacterId, guildId: GUILD_ID, division: call.division }).lean().catch(() => null);
        if (!unit) return res.status(400).json({ error: 'Unit not found on this division board.' });
        fields.assignedCharacterId = String(unit._id); fields.assignedCallsign = unit.callsign; fields.assignedName = unit.name;
        pushes.push({ at: new Date(), by, text: `Assigned ${unit.callsign} · ${unit.name}` });
        if (call.status === 'pending') fields.status = 'dispatched';
      } else {
        fields.assignedCharacterId = null; fields.assignedCallsign = null; fields.assignedName = null;
        pushes.push({ at: new Date(), by, text: 'Unassigned' });
        if (call.status === 'dispatched') fields.status = 'pending';
      }
    }
    // Attach/detach: an extra unit joining this call (backup/second unit).
    // Requires a logged-in CAD character on the same board (MDT/board).
    if (attach || detach) {
      if (!ch) return res.status(401).json({ error: 'Log your CAD character in first to attach to a call.' });
      if (ch.division !== call.division) return res.status(403).json({ error: 'You can only attach to calls on your own board.' });
      if (call.status === 'closed') return res.status(400).json({ error: 'That call is closed.' });
      const attachedUnits = Array.isArray(call.attachedUnits) ? call.attachedUnits : [];
      const already = attachedUnits.find((u) => String(u.characterId) === String(ch._id));
      if (attach) {
        if (String(call.assignedCharacterId || '') === String(ch._id)) return res.status(400).json({ error: 'You are already the assigned unit on this call.' });
        if (!already) {
          fields.attachedUnits = [...attachedUnits, { characterId: String(ch._id), callsign: ch.callsign, name: ch.name, discordId: req.userId, attachedAt: new Date() }].slice(-12);
          pushes.push({ at: new Date(), by, text: `${ch.callsign} · ${ch.name} attached to this call` });
        }
      } else if (detach) {
        if (!already) return res.status(400).json({ error: "You're not attached to this call." });
        fields.attachedUnits = attachedUnits.filter((u) => String(u.characterId) !== String(ch._id));
        pushes.push({ at: new Date(), by, text: `${ch.callsign} · ${ch.name} detached from this call` });
      }
    }
    if (status) {
      if (!CAD_STATUSES.includes(status)) return res.status(400).json({ error: 'Invalid status.' });
      if (status === 'dispatched' && !fields.assignedCharacterId && !call.assignedCharacterId) return res.status(400).json({ error: 'Assign a unit before dispatching.' });
      fields.status = status;
      if (status === 'closed') fields.closedAt = new Date();
      pushes.push({ at: new Date(), by, text: `Status → ${CAD_STATUS_LABELS[status]}` });
    }
    fields.updatedAt = new Date();
    const update = { $set: fields };
    if (pushes.length) update.$push = { timeline: { $each: pushes } };
    await CadCall.updateOne({ _id: call._id }, update);
    const out = await CadCall.findById(call._id).lean();
    res.json({ success: true, call: out });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// ─── CAD call reports ───
function cadReportPublic(r, canReadAll, perms) {
  return { ...r, canEdit: r.discordId === perms._uid || perms.isHead || perms.isMgmt, canDelete: r.discordId === perms._uid || perms.isHead || perms.isMgmt, canReadAll };
}
async function cadResolveReportWriter(req, call) {
  let ch = null;
  const tok = req.headers['x-cad-token'];
  if (tok) { try { const p = jwt.verify(tok, process.env.JWT_SECRET); if (p.type === 'cad') ch = await CadCharacter.findOne({ _id: p.cid, guildId: GUILD_ID }).lean().catch(() => null); } catch {} }
  if (!ch || ch.division !== call.division) {
    const mine = await CadCharacter.find({ guildId: GUILD_ID, discordId: req.userId, division: call.division }).lean().catch(() => []);
    ch = mine.find((c) => String(c._id) === String(call.assignedCharacterId || ''))
      || mine.find((c) => (call.attachedUnits || []).some((u) => String(u.characterId) === String(c._id)))
      || mine[0] || null;
  }
  const perms = await cadUserPermissions(req, call.division);
  const assigned = !!ch && String(call.assignedCharacterId || '') === String(ch._id);
  const attached = !!ch && (call.attachedUnits || []).some((u) => String(u.characterId) === String(ch._id));
  const eligible = assigned || attached || perms.isMgmt || perms.isHead || await cadIsDispatcherOf(req, call.division);
  return { character: ch, eligible, assigned, attached, perms };
}
app.post('/api/cad/calls/:id/reports', requireMember(), async (req, res) => {
  try {
    const call = await CadCall.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean();
    if (!call) return res.status(404).json({ error: 'Call not found' });
    const w = await cadResolveReportWriter(req, call);
    if (!w.eligible) return res.status(403).json({ error: 'Only the assigned unit, attached units, dispatch or command can write a report on this call.' });
    const body = cadStripMentions(req.body?.body).slice(0, 4000);
    if (!body) return res.status(400).json({ error: 'Report body is required.' });
    const title = cadStripMentions(req.body?.title).slice(0, 120) || `${call.type} - ${call.location || 'No location'}`;
    const outcomeRaw = cadStripMentions(req.body?.outcome).slice(0, 80);
    const outcome = CAD_REPORT_OUTCOMES.includes(outcomeRaw) ? outcomeRaw : (outcomeRaw || null);
    const report = await CadCallReport.create({
      guildId: GUILD_ID, callId: String(call._id), division: call.division,
      callType: call.type, callLocation: call.location || '', callStatus: call.status,
      characterId: w.character ? String(w.character._id) : null,
      discordId: req.userId,
      callsign: w.character?.callsign || (w.perms.isHead ? 'Command' : 'Staff'),
      name: w.character?.name || await cadResolveName(req.userId),
      title, body, outcome,
      createdAt: new Date(), updatedAt: new Date(),
    });
    await cadTimeline(call._id, w.character ? `${w.character.callsign} · ${w.character.name}` : 'Command', `Wrote a call report (${title})`);
    await CadCall.updateOne({ _id: call._id }, { $set: { status: "closed", closedAt: new Date(), closedReason: "report-written", updatedAt: new Date() } });
    await writeAudit(req.userId, 'cad.report_write', 'cad_call_report', String(report._id), { callId: String(call._id), division: call.division });
    res.status(201).json({ success: true, report });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/cad/calls/:id/reports', requireMember(), async (req, res) => {
  try {
    const call = await CadCall.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean();
    if (!call) return res.status(404).json({ error: 'Call not found' });
    if (!(await cadBoardAccess(req, call.division))) return res.status(403).json({ error: 'No access to this board.' });
    const perms = await cadUserPermissions(req, call.division);
    const w = await cadResolveReportWriter(req, call);
    const filter = { guildId: GUILD_ID, callId: String(call._id) };
    if (!perms.readReports) filter.discordId = req.userId;
    const rows = await CadCallReport.find(filter).sort({ createdAt: -1 }).limit(100).lean();
    res.json({ reports: rows.map((r) => cadReportPublic(r, perms.readReports, { ...perms, _uid: req.userId })), canWrite: w.eligible, canReadAll: perms.readReports });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/cad/reports', requireMember(), async (req, res) => {
  try {
    const division = String(req.query.division || '');
    if (!CAD_DIVISIONS.includes(division) || division === 'civ') return res.status(400).json({ error: 'Pick a division board (LE, FD or DOT).' });
    if (!(await cadBoardAccess(req, division))) return res.status(403).json({ error: 'No access to this board.' });
    const perms = await cadUserPermissions(req, division);
    const filter = { guildId: GUILD_ID, division };
    if (!perms.readReports) filter.discordId = req.userId;
    const q = String(req.query.q || '').trim().slice(0, 80);
    if (q) {
      const rx = new RegExp(escapeRegExp(q), 'i');
      filter.$or = [{ title: rx }, { body: rx }, { name: rx }, { callsign: rx }, { callType: rx }];
    }
    const rows = await CadCallReport.find(filter).sort({ createdAt: -1 }).limit(100).lean();
    res.json({ reports: rows.map((r) => cadReportPublic(r, perms.readReports, { ...perms, _uid: req.userId })), canReadAll: perms.readReports });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/cad/reports/:id', requireMember(), async (req, res) => {
  try {
    const report = await CadCallReport.findOne({ _id: req.params.id, guildId: GUILD_ID });
    if (!report) return res.status(404).json({ error: 'Report not found' });
    const perms = await cadUserPermissions(req, report.division);
    if (report.discordId !== req.userId && !perms.isHead && !perms.isMgmt) return res.status(403).json({ error: 'Only the author, your department head or management can edit this report.' });
    const fields = { updatedAt: new Date() };
    if (typeof req.body?.body === 'string' && req.body.body.trim()) fields.body = cadStripMentions(req.body.body).slice(0, 4000);
    if (typeof req.body?.title === 'string') fields.title = cadStripMentions(req.body.title).slice(0, 120) || report.title;
    if (typeof req.body?.outcome === 'string') fields.outcome = cadStripMentions(req.body.outcome).slice(0, 80) || null;
    if (!fields.body && !fields.title && fields.outcome === undefined) return res.status(400).json({ error: 'Nothing to update.' });
    fields.editedBy = req.userId; fields.editedAt = new Date();
    await CadCallReport.updateOne({ _id: report._id }, { $set: fields });
    await writeAudit(req.userId, 'cad.report_edit', 'cad_call_report', String(report._id), {});
    res.json({ success: true, report: await CadCallReport.findById(report._id).lean() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.delete('/api/cad/reports/:id', requireMember(), async (req, res) => {
  try {
    const report = await CadCallReport.findOne({ _id: req.params.id, guildId: GUILD_ID });
    if (!report) return res.status(404).json({ error: 'Report not found' });
    const perms = await cadUserPermissions(req, report.division);
    if (report.discordId !== req.userId && !perms.isHead && !perms.isMgmt) return res.status(403).json({ error: 'Only the author, your department head or management can delete this report.' });
    await CadCallReport.deleteOne({ _id: report._id });
    await writeAudit(req.userId, 'cad.report_delete', 'cad_call_report', String(report._id), { callId: report.callId });
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// ─── CAD deployments (pings a team in Discord) ───
app.post('/api/cad/deployments', requireMember(), async (req, res) => {
  try {
    const target = String(req.body?.division || '');
    if (!['le', 'fd', 'dot'].includes(target)) return res.status(400).json({ error: 'Pick the team to deploy (Law Enforcement, Fire / EMS or DOT).' });
    const perms = await cadUserPermissions(req, target);
    if (!perms.manageDeployments) return res.status(403).json({ error: `You need the Manage Deployments permission on your ${CAD_DIVISION_LABELS[target]} rank to send a deployment (department heads and management always can).` });
    const title = cadStripMentions(req.body?.title).slice(0, 120);
    if (!title) return res.status(400).json({ error: 'Deployment title is required.' });
    const location = cadStripMentions(req.body?.location).slice(0, 140);
    const details = cadStripMentions(req.body?.details).slice(0, 1000);
    let requestedCount = parseInt(req.body?.requestedCount, 10);
    if (!Number.isFinite(requestedCount) || requestedCount < 0) requestedCount = 0;
    requestedCount = Math.min(50, requestedCount);
    const pingRoles = await cadDeploymentPingRoles(target);
    const channelId = cadDeploymentChannelId();
    const myChars = await CadCharacter.find({ guildId: GUILD_ID, discordId: req.userId, division: target }).lean().catch(() => []);
    const myChar = myChars[0] || null;
    const draft = {
      guildId: GUILD_ID, division: target, title, location: location || null, details: details || null,
      requestedCount, status: 'active',
      issuedById: req.userId, issuedByName: await cadResolveName(req.userId),
      issuedByCallsign: myChar?.callsign || null, issuedByCharacterName: myChar?.name || null,
      createdAt: new Date(), updatedAt: new Date(),
    };
    let emoji = '';
    try { emoji = cadPickServerEmoji(await cadGuildEmojis(), target); } catch {}
    const container = cadDeploymentContainer(draft, emoji, pingRoles);
    let msg = null;
    try {
      // Components V2 forbids the legacy `content` field (Discord 50035) -
      // the role ping lives inside the container ("-# CC: ..." line).
      msg = await discordRest('POST', `/channels/${channelId}/messages`, {
        components: [container],
        flags: C.FLAGS_COMPONENTS_V2,
        allowed_mentions: { roles: pingRoles, parse: [] },
      });
    } catch (e) {
      return res.status(502).json({ error: `Could not post the deployment to the Discord deployments channel (${channelId}) - check the bot can post and mention roles there. (${e.message})` });
    }
    const dep = await CadDeployment.create({ ...draft, discordChannelId: channelId, discordMessageId: msg?.id || null, pingedRoleIds: pingRoles, emojiToken: emoji || null });
    await writeAudit(req.userId, 'cad.deployment_create', 'cad_deployment', String(dep._id), { division: target, title });
    res.status(201).json({ success: true, deployment: dep });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/cad/deployments', requireMember(), async (req, res) => {
  try {
    const mgmt = await cadIsMgmt(req);
    let divisions;
    if (req.query.division) {
      const d = String(req.query.division);
      if (!['le', 'fd', 'dot'].includes(d)) return res.status(400).json({ error: 'Invalid division.' });
      if (!(await cadBoardAccess(req, d))) return res.status(403).json({ error: 'No access to this board.' });
      divisions = [d];
    } else if (mgmt) {
      divisions = ['le', 'fd', 'dot'];
    } else {
      const chars = await CadCharacter.find({ guildId: GUILD_ID, discordId: req.userId }).select('division').lean().catch(() => []);
      const heads = await cadHeadsMap();
      const dispMap = await cadDispatchersMap();
      divisions = [...new Set([...chars.map((c) => c.division), ...Object.entries(heads).filter(([, id]) => id === req.userId).map(([d]) => d), ...CAD_DIVISIONS.filter((d) => (dispMap[d] || []).includes(req.userId))])].filter((d) => ['le', 'fd', 'dot'].includes(d));
    }
    const rows = await CadDeployment.find({ guildId: GUILD_ID, division: { $in: divisions } }).sort({ createdAt: -1 }).limit(50).lean();
    const permsCache = {};
    const out = [];
    for (const dep of rows) {
      if (!permsCache[dep.division]) permsCache[dep.division] = await cadUserPermissions(req, dep.division);
      const p = permsCache[dep.division];
      out.push({ ...dep, canManage: p.manageDeployments || dep.issuedById === req.userId });
    }
    res.json({ deployments: out });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/cad/deployments/:id', requireMember(), async (req, res) => {
  try {
    const dep = await CadDeployment.findOne({ _id: req.params.id, guildId: GUILD_ID });
    if (!dep) return res.status(404).json({ error: 'Deployment not found' });
    const status = String(req.body?.status || '');
    if (!['active', 'stood-down', 'completed'].includes(status)) return res.status(400).json({ error: 'Invalid status.' });
    const perms = await cadUserPermissions(req, dep.division);
    if (!perms.manageDeployments && dep.issuedById !== req.userId) return res.status(403).json({ error: 'Only the issuer, a rank with Manage Deployments, your department head or management can change this deployment.' });
    await CadDeployment.updateOne({ _id: dep._id }, { $set: { status, updatedAt: new Date(), ...(status !== 'active' ? { stoodDownAt: new Date(), stoodDownBy: req.userId } : {}) } });
    const updated = await CadDeployment.findById(dep._id).lean();
    // Best-effort: reflect the new status on the Discord embed.
    if (updated.discordMessageId && updated.discordChannelId) {
      try { await discordRest('PATCH', `/channels/${updated.discordChannelId}/messages/${updated.discordMessageId}`, { components: [cadDeploymentContainer(updated, updated.emojiToken || '', updated.pingedRoleIds || [])], flags: C.FLAGS_COMPONENTS_V2 }); } catch (e) { console.warn('[cad] deployment edit failed:', updated._id, e.message); }
    }
    await writeAudit(req.userId, 'cad.deployment_status', 'cad_deployment', String(dep._id), { status });
    res.json({ success: true, deployment: updated });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
async function maybeSendDutySummary(ch) {
  try {
    if (!ch || ch.division === 'civ' || !ch.availableSince || !ch.discordId) return;
    const start = new Date(ch.availableSince);
    const mins = Math.floor((Date.now() - start.getTime()) / 60000);
    if (mins < 15) return;
    const [calls, fines, wages] = await Promise.all([
      CadCall.countDocuments({ guildId: GUILD_ID, assignedCharacterId: String(ch._id), createdAt: { $gte: start } }).catch(() => 0),
      CivLedger.find({ guildId: GUILD_ID, byId: ch.discordId, kind: 'fine', createdAt: { $gte: start } }).select('amount').lean().catch(() => []),
      CivLedger.find({ guildId: GUILD_ID, discordId: ch.discordId, kind: 'income', createdAt: { $gte: start } }).select('amount').lean().catch(() => []),
    ]);
    const fineTotal = fines.reduce((a, f) => a + (f.amount || 0), 0);
    const wageTotal = wages.reduce((a, w) => a + (w.amount || 0), 0);
    await sendDM(ch.discordId, { components: [C.container(C.text(`### Shift summary - ${ch.callsign} · ${ch.name}\nOn duty **${Math.floor(mins / 60)}h ${mins % 60}m**\nCalls handled: **${calls}**\nWages earned: **$${wageTotal.toLocaleString()}**\nFines issued: **${fines.length}** ($${fineTotal.toLocaleString()})\n\nThanks for your service.`))] }).catch(() => null);
  } catch {}
}
app.post('/api/cad/availability', requireMember(), cadAuth, async (req, res) => {
  try {
    const ch = req.cadChar;
    if (ch.division === 'civ') return res.status(400).json({ error: 'Civilian characters do not take calls.' });
    const available = !!req.body?.available;
    if (!available && ch.available) maybeSendDutySummary(ch).catch(() => null);
    if (ch.availableSince) await closeCadDutySpan(ch, 'self', req.userId).catch(() => null);
    await CadCharacter.updateOne({ _id: ch._id }, { $set: { available, availableSince: available ? new Date() : null } });
    let autoAssigned = null;
    if (available) {
      // Don't auto-assign while ER:LC is down/empty or this unit isn't
      // in-game (matcher null = status unknown, keep old behaviour).
      const matcher = await cadInGameMatcher().catch(() => null);
      let inGame = true;
      if (matcher) {
        const robloxByDiscord = matcher.down ? new Map() : await cadRobloxMapForChars([ch]).catch(() => new Map());
        inGame = await cadUnitMatchesInGame(ch, matcher, robloxByDiscord);
      }
      const pending = inGame ? await CadCall.findOne({ guildId: GUILD_ID, division: ch.division, status: 'pending' }).sort({ priority: 1, createdAt: 1 }).lean() : null;
      if (pending) {
        await CadCall.updateOne({ _id: pending._id }, { $set: { assignedCharacterId: String(ch._id), assignedCallsign: ch.callsign, assignedName: ch.name, status: 'dispatched', updatedAt: new Date() } });
        await cadTimeline(pending._id, 'AI Dispatch', `Auto-assigned ${ch.callsign} · ${ch.name} (just went available)`);
        autoAssigned = pending._id.toString();
      }
    }
    const out = await CadCharacter.findById(ch._id).lean();
    res.json({ success: true, character: cadPublicChar(out), autoAssigned });
  } catch (err) { res.status(500).json({ error: err.message }); }
app.get("/api/cad/on-duty", requireMember(), cadAuth, async (req, res) => {
  try {
    const chars = await CadCharacter.find({ guildId: GUILD_ID, available: true, division: { $in: ["le", "fd", "dot"] } }).select("discordId name callsign division availableSince").lean().catch(() => []);
    const onDuty = chars.map((c) => ({ discordId: String(c.discordId), name: c.name, callsign: c.callsign || null, division: c.division, since: c.availableSince || null }));
    res.json({ onDuty, count: onDuty.length });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

});
app.get('/api/cad/units', requireMember(), async (req, res) => {
  try {
    const division = String(req.query.division || '');
    if (!CAD_DIVISIONS.includes(division) || division === 'civ') return res.status(400).json({ error: 'Invalid division.' });
    const mgmt = await cadIsMgmt(req);
    const heads = await cadHeadsMap();
    if (!mgmt && heads[division] !== req.userId && !(await cadIsDispatcherOf(req, division))) {
      if (!(await cadHasDivisionRole(req.userId, division))) return res.status(403).json({ error: 'You need the whitelist role for this board.' });
    }
    const units = await CadCharacter.find({ guildId: GUILD_ID, division }).lean().catch(() => []);
    const out = [];
    for (const u of units) {
      const active = await CadCall.countDocuments({ guildId: GUILD_ID, assignedCharacterId: String(u._id), status: { $ne: 'closed' } }).catch(() => 0);
      out.push({ ...cadPublicChar(u), activeCalls: active });
    }
    out.sort((a, b) => (Number(b.available) - Number(a.available)) || (a.activeCalls - b.activeCalls));
    res.json({ units: out });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// ─── CAD ADMIN: department heads, ranks, roster ───
app.get('/api/cad/admin/state', requireMember(), async (req, res) => {
  const mgmt = await cadIsMgmt(req);
  const deptAdmin = await cadIsDeptAdmin(req);
  const heads = await cadHeadsMap();
  const headOf = Object.entries(heads).filter(([, id]) => id === req.userId).map(([d]) => d);
  const headRows = [];
  for (const div of CAD_DIVISIONS) {
    const hid = heads[div] || null;
    headRows.push({ division: div, discordId: hid, username: hid ? await cadResolveName(hid) : null });
  }
  const dispRowsAll = await CadDispatcher.find({ guildId: GUILD_ID }).lean().catch(() => []);
  const dispNameCache = new Map();
  const dispatcherRows = {};
  for (const div of CAD_DIVISIONS) {
    dispatcherRows[div] = [];
    for (const row of dispRowsAll.filter((r) => r.division === div)) {
      const pid = row.discordId;
      let un = dispNameCache.get(pid);
      if (!un) { un = await cadResolveName(pid); dispNameCache.set(pid, un); }
      dispatcherRows[div].push({ _id: String(row._id), discordId: pid, username: un });
    }
  }
  const bodycamMinLevels = {};
  for (const div of CAD_DIVISIONS) bodycamMinLevels[div] = await cadBodycamMinLevel(div);
  const bodycamChannelId = await cadBodycamChannelId();
  const deploymentPingRoles = {};
  for (const d of ['le', 'fd', 'dot']) deploymentPingRoles[d] = await cadDeploymentPingRoles(d);
  const largeTransferThreshold = Math.max(1000, Number(process.env.LARGE_TRANSFER_THRESHOLD) || 50000);
  const largeRows = await CivLedger.find({ guildId: GUILD_ID, $or: [{ amount: { $gte: largeTransferThreshold } }, { amount: { $lte: -largeTransferThreshold } }] }).sort({ createdAt: -1 }).limit(20).select('robloxName amount reason kind createdAt').lean().catch(() => []);
  const largeTransfers = (largeRows || []).map((r) => ({ robloxName: r.robloxName || '', amount: r.amount || 0, reason: r.reason || '', kind: r.kind || '', at: r.createdAt || null }));
  // CAD shifts: who is on duty now (force-endable by admins) and who is
  // below this week's CAD expectation (counted spans only - spans
  // shorter than the minimum shift time do not count, staff quota
  // exemptions and approved LOA are honored like normal staff quota).
  const shiftSettings = await cadShiftSettings();
  const onDutyChars = await CadCharacter.find({ guildId: GUILD_ID, available: true, division: { $in: ['le', 'fd', 'dot'] } }).select('discordId name callsign division availableSince').lean().catch(() => []);
  const onDutyNow = [];
  for (const c of onDutyChars || []) {
    onDutyNow.push({
      characterId: String(c._id), discordId: c.discordId, name: c.name, callsign: c.callsign || null,
      division: c.division, username: c.discordId ? await cadResolveName(c.discordId) : null,
      sinceMinutes: c.availableSince ? Math.floor((Date.now() - new Date(c.availableSince).getTime()) / 60000) : 0,
    });
  }
  const weekStart = botWeekStart();
  const deptChars = await CadCharacter.find({ guildId: GUILD_ID, division: { $in: ['le', 'fd', 'dot'] } }).select('discordId division name').lean().catch(() => []);
  const byUser = new Map();
  for (const c of deptChars || []) {
    if (!c.discordId) continue;
    const id = String(c.discordId);
    if (!byUser.has(id)) byUser.set(id, { discordId: id, divisions: new Set(), countedMs: 0, shortShifts: 0, totalShifts: 0 });
    byUser.get(id).divisions.add(c.division);
  }
  const spans = await CadDutySpan.find({ guildId: GUILD_ID, startedAt: { $gte: weekStart } }).select('discordId durationMs').lean().catch(() => []);
  for (const s of spans || []) {
    const u = byUser.get(String(s.discordId));
    if (!u) continue;
    const ms = Math.max(0, Number(s.durationMs) || 0);
    u.totalShifts++;
    if (ms >= shiftSettings.minShiftMinutes * 60000) u.countedMs += ms; else u.shortShifts++;
  }
  for (const c of onDutyChars || []) {
    const u = byUser.get(String(c.discordId));
    if (!u || !c.availableSince) continue;
    const elapsed = Date.now() - new Date(c.availableSince).getTime();
    if (elapsed >= shiftSettings.minShiftMinutes * 60000) u.countedMs += elapsed;
  }
  const quotaCfg = await getQuotaConfigDoc().catch(() => null);
  const exemptIds = new Set((quotaCfg?.exemptUserIds || []).map(String));
  const shiftExpectations = [];
  for (const u of byUser.values()) {
    const countedMinutes = Math.floor(u.countedMs / 60000);
    const exempt = exemptIds.has(u.discordId);
    const onLoa = exempt ? false : await isOnApprovedLOA(u.discordId).catch(() => false);
    shiftExpectations.push({
      discordId: u.discordId, username: await cadResolveName(u.discordId), divisions: [...u.divisions],
      countedMinutes, targetMinutes: shiftSettings.weeklyMinMinutes,
      shortShifts: u.shortShifts, totalShifts: u.totalShifts,
      exempt, onLoa, flagged: !exempt && !onLoa && countedMinutes < shiftSettings.weeklyMinMinutes,
    });
  }
  shiftExpectations.sort((a, b) => (a.flagged === b.flagged ? a.countedMinutes - b.countedMinutes : a.flagged ? -1 : 1));
  res.json({ success: true, isMgmt: mgmt, isDeptAdmin: deptAdmin, headOf, heads: headRows, dispatchers: dispatcherRows, bodycamMinLevels, bodycamChannelId, bodycamConfigured: !!bodycamChannelId, deploymentChannelId: cadDeploymentChannelId(), deploymentPingRoles, largeTransfers, largeTransferThreshold, shiftSettings, onDutyNow, shiftExpectations, weekStart });
});
app.post('/api/cad/admin/shift-settings', requireMember(), async (req, res) => {
  try {
    const isDeptHead = Object.values(await cadHeadsMap().catch(() => ({}))).map(String).includes(String(req.userId));
    if (!(await cadIsDeptAdmin(req)) && !isDeptHead) return res.status(403).json({ error: 'Only management, Department Administration, or department heads can change CAD shift expectations.' });
    const minShiftMinutes = Math.min(1440, Math.max(0, Math.round(Number(req.body?.minShiftMinutes) || 0)));
    const weeklyMinMinutes = Math.min(10080, Math.max(0, Math.round(Number(req.body?.weeklyMinMinutes) || 0)));
    await CadConfig.updateOne({ guildId: GUILD_ID, division: 'global' }, { $set: { guildId: GUILD_ID, division: 'global', cadMinShiftMinutes: minShiftMinutes, cadWeeklyMinMinutes: weeklyMinMinutes, updatedAt: new Date() }, $setOnInsert: { createdAt: new Date() } }, { upsert: true });
    await writeAudit(req.userId, 'cad.shift_settings', 'cad_config', 'global', { minShiftMinutes, weeklyMinMinutes }).catch(() => null);
    res.json({ success: true, shiftSettings: { minShiftMinutes, weeklyMinMinutes } });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/cad/admin/force-end-shift', requireMember(), async (req, res) => {
  try {
    if (!(await cadIsDeptAdmin(req))) return res.status(403).json({ error: 'Only management or Department Administration can force-end CAD shifts.' });
    const characterId = String(req.body?.characterId || '');
    const ch = await CadCharacter.findOne({ _id: characterId, guildId: GUILD_ID }).lean().catch(() => null);
    if (!ch) return res.status(404).json({ error: 'Character not found.' });
    if (!ch.available) return res.status(400).json({ error: 'That unit is not on duty right now.' });
    maybeSendDutySummary(ch).catch(() => null);
    const span = await closeCadDutySpan(ch, 'admin', req.userId).catch(() => null);
    await CadCharacter.updateOne({ _id: ch._id }, { $set: { available: false, availableSince: null } });
    await writeAudit(req.userId, 'cad.shift_force_end', 'cad_character', String(ch._id), { division: ch.division, discordId: ch.discordId, durationMs: span?.durationMs || null, counted: span?.counted ?? null }).catch(() => null);
    res.json({ success: true, span: span ? { durationMs: span.durationMs, counted: span.counted } : null });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/cad/admin/heads', requireMember(), async (req, res) => {
  if (!(await cadIsMgmt(req))) return res.status(403).json({ error: 'Only management can assign department heads.' });
  const { division, discordId } = req.body || {};
  if (!CAD_DIVISIONS.includes(division)) return res.status(400).json({ error: 'Pick a division.' });
  if (!/^\d{17,20}$/.test(String(discordId || ''))) return res.status(400).json({ error: 'Enter a valid Discord user ID.' });
  const id = String(discordId);
  await CadDeptHead.updateOne({ guildId: GUILD_ID, division }, { $set: { guildId: GUILD_ID, division, discordId: id, assignedBy: req.userId, updatedAt: new Date() }, $setOnInsert: { createdAt: new Date() } }, { upsert: true });
  await writeAudit(req.userId, 'cad.head_assign', 'cad_dept_head', division, { discordId: id });
  res.json({ success: true, head: { division, discordId: id, username: await cadResolveName(id) } });
});
app.delete('/api/cad/admin/heads/:division', requireMember(), async (req, res) => {
  if (!(await cadIsMgmt(req))) return res.status(403).json({ error: 'Only management can remove department heads.' });
  const division = String(req.params.division);
  if (!CAD_DIVISIONS.includes(division)) return res.status(400).json({ error: 'Invalid division.' });
  await CadDeptHead.deleteOne({ guildId: GUILD_ID, division });
  await writeAudit(req.userId, 'cad.head_remove', 'cad_dept_head', division, {});
  res.json({ success: true });
});
app.get('/api/cad/ranks', requireMember(), async (req, res) => {
  const division = String(req.query.division || '');
  if (!CAD_DIVISIONS.includes(division)) return res.status(400).json({ error: 'Invalid division.' });
  const mgmt = await cadIsMgmt(req);
  const hasRole = await cadHasDivisionRole(req.userId, division);
  if (!mgmt && !hasRole && !(await cadCanManageDivision(req, division))) return res.status(403).json({ error: 'No access to this board.' });
  const ranks = await CadRank.find({ guildId: GUILD_ID, division }).sort({ level: 1, name: 1 }).lean();
  res.json({ ranks });
});
app.post('/api/cad/ranks', requireMember(), async (req, res) => {
  const { division, name, level } = req.body || {};
  if (!CAD_DIVISIONS.includes(division)) return res.status(400).json({ error: 'Pick a division.' });
  if (!(await cadCanManageDivision(req, division))) return res.status(403).json({ error: 'Only management or this department\'s head can manage ranks.' });
  const nm = String(name || '').trim().slice(0, 60);
  if (!nm) return res.status(400).json({ error: 'Rank name is required.' });
  let lvl = parseInt(level, 10);
  if (!Number.isFinite(lvl)) {
    const top = await CadRank.findOne({ guildId: GUILD_ID, division }).sort({ level: -1 }).lean().catch(() => null);
    lvl = (top?.level ?? 0) + 1;
  }
  lvl = Math.min(999, Math.max(0, lvl));
  const perms = cadSanitizeRankPerms(req.body?.permissions);
  const rank = await CadRank.create({ guildId: GUILD_ID, division, name: nm, level: lvl, ...(perms ? { permissions: perms } : {}), createdAt: new Date() });
  await writeAudit(req.userId, 'cad.rank_create', 'cad_rank', String(rank._id), { division, name: nm, level: lvl, permissions: perms });
  res.status(201).json({ success: true, rank });
});
app.patch('/api/cad/ranks/:id', requireMember(), async (req, res) => {
  const rank = await CadRank.findOne({ _id: req.params.id, guildId: GUILD_ID });
  if (!rank) return res.status(404).json({ error: 'Rank not found' });
  if (!(await cadCanManageDivision(req, rank.division))) return res.status(403).json({ error: 'Only management or this department\'s head can manage ranks.' });
  const fields = {};
  if (typeof req.body?.name === 'string' && req.body.name.trim()) fields.name = req.body.name.trim().slice(0, 60);
  const lvl = parseInt(req.body?.level, 10);
  if (Number.isFinite(lvl)) fields.level = Math.min(999, Math.max(0, lvl));
  const perms = cadSanitizeRankPerms(req.body?.permissions);
  if (perms) fields.permissions = perms;
  if (!Object.keys(fields).length) return res.status(400).json({ error: 'Nothing to update.' });
  await CadRank.updateOne({ _id: rank._id }, { $set: fields });
  if (fields.name) await CadRosterEntry.updateMany({ guildId: GUILD_ID, rankId: String(rank._id) }, { $set: { rankName: fields.name } }).catch(() => null);
  await writeAudit(req.userId, 'cad.rank_update', 'cad_rank', String(rank._id), fields);
  res.json({ success: true, rank: await CadRank.findById(rank._id).lean() });
});
app.delete('/api/cad/ranks/:id', requireMember(), async (req, res) => {
  const rank = await CadRank.findOne({ _id: req.params.id, guildId: GUILD_ID });
  if (!rank) return res.status(404).json({ error: 'Rank not found' });
  if (!(await cadCanManageDivision(req, rank.division))) return res.status(403).json({ error: 'Only management or this department\'s head can manage ranks.' });
  await CadRank.deleteOne({ _id: rank._id });
  await CadRosterEntry.updateMany({ guildId: GUILD_ID, rankId: String(rank._id) }, { $set: { rankId: null, rankName: null } }).catch(() => null);
  await writeAudit(req.userId, 'cad.rank_delete', 'cad_rank', String(rank._id), { division: rank.division, name: rank.name });
  res.json({ success: true });
});
app.get('/api/cad/roster', requireMember(), async (req, res) => {
  const division = String(req.query.division || '');
  if (!CAD_DIVISIONS.includes(division)) return res.status(400).json({ error: 'Invalid division.' });
  if (!(await cadCanManageDivision(req, division))) return res.status(403).json({ error: 'Only management or this department\'s head can view the roster.' });
  const entries = await CadRosterEntry.find({ guildId: GUILD_ID, division }).sort({ createdAt: 1 }).lean();
  const nameCache = new Map();
  const out = [];
  for (const e of entries) out.push(await cadEnrichEntry(e, nameCache));
  res.json({ entries: out });
});
app.post('/api/cad/roster', requireMember(), async (req, res) => {
  try {
    const { discordId, division, rankId, status, notes, characterId } = req.body || {};
    if (!CAD_DIVISIONS.includes(division)) return res.status(400).json({ error: 'Pick a division.' });
    if (!(await cadCanManageDivision(req, division))) return res.status(403).json({ error: 'Only management or this department\'s head can manage the roster.' });
    if (!/^\d{17,20}$/.test(String(discordId || ''))) return res.status(400).json({ error: 'Enter a valid Discord user ID.' });
    const personId = String(discordId);
    const dup = await CadRosterEntry.findOne({ guildId: GUILD_ID, discordId: personId, division });
    if (dup) return res.status(409).json({ error: 'This person is already on this division\'s roster.' });
    let rank = null;
    if (rankId) { rank = await CadRank.findOne({ _id: rankId, guildId: GUILD_ID, division }).lean().catch(() => null); if (!rank) return res.status(400).json({ error: 'Rank not found on this division.' }); }
    let ch = null;
    if (characterId) ch = await CadCharacter.findOne({ _id: characterId, guildId: GUILD_ID, discordId: personId }).lean().catch(() => null);
    if (!ch) ch = await CadCharacter.findOne({ guildId: GUILD_ID, discordId: personId, division }).lean().catch(() => null);
    const entry = await CadRosterEntry.create({
      guildId: GUILD_ID, discordId: personId, division,
      rankId: rank ? String(rank._id) : null, rankName: rank?.name || null,
      status: CAD_ROSTER_STATUSES.includes(status) ? status : 'active',
      notes: String(notes || '').trim().slice(0, 500) || null,
      characterId: ch ? String(ch._id) : null,
      createdBy: req.userId, createdAt: new Date(), updatedAt: new Date(),
    });
    await writeAudit(req.userId, 'cad.roster_add', 'cad_roster', String(entry._id), { discordId: personId, division });
    res.status(201).json({ success: true, entry: await cadEnrichEntry(entry.toObject(), new Map()) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/cad/roster/:id', requireMember(), async (req, res) => {
  try {
    const entry = await CadRosterEntry.findOne({ _id: req.params.id, guildId: GUILD_ID });
    if (!entry) return res.status(404).json({ error: 'Roster entry not found' });
    const { rankId, status, division: newDiv, notes } = req.body || {};
    const targetDiv = newDiv && CAD_DIVISIONS.includes(newDiv) ? newDiv : entry.division;
    const okSource = await cadCanManageDivision(req, entry.division);
    const okTarget = targetDiv === entry.division || await cadCanManageDivision(req, targetDiv);
    if (!okSource && !okTarget) return res.status(403).json({ error: 'Only management or this department\'s head can manage the roster.' });
    const fields = { updatedAt: new Date() };
    if (targetDiv !== entry.division) {
      const dup = await CadRosterEntry.findOne({ guildId: GUILD_ID, discordId: entry.discordId, division: targetDiv, _id: { $ne: entry._id } });
      if (dup) return res.status(409).json({ error: 'This person already has a roster entry on the target division.' });
      fields.division = targetDiv;
      const ch = await CadCharacter.findOne({ guildId: GUILD_ID, discordId: entry.discordId, division: targetDiv }).lean().catch(() => null);
      fields.characterId = ch ? String(ch._id) : null;
      fields.rankId = null; fields.rankName = null;
    }
    if (rankId !== undefined) {
      if (rankId) {
        const rank = await CadRank.findOne({ _id: rankId, guildId: GUILD_ID, division: fields.division || entry.division }).lean().catch(() => null);
        if (!rank) return res.status(400).json({ error: 'Rank not found on this division.' });
        fields.rankId = String(rank._id); fields.rankName = rank.name;
      } else { fields.rankId = null; fields.rankName = null; }
    }
    if (status !== undefined) {
      if (!CAD_ROSTER_STATUSES.includes(status)) return res.status(400).json({ error: 'Invalid roster status.' });
      fields.status = status;
    }
    if (typeof notes === 'string') fields.notes = notes.trim().slice(0, 500) || null;
    const fromDiv = entry.division;
    await CadRosterEntry.updateOne({ _id: entry._id }, { $set: fields });
    await writeAudit(req.userId, 'cad.roster_update', 'cad_roster', String(entry._id), { discordId: entry.discordId, from: fromDiv, to: fields.division || fromDiv, ...fields });
    const out = await CadRosterEntry.findById(entry._id).lean();
    res.json({ success: true, entry: await cadEnrichEntry(out, new Map()) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.delete('/api/cad/roster/:id', requireMember(), async (req, res) => {
  const entry = await CadRosterEntry.findOne({ _id: req.params.id, guildId: GUILD_ID });
  if (!entry) return res.status(404).json({ error: 'Roster entry not found' });
  if (!(await cadCanManageDivision(req, entry.division))) return res.status(403).json({ error: 'Only management or this department\'s head can manage the roster.' });
  await CadRosterEntry.deleteOne({ _id: entry._id });
  await writeAudit(req.userId, 'cad.roster_remove', 'cad_roster', String(entry._id), { discordId: entry.discordId, division: entry.division });
  res.json({ success: true });
});

// ─── CAD HUMAN DISPATCHERS + RADIO-LOG (VC ten-codes) + BODYCAM ───
app.post('/api/cad/admin/dispatchers', requireMember(), async (req, res) => {
  const { division, discordId } = req.body || {};
  if (!CAD_DIVISIONS.includes(division)) return res.status(400).json({ error: 'Pick a division.' });
  if (!(await cadCanManageDivision(req, division))) return res.status(403).json({ error: 'Only management or this department\'s head can assign dispatchers.' });
  if (!/^\d{17,20}$/.test(String(discordId || ''))) return res.status(400).json({ error: 'Enter a valid Discord user ID.' });
  const pid = String(discordId);
  const dup = await CadDispatcher.findOne({ guildId: GUILD_ID, division, discordId: pid });
  if (dup) return res.status(409).json({ error: 'That person is already a dispatcher for this division.' });
  const row = await CadDispatcher.create({ guildId: GUILD_ID, division, discordId: pid, assignedBy: req.userId, createdAt: new Date() });
  await writeAudit(req.userId, 'cad.dispatcher_add', 'cad_dispatcher', String(row._id), { division, discordId: pid });
  res.status(201).json({ success: true, dispatcher: { division, discordId: pid, username: await cadResolveName(pid) } });
});
app.delete('/api/cad/admin/dispatchers/:id', requireMember(), async (req, res) => {
  const row = await CadDispatcher.findOne({ _id: req.params.id, guildId: GUILD_ID });
  if (!row) return res.status(404).json({ error: 'Dispatcher not found' });
  if (!(await cadCanManageDivision(req, row.division))) return res.status(403).json({ error: 'Only management or this department\'s head can remove dispatchers.' });
  await CadDispatcher.deleteOne({ _id: row._id });
  await writeAudit(req.userId, 'cad.dispatcher_remove', 'cad_dispatcher', String(row._id), { division: row.division, discordId: row.discordId });
  res.json({ success: true });
});
app.patch('/api/cad/admin/bodycam-access', requireMember(), async (req, res) => {
  const { division, minLevel } = req.body || {};
  if (!CAD_DIVISIONS.includes(division)) return res.status(400).json({ error: 'Pick a division.' });
  if (!(await cadCanManageDivision(req, division))) return res.status(403).json({ error: 'Only management or this department\'s head can change bodycam access.' });
  let lvl = null;
  if (minLevel !== null && minLevel !== undefined && minLevel !== '') {
    lvl = parseInt(minLevel, 10);
    if (!Number.isFinite(lvl)) return res.status(400).json({ error: 'Minimum rank level must be a number (or blank for heads/management only).' });
    lvl = Math.min(999, Math.max(0, lvl));
  }
  await CadConfig.updateOne({ guildId: GUILD_ID, division }, { $set: { guildId: GUILD_ID, division, bodycamMinLevel: lvl, updatedAt: new Date() } }, { upsert: true });
  await writeAudit(req.userId, 'cad.bodycam_access', 'cad_config', division, { bodycamMinLevel: lvl });
  res.json({ success: true, division, bodycamMinLevel: lvl });
});
app.post('/api/cad/admin/bodycam-channel', requireMember(), async (req, res) => {
  try {
    if (!(await cadIsDeptAdmin(req))) return res.status(403).json({ error: 'Only management or Department Administration can set the bodycam storage channel.' });
    const channelId = cadSanitizeChannelId(req.body?.channelId);
    if (!channelId) return res.status(400).json({ error: 'Enter a valid Discord channel ID (right-click the channel in Discord → Copy ID; enable Developer Mode in Discord settings first).' });
    const ch = await discordRest('GET', `/channels/${channelId}`).catch(() => null);
    if (!ch) return res.status(400).json({ error: 'That channel does not exist or the bot cannot see it. Make sure the ID is right and the bot is in this server.' });
    if (![0, 5].includes(ch.type)) return res.status(400).json({ error: 'Pick a text or announcement channel for footage storage.' });
    await CadConfig.updateOne({ guildId: GUILD_ID, division: 'global' }, { $set: { guildId: GUILD_ID, division: 'global', bodycamChannelId: channelId, updatedBy: req.userId, updatedAt: new Date() }, $setOnInsert: { createdAt: new Date() } }, { upsert: true });
    await writeAudit(req.userId, 'cad.bodycam_channel_set', 'cad_config', channelId, { channel: ch.name || null });
    res.json({ success: true, channelId, channelName: ch.name || null });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/cad/admin/deployment-roles', requireMember(), async (req, res) => {
  try {
    if (!(await cadIsDeptAdmin(req))) return res.status(403).json({ error: 'Only management or Department Administration can set deployment ping roles.' });
    const division = String(req.body?.division || '');
    if (!['le', 'fd', 'dot'].includes(division)) return res.status(400).json({ error: 'Pick a team (LE, FD or DOT).' });
    const raw = Array.isArray(req.body?.roleIds) ? req.body.roleIds : String(req.body?.roleIds || '').split(/[\s,]+/);
    const roleIds = raw.map((r) => String(r).trim().replace(/<@&|>/g, '')).filter((r) => /^\d{17,20}$/.test(r)).slice(0, 10);
    const cur = await CadConfig.findOne({ guildId: GUILD_ID, division: 'global' }).lean().catch(() => null);
    const existing = (cur?.deploymentPingRoleIds && typeof cur.deploymentPingRoleIds === 'object') ? cur.deploymentPingRoleIds : {};
    const next = { ...existing, [division]: roleIds };
    await CadConfig.updateOne({ guildId: GUILD_ID, division: 'global' }, { $set: { guildId: GUILD_ID, division: 'global', deploymentPingRoleIds: next, updatedBy: req.userId, updatedAt: new Date() }, $setOnInsert: { createdAt: new Date() } }, { upsert: true });
    await writeAudit(req.userId, 'cad.deployment_roles', 'cad_config', division, { roleIds });
    res.json({ success: true, division, roleIds });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
async function cadRadioAuthority(req, res, division) {
  if (await cadIsMgmt(req)) return true;
  if (await cadCanManageDivision(req, division)) return true;
  if (await cadIsDispatcherOf(req, division)) return true;
  res.status(403).json({ error: 'Only management, the department head, or an assigned dispatcher can do that on this board.' });
  return false;
}
app.post('/api/cad/radio/call', requireMember(), async (req, res) => {
  try {
    const { division, type, location, description, priority, code10 } = req.body || {};
    if (!CAD_DIVISIONS.includes(division) || division === 'civ') return res.status(400).json({ error: 'Invalid division.' });
    if (!(await cadRadioAuthority(req, res, division))) return;
    if (cadServerDownConfirmed()) return res.status(503).json({ error: 'ER:LC server is offline - CAD is paused until it is back.' });
    const typeName = String(type || 'Other').trim().slice(0, 80) || 'Other';
    const known = CAD_CALL_TYPES.find((t) => t.type.toLowerCase() === typeName.toLowerCase());
    const div = known?.division && known.division !== 'civ' ? division : division;
    const call = await CadCall.create({
      guildId: GUILD_ID, division: div, type: typeName, code10: known?.code10 || code10 || null,
      location: String(location || '').trim() ? cadCleanLocation(location) : 'Not provided',
      description: String(description || '').trim().slice(0, 1000),
      priority: cadSuggestPriority(`${typeName} ${description || ''} ${location || ''}`, priority),
      status: 'pending', source: 'manual',
      createdByCharacterId: null, createdByName: 'Radio dispatch (VC)',
      timeline: [{ at: new Date(), by: 'Radio dispatch', text: `Call created via VC radio${code10 ? ` (${code10})` : ''}` }],
      createdAt: new Date(), updatedAt: new Date(),
    });
    let aiAssigned = null;
    const unit = await cadLeastBusyUnit(div, { locationText: location });
    if (unit) {
      await CadCall.updateOne({ _id: call._id }, { $set: { assignedCharacterId: String(unit._id), assignedCallsign: unit.callsign, assignedName: unit.name, status: 'dispatched', updatedAt: new Date() } });
      await cadTimeline(call._id, 'AI Dispatch', `Auto-assigned ${unit.callsign} · ${unit.name} (${cadAssignWhy(unit, div)})`);
      aiAssigned = unit.callsign;
    }
    res.status(201).json({ success: true, call: await CadCall.findById(call._id).lean(), aiAssigned });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/cad/radio/availability', requireMember(), async (req, res) => {
  try {
    const { characterId, available } = req.body || {};
    const ch = await CadCharacter.findOne({ _id: characterId, guildId: GUILD_ID }).lean().catch(() => null);
    if (!ch) return res.status(404).json({ error: 'Unit not found.' });
    if (ch.division === 'civ') return res.status(400).json({ error: 'Civilian characters do not take calls.' });
    if (!(await cadRadioAuthority(req, res, ch.division))) return;
    if (ch.availableSince) await closeCadDutySpan(ch, 'self', req.userId).catch(() => null);
    await CadCharacter.updateOne({ _id: ch._id }, { $set: { available: !!available, availableSince: available ? new Date() : null } });
    let autoAssigned = null;
    if (available) {
      // Don't auto-assign while ER:LC is down/empty or this unit isn't
      // in-game (matcher null = status unknown, keep old behaviour).
      const matcher = await cadInGameMatcher().catch(() => null);
      let inGame = true;
      if (matcher) {
        const robloxByDiscord = matcher.down ? new Map() : await cadRobloxMapForChars([ch]).catch(() => new Map());
        inGame = await cadUnitMatchesInGame(ch, matcher, robloxByDiscord);
      }
      const pending = inGame ? await CadCall.findOne({ guildId: GUILD_ID, division: ch.division, status: 'pending' }).sort({ priority: 1, createdAt: 1 }).lean() : null;
      if (pending) {
        await CadCall.updateOne({ _id: pending._id }, { $set: { assignedCharacterId: String(ch._id), assignedCallsign: ch.callsign, assignedName: ch.name, status: 'dispatched', updatedAt: new Date() } });
        await cadTimeline(pending._id, 'Radio dispatch', `Auto-assigned ${ch.callsign} · ${ch.name} (came in service via radio)`);
        autoAssigned = pending._id.toString();
      }
    }
    if (!available && ch.available) maybeSendDutySummary(ch).catch(() => null);
    await writeAudit(req.userId, 'cad.radio_availability', 'cad_character', String(ch._id), { available: !!available });
    res.json({ success: true, character: cadPublicChar(await CadCharacter.findById(ch._id).lean()), autoAssigned });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
function cadBodycamGroups(rows) {
  const groups = new Map();
  for (const r of rows) {
    const key = r.groupId ? String(r.groupId) : String(r._id);
    if (!groups.has(key)) groups.set(key, { _id: String(r._id), groupId: key, title: r.title, callsign: r.callsign, characterName: r.characterName, division: r.division, createdAt: r.createdAt, urls: [], sizeBytes: 0, partCount: 0, reviewStatus: r.reviewStatus || 'unreviewed', reviewedByName: r.reviewedByName || null, reviewedAt: r.reviewedAt || null, reviewNote: r.reviewNote || null, channelId: r.channelId || null, messageId: r.messageId || null });
    const g = groups.get(key);
    const u = r.url || r.proxyUrl; if (u) g.urls.push(u);
    g.sizeBytes += Number(r.size || 0); g.partCount += 1;
    if (new Date(r.createdAt) < new Date(g.createdAt)) g.createdAt = r.createdAt;
  }
  return [...groups.values()];
}
app.get('/api/cad/bodycam/queue', requireMember(), async (req, res) => {
  try {
    const division = String(req.query.division || '');
    if (!CAD_DIVISIONS.includes(division)) return res.status(400).json({ error: 'Invalid division.' });
    const canView = await cadCanViewBodycam(req, division);
    if (!canView) return res.json({ canView: false, counts: { unreviewed: 0, reviewed: 0, flagged: 0, total: 0 }, recordings: [] });
    const statusQ = String(req.query.status || 'unreviewed');
    const rows = await CadBodycam.find({ guildId: GUILD_ID, division }).sort({ createdAt: 1 }).limit(600).lean();
    const groups = cadBodycamGroups(rows);
    const counts = { unreviewed: 0, reviewed: 0, flagged: 0, total: groups.length };
    for (const g of groups) counts[g.reviewStatus] = (counts[g.reviewStatus] || 0) + 1;
    let out = statusQ === 'all' ? groups : groups.filter((g) => g.reviewStatus === statusQ);
    out = out.sort((a, b) => (statusQ === 'unreviewed' ? new Date(a.createdAt) - new Date(b.createdAt) : new Date(b.createdAt) - new Date(a.createdAt))).slice(0, 100);
    res.json({ canView: true, counts, recordings: out });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/cad/bodycam/:id/review', requireMember(), async (req, res) => {
  try {
    const row = await CadBodycam.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!row) return res.status(404).json({ error: 'Recording not found.' });
    if (!(await cadCanViewBodycam(req, row.division))) return res.status(403).json({ error: 'Only staff who can watch bodycam for this division can review footage.' });
    const status = ['reviewed', 'flagged', 'unreviewed'].includes(req.body?.status) ? req.body.status : 'reviewed';
    const note = String(req.body?.note || '').trim().slice(0, 500);
    const reviewer = (Array.isArray(staffCache.data) ? staffCache.data : []).find((s) => String(s.discordId) === String(req.userId));
    const set = { reviewStatus: status, reviewedById: req.userId, reviewedByName: reviewer?.username || String(req.userId), reviewedAt: status === 'unreviewed' ? null : new Date(), reviewNote: note || (row.reviewNote || null) };
    const filter = row.groupId ? { guildId: GUILD_ID, groupId: row.groupId } : { _id: row._id };
    await CadBodycam.updateMany(filter, { $set: set });
    await writeAudit(req.userId, 'cad.bodycam_review', 'cad_bodycam', String(row._id), { division: row.division, status });
    res.json({ success: true, reviewStatus: status, reviewedByName: set.reviewedByName, reviewedAt: set.reviewedAt });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/cad/bodycam', requireMember(), async (req, res) => {
  const division = String(req.query.division || '');
  if (!CAD_DIVISIONS.includes(division)) return res.status(400).json({ error: 'Invalid division.' });
  const minLevel = await cadBodycamMinLevel(division);
  const canView = await cadCanViewBodycam(req, division);
  const configured = !!(await cadBodycamChannelId());
  if (!canView) return res.json({ canView: false, minLevel, configured, recordings: [] });
  const rows = await CadBodycam.find({ guildId: GUILD_ID, division }).sort({ createdAt: -1 }).limit(300).lean();
  const recordings = cadBodycamGroups(rows).sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt)).slice(0, 50);
  res.json({ canView: true, minLevel, configured, recordings });
});
app.post('/api/cad/bodycam/chunk', requireMember(), cadAuth, async (req, res) => {
  try {
    const { recordId, dataBase64 } = req.body || {};
    if (!recordId || !dataBase64) return res.status(400).json({ error: 'Missing upload chunk.' });
    const ch = req.cadChar;
    const now = Date.now();
    for (const [k, v] of _bodycamUploads) { if (now - v.at > 30 * 60 * 1000) _bodycamUploads.delete(k); }
    let up = _bodycamUploads.get(recordId);
    if (!up) { up = { chunks: [], size: 0, div: ch.division, characterId: String(ch._id), callsign: ch.callsign, name: ch.name, discordId: req.userId, at: now }; _bodycamUploads.set(recordId, up); }
    const buf = Buffer.from(String(dataBase64), 'base64');
    up.chunks.push(buf); up.size += buf.length; up.at = now;
    if (up.size > 60 * 1024 * 1024) { _bodycamUploads.delete(recordId); return res.status(413).json({ error: 'Recording segment is too large (60MB max per segment).' }); }
    res.json({ success: true, received: up.size });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/cad/bodycam/finish', requireMember(), cadAuth, async (req, res) => {
  try {
    const { recordId, title } = req.body || {};
    const up = _bodycamUploads.get(recordId);
    if (!up) return res.status(404).json({ error: 'Upload not found (it may have expired - record again).' });
    const channelId = await cadBodycamChannelId();
    if (!channelId) { _bodycamUploads.delete(recordId); return res.status(503).json({ error: 'Bodycam storage channel is not set yet. Staff: create a private footage channel and set CAD_BODYCAM_CHANNEL_ID on the API.' }); }
    const all = Buffer.concat(up.chunks);
    _bodycamUploads.delete(recordId);
    if (!all.length) return res.status(400).json({ error: 'Empty recording.' });
    const PART = 24 * 1024 * 1024;
    const rows = [];
    for (let i = 0, off = 0; off < all.length; i++, off += PART) {
      const part = all.subarray(off, Math.min(all.length, off + PART));
      const safeCall = String(up.callsign || 'unit').replace(/[^A-Za-z0-9-]/g, '').slice(0, 16) || 'unit';
      const filename = `bodycam-${safeCall}-${Date.now()}-${i}.webm`;
      const fd = new FormData();
      fd.append('payload_json', JSON.stringify({ content: `**Bodycam** ${String(title || '').slice(0, 120)} · ${up.callsign} · ${up.name} (${CAD_DIVISION_LABELS[up.div]})`, allowed_mentions: { parse: [] } }));
      fd.append('files[0]', new Blob([part], { type: 'video/webm' }), filename);
      const r = await fetch(`${DISCORD_API}/channels/${channelId}/messages`, { method: 'POST', headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` }, body: fd });
      if (!r.ok) { const t = await r.text().catch(() => ''); return res.status(502).json({ error: `Discord rejected the bodycam upload (${r.status}). ${t.slice(0, 200)}` }); }
      const msg = await r.json().catch(() => null);
      const att = msg?.attachments?.[0];
      if (!att) return res.status(502).json({ error: 'Discord did not return the uploaded file.' });
      const row = await CadBodycam.create({
        guildId: GUILD_ID, division: up.div, title: String(title || '').trim().slice(0, 160) || 'Bodycam recording',
        filename: att.filename || filename, url: att.url || null, proxyUrl: att.proxy_url || null, size: att.size || part.length,
        characterId: up.characterId, callsign: up.callsign, characterName: up.name, discordId: up.discordId,
        groupId: String(recordId), part: i, channelId, messageId: msg.id, createdAt: new Date(),
      });
      rows.push(row);
    }
    try {
      const linkedCall = await CadCall.findOne({ guildId: GUILD_ID, assignedCharacterId: up.characterId, status: { $nin: ['closed'] } }).sort({ createdAt: -1 }).lean().catch(() => null);
      if (linkedCall && rows.length) await cadTimeline(linkedCall._id, `${up.callsign} bodycam`, `Footage uploaded${rows.length > 1 ? ` (${rows.length} parts)` : ''}: ${rows[0].stageUrl || rows[0].url || rows[0].proxyUrl || ''}`);
    } catch {}
    await writeAudit(req.userId, 'cad.bodycam_upload', 'cad_bodycam', String(recordId), { division: up.div, parts: rows.length });
    res.status(201).json({ success: true, recordings: rows });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.delete('/api/cad/bodycam/:id', requireMember(), async (req, res) => {
  const row = await CadBodycam.findOne({ _id: req.params.id, guildId: GUILD_ID });
  if (!row) return res.status(404).json({ error: 'Recording not found' });
  if (!(await cadCanManageDivision(req, row.division))) return res.status(403).json({ error: 'Only management or this department\'s head can delete recordings.' });
  await CadBodycam.deleteOne({ _id: row._id });
  await writeAudit(req.userId, 'cad.bodycam_delete', 'cad_bodycam', String(row._id), { division: row.division });
  res.json({ success: true });
});

// ER:LC emergency-call sync (poll). GET endpoints work from the API host
// (only the command endpoint is IP-allowlisted). Set CAD_ERLC_SYNC=0 to
// disable. Calls that vanish from ER:LC auto-close here.
async function syncErllcCadCalls() {
  if (process.env.CAD_ERLC_SYNC === '0') return;
  const key = await resolveErlcApiKey().catch(() => null);
  if (!key) return;
  const r = await fetch('https://api.erlc.gg/v2/server?EmergencyCalls=true', { headers: { 'server-key': key } }).catch(() => null);
  if (!r || !r.ok) return;
  const data = await r.json().catch(() => ({}));
  const erlcCalls = Array.isArray(data.EmergencyCalls) ? data.EmergencyCalls : [];
  const seen = new Set();
  for (const c of erlcCalls) {
    const num = String(c.CallNumber ?? '');
    if (!num) continue;
    seen.add(num);
    const erlcKey = `erlc-${num}-${c.StartedAt}`;
    const existing = await CadCall.findOne({ erlcKey }).lean().catch(() => null);
    if (existing) continue;
    const team = String(c.Team || '');
    const div = /(fire|ems|medic|ambulance)/i.test(team) ? 'fd' : /(dot|tow|transport)/i.test(team) ? 'dot' : 'le';
    const started = c.StartedAt ? new Date(Number(c.StartedAt) * 1000) : new Date();
    await CadCall.create({
      guildId: GUILD_ID, division: div, type: String(c.Description || 'ER:LC Emergency Call').slice(0, 80),
      code10: null, location: cadCleanLocation(c.PositionDescriptor || ''), description: `ER:LC call #${num} · Team: ${team}`,
      priority: 2, status: 'pending', source: 'erlc', erlcCallNumber: num, erlcKey,
      createdByName: 'ER:LC', timeline: [{ at: new Date(), by: 'ER:LC', text: `Imported ER:LC call #${num}` }],
      createdAt: isNaN(started.getTime()) ? new Date() : started, updatedAt: new Date(),
    }).catch(() => null);
  }
  const open = await CadCall.find({ guildId: GUILD_ID, source: 'erlc', status: { $ne: 'closed' } }).lean().catch(() => []);
  for (const oc of open) {
    if (!seen.has(String(oc.erlcCallNumber))) {
      await CadCall.updateOne({ _id: oc._id }, { $set: { status: 'closed', closedAt: new Date(), updatedAt: new Date() }, $push: { timeline: { at: new Date(), by: 'ER:LC', text: 'Cleared in ER:LC - auto-closed' } } }).catch(() => null);
    }
  }
}
setInterval(() => { syncErllcCadCalls().catch(() => null); }, 30000);
setTimeout(() => { syncErllcCadCalls().catch(() => null); }, 8000);

// Review Queue: pending count + oldest-pending age for every
// human-reviewed queue, so nothing rots unnoticed. Overdue = the
// oldest pending item has waited more than 48 hours.
app.get('/api/management/review-queue', requireRole(MGMT_ROLES), async (req, res) => {
  const OVERDUE_MS = 48 * 60 * 60 * 1000;
  const nameCache = new Map();
  const resolveName = async (id, fallback) => {
    if (fallback) return fallback;
    if (!id) return null;
    if (nameCache.has(id)) return nameCache.get(id);
    let name = id;
    try {
      const u = await fetch(`${DISCORD_API}/users/${id}`, { headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` } });
      if (u.ok) name = (await u.json()).username || id;
    } catch {}
    nameCache.set(id, name);
    return name;
  };
  const stat = async (model, filter, sort, fields, describe) => {
    try {
      const [count, oldest] = await Promise.all([
        model.countDocuments(filter),
        model.find(filter).sort(sort).limit(1).lean(),
      ]);
      let oldestAt = null;
      if (oldest && oldest[0]) { for (const f of fields) { if (oldest[0][f]) { oldestAt = new Date(oldest[0][f]); break; } } }
      const ageMs = oldestAt ? Date.now() - oldestAt.getTime() : null;
      let oldestLabel = null, oldestById = null, oldestByName = null;
      if (oldest && oldest[0] && describe) {
        const d = describe(oldest[0]) || {};
        oldestLabel = d.label || null; oldestById = d.byId || null;
        oldestByName = await resolveName(d.byId, d.fallbackName);
      }
      return { count, oldestAt: oldestAt ? oldestAt.toISOString() : null, ageMs, overdue: ageMs != null && ageMs > OVERDUE_MS, oldestLabel, oldestById, oldestByName };
    } catch { return { count: null, oldestAt: null, ageMs: null, overdue: false, oldestLabel: null, oldestById: null, oldestByName: null }; }
  };
  const [appeals, loa, bolo, applications, reports] = await Promise.all([
    stat(Appeal, { guildId: GUILD_ID, status: 'pending' }, { createdAt: 1 }, ['createdAt', 'submittedAt'], (d) => ({ label: `${d.type || 'Ban'} appeal${d.caseNumber ? ` · case #${d.caseNumber}` : ''}`, byId: d.discordId, fallbackName: d.discordUsername })),
    stat(LeaveOfAbsence, { guildId: GUILD_ID, status: 'pending' }, { requestedAt: 1 }, ['requestedAt', 'createdAt', 'startsAt'], (d) => ({ label: `${d.days || '?'} day LOA`, byId: d.discordId })),
    stat(ErlcPunishment, { guildId: GUILD_ID, type: 'bolo', status: 'pending' }, { timestamp: 1 }, ['timestamp', 'createdAt'], (d) => ({ label: `BOLO: ${d.robloxUsername || d.punishmentId || 'unknown'}`, byId: d.loggedById, fallbackName: d.loggedByUsername })),
    stat(ApplicationSubmission, { guildId: GUILD_ID, status: 'submitted' }, { submittedAt: 1 }, ['submittedAt', 'createdAt'], (d) => ({ label: d.applicationType || d.type || 'Application', byId: d.applicantId })),
    stat(PlayerReport, { guildId: GUILD_ID, status: 'pending' }, { createdAt: 1 }, ['createdAt', 'submittedAt', 'timestamp'], (d) => ({ label: `Report on ${d.targetUsername || d.targetId || 'unknown'}`, byId: d.submitterId || d.reporterId || d.userId })),
  ]);
  const queues = [
    { key: 'appeals', label: 'Ban appeals', href: '/discord-staff', ...appeals },
    { key: 'loa', label: 'LOA requests', href: '/staff/loa', ...loa },
    { key: 'bolo', label: 'BOLOs awaiting decision', href: '/management', ...bolo },
    { key: 'applications', label: 'Applications', href: '/high-ranks', ...applications },
    { key: 'reports', label: 'Player reports', href: '/staff', ...reports },
  ].sort((a, b) => (b.ageMs ?? -1) - (a.ageMs ?? -1));
  res.json({ generatedAt: new Date().toISOString(), queues });
});

// Infraction analytics (Management → Infractions): totals by type /
// issuing staff / day, plus repeat offenders, over a rolling window.
app.get('/api/management/infraction-analytics', requireRole(STAFF_ROLES), requireMgmtOrHighRank, async (req, res) => {
  try {
    const days = Math.min(365, Math.max(1, parseInt(req.query.days, 10) || 30));
    const since = new Date(Date.now() - days * 86400000);
    const docs = await StaffInfraction.find({ guildId: GUILD_ID, timestamp: { $gte: since } }).select('type timestamp issuedById userId status').lean().catch(() => []);
    const tally = (keyFn) => {
      const m = new Map();
      for (const d of docs) { const k = keyFn(d); if (!k) continue; m.set(k, (m.get(k) || 0) + 1); }
      return [...m.entries()].map(([key, count]) => ({ key, count })).sort((a, b) => b.count - a.count);
    };
    const byDayMap = new Map();
    for (let i = days - 1; i >= 0; i--) byDayMap.set(new Date(Date.now() - i * 86400000).toISOString().slice(0, 10), 0);
    for (const d of docs) { const k = new Date(d.timestamp).toISOString().slice(0, 10); if (byDayMap.has(k)) byDayMap.set(k, byDayMap.get(k) + 1); }
    const byStatus = {};
    for (const d of docs) byStatus[d.status || 'active'] = (byStatus[d.status || 'active'] || 0) + 1;
    res.json({
      days, total: docs.length,
      byType: tally((d) => d.type),
      byStaff: tally((d) => d.issuedById).slice(0, 10),
      repeatOffenders: tally((d) => d.userId).filter((x) => x.count >= 2).slice(0, 10),
      byStatus,
      byDay: [...byDayMap.entries()].map(([date, count]) => ({ date, count })),
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Administration → Partnerships tracker. Rows come from the bot's
// Partnership collection (written by /partner when an ad is posted); old
// rows may have guildId null because the bot schema defaults it that way.
app.get('/api/admin/partnerships', requireRole(['ownership']), async (req, res) => {
  try {
    const rows = await Partnership.find({ $or: [{ guildId: GUILD_ID }, { guildId: null }] })
      .sort({ createdAt: -1 })
      .limit(200)
      .lean();
    const nameCache = new Map();
    const nameFor = async (id) => {
      if (!id) return null;
      if (nameCache.has(id)) return nameCache.get(id);
      let name = null;
      try {
        const r = await fetch(`${DISCORD_API}/users/${id}`, { headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` } });
        if (r.ok) name = (await r.json()).username || null;
      } catch {}
      nameCache.set(id, name);
      return name;
    };
    const out = [];
    for (const row of rows) {
      out.push({
        ...row,
        representativeName: await nameFor(row.representativeId),
        managerName: await nameFor(row.managerId),
        messageUrl: row.channelId && row.messageId ? `https://discord.com/channels/${GUILD_ID}/${row.channelId}/${row.messageId}` : null,
        logUrl: row.logChannelId && row.logMessageId ? `https://discord.com/channels/${GUILD_ID}/${row.logChannelId}/${row.logMessageId}` : null,
      });
    }
    res.json(out);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Terminate a partnership - mirrors the bot's termination flow
// (buttons/partnerships.js + modals/partnerships.js exactly): reason
// required, record deleted, public ad removed, log card flipped to
// Terminated (buttons gone), representative role removed when they
// have no partnerships left, representative DM'd the reason.
const PARTNERSHIP_REP_ROLE_ID = '1509268564870168687';
app.post('/api/admin/partnerships/:id/terminate', requireRole(['ownership']), async (req, res) => {
  try {
    const reason = String(req.body?.reason || '').trim().slice(0, 500);
    if (reason.length < 3) return res.status(400).json({ error: 'Please enter a termination reason (at least 3 characters).' });
    const key = String(req.params.id);
    const record = await Partnership.findOne({ $or: [{ _id: key }, { partnershipId: key }] }).catch(() => null)
      || await Partnership.findOne({ partnershipId: key }).catch(() => null);
    if (!record) return res.status(404).json({ error: 'Partnership not found (already terminated?).' });
    const removed = await Partnership.findOneAndDelete({ _id: record._id }).lean().catch(() => null);
    if (!removed) return res.status(409).json({ error: 'This partnership was already terminated.' });
    let listingRemoved = true;
    if (removed.channelId && removed.messageId) {
      try { await discordRest('DELETE', `/channels/${removed.channelId}/messages/${removed.messageId}`); }
      catch (e) { if (!String(e?.message || '').includes('404') && !String(e?.message || '').includes('10008')) { listingRemoved = false; console.error('[Partnerships] could not remove public listing:', e.message); } }
    }
    if (removed.logChannelId && removed.logMessageId) {
      const container = {
        type: 17,
        components: [
          { type: 10, content: '### <:partnerships:1516048354449031281> Partnership Log\n-# Terminated' },
          { type: 14, divider: true, spacing: 1 },
          { type: 10, content: `**Partner server**\n${removed.serverName}\n\n**Representative**\n<@${removed.representativeId}>\n\n**Created by**\n${removed.managerId ? `<@${removed.managerId}>` : 'Previously recorded'}\n\n**Partnership ID**\n\`${removed.partnershipId}\`\n\n**Closed by**\n<@${req.userId}>\n\n**Reason**\n> ${reason}` },
        ],
      };
      await editChannelMessage(removed.logChannelId, removed.logMessageId, { components: [container] }).catch(() => null);
    }
    if (removed.representativeId) {
      const remaining = await Partnership.countDocuments({ representativeId: removed.representativeId, $or: [{ guildId: GUILD_ID }, { guildId: null }] }).catch(() => 0);
      if (remaining === 0) await removeRole(removed.representativeId, PARTNERSHIP_REP_ROLE_ID, `Partnership ${removed.partnershipId} terminated`).catch(() => null);
    }
    let notified = false;
    if (removed.representativeId) {
      notified = !!(await sendDM(removed.representativeId, { components: [C.container(C.text(`### <:partnerships:1516048354449031281> Partnership Terminated\nYour partnership listing for **${removed.serverName}** has been terminated by <@${req.userId}>.\n\n**Reason**\n> ${reason}\n\n**Partnership ID**\n\`${removed.partnershipId}\``))] }).catch(() => null));
    }
    await writeAudit(req.userId, 'partnership.terminate', 'partnership', removed.partnershipId || String(removed._id), { serverName: removed.serverName, representativeId: removed.representativeId, reason, listingRemoved, notified });
    res.json({ success: true, listingRemoved, notified, partnershipId: removed.partnershipId });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Administration → Tickets: every ticket (full browser, unlike the
// management tab which only sees the recent open/claimed ones).
app.get('/api/admin/tickets/all', requireRole(['ownership']), async (req, res) => {
  try {
    const status = String(req.query.status || '');
    const type = String(req.query.type || '');
    const q = String(req.query.q || '').trim();
    const limit = Math.min(200, Math.max(1, parseInt(req.query.limit, 10) || 50));
    const offset = Math.max(0, parseInt(req.query.offset, 10) || 0);
    const filter = { guildId: GUILD_ID };
    if (['open', 'claimed', 'closed'].includes(status)) filter.status = status;
    if (type) filter.typeKey = type;
    if (q) {
      const or = [
        { openerUsername: new RegExp(escapeRegExp(q), 'i') },
        { openerId: q },
      ];
      if (/^\d+$/.test(q)) or.push({ ticketNumber: parseInt(q, 10) });
      filter.$or = or;
    }
    const [tickets, total] = await Promise.all([
      Ticket.find(filter).sort({ createdAt: -1 }).skip(offset).limit(limit).lean(),
      Ticket.countDocuments(filter),
    ]);
    res.json({ tickets, total });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── MANAGEMENT OVERVIEW ───
app.get('/api/management/overview', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const [openTickets, onDuty, onBreak, pendingLOA, pendingBOLO, activeInfractions] = await Promise.all([
      Ticket.countDocuments({ guildId: GUILD_ID, status: { $in: ['open', 'claimed', 'pending'] } }),
      Shift.countDocuments({ guildId: GUILD_ID, status: 'active' }),
      Shift.countDocuments({ guildId: GUILD_ID, status: 'break' }),
      LeaveOfAbsence.countDocuments({ guildId: GUILD_ID, status: 'pending' }),
      ErlcPunishment.countDocuments({ guildId: GUILD_ID, type: 'bolo', status: 'pending' }),
      StaffInfraction.countDocuments({ guildId: GUILD_ID, status: 'active' }),
    ]);

    let erlc = null;
    try { erlc = await fetchErlcStatus(); } catch (e) { console.error('[overview] ERLC:', e.message); }

    let discord = null;
    try {
      const g = await (await fetch(`${DISCORD_API}/guilds/${GUILD_ID}?with_counts=true`, {
        headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` },
      })).json();
      discord = {
        memberCount: g.approximate_member_count ?? 0,
        onlineCount: g.approximate_presence_count ?? 0,
        name: g.name || 'Unknown',
      };
    } catch (e) { console.error('[overview] Discord:', e.message); }

    const today = new Date(); today.setHours(0, 0, 0, 0);
    const todayPunishments = await ErlcPunishment.countDocuments({ guildId: GUILD_ID, timestamp: { $gte: today } });

    // Lists so the Management overview's lower half isn't an empty void
    const [activeShiftList, pendingLOAs, pendingBOLOs, recentPunishments] = await Promise.all([
      Shift.find({ guildId: GUILD_ID, status: { $in: ['active', 'break'] } }).sort({ startedAt: -1 }).limit(12).lean(),
      LeaveOfAbsence.find({ guildId: GUILD_ID, status: 'pending' }).sort({ requestedAt: -1 }).limit(10).lean(),
      ErlcPunishment.find({ guildId: GUILD_ID, type: 'bolo', status: 'pending' }).sort({ timestamp: -1 }).limit(10).lean(),
      ErlcPunishment.find({ guildId: GUILD_ID }).sort({ timestamp: -1 }).limit(6).lean(),
    ]);

    res.json({ openTickets, onDuty, onBreak, pendingLOA, pendingBOLO, activeInfractions, todayPunishments, erlc, discord, activeShiftList, pendingLOAs, pendingBOLOs, recentPunishments });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── TICKETS ───
app.get('/api/management/tickets', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const wantStatus = String(req.query.status || '');
    const q = String(req.query.q || '').trim();
    const filter = { guildId: GUILD_ID };
    if (wantStatus === 'closed') filter.status = 'closed';
    else if (wantStatus === 'all') { /* no status filter */ }
    else filter.status = { $in: ['open', 'claimed', 'pending'] };
    if (q) {
      const or = [{ openerUsername: new RegExp(escapeRegExp(q), 'i') }, { openerId: q }, { userId: q }];
      if (/^\d+$/.test(q)) or.push({ ticketNumber: parseInt(q, 10) });
      filter.$or = or;
    }
    const tickets = await Ticket.find(filter).select('-transcript').sort({ createdAt: -1 }).limit(wantStatus ? 50 : 100);
    res.json(tickets);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Ticket transcript (saved by the bot on close, or generated below when
// closed from the dashboard). Visible to staff, the ticket opener, and -
// for directive tickets - Management/Ownership only.
app.get('/api/tickets/:id/transcript', requireRole([...STAFF_ROLES, 'member']), async (req, res) => {
  try {
    const ticket = await Ticket.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!ticket) return res.status(404).json({ error: 'Ticket not found.' });
    const isMgmt = MGMT_ROLES.includes(req.role);
    const isOpener = String(ticket.openerId || ticket.userId || '') === String(req.userId);
    if (!isMgmt && !isOpener && !STAFF_ROLES.includes(req.role)) return res.status(403).json({ error: 'Only staff, Management, or the ticket opener can view transcripts.' });
    if (ticket.typeKey === 'directive' && !isMgmt && !isOpener) return res.status(403).json({ error: 'Directive ticket transcripts are Management-only.' });
    res.json({
      ticketNumber: ticket.ticketNumber ?? null, typeKey: ticket.typeKey || null, status: ticket.status || null,
      openerUsername: ticket.openerUsername || null, openerId: ticket.openerId || ticket.userId || null,
      createdAt: ticket.createdAt || null, closedAt: ticket.closedAt || null, closedBy: ticket.closedBy || null,
      closeReason: ticket.closeReason || null, rating: ticket.rating ?? null,
      transcript: ticket.transcript || null,
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Close a ticket from the dashboard (Management tickets tab + Administration
// all-tickets browser). Mirrors the bot closeTicket essentials: mark closed,
// post a closing container, delete the channel after 10s. A transcript is
// generated from the channel history first (same format as the bot's) so
// web-closed tickets are viewable in the dashboard too; the AI summary and
// feedback DMs stay bot-side.
app.post('/api/management/tickets/:id/close', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const ticket = await Ticket.findOne({ _id: req.params.id, guildId: GUILD_ID });
    if (!ticket) return res.status(404).json({ error: 'Ticket not found' });
    if (ticket.status === 'closed') return res.status(400).json({ error: 'This ticket is already closed.' });
    const reason = String(req.body?.reason || 'Closed via the dashboard.').slice(0, 500);
    // Generate the transcript from channel history BEFORE closing (bot format)
    let generatedTranscript = null;
    if (ticket.channelId) {
      try {
        const msgs = [];
        let before = null;
        for (let i = 0; i < 5; i++) {
          const batch = await discordRest('GET', `/channels/${ticket.channelId}/messages?limit=100${before ? `&before=${before}` : ''}`).catch(() => null);
          if (!Array.isArray(batch) || !batch.length) break;
          msgs.push(...batch);
          before = batch[batch.length - 1]?.id;
          if (batch.length < 100) break;
        }
        msgs.reverse();
        const lines = [
          `Ticket #${ticket.ticketNumber} - ${ticket.typeKey || 'ticket'}`,
          `Opened by: ${ticket.openerUsername || 'Unknown'} (${ticket.openerId || ticket.userId || 'unknown'})`,
          `Opened at: ${ticket.createdAt ? new Date(ticket.createdAt).toISOString() : 'unknown'}`,
          `Closed at: ${new Date().toISOString()}`,
          '-'.repeat(60), ''
        ];
        for (const m of msgs) {
          const tag = m.author?.bot ? `${m.author.username} [BOT]` : (m.author?.username || 'Unknown');
          lines.push(`[${m.createdAt}] ${tag}: ${m.content || '(no text content)'}`);
          for (const a of (m.attachments || [])) lines.push(`  [attachment: ${a.url}]`);
        }
        generatedTranscript = lines.join('\n');
      } catch {}
    }
    await persistFields(Ticket, ticket, { status: 'closed', closedAt: new Date(), closedBy: req.userId, closeReason: reason, ...(generatedTranscript ? { transcript: generatedTranscript } : {}) });
    if (ticket.channelId) {
      const closeText = '### <\:lock\:1515840425628270653> Ticket Closed\nClosed by <@' + req.userId + '> - ' + reason + '\n-# Closing in 10 seconds...';
      await sendChannelMessage(ticket.channelId, { components: [C.container(C.text(closeText))] }).catch(() => {});
      const channelId = ticket.channelId;
      setTimeout(() => { discordRest('DELETE', '/channels/' + channelId).catch(() => {}); }, 10000);
    }
    await writeAudit(req.userId, 'ticket.close', 'ticket', String(ticket._id), { ticketNumber: ticket.ticketNumber, reason });
    res.json({ success: true, ticket });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── STAFF LOOKUP ───
let staffCache = { data: null, fetchedAt: 0 };
app.get('/api/management/staff', requireRole(STAFF_ROLES), requireMgmtOrHighRank, async (req, res) => {
  try {
    if (staffCache.data && Date.now() - staffCache.fetchedAt < 5 * 60 * 1000) {
      return res.json(staffCache.data);
    }
    const all = [];
    let after = '0';
    for (let i = 0; i < 10; i++) {
      const r = await fetch(`${DISCORD_API}/guilds/${GUILD_ID}/members?limit=1000&after=${after}`, {
        headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` },
      });
      if (!r.ok) break;
      const batch = await r.json();
      if (!Array.isArray(batch) || batch.length === 0) break;
      all.push(...batch);
      if (batch.length < 1000) break;
      after = batch[batch.length - 1].user.id;
    }
    const staff = [];
    for (const m of all) {
      if (m.user.bot) continue;
      const role = getRoleFromMember(m);
      if (!role) continue;
      staff.push({
        discordId: m.user.id,
        username: m.user.global_name || m.user.username,
        avatar: m.user.avatar,
        role,
        joinedAt: m.joined_at,
        premium: (Array.isArray(m.roles) && m.roles.includes("1459609014840328386")) || false,
        booster: !!m.premiumSinceTimestamp,
      });
    }
    staff.sort((a, b) => a.username.localeCompare(b.username));
    staffCache = { data: staff, fetchedAt: Date.now() };
    res.json(staff);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── INFRACTIONS (bot StaffInfraction system) ───
// Mirrors the Discord bot's utils/infractions.js: case numbers from
// InfractionCounter, typeNumber = nth non-voided infractions of that type
// for the user, announcement + log containers in the bot's infraction
// channels, and a DM to the staff member. Terminations keep the bot's
// Management approval flow for High Rank issuers; demotions apply the
// bot's rank-swap logic directly (see applyStaffRankApi below).
const INFRACTION_TYPES = {
  verbal_warning: 'Verbal Warning',
  warning: 'Warning',
  strike: 'Strike',
  suspension: 'Suspension',
  investigation: 'Investigation',
  termination: 'Termination',
  demotion: 'Demotion',
};
const INFRACTION_END_STATUSES = ['completed', 'lifted', 'voided'];
// Bot utils/ranks.js ladder (id+name, senior first) - captures
// oldRankId/Name on infractions before role-strip, mirroring the
// bot's titleFromRoleIds.
const INFRACTION_RANK_LADDER = [
  ['1482145804440305785', 'Owners'], ['1482023429719724225', 'Ownership/Directive Team'],
  ['1459609014886338682', 'Director'], ['1459609014873620799', 'Deputy Director'], ['1459609014873620800', 'Assistant Director'],
  ['1482035269480747250', 'Management Team'], ['1482128498716966972', 'Community Management'], ['1482128426579132536', 'Senior Management'],
  ['1482128358811631656', 'Management'], ['1482128299479142492', 'Junior Management'], ['1482128227760869397', 'Trial Management'],
  ['1482033864108150935', 'Internal Affairs Team'], ['1482127770359169045', 'Senior Internal Affairs'], ['1482127446110109788', 'Internal Affairs'],
  ['1482045796483469444', 'Junior Internal Affairs'], ['1482127069281521815', 'Trial Internal Affairs'],
  ['1482029595703378031', 'Administration Team'], ['1482030104774184990', 'Head Administrator'], ['1482030032187818126', 'Senior Administrator'],
  ['1482029919318970570', 'Administrator'], ['1482029777165619401', 'Junior Administrator'],
  ['1459609014475166025', 'Moderation Team'], ['1482029423518552095', 'Head Moderator'], ['1482029280077676595', 'Senior Moderator'],
  ['1482028849582706769', 'Moderator'], ['1482028541037252692', 'Junior Moderator'],
].map(([id, name]) => ({ id, name }));
// Demotion support (bot utils/ranks.js parity): team tags, the High Rank
// badge threshold (Trial Internal Affairs and more senior), and the
// role-set a member should hold at a given rank. Ladder order above is
// senior-first, matching the bot's RANKS indexes exactly.
const INFRACTION_TEAM_TAGS_API = {
  ownership: '1482023429719724225',
  management: '1482035269480747250',
  internal_affairs: '1482033864108150935',
  administration: '1482029595703378031',
  moderation: '1459609014475166025',
};
const INFRACTION_RANK_TEAM_API = new Map([
  ['1482145804440305785', 'ownership'],
  ['1482023429719724225', 'ownership'],
  ['1459609014886338682', 'ownership'], ['1459609014873620799', 'ownership'], ['1459609014873620800', 'ownership'],
  ['1482035269480747250', 'management'],
  ['1482128498716966972', 'management'], ['1482128426579132536', 'management'], ['1482128358811631656', 'management'], ['1482128299479142492', 'management'], ['1482128227760869397', 'management'],
  ['1482033864108150935', 'internal_affairs'],
  ['1482127770359169045', 'internal_affairs'], ['1482127446110109788', 'internal_affairs'], ['1482045796483469444', 'internal_affairs'], ['1482127069281521815', 'internal_affairs'],
  ['1482029595703378031', 'administration'],
  ['1482030104774184990', 'administration'], ['1482030032187818126', 'administration'], ['1482029919318970570', 'administration'], ['1482029777165619401', 'administration'],
  ['1459609014475166025', 'moderation'],
  ['1482029423518552095', 'moderation'], ['1482029280077676595', 'moderation'], ['1482028849582706769', 'moderation'], ['1482028541037252692', 'moderation'],
]);
const INFRACTION_TAG_IDS_API = new Set(Object.values(INFRACTION_TEAM_TAGS_API));
const HIGH_RANK_BADGE_ROLE_ID_API = '1482033963781325002';
const INFRACTION_HIGH_RANK_THRESHOLD_API = INFRACTION_RANK_LADDER.findIndex((r) => r.name === 'Trial Internal Affairs');
const INFRACTION_MANAGED_ROLE_IDS_API = new Set([...INFRACTION_RANK_LADDER.map((r) => r.id), HIGH_RANK_BADGE_ROLE_ID_API]);
// The member's current specific title (most senior non-tag rank held,
// falling back to the most senior bare team tag) - bot getMemberRank.
function staffRankEntryForRolesApi(roleIds) {
  const held = new Set(roleIds || []);
  let bestTag = null;
  for (let i = 0; i < INFRACTION_RANK_LADDER.length; i++) {
    const entry = INFRACTION_RANK_LADDER[i];
    if (!held.has(entry.id)) continue;
    if (!INFRACTION_TAG_IDS_API.has(entry.id)) return { entry, index: i };
    if (!bestTag) bestTag = { entry, index: i };
  }
  return bestTag;
}
// Role set for a rank (bot computeRevertedRoleIds): the rank itself, its
// team tag, and the High Rank badge when the rank qualifies.
function staffRankRoleSetApi(entry, index) {
  const ids = new Set([entry.id]);
  const tagId = INFRACTION_TEAM_TAGS_API[INFRACTION_RANK_TEAM_API.get(entry.id)];
  if (tagId && tagId !== entry.id) ids.add(tagId);
  if (index >= 0 && index <= INFRACTION_HIGH_RANK_THRESHOLD_API) ids.add(HIGH_RANK_BADGE_ROLE_ID_API);
  return ids;
}
// Move a member to a ladder rank: drop every managed role they hold that
// the new rank doesn't call for, add what it does (bot roles.set parity,
// done as adds-then-removes). Throws before touching anything when the
// bot can't remove a held managed role.
async function applyStaffRankApi(userId, entry, index, reason) {
  const target = staffRankRoleSetApi(entry, index);
  const current = await memberRoleIdsApi(userId);
  const held = new Set(current);
  const rolesMap = await guildRolesMap();
  const botId = await botDiscordId();
  const botTop = await memberHighestPositionApi(botId, rolesMap);
  for (const id of held) {
    if (!INFRACTION_MANAGED_ROLE_IDS_API.has(id) || target.has(id)) continue;
    const role = rolesMap.get(id);
    if (!role || role.managed || (role.position || 0) >= botTop) throw new Error("the bot can't remove one of their current rank roles - move the bot's role above it in Server Settings");
  }
  for (const id of target) if (!held.has(id)) await addRole(userId, id, reason);
  for (const id of held) if (INFRACTION_MANAGED_ROLE_IDS_API.has(id) && !target.has(id)) await removeRole(userId, id, reason);
}
// Discord Staff equivalent: swap ladder roles only (the Discord Staff
// team role and everything else stay put), no banners anywhere.
async function applyDsRankApi(userId, entry, reason) {
  const current = await fetchMemberRoleIds(userId).catch(() => []);
  const held = new Set(current);
  if (!held.has(entry.id)) await addRole(userId, entry.id, reason);
  for (const id of DS_LADDER_ROLE_IDS) {
    if (id !== entry.id && held.has(id)) await removeRole(userId, id, reason);
  }
}
const BLACKLIST_ROLE_ID_API = '1459609014840328384'; // bot utils/infractions.js
const MANAGEMENT_TEAM_ROLE_ID_API = '1482035269480747250';
const TERMINATION_APPROVAL_CHANNEL_ID_API = '1573316759014871131';
const LOA_ROLE_ID_API = '1459609014852784442';

function ordinalLabel(n) {
  const v = Number(n) || 0;
  if (!v) return '';
  const s = ['th', 'st', 'nd', 'rd'];
  const mod100 = v % 100;
  return v + (s[(mod100 >= 11 && mod100 <= 13) ? 0 : (v % 10 > 3 ? 0 : v % 10)] || 'th');
}

// ── Bot-identical infraction message builders ─────────────────────────────
// Byte-for-byte ports of buildAnnouncementContainer / buildLogContainer in
// the bot's utils/infractions.js (same banners, copy, buttons - the log
// buttons even use the bot's custom_ids, so the bot handles clicks on
// dashboard-posted logs too). Keep in sync with the bot.
// Banner images are signed Discord CDN attachment URLs that expire - when
// dead, Discord rejects the WHOLE infraction message (announcement/DM/log
// all include banners) and it silently never posts. Guard: honour env
// overrides (INFRACTION_BANNER_TOP_URL / _BOTTOM), HEAD-check hourly, and
// omit dead galleries instead of losing the message.
const INFRACTION_TOP_BANNER_URL = process.env.INFRACTION_BANNER_TOP_URL || 'https://i.ibb.co/DfV8HZby/Arkansas-infraction.png';;
const INFRACTION_BOTTOM_BANNER_URL = process.env.INFRACTION_BANNER_BOTTOM_URL || 'https://i.ibb.co/m5zMgn6K/Arkansas-footer.png';;
let _infractionBannerCache = { at: 0, top: null, bottom: null };
async function _bannerUsable(url) {
  if (!url) return false;
  try { const r = await fetch(url, { headers: { Range: 'bytes=0-0' } }); return r.ok; } catch { return false; }
}
// Last resort: the original banner uploads still live in a Discord channel
// (old messages render fine). Scan that channel for the attachment files
// and reuse their fresh proxy URLs - so banners keep working even after
// the signed CDN URLs baked into the code expire.
const _bannerUrlCache = new Map();
async function _findBannerInChannel(filename) {
  const cached = _bannerUrlCache.get(filename);
  if (cached && Date.now() - cached.at < 12 * 3600e3) return cached.url;
  const ch = process.env.DISCORD_BANNER_CHANNEL_ID || '1459609025254527205';
  try {
    // Page backwards through the banner channel - the original uploads
    // can be hundreds of messages deep, well past a single limit=50 fetch.
    let before = '';
    for (let page = 0; page < 20; page++) {
      const msgs = await discordRest('GET', '/channels/' + ch + '/messages?limit=100' + (before ? '&before=' + before : ''));
      if (!Array.isArray(msgs) || !msgs.length) break;
      for (const m of msgs) {
        for (const att of (m.attachments || [])) {
          const u = att.proxy_url || att.url;
          if ((att.filename || att.name) === filename && u) { _bannerUrlCache.set(filename, { url: u, at: Date.now() }); return u; }
        }
      }
      before = msgs[msgs.length - 1].id;
    }
  } catch {}
  return null;
}
// ── Banner file uploads (the durable fix for "banners not existing") ──────
// Signed CDN URLs expire and Discord sometimes can't fetch external image
// hosts, so instead of embedding a URL we download each banner ONCE from
// the banner-upload channel (server-side, automatic - no manual imgbb
// uploads) and attach the file to the outgoing Discord message, with the
// media gallery pointing at attachment://<filename>. Discord then serves
// the image from its own storage forever, exactly like the bot's ticket
// panels that upload local banner files.
const BANNER_FILE_NAMES = ['Arkansas-infraction.png', 'Arkansas-footer.png', 'Arkansas-promotions.png', 'Arkansas-results.png', 'Arkansas-application.png', 'Arkansas_Banner11.png', 'Arkansas_Banner.png', 'Arkansas-innovation.png', 'Arkansas-sessions.png', 'Arkansas-startup.png', 'Arkansas-full.png', 'Arkansas-boost.png', 'Arkansas-shutdown.png'];
const _bannerFileCache = new Map();
async function fetchBannerFile(filename) {
  if (_bannerFileCache.has(filename)) return _bannerFileCache.get(filename);
  const url = await _findBannerInChannel(filename).catch(() => null);
  if (!url) return null;
  const r = await fetch(url).catch(() => null);
  if (!r || !r.ok) return null;
  const buffer = Buffer.from(await r.arrayBuffer());
  if (!buffer.length) return null;
  _bannerFileCache.set(filename, buffer);
  return buffer;
}
// Public banner URLs for the BOT's giveaway posts: the bot's hardcoded
// Discord CDN attachment links expire (signed `ex=` URLs), so the bot
// host env vars GIVEAWAY_BANNER_TOP_URL/_BOTTOM_URL can point here -
// the API resolves the current file from the banner channel (same
// fetchBannerFile the web giveaways use) and serves stable PNG bytes.
app.get('/api/public/banner/:name', rateLimit('banner', 60000, 60), async (req, res) => {
  try {
    const name = String(req.params.name || '');
    if (!BANNER_FILE_NAMES.includes(name)) return res.status(404).json({ error: 'Unknown banner.' });
    const buffer = await fetchBannerFile(name).catch(() => null);
    if (!buffer) return res.status(404).json({ error: 'Banner not found.' });
    res.setHeader('Content-Type', 'image/png');
    res.setHeader('Cache-Control', 'public, max-age=86400');
    res.send(buffer);
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// Deep-clone components, rewrite known banner media URLs to
// attachment://<filename>, and collect the files to upload with the send.
// Unknown media (e.g. infraction evidence) is left untouched.
async function prepareBannerFiles(components) {
  const cloned = JSON.parse(JSON.stringify(components));
  const files = [];
  const seen = new Set();
  async function walk(node) {
    if (Array.isArray(node)) { for (const n of node) await walk(n); return; }
    if (node && typeof node === 'object') {
      // Media gallery: rewrite known banners to attached files; drop a
      // gallery item whose banner we could NOT fetch from the channel
      // when its URL is a signed CDN link (expired = whole message
      // rejected), keeping non-expiring fallback URLs (imgbb/env) as-is.
      if (node.type === 12 && Array.isArray(node.items)) {
        const kept = [];
        for (const item of node.items) {
          const url = item.media?.url;
          let fn = null;
          try { fn = typeof url === 'string' ? decodeURIComponent(new URL(url).pathname.split('/').pop()) : null; } catch {}
          if (fn && BANNER_FILE_NAMES.includes(fn)) {
            const buffer = await fetchBannerFile(fn).catch(() => null);
            if (buffer) {
              item.media.url = `attachment://${fn}`;
              if (!seen.has(fn)) { seen.add(fn); files.push({ name: fn, buffer }); }
              kept.push(item);
            } else if (!String(url).includes('cdn.discordapp.com')) kept.push(item);
          } else kept.push(item);
        }
        node.items = kept;
        return;
      }
      const url = node.media?.url;
      if (typeof url === 'string') {
        let fn = null;
        try { fn = decodeURIComponent(new URL(url).pathname.split('/').pop()); } catch {}
        if (fn && BANNER_FILE_NAMES.includes(fn)) {
          const buffer = await fetchBannerFile(fn).catch(() => null);
          if (buffer) {
            node.media.url = `attachment://${fn}`;
            if (!seen.has(fn)) { seen.add(fn); files.push({ name: fn, buffer }); }
          } else if (String(url).includes('cdn.discordapp.com')) {
            delete node.media; // expired signed URL would reject the whole message
          }
        }
      }
      for (const v of Object.values(node)) await walk(v);
    }
  }
  await walk(cloned);
  // Remove any galleries left empty by dropped banners.
  const prune = (node) => {
    if (Array.isArray(node)) return node.filter(n => !(n && typeof n === 'object' && n.type === 12 && Array.isArray(n.items) && !n.items.length)).map(prune);
    if (node && typeof node === 'object') { const out = {}; for (const [k, v] of Object.entries(node)) out[k] = prune(v); return out; }
    return node;
  };
  return { components: prune(cloned), files };
}
async function infractionBanners() {
  if (_infractionBannerCache.top !== null && Date.now() - _infractionBannerCache.at < 3600e3) return { top: _infractionBannerCache.top, bottom: _infractionBannerCache.bottom };
  let top = INFRACTION_TOP_BANNER_URL, bottom = INFRACTION_BOTTOM_BANNER_URL;
  if (!(await _bannerUsable(top))) top = await _findBannerInChannel('Arkansas-infraction.png');
  if (!(await _bannerUsable(bottom))) bottom = await _findBannerInChannel('Arkansas-footer.png');
  const topOk = await _bannerUsable(top), bottomOk = await _bannerUsable(bottom);
  _infractionBannerCache = { at: Date.now(), top: topOk ? top : null, bottom: bottomOk ? bottom : null };
  if (!topOk || !bottomOk) console.error('[Infractions] banner images unavailable (top=%s bottom=%s) - posting without banners. Re-upload them to channel %s or set INFRACTION_BANNER_TOP_URL/_BOTTOM env.', topOk, bottomOk, process.env.DISCORD_BANNER_CHANNEL_ID || '1459609025254527205');
  return { top: _infractionBannerCache.top, bottom: _infractionBannerCache.bottom };
}
function stripMediaGalleries(node) {
  if (Array.isArray(node)) return node.filter(n => !(n && typeof n === 'object' && n.type === 12)).map(stripMediaGalleries);
  if (node && typeof node === 'object') { const out = {}; for (const [k, v] of Object.entries(node)) out[k] = stripMediaGalleries(v); return out; }
  return node;
}
// Last-resort downgrade: replace Section components (type 9) with their
// plain text children, dropping the thumbnail/button accessory. Used if
// a section-shaped payload is ever rejected, so the notice still posts.
function flattenSections(node) {
  if (Array.isArray(node)) {
    const out = [];
    for (const n of node) {
      if (n && typeof n === 'object' && n.type === 9 && Array.isArray(n.components)) out.push(...n.components.map(flattenSections));
      else out.push(flattenSections(n));
    }
    return out;
  }
  if (node && typeof node === 'object') { const out = {}; for (const [k, v] of Object.entries(node)) out[k] = flattenSections(v); return out; }
  return node;
}
const INFRACTION_TYPE_LABELS = { ...INFRACTION_TYPES, termination: 'Termination', demotion: 'Demotion' };
const INFRACTION_STRIP_TYPES = ['suspension', 'investigation', 'termination'];
const INFRACTION_IN_GAME_TEXT = {
  synced: 'ER:LC permissions updated',
  no_roblox: 'No linked Roblox account - ER:LC permissions must be changed manually',
  error: 'ER:LC permission update failed - check manually',
};
const INFRACTION_ORDINALS = ['First', 'Second', 'Third', 'Fourth', 'Fifth', 'Sixth', 'Seventh', 'Eighth', 'Ninth', 'Tenth'];
function infractionOrdinal(n) { return INFRACTION_ORDINALS[n - 1] || `${n}th`; }
function infractionNumberLabel(type, n) { return `${infractionOrdinal(n)} ${INFRACTION_TYPE_LABELS[type]?.label || INFRACTION_TYPE_LABELS[type] || type}`; }
const infractionUnix = (d) => Math.floor(new Date(d).getTime() / 1000);
const infractionClip = (text, max) => (text && text.length > max ? `${text.slice(0, max - 1)}...` : text);
function infractionFormatDuration(ms) {
  const days = Math.floor((ms || 0) / 86400000);
  const hours = Math.floor(((ms || 0) % 86400000) / 3600000);
  const parts = [];
  if (days) parts.push(`${days} day${days === 1 ? '' : 's'}`);
  if (hours) parts.push(`${hours} hour${hours === 1 ? '' : 's'}`);
  return parts.join(' ') || 'under an hour';
}
function infractionEvidenceRef(doc) {
  return doc.evidenceRef || (Array.isArray(doc.evidenceUrls) && doc.evidenceUrls[0]) || null;
}
const infractionMessageUrl = (channelId, messageId) => `https://discord.com/channels/${GUILD_ID}/${channelId}/${messageId}`;
const avatarUrlCache = new Map();
async function getDiscordAvatarUrl(userId) {
  if (avatarUrlCache.has(userId)) return avatarUrlCache.get(userId);
  let url = `https://cdn.discordapp.com/embed/avatars/${Number((BigInt(userId) >> 22n) % 6n)}.png`;
  try {
    const r = await fetch(`${DISCORD_API}/users/${userId}`, { headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` } });
    if (r.ok) { const u = await r.json(); if (u.avatar) url = `https://cdn.discordapp.com/avatars/${userId}/${u.avatar}.png?size=256`; }
  } catch {}
  avatarUrlCache.set(userId, url);
  return url;
}
function buildInfractionAnnouncement(doc, avatarUrl, banners, opts = {}) {
  const _b = banners === undefined ? { top: INFRACTION_TOP_BANNER_URL, bottom: INFRACTION_BOTTOM_BANNER_URL } : banners;
  const voided = doc.status === 'voided';
  // Wording follows the type: only a suspension reads "Suspension Completed".
  const completedLabel = doc.type === 'suspension' ? 'Suspension Completed'
    : doc.type === 'investigation' ? 'Investigation Completed'
      : `${INFRACTION_TYPE_LABELS[doc.type] || 'Infraction'} Completed`;
  const statusLabel = {
    active: 'Active Infraction', completed: completedLabel, lifted: 'Infraction Lifted', voided: 'Infraction Voided',
  }[doc.status] || 'Infraction Status';
  const label = INFRACTION_TYPE_LABELS[doc.type] || doc.type;
  const caseIdText = opts.casePrefix ? `${opts.casePrefix}-${doc.caseNumber}` : `#${doc.caseNumber}`;
  const lines = [
    `## ${opts.heading || 'Staff Infraction'}${voided ? ' - VOIDED' : ''}`,
    voided
      ? `This staff infraction for <@${doc.userId}> has been voided and no longer counts toward their active record.`
      : doc.status === 'lifted'
        ? `This infraction for <@${doc.userId}> has been lifted. Review the case details below.`
        : doc.status === 'completed'
          ? `This ${(INFRACTION_TYPE_LABELS[doc.type] || 'infraction').toLowerCase()} for <@${doc.userId}> has been completed. Review the case details below.`
          : `This notice records a staff infraction issued to <@${doc.userId}> in the **${opts.teamLabel || 'AKSRP Staff Team'}**. Review the case details below.`,
    '',
    '### Case Details',
    `> **Issued by:** <@${doc.issuedById}>`,
    `> **Type:** ${label}`,
    ...(['warning', 'strike'].includes(doc.type) ? [`> **Infraction:** ${infractionNumberLabel(doc.type, doc.typeNumber)}`] : []),
    `> **Case ID:** ${caseIdText}`,
    `> **Reason:** ${doc.reason}`,
  ];
  if (doc.type === 'suspension' && doc.endsAt) lines.push(`> **Suspension ends:** <t:${infractionUnix(doc.endsAt)}:F> (<t:${infractionUnix(doc.endsAt)}:R>)`);
  if (doc.type === 'verbal_warning' && doc.typeNumber > 1) lines.push(`> **Record:** This is ${infractionNumberLabel(doc.type, doc.typeNumber)}. Verbal warnings are repeatable and remain on the staff record.`);
  if (doc.type === 'termination') lines.push(`> **Old rank:** ${doc.oldRankId ? `<@&${doc.oldRankId}>` : 'None'}`, `> **Staff blacklist:** ${doc.blacklisted ? 'Yes' : 'No'}`);
  if (doc.type === 'demotion') lines.push(`> **Old rank:** ${doc.oldRankId ? `<@&${doc.oldRankId}>` : doc.oldRankName || 'None'}`, `> **New rank:** ${doc.newRankId ? `<@&${doc.newRankId}>` : doc.newRankName || 'None'}`);
  if (doc.type === 'investigation') lines.push('', `> **Investigator:** <@${doc.issuedById}>`, opts.investigationText || '> Your staff permissions are suspended while this investigation is active. Please use the automatically opened ticket to discuss the case.');
  if (voided) lines.push('', `> **Voided by:** <@${doc.endedById}>${doc.endReason ? `\n> **Void reason:** ${doc.endReason}` : ''}`);
  const caseButton = C.button({ customId: `infraction_case_${doc.caseNumber}`, label: `Case ID: ${caseIdText}`, style: C.BTN_STYLE.SECONDARY, disabled: true });
  const statusButton = C.button({ customId: `infraction_status_${doc.caseNumber}`, label: statusLabel, style: voided ? C.BTN_STYLE.DANGER : doc.status === 'completed' ? C.BTN_STYLE.SUCCESS : C.BTN_STYLE.SECONDARY, disabled: true });
  const parts = [];
  if (_b.top) parts.push(C.mediaGallery([_b.top]), C.separator());
  parts.push(C.section(C.text(infractionClip(lines.join('\n'), 3900)), avatarUrl ? C.thumbnail(avatarUrl) : null), C.actionRow(caseButton, statusButton));
  if (_b.bottom) parts.push(C.separator(), C.mediaGallery([_b.bottom]));
  return C.container(...parts);
}
const INFRACTION_STATUS_TEXT = { active: 'Active', completed: 'Completed', lifted: 'Lifted early', voided: 'Voided' };
function buildInfractionLog(doc, announcementUrl, banners) {
  const _b = banners === undefined ? { top: INFRACTION_TOP_BANNER_URL, bottom: INFRACTION_BOTTOM_BANNER_URL } : banners;
  const label = INFRACTION_TYPE_LABELS[doc.type] || doc.type;
  const lines = [
    '## Staff Infraction log',
    '',
    'This is a Staff infraction log, here you can review basic information about the case.',
    '',
    '> Information:',
    `Case Number: ${doc.caseNumber}`,
    `Type: ${label} (${infractionNumberLabel(doc.type, doc.typeNumber)})`,
    `Status: ${INFRACTION_STATUS_TEXT[doc.status] || doc.status}`,
    `Issued by: <@${doc.issuedById}>${doc.autoGenerated ? ' *(automatic)*' : ''}`,
    `Issued to: <@${doc.userId}>`,
    `Reason for infraction: ${doc.reason}`,
  ];
  if (announcementUrl) lines.push(`Infraction message: [Jump to infraction](${announcementUrl})`);
  if (doc.type === 'suspension' && doc.endsAt) lines.push(`Suspended until: <t:${infractionUnix(doc.endsAt)}:R> (${infractionFormatDuration(doc.durationMs)})`);
  if (doc.type === 'verbal_warning' && doc.typeNumber > 1) lines.push(`Record: ${infractionNumberLabel(doc.type, doc.typeNumber)}; verbal warnings are repeatable and remain on the staff record.`);
  if (doc.type === 'termination') lines.push(`Old rank: ${doc.oldRankId ? `<@&${doc.oldRankId}>` : 'None'}`, `Blacklisted: ${doc.blacklisted ? 'Yes' : 'No'}`);
  if (doc.type === 'demotion') lines.push(`Old rank: ${doc.oldRankId ? `<@&${doc.oldRankId}>` : doc.oldRankName || 'None'}`, `New rank: ${doc.newRankId ? `<@&${doc.newRankId}>` : doc.newRankName || 'None'}`);
  if (doc.type === 'investigation' && doc.ticketChannelId) lines.push(`Investigation ticket: <#${doc.ticketChannelId}>`);
  if (doc.triggeredByCase) lines.push(`Triggered by: Case #${doc.triggeredByCase}`);
  if (INFRACTION_STRIP_TYPES.includes(doc.type)) {
    if (doc.inGameStatus) lines.push(`In-game: ${INFRACTION_IN_GAME_TEXT[doc.inGameStatus] || doc.inGameStatus}`);
    if (doc.skippedRoleIds?.length) lines.push(`<:hazard:1516053028258451456> Couldn't remove: ${doc.skippedRoleIds.map(id => `<@&${id}>`).join(' ')} (move the bot's role higher)`);
  }
  if (doc.dmDelivered === false) lines.push('DM: could not be delivered (their DMs are closed)');
  if (doc.status === 'voided') lines.push(`Voided by <@${doc.endedById}>${doc.endReason ? `: ${doc.endReason}` : ''}`);
  if (doc.status === 'lifted') lines.push(`Lifted by <@${doc.endedById}>${doc.endReason ? `: ${doc.endReason}` : ''}`);
  lines.push('', '**Evidence:**');
  const evidenceRef = infractionEvidenceRef(doc);
  if (!evidenceRef) lines.push('*No picture - this case was issued automatically.*');
  const voidButton = C.button({ customId: `infraction_void_${doc.caseNumber}`, label: doc.status === 'voided' ? 'Voided' : 'Void infraction', style: C.BTN_STYLE.SECONDARY, disabled: doc.status === 'voided' });
  const canLift = doc.status === 'active';
  const liftButton = C.button({ customId: `infraction_lift_${doc.caseNumber}`, label: doc.status === 'lifted' ? 'Lifted' : 'Lift infraction', style: C.BTN_STYLE.SECONDARY, disabled: !canLift });
  const parts = [];
  if (_b.top) parts.push(C.mediaGallery([_b.top]), C.separator());
  parts.push(C.text(infractionClip(lines.join('\n'), 3900)));
  // Only real media URLs can go in a gallery - one bad item fails the
  // whole log post. Discord CDN attachment URLs count as media.
  const isMediaUrl = (u) => /^https?:\/\//i.test(String(u || '')) && /\.(png|jpe?g|gif|webp|mp4|mov|webm)(\?|$)/i.test(String(u));
  const evidenceAll = [...new Set([evidenceRef, ...(Array.isArray(doc.evidenceUrls) ? doc.evidenceUrls : [])].filter(isMediaUrl))].slice(0, 5);
  if (evidenceAll.length) parts.push(C.mediaGallery(evidenceAll.map((u) => ({ url: u, spoiler: true }))));
  else if (evidenceRef) parts.push(C.text(`Evidence: [Open file](${evidenceRef})`));
  parts.push(C.actionRow(voidButton, liftButton));
  if (_b.bottom) parts.push(C.separator(), C.mediaGallery([_b.bottom]));
  return C.container(...parts);
}
// NOTE: edits go through discordRest PATCH with the Components-V2
// flag (like CAD deployment stand-down edits). The editChannelMessage
// util omits flags, and Discord rejects/ignores those edits on V2
// messages - which left infraction embeds stuck on "Active" after a
// dashboard void/lift. Failures are logged, never swallowed silently.
async function refreshInfractionMessages(doc) {
  const plain = doc.toObject ? doc.toObject() : doc;
  if (plain.announcementChannelId && plain.announcementMessageId) {
    try {
      const avatarUrl = await getDiscordAvatarUrl(plain.userId);
      const components = [buildInfractionAnnouncement(plain, avatarUrl, await infractionBanners().catch(() => ({ top: null, bottom: null })))];
      await discordRest('PATCH', `/channels/${plain.announcementChannelId}/messages/${plain.announcementMessageId}`, { components, flags: C.FLAGS_COMPONENTS_V2, allowed_mentions: { parse: [] } });
    } catch (e) { console.warn(`[Infractions] announcement re-render failed for Case #${plain.caseNumber}:`, e.message); }
  }
  if (plain.logChannelId && plain.logMessageId) {
    try {
      const announcementUrl = plain.announcementChannelId && plain.announcementMessageId ? infractionMessageUrl(plain.announcementChannelId, plain.announcementMessageId) : null;
      const components = [buildInfractionLog(plain, announcementUrl, await infractionBanners().catch(() => ({ top: null, bottom: null })))];
      await discordRest('PATCH', `/channels/${plain.logChannelId}/messages/${plain.logMessageId}`, { components, flags: C.FLAGS_COMPONENTS_V2, allowed_mentions: { parse: [] } });
    } catch (e) { console.warn(`[Infractions] log re-render failed for Case #${plain.caseNumber}:`, e.message); }
  }
}

// ── Investigation ticket unrestrict (bot unrestrictInvestigationTicket parity) ──
// Flips restrictedOpener off (opener can close/manage again), rewrites
// the opening panel's "investigation has been opened" sentence so the
// ticket stops reading as ongoing, and posts the conclusion note.
// Ticket lookup falls back ticketId → channelId → infractionCase so a
// mismatched stored id can't silently leave the ticket restricted.
function investigationPanelConcluded(content, caseNumber, newStatus) {
  const verdict = newStatus === 'voided' ? 'voided' : 'concluded';
  return String(content).replace(
    /A staff investigation \(Case #\d+\) has been opened for <@\d+>\. Please discuss anything regarding it here and remain respectful\. Only staff can close this ticket\./,
    `The staff investigation (Case #${caseNumber}) has been ${verdict}. Only staff can close this ticket.`,
  );
}
function rewritePanelSentences(components, fn) {
  let changed = false;
  const walk = (nodes) => (nodes || []).map((n) => {
    if (!n || typeof n !== 'object') return n;
    const copy = { ...n };
    if (copy.type === 10 && typeof copy.content === 'string') {
      const next = fn(copy.content);
      if (next !== copy.content) { copy.content = next; changed = true; }
    }
    if (Array.isArray(copy.components)) copy.components = walk(copy.components);
    if (Array.isArray(copy.items)) copy.items = walk(copy.items);
    return copy;
  });
  return { components: walk(components), changed };
}
async function unrestrictInvestigationTicketApi(doc, endedById, newStatus) {
  if (!doc || doc.type !== 'investigation') return false;
  let ticket = null;
  if (doc.ticketId) ticket = await Ticket.findById(doc.ticketId).catch(() => null);
  if (!ticket && doc.ticketChannelId) ticket = await Ticket.findOne({ guildId: GUILD_ID, channelId: String(doc.ticketChannelId) }).catch(() => null);
  if (!ticket) ticket = await Ticket.findOne({ guildId: GUILD_ID, infractionCase: doc.caseNumber }).catch(() => null);
  if (!ticket) return false;
  let flipped = false;
  if (ticket.restrictedOpener) {
    await persistFields(Ticket, ticket, { restrictedOpener: false }).catch(() => null);
    flipped = ticket.restrictedOpener === false;
  }
  try {
    let openingId = ticket.openingMessageId;
    if (!openingId && ticket.channelId) {
      // Old tickets never stored it - the panel is the channel's first message.
      const msgs = await discordRest('GET', `/channels/${ticket.channelId}/messages?limit=10`).catch(() => null);
      const first = Array.isArray(msgs) ? msgs.find((m) => Array.isArray(m.components) && m.components.length) : null;
      if (first) { openingId = first.id; await persistFields(Ticket, ticket, { openingMessageId: openingId }).catch(() => null); }
    }
    if (openingId && ticket.channelId) {
      const msg = await discordRest('GET', `/channels/${ticket.channelId}/messages/${openingId}`).catch(() => null);
      if (msg?.components?.length) {
        const { components, changed } = rewritePanelSentences(msg.components, (c) => investigationPanelConcluded(c, doc.caseNumber, newStatus));
        if (changed) await discordRest('PATCH', `/channels/${ticket.channelId}/messages/${openingId}`, { components, flags: C.FLAGS_COMPONENTS_V2, allowed_mentions: { parse: [] } }).catch((e) => console.warn('[Infractions] ticket panel rewrite failed:', e.message));
      }
    }
  } catch {}
  if (flipped && ticket.status !== 'closed' && ticket.channelId) {
    await sendChannelMessage(ticket.channelId, { components: [C.container(
      C.text(`### Investigation ${newStatus === 'voided' ? 'voided' : 'concluded'}\nCase #${doc.caseNumber} was ${newStatus === 'voided' ? 'voided' : 'lifted'} by <@${endedById}>. The result and full file are on the investigation page. Staff can close this ticket whenever they're ready.`),
      C.section(
        C.text(`**Result and full file**\n[Open the investigation page](${dashboardBase()}/investigations?id=${doc.userId})`),
        C.button({ label: 'Open file', style: C.BTN_STYLE.LINK, url: `${dashboardBase()}/investigations?id=${doc.userId}` }),
      ),
    )] }).catch(() => null);
  }
  return flipped;
}

async function nextInfractionCaseNumber() {
  const counter = await InfractionCounter.findOneAndUpdate(
    { guildId: GUILD_ID }, { $inc: { seq: 1 } }, { upsert: true, new: true },
  );
  return counter.seq;
}

async function enrichStaffNames(rows) {
  const byId = new Map((Array.isArray(staffCache.data) ? staffCache.data : []).map(s => [s.discordId, s.username]));
  const missing = [...new Set(rows.flatMap((r) => [r.userId, r.issuedById]).map((v) => String(v || '')).filter((id) => /\d{17,20}/.test(id) && !byId.has(id) && !_discordNameCache.has(id)))];
  for (let i = 0; i < missing.length; i += 25) {
    await Promise.all(missing.slice(i, i + 25).map((id) => discordUsernameFor(id))).catch(() => null);
  }
  return rows.map(r => ({
    ...r,
    staffName: byId.get(r.userId) || _discordNameCache.get(String(r.userId)) || null,
    issuerName: byId.get(r.issuedById) || _discordNameCache.get(String(r.issuedById)) || null,
  }));
}

// Management-tier OR High-Rank access (live Discord role at/above
// the bot's High Rank role) - used by the High Ranks page sections.
async function requireMgmtOrHighRank(req, res, next) {
  if (MGMT_ROLES.includes(req.userRole)) return next();
  const ok = await userHighRankAccess(req.userId).catch(() => false);
  if (ok) return next();
  return res.status(403).json({ error: 'Management or High Rank access is required.' });
}

app.get('/api/management/infractions', requireRole(STAFF_ROLES), requireMgmtOrHighRank, async (req, res) => {
  try {
    const { type, staffId, status, q } = req.query;
    const filter = { guildId: GUILD_ID };
    if (type) filter.type = type;
    if (staffId) filter.userId = String(staffId);
    if (status) filter.status = status;
    if (q) {
      const or = [{ reason: new RegExp(escapeRegExp(q), 'i') }];
      if (/^\d+$/.test(String(q).trim())) or.push({ caseNumber: parseInt(q, 10) });
      filter.$or = or;
    }
    const rows = await StaffInfraction.find(filter).sort({ caseNumber: -1, timestamp: -1 }).limit(200).lean();
    res.json(await enrichStaffNames(rows));
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ── Bot-parity helpers for strip types + investigation tickets ──────────
// Mirrors the bot's utils/infractions.js (stripStaffRoles /
// restoreStaffRoles / syncInGame / investigation ticket via
// utils/tickets.js openTicket 'management') so web-issued suspensions
// and investigations behave exactly like bot-issued ones: staff roles
// are removed (and restored on end), ER:LC perms are revoked/granted
// via the bot relay, and investigations open a restricted management
// ticket with the investigated member + the issuer.
const INFRACTION_STAFF_ROLE_IDS = new Set([
  // bot utils/ranks.js ALL_MANAGED_ROLE_IDS (RANKS)
  '1482145804440305785', '1482023429719724225', '1459609014886338682', '1459609014873620799', '1459609014873620800', '1482035269480747250', '1482128498716966972', '1482128426579132536', '1482128358811631656', '1482128299479142492', '1482128227760869397', '1482033864108150935', '1482127770359169045', '1482127446110109788', '1482045796483469444', '1482127069281521815', '1482029595703378031', '1482030104774184990', '1482030032187818126', '1482029777165619401', '1459609014475166025', '1482029423518552095', '1482029280077676595', '1482028849582706769', '1482028541037252692',
  '1482033963781325002', // HIGH_RANK_ROLE_ID
  '1459609014865236034', // PROMOTABLE_STAFF_ROLE_ID (= ER:LC :mod threshold)
  '1459609014873620795', // ON_DUTY_ROLE_ID
  '1459609014873620794', // ON_BREAK_ROLE_ID
  '1459609014865236030', '1482017095117176873', '1459609014852784441', '1573703357091020811', '1509607296421068890', // APPLICATION_STAFF_ROLE_IDS
]);
const INVESTIGATION_TICKET_CATEGORY_ID = '1459609024507940967'; // bot tickets.js 'management' categoryId
const INVESTIGATION_TICKET_ROLE_ID = '1482035269480747250'; // bot tickets.js 'management' roleId (andAbove)
const ER_LC_ADMIN_ROLE_ID = '1482029595703378031'; // bot rankSync ADMIN_ROLE_ID
const ER_LC_MOD_ROLE_ID = '1459609014865236034'; // bot rankSync MOD_ROLE_ID
let _guildRolesMapCache = { at: 0, map: null };
async function guildRolesMap() {
  if (_guildRolesMapCache.map && Date.now() - _guildRolesMapCache.at < 60000) return _guildRolesMapCache.map;
  const roles = await discordRest('GET', `/guilds/${GUILD_ID}/roles`);
  const map = new Map((Array.isArray(roles) ? roles : []).map((r) => [r.id, r]));
  _guildRolesMapCache = { at: Date.now(), map };
  return map;
}
let _botIdCache = { id: null, at: 0 };
async function botDiscordId() {
  if (_botIdCache.id && Date.now() - _botIdCache.at < 600000) return _botIdCache.id;
  const me = await discordRest('GET', '/users/@me');
  _botIdCache = { id: me.id, at: Date.now() };
  return me.id;
}
async function memberRoleIdsApi(userId) {
  const m = await discordRest('GET', `/guilds/${GUILD_ID}/members/${userId}`);
  return Array.isArray(m?.roles) ? m.roles : [];
}
async function memberHighestPositionApi(userId, rolesMap) {
  const ids = await memberRoleIdsApi(userId).catch(() => []);
  let top = 0;
  for (const id of ids) { const r = rolesMap.get(id); if (r) top = Math.max(top, r.position || 0); }
  return top;
}
async function stripStaffRolesApi(userId, roleIdSet = INFRACTION_STAFF_ROLE_IDS) {
  const rolesMap = await guildRolesMap();
  const botId = await botDiscordId();
  const botTop = await memberHighestPositionApi(botId, rolesMap);
  const current = (await memberRoleIdsApi(userId)).filter((id) => roleIdSet.has(id));
  const removable = [];
  const skipped = [];
  for (const id of current) {
    const role = rolesMap.get(id);
    if (role && !role.managed && (role.position || 0) < botTop) removable.push(id);
    else skipped.push(id);
  }
  const removed = [];
  for (const id of removable) {
    try { await discordRest('DELETE', `/guilds/${GUILD_ID}/members/${userId}/roles/${id}`); removed.push(id); }
    catch (e) { console.error('[Infractions] role remove failed:', id, e.message); skipped.push(id); }
  }
  return { removed, skipped };
}
async function syncInGameAfterStripApi(userId) {
  const verif = await Verification.findOne({ discordId: userId }).lean().catch(() => null);
  if (!verif?.robloxId) return 'no_roblox';
  const a = await runErlcCommand(`:unadmin ${verif.robloxId}`).catch(() => ({ ok: false }));
  const b = await runErlcCommand(`:unmod ${verif.robloxId}`).catch(() => ({ ok: false }));
  return (a.ok || b.ok) ? 'synced' : 'error';
}
async function syncInGameAfterRestoreApi(userId) {
  const verif = await Verification.findOne({ discordId: userId }).lean().catch(() => null);
  if (!verif?.robloxId) return 'no_roblox';
  try {
    const rolesMap = await guildRolesMap();
    const top = await memberHighestPositionApi(userId, rolesMap);
    const adminPos = rolesMap.get(ER_LC_ADMIN_ROLE_ID)?.position;
    const modPos = rolesMap.get(ER_LC_MOD_ROLE_ID)?.position;
    let result = { ok: true };
    if (adminPos != null && top >= adminPos) result = await runErlcCommand(`:admin ${verif.robloxId}`);
    else if (modPos != null && top >= modPos) { await runErlcCommand(`:unadmin ${verif.robloxId}`).catch(() => {}); result = await runErlcCommand(`:mod ${verif.robloxId}`); }
    else { await runErlcCommand(`:unadmin ${verif.robloxId}`).catch(() => {}); result = await runErlcCommand(`:unmod ${verif.robloxId}`); }
    return result?.ok ? 'synced' : 'error';
  } catch { return 'error'; }
}
function slugifyTicketName(str) {
  return (str || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 24) || 'user';
}
async function openInvestigationTicketApi({ targetId, issuerId, caseNumber, reason }) {
  const category = await discordRest('GET', `/channels/${INVESTIGATION_TICKET_CATEGORY_ID}`).catch(() => null);
  if (!category) throw new Error('Investigation ticket category not found');
  const counter = await TicketCounter.findOneAndUpdate({ guildId: GUILD_ID }, { $inc: { seq: 1 } }, { upsert: true, new: true });
  const ticketNumber = counter.seq;
  const user = await discordRest('GET', `/users/${targetId}`).catch(() => ({}));
  const username = user.username || targetId;
  const channelName = `management-${slugifyTicketName(username)}-${String(ticketNumber).padStart(4, '0')}`;
  const rolesMap = await guildRolesMap().catch(() => new Map());
  const botId = await botDiscordId().catch(() => null);
  const baseRole = rolesMap.get(INVESTIGATION_TICKET_ROLE_ID);
  const eligible = baseRole ? [...rolesMap.values()].filter((r) => r.id !== GUILD_ID && (r.position || 0) >= (baseRole.position || 0)).map((r) => r.id) : [INVESTIGATION_TICKET_ROLE_ID];
  const sum = (...xs) => String(xs.reduce((a, b) => a + b, 0));
  const overwrites = [
    { id: GUILD_ID, type: 0, deny: '1024' },
    { id: targetId, type: 0, allow: sum(1024, 2048, 65536, 32768) },
  ];
  if (botId) overwrites.push({ id: botId, type: 0, allow: sum(1024, 2048, 65536, 32768, 8192) });
  for (const rid of eligible) overwrites.push({ id: rid, type: 0, allow: sum(1024, 2048, 65536, 32768) });
  if (issuerId && issuerId !== targetId && issuerId !== botId && !eligible.includes(issuerId)) overwrites.push({ id: issuerId, type: 0, allow: sum(1024, 2048, 65536) });
  const channel = await discordRest('POST', `/guilds/${GUILD_ID}/channels`, {
    name: channelName, type: 0, parent_id: INVESTIGATION_TICKET_CATEGORY_ID,
    permission_overwrites: overwrites,
    topic: `Ticket #${ticketNumber} - Management Support - opened by ${user.tag || username}`,
  });
  const description = `Staff investigation opened by <@${issuerId}> - ${reason}`;
  const ticket = await Ticket.create({
    guildId: GUILD_ID, ticketNumber, typeKey: 'management', channelId: channel.id, channelName,
    openerId: targetId, openerUsername: username,
    modalAnswers: { description },
    restrictedOpener: true, ticketPurpose: null, infractionCase: caseNumber,
    extraViewerIds: issuerId && issuerId !== targetId ? [issuerId] : [],
    status: 'open', createdAt: new Date(),
  });
  const fileUrl = `${dashboardBase()}/investigations?id=${targetId}`;
  const verif = await Verification.findOne({ discordId: targetId }).lean().catch(() => null);
  const robloxLine = verif?.robloxId ? `[${verif.robloxId}](https://www.roblox.com/users/${verif.robloxId}/profile)` : '*Not linked*';
  const container = C.container(
    C.text(`## Management Support\n-# CC: <@${targetId}> | <@&${INVESTIGATION_TICKET_ROLE_ID}>\n\n> A staff investigation (Case #${caseNumber}) has been opened for <@${targetId}>. Please discuss anything regarding it here and remain respectful. Only staff can close this ticket.`),
    C.separator(),
    C.text(`### Information:\n> - <:roblox:1509564878560690356> Roblox account: ${robloxLine}\n> - <:members:1509563971190001764> Opened by: <@${targetId}>\n> - <:folder:1509564562322751719> Investigation: ${description}`),
    C.section(
      C.text(`**Dashboard links**\n[Web logs](${dashboardBase()}/web-logs) - every action taken on this case.`),
      C.button({ label: 'Investigation progress', style: C.BTN_STYLE.LINK, url: fileUrl }),
    ),
    C.separator(),
    C.text(`**Ticket guidelines:**\n-# Violating these guidelines will lead to your ticket being closed.\n- Do not ping Staff\n- Be patient\n- Remain active within the ticket`),
    C.separator(),
    C.text(`<:shield1:1515840442023805089> **Awaiting claim**`),
    C.actionRow(
      C.button({ customId: `ticket_claim_${ticket._id}`, label: 'Claim', style: C.BTN_STYLE.SUCCESS }),
      C.button({ customId: `ticket_close_${ticket._id}`, label: 'Close', style: C.BTN_STYLE.DANGER }),
      C.button({ customId: `ticket_reqclose_${ticket._id}`, label: 'Close request', style: C.BTN_STYLE.SECONDARY }),
    ),
  );
  const opening = await sendChannelMessage(channel.id, { components: [container], mentionUsers: [targetId], mentionRoles: [INVESTIGATION_TICKET_ROLE_ID] }).catch(() => null);
  if (opening?.id) await persistFields(Ticket, ticket, { openingMessageId: opening.id }).catch(() => null);
  return { ticketId: String(ticket._id), ticketChannelId: channel.id };
}

// Evidence upload: the file is posted only to obtain a stable Discord
// CDN URL, and the hosting post is deleted immediately afterwards for
// EVERY purpose - evidence is only ever shown inside the owning card
// (infraction entry, player report card, appeal submission), never as
// a standalone message. Report evidence is hosted in the player-report
// log channel (the same channel the report card posts to).
// Body is JSON { name, mime, dataBase64 } (express.json limit raised above).
// Dashboard members (session JWT) or signed-in appellants (appeals JWT -
// same signing key, sub = Discord ID) may upload evidence files.
async function requireMemberOrAppealsJwt(req, res, next) {
  const jwtId = getJwtDiscordId(req);
  if (jwtId) { req.userId = jwtId; return next(); }
  return requireMember()(req, res, next);
}
app.post('/api/evidence/upload', requireMemberOrAppealsJwt, rateLimit('evidence', 3600000, 20, (req) => req.userId || req.ip), async (req, res) => {
  try {
    const name = String(req.body?.name || 'evidence').replace(/[^\w.\-]+/g, '_').slice(0, 80) || 'evidence';
    const mime = String(req.body?.mime || '').toLowerCase().trim();
    const dataB64 = String(req.body?.dataBase64 || '');
    if (!dataB64) return res.status(400).json({ error: 'No file data received.' });
    if (!/^(image|video)\//.test(mime)) return res.status(400).json({ error: 'Only images and videos can be uploaded as evidence.' });
    const buf = Buffer.from(dataB64, 'base64');
    if (!buf.length) return res.status(400).json({ error: 'Empty file.' });
    if (buf.length > 25 * 1024 * 1024) return res.status(400).json({ error: 'File is too large (max 25MB).' });
    const purpose = ['report', 'appeal'].includes(req.body?.purpose) ? req.body.purpose : 'infraction';
    const targetChannelId = purpose === 'report' ? REPORT_LOG_CHANNEL_ID_API : purpose === 'appeal' ? APPEAL_LOG_CHANNEL_ID : CH.INFRACTION_LOG;
    const fd = new FormData();
    fd.append('payload_json', JSON.stringify({ content: `Evidence upload by <@${req.userId}>`, allowed_mentions: { parse: [] } }));
    fd.append('files[0]', new Blob([buf], { type: mime }), name);
    const r = await fetch(`${DISCORD_API}/channels/${targetChannelId}/messages`, { method: 'POST', headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` }, body: fd });
    if (!r.ok) { const t = await r.text().catch(() => ''); return res.status(502).json({ error: `Discord rejected the upload (${r.status}). ${t.slice(0, 200)}` }); }
    const msg = await r.json().catch(() => null);
    const att = msg?.attachments?.[0];
    if (!att?.url) return res.status(502).json({ error: 'Discord did not return the uploaded file.' });
    // The hosting post is only a vehicle for a stable CDN URL - delete
    // it for EVERY purpose so evidence appears ONLY inside its owning
    // card/embed (infraction entry, player report card, appeal
    // submission). The signed CDN URL keeps working after deletion.
    if (msg?.id) {
      await fetch(`${DISCORD_API}/channels/${targetChannelId}/messages/${msg.id}`, { method: 'DELETE', headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` } }).catch(() => null);
    }
    await writeAudit(req.userId, 'evidence.upload', 'evidence', String(att.id), { name, mime, size: buf.length, purpose });
    res.status(201).json({ success: true, url: att.url, proxyUrl: att.proxy_url || null, filename: att.filename || name });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// Non-tag ladder ranks for the demotion pickers (Management + High
// Ranks infraction forms). Mirrors INFRACTION_RANK_LADDER above.
app.get('/api/management/infraction-ranks', requireRole(STAFF_ROLES), requireMgmtOrHighRank, async (req, res) => {
  res.json(INFRACTION_RANK_LADDER.filter((r) => !INFRACTION_TAG_IDS_API.has(r.id)).map((r) => ({ id: r.id, name: r.name })));
});
app.post('/api/management/infractions', requireRole(STAFF_ROLES), requireMgmtOrHighRank, async (req, res) => {
  try {
    const { staffId, type, reason, durationDays, evidenceUrls } = req.body || {};
    if (!/^\d{17,20}$/.test(String(staffId || ''))) return res.status(400).json({ error: 'Select a staff member first.' });
    if (!INFRACTION_TYPES[type]) return res.status(400).json({ error: 'Invalid infraction type.' });
    if (!String(reason || '').trim()) return res.status(400).json({ error: 'A reason is required.' });
    // Proof is mandatory for every web-panel infraction (Management and
    // High Ranks forms): at least one uploaded screenshot/clip (hosted
    // https CDN link) or one pasted http(s) proof link.
    const proofUrls = (Array.isArray(evidenceUrls) ? evidenceUrls.map((u) => String(u || '').trim()).filter((u) => /^https?:\/\//i.test(u)) : []).slice(0, 5);
    if (!proofUrls.length) return res.status(400).json({ error: 'Evidence (proof) is required - upload at least one screenshot/clip or paste a proof link.' });

    let durationMs = null;
    let endsAt = null;
    if (type === 'suspension') {
      const days = Math.min(30, Math.max(1, parseInt(durationDays, 10) || 3));
      durationMs = days * 24 * 60 * 60 * 1000;
      endsAt = new Date(Date.now() + durationMs);
    }

    // Bot checkTypeRules parity: one active investigation/suspension each.
    if (type === 'investigation') {
      const existing = await StaffInfraction.findOne({ guildId: GUILD_ID, userId: String(staffId), type: 'investigation', status: 'active' }).lean().catch(() => null);
      if (existing) return res.status(400).json({ error: `They're already under investigation (Case #${existing.caseNumber}).` });
    }
    if (type === 'suspension') {
      const existing = await StaffInfraction.findOne({ guildId: GUILD_ID, userId: String(staffId), type: 'suspension', status: 'active' }).lean().catch(() => null);
      if (existing) return res.status(400).json({ error: `They're already suspended (Case #${existing.caseNumber}, ends <t:${Math.floor(new Date(existing.endsAt).getTime() / 1000)}:R>).` });
    }
    // Demotion parity with the bot /infraction flow: pick a real ladder
    // rank below their current one, no demotions while suspended or
    // under investigation, then swap to the bot's computed role set.
    let demotionInfo = null;
    if (type === 'demotion') {
      const newRankId = String(req.body?.newRankId || '');
      const newIndex = INFRACTION_RANK_LADDER.findIndex((x) => x.id === newRankId);
      const newEntry = newIndex >= 0 ? INFRACTION_RANK_LADDER[newIndex] : null;
      if (!newEntry || INFRACTION_TAG_IDS_API.has(newEntry.id)) return res.status(400).json({ error: 'Choose a valid staff rank for the demotion.' });
      const activeStrip = await StaffInfraction.findOne({ guildId: GUILD_ID, userId: String(staffId), type: { $in: INFRACTION_STRIP_TYPES }, status: 'active' }).lean().catch(() => null);
      if (activeStrip) return res.status(400).json({ error: 'They have an active suspension or investigation. End it before changing their rank.' });
      const curIds = await memberRoleIdsApi(String(staffId)).catch(() => []);
      const cur = staffRankEntryForRolesApi(curIds);
      if (!cur) return res.status(400).json({ error: 'That staff member has no current rank to demote.' });
      if (newIndex <= cur.index) return res.status(400).json({ error: `The new rank must be below their current rank (${cur.entry.name}).` });
      demotionInfo = { oldEntry: cur.entry, oldIndex: cur.index, newEntry, newIndex };
    }

    // Termination parity with the bot /infract flow: the issuer must
    // answer the blacklist question (yes/no), only one active
    // termination at a time, and only Management-tier issuers apply
    // it immediately - High Rank issuers file a Management approval
    // request in Discord instead (bot buttons approve/deny + apply).
    let blacklisted = false;
    if (type === 'termination') {
      const blRaw = req.body?.blacklisted;
      if (blRaw === true || blRaw === 'yes' || blRaw === 'y') blacklisted = true;
      else if (blRaw === false || blRaw === 'no' || blRaw === 'n') blacklisted = false;
      else return res.status(400).json({ error: 'For a termination, choose whether they are also blacklisted (yes or no).' });
      const existing = await StaffInfraction.findOne({ guildId: GUILD_ID, userId: String(staffId), type: 'termination', status: 'active' }).lean().catch(() => null);
      if (existing) return res.status(400).json({ error: `They already have an active termination (Case #${existing.caseNumber}).` });
      if (!MGMT_ROLES.includes(req.userRole)) {
        const cleanReason = String(reason).trim().slice(0, 2000);
        const firstEvidence = proofUrls[0] || '';
        const approval = await InfractionApproval.create({
          guildId: GUILD_ID, targetId: String(staffId), issuerId: req.userId, reason: cleanReason, blacklist: blacklisted,
          evidence: { url: firstEvidence || null, name: null, contentType: null },
          status: 'pending', timestamp: new Date(),
        }).catch(() => null);
        if (!approval) return res.status(500).json({ error: 'Could not save the termination approval request.' });
        const targetUser = await discordRest('GET', `/users/${staffId}`).catch(() => ({}));
        const targetName = targetUser?.username ? ` (${targetUser.username})` : '';
        const container = C.container(
          C.text(`## Termination Approval Request\n<@&${MANAGEMENT_TEAM_ROLE_ID_API}>\n\n**Target:** <@${staffId}>${targetName}\n**Requested by:** <@${req.userId}>\n**Reason:** ${cleanReason}\n**Blacklist:** ${blacklisted ? 'Yes' : 'No'}\n**Evidence:** ${firstEvidence ? `[Open evidence](${firstEvidence})` : 'No attachment supplied.'}\n\nNo termination action has been taken yet.`),
          C.actionRow(
            C.button({ customId: `infraction_approval_approve_${approval._id}`, label: 'Approve', style: C.BTN_STYLE.SUCCESS }),
            C.button({ customId: `infraction_approval_deny_${approval._id}`, label: 'Deny', style: C.BTN_STYLE.DANGER }),
          ),
        );
        const posted = await sendChannelMessage(TERMINATION_APPROVAL_CHANNEL_ID_API, { components: [container], mentionRoles: [MANAGEMENT_TEAM_ROLE_ID_API], mentionUsers: [String(staffId), req.userId] }).catch(() => null);
        if (!posted) {
          await InfractionApproval.deleteOne({ _id: approval._id }).catch(() => null);
          return res.status(502).json({ error: 'Could not post the termination request in the Management approval channel. No termination was applied.' });
        }
        await InfractionApproval.updateOne({ _id: approval._id }, { $set: { channelId: TERMINATION_APPROVAL_CHANNEL_ID_API, messageId: posted.id } }).catch(() => null);
        await writeAudit(req.userId, 'infraction.termination_requested', 'infraction_approval', String(approval._id), { staffId: String(staffId), blacklisted }).catch(() => null);
        return res.json({ success: true, pendingApproval: true, approvalRequestId: String(approval._id) });
      }
    }

    const caseNumber = await nextInfractionCaseNumber();
    const typeNumber = (await StaffInfraction.countDocuments({
      guildId: GUILD_ID, userId: String(staffId), type, status: { $ne: 'voided' },
    })) + 1;

    const now = new Date();
    let doc = await StaffInfraction.create({
      guildId: GUILD_ID,
      caseNumber,
      userId: String(staffId),
      issuedById: req.userId,
      type,
      typeNumber,
      status: 'active',
      reason: String(reason).trim().slice(0, 2000),
      durationMs,
      endsAt,
      blacklisted: type === 'termination' ? blacklisted : false,
      oldRankId: demotionInfo ? demotionInfo.oldEntry.id : null,
      oldRankName: demotionInfo ? demotionInfo.oldEntry.name : null,
      newRankId: demotionInfo ? demotionInfo.newEntry.id : null,
      newRankName: demotionInfo ? demotionInfo.newEntry.name : null,
      evidenceUrls: proofUrls,
      evidenceRef: proofUrls[0] || null,
      source: 'dashboard',
      timestamp: now,
      createdAt: now,
    });

    // Post exactly what the bot posts (utils/infractions.js builders):
    // announcement (mentioning only the target), the same container as a
    // DM, then the log entry with a jump link + spoiler evidence. Best
    // effort: a failed Discord call must not lose the infraction record.
    const delivered = { announcement: false, log: false, dm: false };
    const deliveryErrors = [];
    const updates = {};
    // Demotion: swap their rank roles to the bot's computed set. If
    // Discord rejects it, the bot deletes the case - mirror that.
    if (type === 'demotion' && demotionInfo) {
      try {
        await applyStaffRankApi(doc.userId, demotionInfo.newEntry, demotionInfo.newIndex, `Staff demotion - Case #${caseNumber}`);
        updates.inGameStatus = await syncInGameAfterStripApi(doc.userId).catch(() => 'error');
      } catch (e) {
        await StaffInfraction.deleteOne({ _id: doc._id }).catch(() => null);
        return res.status(502).json({ error: `Discord rejected the rank change: ${e.message}` });
      }
    }
    // Strip-type parity (bot issueInfraction): end any active shift,
    // strip staff roles (saved for restore on end), sync ER:LC perms,
    // and for investigations open the restricted management ticket
    // with the investigated member + the issuer.
    if (INFRACTION_STRIP_TYPES.includes(type)) {
      // Capture current rank before stripping (bot titleFromRoleIds parity).
      try {
        const _ids = await memberRoleIdsApi(doc.userId).catch(() => []);
        const _r = INFRACTION_RANK_LADDER.find((x) => _ids.includes(x.id));
        if (_r) { updates.oldRankId = _r.id; updates.oldRankName = _r.name; }
      } catch {}
      try { await endOpenShiftDocs(doc.userId, { extra: { source: 'infraction_strip', adjustedBy: req.userId, adjustedReason: `Case #${caseNumber}` } }); } catch (e) { console.error('[Infractions] shift end failed:', e.message); }
      try {
        const stripped = await stripStaffRolesApi(doc.userId);
        updates.savedRoleIds = stripped.removed;
        updates.skippedRoleIds = stripped.skipped;
        if (stripped.skipped.length) deliveryErrors.push(`roles not removable: ${stripped.skipped.length}`);
      } catch (e) { console.error('[Infractions] role strip failed:', e.message); deliveryErrors.push('role strip'); }
      updates.inGameStatus = await syncInGameAfterStripApi(doc.userId).catch(() => 'error');
      if (type === 'investigation') {
        try {
          const t = await openInvestigationTicketApi({ targetId: doc.userId, issuerId: req.userId, caseNumber, reason: String(reason).trim() });
          updates.ticketId = t.ticketId;
          updates.ticketChannelId = t.ticketChannelId;
          delivered.ticket = true;
        } catch (e) { console.error('[Infractions] investigation ticket failed:', e.message); deliveryErrors.push('investigation ticket'); }
        // An Investigation infraction IS the investigation: open its file
        // automatically. There is no other way to open one.
        try {
          const existing = await Investigation.findOne({ guildId: GUILD_ID, userId: doc.userId, status: 'open' }).lean().catch(() => null);
          if (existing) {
            await Investigation.updateOne({ _id: existing._id }, { $set: { infractionId: String(doc._id), caseNumber, reason: String(reason).trim().slice(0, 1000) } }).catch(() => null);
          } else {
            const inv = await Investigation.create({
              guildId: GUILD_ID, userId: doc.userId, type: 'disciplinary',
              title: `Investigation - Case #${caseNumber}`,
              reason: String(reason).trim().slice(0, 1000),
              startedBy: req.userId, startedAt: new Date(), status: 'open', progress: 'investigating',
              visibleTo: 'highrank', notes: [], evidence: [], infractionId: String(doc._id), caseNumber,
            });
            await StaffInfraction.updateOne({ _id: doc._id }, { $set: { investigationId: String(inv._id) } }).catch(() => null);
            updates.investigationId = String(inv._id);
            const ticketChannelId = updates.ticketChannelId || null;
            const nt = require('./utils/investigationNotify');
            const ticketMsg = await nt.postInvestigationTicket(inv, doc.userId, ticketChannelId, dashboardBase()).catch(() => null);
            const dmMsg = await nt.dmInvestigatedMember(inv, dashboardBase()).catch(() => null);
            if (ticketMsg) await Investigation.updateOne({ _id: inv._id }, { $set: { ticketMessageId: ticketMsg.id || null, ticketChannelId } }).catch(() => null);
            delivered.investigationFile = true;
            delivered.investigationDm = !!dmMsg;
          }
        } catch (e) { console.error('[Infractions] investigation file failed:', e.message); deliveryErrors.push('investigation file'); }
      }
      if (type === 'termination') {
        // Bot parity extras: end active LOA, wipe quota streaks, and
        // staff-blacklist (record + role) when the issuer chose yes.
        try {
          const loa = await LeaveOfAbsence.findOne({ guildId: GUILD_ID, discordId: doc.userId, status: 'approved', endsAt: { $gt: new Date() } }).select('_id').lean().catch(() => null);
          if (loa) {
            await LeaveOfAbsence.updateOne({ _id: loa._id }, { $set: { endsAt: new Date() } });
            await removeRole(doc.userId, LOA_ROLE_ID_API, 'LOA ended (termination)').catch(() => null);
          }
        } catch (e) { console.error('[Infractions] LOA end (termination) failed:', e.message); }
        try { await StaffQuotaStreak.deleteMany({ guildId: GUILD_ID, discordId: doc.userId }); } catch {}
        if (blacklisted) {
          try {
            await StaffBlacklist.create({ guildId: GUILD_ID, discordId: doc.userId, caseNumber, reason: String(reason).trim().slice(0, 2000), issuedById: req.userId, active: true });
            await addRole(doc.userId, BLACKLIST_ROLE_ID_API, `Staff blacklist (Case #${caseNumber})`);
          } catch (e) { console.error('[Infractions] blacklist failed:', e.message); deliveryErrors.push('blacklist'); }
        }
      }
    }
    const avatarUrl = await getDiscordAvatarUrl(doc.userId).catch(() => null);
    const banners = await infractionBanners().catch(() => ({ top: null, bottom: null }));
    const announcementContainer = buildInfractionAnnouncement(doc.toObject(), avatarUrl, banners);
    try {
      const _annPrep = await prepareBannerFiles([announcementContainer]);
      let ann = await sendChannelMessage(CH.INFRACTION, { components: _annPrep.components, files: _annPrep.files, mentionUsers: [doc.userId] });
      if (!ann) ann = await sendChannelMessage(CH.INFRACTION, { components: stripMediaGalleries([announcementContainer]), mentionUsers: [doc.userId] });
      if (!ann) ann = await sendChannelMessage(CH.INFRACTION, { components: flattenSections(stripMediaGalleries([announcementContainer])), mentionUsers: [doc.userId] });
      if (!ann) deliveryErrors.push('announcement');
      if (ann) { delivered.announcement = true; updates.announcementChannelId = CH.INFRACTION; updates.announcementMessageId = ann.id; }
    } catch (e) { console.error('[Infractions] announcement failed:', e.message); }
    try {
      const _dmPrep = await prepareBannerFiles([announcementContainer]);
      let dm = await sendDM(doc.userId, { components: _dmPrep.components, files: _dmPrep.files });
      if (!dm) dm = await sendDM(doc.userId, { components: stripMediaGalleries([announcementContainer]) });
      if (!dm) dm = await sendDM(doc.userId, { components: flattenSections(stripMediaGalleries([announcementContainer])) });
      if (!dm) deliveryErrors.push('dm');
      if (dm) { delivered.dm = true; updates.dmDelivered = true; }
    } catch (e) { console.error('[Infractions] DM failed:', e.message); }
    try {
      const plain = { ...doc.toObject(), ...updates };
      const announcementUrl = updates.announcementMessageId ? infractionMessageUrl(CH.INFRACTION, updates.announcementMessageId) : null;
      const _logContainer = buildInfractionLog(plain, announcementUrl, banners);
      const _logPrep = await prepareBannerFiles([_logContainer]);
      let logMsg = await sendChannelMessage(CH.INFRACTION_LOG, { components: _logPrep.components, files: _logPrep.files });
      if (!logMsg) logMsg = await sendChannelMessage(CH.INFRACTION_LOG, { components: stripMediaGalleries([_logContainer]) });
      if (!logMsg) deliveryErrors.push('log');
      if (logMsg) { delivered.log = true; updates.logChannelId = CH.INFRACTION_LOG; updates.logMessageId = logMsg.id; }
    } catch (e) { console.error('[Infractions] log failed:', e.message); }
    if (Object.keys(updates).length) {
      doc = await StaffInfraction.findByIdAndUpdate(doc._id, { $set: updates }, { new: true });
    }

    await writeAudit(req.userId, 'infraction.create', 'infraction', doc._id.toString(), { staffId, type, caseNumber, typeNumber });
    res.status(201).json({ success: true, infraction: doc, delivered, deliveryErrors, ticketChannelId: updates.ticketChannelId || null });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

async function endInfraction(req, res, status) {
  try {
    if (!INFRACTION_END_STATUSES.includes(status)) return res.status(400).json({ error: 'Invalid status.' });
    const doc = await StaffInfraction.findOne({ _id: req.params.id, guildId: GUILD_ID });
    if (!doc) return res.status(404).json({ error: 'Not found' });
    if (doc.status === 'voided') return res.status(400).json({ error: 'This infraction is already voided.' });
    // Same guard as the bot (utils/infractions.js voidInfraction).
    if (status === 'voided' && doc.userId === req.userId) return res.status(400).json({ error: "You can't void an infraction issued to yourself." });
    if (status === 'lifted' && doc.status !== 'active') return res.status(400).json({ error: 'This infraction is not active.' });
    const reason = String((req.body || {}).endReason || '').slice(0, 500);
    await endInfractionCore(doc, { status, actorId: req.userId, reason });
    res.json({ success: true, infraction: doc });
  } catch (err) { res.status(500).json({ error: err.message }); }
}

// Core ending flow shared by the HTTP endpoints and infraction-appeal
// approvals: status flip + investigation unrestrict + stripped-role
// restore + audit + embed re-render + log note + DM. Guards (valid
// status, already-voided, self-void, active-only lift) live in the
// callers before invoking this.
async function endInfractionCore(doc, { status, actorId, reason = '', restoreDemotion = false }) {
  const from = doc.status;
  const wasActive = doc.status === 'active';
  await persistFields(StaffInfraction, doc, { status, endedAt: new Date(), endedById: actorId, endReason: reason || null });

    // Bot parity (releaseStripRecord + unrestrictInvestigationTicket):
    // investigations unrestrict their ticket first (opener can close
    // again + a conclusion note is posted in the ticket channel).
    if (wasActive && doc.type === 'investigation') {
      await unrestrictInvestigationTicketApi(doc, actorId, status).catch(() => null);
    }
    // Restore stripped roles like the bot does - unless another active
    // suspension/investigation/termination case still holds them (the
    // bot hands the saved roles over to that remaining case instead).
    let rolesRestored = false;
    if (wasActive && INFRACTION_STRIP_TYPES.includes(doc.type) && Array.isArray(doc.savedRoleIds) && doc.savedRoleIds.length) {
      const remainingDoc = await StaffInfraction.findOne({
        guildId: GUILD_ID, userId: doc.userId, _id: { $ne: doc._id },
        type: { $in: INFRACTION_STRIP_TYPES }, status: 'active',
      }).sort({ createdAt: 1 }).catch(() => null);
      if (remainingDoc) {
        const merged = [...new Set([...(remainingDoc.savedRoleIds || []), ...doc.savedRoleIds])];
        await persistFields(StaffInfraction, remainingDoc, { savedRoleIds: merged }).catch(() => {});
      } else {
        for (const roleId of doc.savedRoleIds) {
          await addRole(doc.userId, roleId, `Staff ${doc.type} ended - Case #${doc.caseNumber}`).catch(() => {});
        }
        rolesRestored = true;
        await syncInGameAfterRestoreApi(doc.userId).catch(() => {});
      }
    }
    // Demotion parity (bot releaseDemotion): voiding puts their old
    // rank back; a plain lift leaves the demotion in place. Approved
    // appeals pass restoreDemotion because the case never should have
    // stood.
    if (wasActive && doc.type === 'demotion' && doc.oldRankId && (status === 'voided' || restoreDemotion)) {
      const oldIndex = INFRACTION_RANK_LADDER.findIndex((x) => x.id === doc.oldRankId);
      const oldEntry = oldIndex >= 0 ? INFRACTION_RANK_LADDER[oldIndex] : null;
      if (oldEntry) {
        try {
          await applyStaffRankApi(doc.userId, oldEntry, oldIndex, `Demotion Case #${doc.caseNumber} ${status === 'voided' ? 'voided' : 'appeal approved'} by ${actorId}`);
          rolesRestored = true;
          await syncInGameAfterRestoreApi(doc.userId).catch(() => {});
        } catch (e) { console.error('[Infractions] demotion rank restore failed:', e.message); }
      }
    }

    // Blacklist parity (bot removeBlacklist in voidInfraction): voiding
    // or an approved appeal removes a blacklist termination entirely -
    // record deactivated + blacklist role removed. A plain lift keeps
    // the blacklist, like the bot. Approved appeals pass
    // restoreDemotion because the case never should have stood, so an
    // accepted appeal reverses every change the infraction made.
    let blacklistRemoved = false;
    if (wasActive && doc.type === 'termination' && doc.blacklisted && (status === 'voided' || restoreDemotion)) {
      try {
        await StaffBlacklist.updateMany(
          { guildId: GUILD_ID, discordId: doc.userId, active: true },
          { $set: { active: false, removedAt: new Date(), removedById: actorId } }
        ).catch(() => null);
        await removeRole(doc.userId, BLACKLIST_ROLE_ID_API, `Staff blacklist removed - Case #${doc.caseNumber}`).catch(() => null);
        blacklistRemoved = true;
        rolesRestored = true;
      } catch (e) { console.error('[Infractions] blacklist removal failed:', e.message); }
    }

    await writeAudit(actorId, 'infraction.end', 'infraction', doc._id.toString(), { from, to: status, caseNumber: doc.caseNumber });

    // Mirror the bot's ending flow: re-render the announcement + log
    // messages in their new status, post the log note, DM the member.
    // Re-fetch before re-rendering: the in-memory doc's status doesn't
    // reliably reflect the persistFields update, which left edited
    // embeds still reading "Active" with live Void/Lift buttons.
    const fresh = await StaffInfraction.findById(doc._id).lean().catch(() => null);
    await refreshInfractionMessages(fresh || doc).catch(() => {});
    const label = INFRACTION_TYPE_LABELS[doc.type] || doc.type;
    const labelLower = label.toLowerCase();
    let noteText; let dmText;
    if (status === 'voided') {
      noteText = `### Case #${doc.caseNumber} voided
Voided by <@${actorId}> - ${reason || 'no reason given'}
Infraction: ${label} for <@${doc.userId}>`;
      dmText = rolesRestored
        ? `### Infraction voided
Your ${labelLower} (Case #${doc.caseNumber}) was voided. Your staff roles and permissions have been restored.`
        : `### Infraction voided
Your ${labelLower} (Case #${doc.caseNumber}) was voided and removed from your record.`;
    } else if (status === 'lifted') {
      noteText = `### Case #${doc.caseNumber} lifted
The ${labelLower} for <@${doc.userId}> was lifted by <@${actorId}> - ${reason || 'no reason given'}`;
      dmText = `### Your infraction has been lifted
Your ${labelLower} (Case #${doc.caseNumber}) was lifted by staff.` + (rolesRestored ? ' Your staff roles and permissions have been restored.' : '') + (blacklistRemoved ? ' You have also been removed from the staff blacklist.' : '');
    } else {
      noteText = `### Case #${doc.caseNumber} completed
The ${labelLower} for <@${doc.userId}> was completed by <@${actorId}> - ${reason || 'no reason given'}`;
      dmText = `### Your infraction has been completed
Your ${labelLower} (Case #${doc.caseNumber}) has been completed by staff.` + (rolesRestored ? ' Your staff roles and permissions have been restored.' : '');
    }
    try { await sendChannelMessage(CH.INFRACTION_LOG, { components: [C.container(C.text(noteText))] }); } catch (e) { console.error('[Infractions] end log note failed:', e.message); }
    try { await sendDM(doc.userId, { components: [C.container(C.text(dmText))] }); } catch (e) { console.error('[Infractions] end DM failed:', e.message); }
  return { from, rolesRestored };
}

app.patch('/api/management/infractions/:id', requireRole(STAFF_ROLES), requireMgmtOrHighRank, (req, res) => {
  endInfraction(req, res, (req.body || {}).status);
});

app.delete('/api/management/infractions/:id', requireRole(STAFF_ROLES), requireMgmtOrHighRank, (req, res) => {
  endInfraction(req, res, 'voided');
});

// Re-render the Discord announcement + log embeds from the case's
// current DB state (repairs embeds left stale by older bugs), and
// re-run the investigation ticket unrestrict/panel rewrite.
app.post('/api/management/infractions/:id/resync', requireRole(STAFF_ROLES), requireMgmtOrHighRank, async (req, res) => {
  try {
    const doc = await StaffInfraction.findOne({ _id: req.params.id, guildId: GUILD_ID });
    if (!doc) return res.status(404).json({ error: 'Not found' });
    await refreshInfractionMessages(doc).catch(() => {});
    let ticketUnrestricted = false;
    if (doc.type === 'investigation') {
      ticketUnrestricted = await unrestrictInvestigationTicketApi(doc, doc.endedById || req.userId, doc.status).catch(() => false);
    }
    await writeAudit(req.userId, 'infraction.resync', 'infraction', String(doc._id), { caseNumber: doc.caseNumber, ticketUnrestricted }).catch(() => null);
    res.json({ success: true, infraction: doc, ticketUnrestricted });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── STAFF INFRACTION APPEALS ───
// Staff appeal their own staff infractions from the staff panel.
// Eligibility: the infraction must still be active AND older than the
// configured wait (Administration → Infraction Appeals,
// GuildConfig.settings.infractionAppealMinDays, default 14 days).
// Submissions go to Management (Management page tab); approving lifts
// the infraction (full endInfractionCore flow), denying leaves it
// exactly as it is.
const INFRACTION_APPEAL_DEFAULT_DAYS = 14;
async function infractionAppealMinDays() {
  const cfg = await GuildConfig.findOne({ guildId: GUILD_ID }).select('settings.infractionAppealMinDays').lean().catch(() => null);
  const n = Math.floor(Number(cfg?.settings?.infractionAppealMinDays));
  return Number.isFinite(n) ? Math.min(365, Math.max(0, n)) : INFRACTION_APPEAL_DEFAULT_DAYS;
}
function infractionAppealEligibility(doc, minAgeMs, now = new Date()) {
  const raw = doc?.timestamp || doc?.createdAt;
  const at = raw ? new Date(raw) : null;
  if (!at || Number.isNaN(at.getTime())) return { eligible: false, eligibleAt: null, ageMs: 0 };
  const eligibleAt = new Date(at.getTime() + (Number(minAgeMs) || 0));
  return { eligible: now.getTime() >= eligibleAt.getTime(), eligibleAt, ageMs: now.getTime() - at.getTime() };
}
app.get('/api/admin/infraction-appeal-settings', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    res.json({ infractionAppealMinDays: await infractionAppealMinDays(), defaults: { infractionAppealMinDays: INFRACTION_APPEAL_DEFAULT_DAYS } });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.put('/api/admin/infraction-appeal-settings', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const n = Math.floor(Number((req.body || {}).infractionAppealMinDays));
    if (!Number.isFinite(n) || n < 0 || n > 365) return res.status(400).json({ error: 'Wait time must be a whole number of days between 0 and 365.' });
    await GuildConfig.updateOne({ guildId: GUILD_ID }, { $set: { 'settings.infractionAppealMinDays': n } }, { upsert: true }).catch(() => null);
    await writeAudit(req.userId, 'infraction_appeal_settings.update', 'guild_config', GUILD_ID, { infractionAppealMinDays: n }).catch(() => null);
    res.json({ success: true, infractionAppealMinDays: n });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/staff/infraction-appeals', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const now = new Date();
    const minDays = await infractionAppealMinDays();
    const [docs, appeals] = await Promise.all([
      StaffInfraction.find({ guildId: GUILD_ID, userId: req.userId, status: 'active' }).sort({ caseNumber: -1 }).limit(50).lean(),
      StaffInfractionAppeal.find({ guildId: GUILD_ID, appellantId: req.userId }).sort({ createdAt: -1 }).limit(20).lean(),
    ]);
    res.json({
      appealMinDays: minDays,
      infractions: docs.map((d) => {
        const e = infractionAppealEligibility(d, minDays * 86400000, now);
        return { _id: String(d._id), caseNumber: d.caseNumber, type: d.type, typeLabel: INFRACTION_TYPE_LABELS[d.type] || d.type, reason: d.reason, timestamp: d.timestamp || d.createdAt, eligible: e.eligible, eligibleAt: e.eligibleAt ? e.eligibleAt.toISOString() : null };
      }),
      appeals: appeals.map((a) => ({ ...a, _id: String(a._id) })),
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/staff/infraction-appeals', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const infractionId = String((req.body || {}).infractionId || '');
    const appealReason = String((req.body || {}).reason || '').trim().slice(0, 2000);
    if (!/^[a-f\d]{24}$/i.test(infractionId)) return res.status(400).json({ error: 'Choose which infraction you are appealing.' });
    if (appealReason.length < 10) return res.status(400).json({ error: 'Explain why this infraction should be appealed (at least a sentence or two).' });
    const doc = await StaffInfraction.findOne({ _id: infractionId, guildId: GUILD_ID }).lean().catch(() => null);
    if (!doc) return res.status(404).json({ error: 'Infraction not found.' });
    if (String(doc.userId) !== String(req.userId)) return res.status(403).json({ error: 'You can only appeal infractions issued to you.' });
    if (doc.status !== 'active') return res.status(400).json({ error: `Case #${doc.caseNumber} is no longer active (${doc.status}), so it can't be appealed.` });
    const minDays = await infractionAppealMinDays();
    const elig = infractionAppealEligibility(doc, minDays * 86400000);
    if (!elig.eligible) return res.status(400).json({ error: `Case #${doc.caseNumber} can be appealed from ${elig.eligibleAt ? elig.eligibleAt.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' }) : 'in a few days'} - appeals open ${minDays} day${minDays === 1 ? '' : 's'} after the infraction.` });
    const pending = await StaffInfractionAppeal.findOne({ guildId: GUILD_ID, infractionId: String(doc._id), status: 'pending' }).lean().catch(() => null);
    if (pending) return res.status(409).json({ error: `You already have a pending appeal for Case #${doc.caseNumber}. Management will review it.` });
    let appeal;
    try {
      appeal = await StaffInfractionAppeal.create({
        guildId: GUILD_ID, infractionId: String(doc._id), caseNumber: doc.caseNumber,
        appellantId: req.userId, reason: appealReason, status: 'pending', createdAt: new Date(),
      });
    } catch (e) {
      // Unique pending index (below) rejects a second pending appeal for
      // the same infraction even when two submits race past the check.
      if (e && e.code === 11000) return res.status(409).json({ error: `You already have a pending appeal for Case #${doc.caseNumber}. Management will review it.` });
      throw e;
    }
    await writeAudit(req.userId, 'infraction_appeal.create', 'infraction_appeal', String(appeal._id), { caseNumber: doc.caseNumber }).catch(() => null);
    const label = INFRACTION_TYPE_LABELS[doc.type] || doc.type;
    const issuedRaw = doc.timestamp || doc.createdAt;
    const ageDays = issuedRaw ? Math.floor((Date.now() - new Date(issuedRaw).getTime()) / 86400000) : null;
    const jumpUrl = doc.announcementChannelId && doc.announcementMessageId ? infractionMessageUrl(doc.announcementChannelId, doc.announcementMessageId) : null;
    const container = C.container(C.text(
      `## Staff Infraction Appeal\n<@&${MANAGEMENT_TEAM_ROLE_ID_API}>\n\n**From:** <@${req.userId}>\n**Case:** #${doc.caseNumber} - ${label}${ageDays !== null ? ` (${ageDays} days ago)` : ''}${jumpUrl ? `\n**Jump to infraction:** [Case #${doc.caseNumber}](${jumpUrl})` : ''}\n**Original reason:** ${String(doc.reason || '').slice(0, 500)}\n**Appeal:** ${appealReason.slice(0, 1200)}\n\nReview it in the dashboard: Management → Infraction Appeals. Approving lifts the infraction; denying leaves it as-is.`,
    ));
    const postedAppeal = await sendChannelMessage(CH.INFRACTION_LOG, { components: [container], mentionRoles: [MANAGEMENT_TEAM_ROLE_ID_API], mentionUsers: [req.userId] }).catch(() => null);
    if (!postedAppeal) {
      console.error('[infraction-appeal] management notification did not post to the infraction log channel - retrying in the appeal log channel.');
      await sendChannelMessage(APPEAL_LOG_CHANNEL_ID, { components: [container], mentionRoles: [MANAGEMENT_TEAM_ROLE_ID_API], mentionUsers: [req.userId] }).catch((e) => console.error('[infraction-appeal] fallback notification also failed:', e.message));
    }
    res.status(201).json({ success: true, appeal });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/management/infraction-appeals', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const status = String(req.query.status || '');
    const filter = { guildId: GUILD_ID };
    if (['pending', 'approved', 'denied'].includes(status)) filter.status = status;
    const appeals = await StaffInfractionAppeal.find(filter).sort({ createdAt: -1 }).limit(100).lean();
    const infIds = [...new Set(appeals.map((a) => String(a.infractionId)).filter(Boolean))];
    const docs = infIds.length ? await StaffInfraction.find({ _id: { $in: infIds } }).select('caseNumber type status userId issuedById timestamp createdAt reason').lean().catch(() => []) : [];
    const byId = new Map(docs.map((d) => [String(d._id), d]));
    const rows = await enrichStaffNames(appeals.map((a) => {
      const d = byId.get(String(a.infractionId)) || {};
      return {
        ...a, _id: String(a._id),
        infractionStatus: d.status || null, infractionType: d.type || null,
        infractionTypeLabel: d.type ? (INFRACTION_TYPE_LABELS[d.type] || d.type) : null,
        infractionReason: d.reason || null, issuedById: d.issuedById || null,
        userId: a.appellantId,
      };
    }));
    rows.sort((x, y) => ((x.status === 'pending' ? 0 : 1) - (y.status === 'pending' ? 0 : 1)) || (new Date(y.createdAt) - new Date(x.createdAt)));
    res.json({ appeals: rows });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/management/infraction-appeals/:id/review', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const decision = String((req.body || {}).decision || '');
    if (!['approve', 'deny'].includes(decision)) return res.status(400).json({ error: 'Decision must be approve or deny.' });
    const reviewReason = String((req.body || {}).reason || '').trim().slice(0, 500);
    const appeal = await StaffInfractionAppeal.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!appeal) return res.status(404).json({ error: 'Appeal not found.' });
    if (appeal.status !== 'pending') return res.status(409).json({ error: `This appeal was already ${appeal.status}.` });
    if (String(appeal.appellantId) === String(req.userId)) return res.status(403).json({ error: "You can't review your own appeal." });
    const doc = await StaffInfraction.findOne({ _id: appeal.infractionId, guildId: GUILD_ID }).catch(() => null);
    if (decision === 'approve' && (!doc || doc.status !== 'active')) {
      return res.status(409).json({ error: `Case #${appeal.caseNumber} is no longer active, so approving would do nothing. Deny the appeal instead.` });
    }
    const claimed = await StaffInfractionAppeal.findOneAndUpdate(
      { _id: appeal._id, guildId: GUILD_ID, status: 'pending' },
      { $set: { status: decision === 'approve' ? 'approved' : 'denied', reviewedById: req.userId, reviewedAt: new Date(), updatedAt: new Date(), reviewReason: reviewReason || null } },
      { new: true },
    ).lean().catch(() => null);
    if (!claimed) return res.status(409).json({ error: 'This appeal was just reviewed by someone else.' });
    await writeAudit(req.userId, 'infraction_appeal.review', 'infraction_appeal', String(claimed._id), { decision, caseNumber: appeal.caseNumber }).catch(() => null);
    if (decision === 'approve') {
      await endInfractionCore(doc, { status: 'lifted', actorId: req.userId, reason: reviewReason || 'Infraction appeal approved', restoreDemotion: true });
    } else {
      const label = (doc && INFRACTION_TYPE_LABELS[doc.type]) || doc?.type || 'infraction';
      const dm = `### Infraction appeal denied\nYour appeal of Case #${appeal.caseNumber} (${label}) was denied by management.${reviewReason ? `\n\nReason: ${reviewReason}` : ''}\n\nThe infraction stays on your record as-is.`;
      await sendDM(appeal.appellantId, { components: [C.container(C.text(dm))] }).catch(() => null);
    }
    res.json({ success: true, appeal: claimed });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── DISCORD STAFF INFRACTION APPEALS (submissions post a notification
// pinging the Discord Staff high ranks in the Discord Staff log channel;
// the appeal and review workflow itself lives in the dashboard) ───
// These endpoints are used from both the staff page and the Discord
// Staff page, so access accepts either the normal dashboard tier or
// the matching Discord Staff roster flag. The handlers still restrict
// submissions to the caller's own cases and block self-review.
async function authenticateDsAppealRequest(req) {
  const jwt = require('jsonwebtoken');
  const header = req.headers.authorization;
  if (!header?.startsWith('Bearer ')) throw new Error('Not authenticated');
  const payload = jwt.verify(header.slice(7), process.env.JWT_SECRET);
  if (payload.type === 'cad') throw new Error('Invalid token');
  req.userId = payload.sub;
  const freshTier = await getUserRole(payload.sub).catch(() => undefined);
  req.userRole = freshTier === undefined ? payload.role : freshTier;
  req.role = req.userRole;
  req.memberRoles = await getMemberRoleIds(payload.sub).catch(() => []);
  return { tier: req.userRole, flags: discordStaffTierFlags(req.memberRoles, req.userId) };
}
async function requireStaffOrDs(req, res, next) {
  try {
    const { tier, flags } = await authenticateDsAppealRequest(req);
    if (STAFF_ROLES.includes(tier) || flags.canViewDiscordStaff) return next();
    return res.status(403).json({ error: 'Staff or Discord Staff access required' });
  } catch {
    return res.status(401).json({ error: 'Invalid token' });
  }
}
async function requireMgmtOrDsManager(req, res, next) {
  try {
    const { tier, flags } = await authenticateDsAppealRequest(req);
    if (MGMT_ROLES.includes(tier) || flags.canManageDiscordStaff) return next();
    return res.status(403).json({ error: 'Management or Discord Staff high ranks only.' });
  } catch {
    return res.status(401).json({ error: 'Invalid token' });
  }
}
app.get('/api/staff/discord-infraction-appeals', requireStaffOrDs, async (req, res) => {
  try {
    await completeExpiredDsSuspensions().catch(() => {});
    const now = new Date();
    const minDays = await infractionAppealMinDays();
    const [docs, appeals] = await Promise.all([
      DiscordStaffInfraction.find({ guildId: GUILD_ID, userId: req.userId, status: 'active' }).sort({ caseNumber: -1 }).limit(50).lean(),
      DiscordStaffInfractionAppeal.find({ guildId: GUILD_ID, appellantId: req.userId }).sort({ createdAt: -1 }).limit(20).lean(),
    ]);
    res.json({
      appealMinDays: minDays,
      infractions: docs.map((d) => {
        const e = infractionAppealEligibility(d, minDays * 86400000, now);
        return { _id: String(d._id), caseNumber: d.caseNumber, caseLabel: dsCaseLabel(d.caseNumber), type: d.type, typeLabel: INFRACTION_TYPE_LABELS[d.type] || d.type, reason: d.reason, timestamp: d.timestamp || d.createdAt, eligible: e.eligible, eligibleAt: e.eligibleAt ? e.eligibleAt.toISOString() : null };
      }),
      appeals: appeals.map((a) => ({ ...a, _id: String(a._id) })),
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/staff/discord-infraction-appeals', requireStaffOrDs, async (req, res) => {
  try {
    const infractionId = String((req.body || {}).infractionId || '');
    const appealReason = String((req.body || {}).reason || '').trim().slice(0, 2000);
    if (!/^[a-f\d]{24}$/i.test(infractionId)) return res.status(400).json({ error: 'Choose which infraction you are appealing.' });
    if (appealReason.length < 10) return res.status(400).json({ error: 'Explain why this infraction should be appealed (at least a sentence or two).' });
    await completeExpiredDsSuspensions().catch(() => {});
    const doc = await DiscordStaffInfraction.findOne({ _id: infractionId, guildId: GUILD_ID }).lean().catch(() => null);
    if (!doc) return res.status(404).json({ error: 'Infraction not found.' });
    if (String(doc.userId) !== String(req.userId)) return res.status(403).json({ error: 'You can only appeal infractions issued to you.' });
    if (doc.status !== 'active') return res.status(400).json({ error: `${dsCaseLabel(doc.caseNumber)} is no longer active (${doc.status}), so it cannot be appealed.` });
    const minDays = await infractionAppealMinDays();
    const elig = infractionAppealEligibility(doc, minDays * 86400000);
    if (!elig.eligible) return res.status(400).json({ error: `${dsCaseLabel(doc.caseNumber)} can be appealed from ${elig.eligibleAt ? elig.eligibleAt.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' }) : 'in a few days'} - appeals open ${minDays} day${minDays === 1 ? '' : 's'} after the infraction.` });
    const pending = await DiscordStaffInfractionAppeal.findOne({ guildId: GUILD_ID, infractionId: String(doc._id), status: 'pending' }).lean().catch(() => null);
    if (pending) return res.status(409).json({ error: `You already have a pending appeal for ${dsCaseLabel(doc.caseNumber)}. Discord Staff high ranks or Management will review it on the dashboard.` });
    let appeal;
    try {
      appeal = await DiscordStaffInfractionAppeal.create({
        guildId: GUILD_ID, infractionId: String(doc._id), caseNumber: doc.caseNumber,
        appellantId: req.userId, reason: appealReason, status: 'pending', createdAt: new Date(),
      });
    } catch (e) {
      if (e && e.code === 11000) return res.status(409).json({ error: `You already have a pending appeal for ${dsCaseLabel(doc.caseNumber)}. Discord Staff high ranks or Management will review it on the dashboard.` });
      throw e;
    }
    await writeAudit(req.userId, 'ds_infraction_appeal.create', 'infraction_appeal', String(appeal._id), { caseNumber: doc.caseNumber }).catch(() => null);
    // Notify the Discord Staff high ranks in the Discord Staff log
    // channel so the appeal gets reviewed promptly - the appeal itself
    // is still submitted and decided on the dashboard only.
    const dsLabel = INFRACTION_TYPE_LABELS[doc.type] || doc.type;
    const dsIssuedRaw = doc.timestamp || doc.createdAt;
    const dsAgeDays = dsIssuedRaw ? Math.floor((Date.now() - new Date(dsIssuedRaw).getTime()) / 86400000) : null;
    const dsJumpUrl = doc.announcementChannelId && doc.announcementMessageId ? infractionMessageUrl(doc.announcementChannelId, doc.announcementMessageId) : null;
    const dsContainer = C.container(C.text(
      `## Discord Staff Infraction Appeal\n${APPEAL_REVIEWER_ROLE_IDS.map((id) => `<@&${id}>`).join(' ')}\n\n**From:** <@${req.userId}>\n**Case:** ${dsCaseLabel(doc.caseNumber)} - ${dsLabel}${dsAgeDays !== null ? ` (${dsAgeDays} days ago)` : ''}${dsJumpUrl ? `\n**Jump to infraction:** [${dsCaseLabel(doc.caseNumber)}](${dsJumpUrl})` : ''}\n**Original reason:** ${String(doc.reason || '').slice(0, 500)}\n**Appeal:** ${appealReason.slice(0, 1200)}\n\nReview it on the dashboard Discord Staff page, Appeals & user reports tab. Approving lifts the infraction; denying leaves it as-is.`,
    ));
    const postedDsAppeal = await sendChannelMessage(DS_LOG_CHANNEL_ID, { components: [dsContainer], mentionRoles: APPEAL_REVIEWER_ROLE_IDS, mentionUsers: [req.userId] }).catch(() => null);
    if (!postedDsAppeal) {
      console.error('[ds-infraction-appeal] notification did not post to the Discord Staff log channel - retrying in the appeal log channel.');
      await sendChannelMessage(APPEAL_LOG_CHANNEL_ID, { components: [dsContainer], mentionRoles: APPEAL_REVIEWER_ROLE_IDS, mentionUsers: [req.userId] }).catch((e) => console.error('[ds-infraction-appeal] fallback notification also failed:', e.message));
    }
    res.status(201).json({ success: true, appeal });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/management/discord-infraction-appeals', requireMgmtOrDsManager, async (req, res) => {
  try {
    const status = String(req.query.status || '');
    const filter = { guildId: GUILD_ID };
    if (['pending', 'approved', 'denied'].includes(status)) filter.status = status;
    const appeals = await DiscordStaffInfractionAppeal.find(filter).sort({ createdAt: -1 }).limit(100).lean();
    const infIds = [...new Set(appeals.map((a) => String(a.infractionId)))];
    const docs = infIds.length ? await DiscordStaffInfraction.find({ _id: { $in: infIds } }).select('caseNumber type status userId issuedById reason').lean().catch(() => []) : [];
    const byId = new Map((docs || []).map((d) => [String(d._id), d]));
    const userIds = [...new Set([...appeals.map((a) => a.appellantId), ...(docs || []).map((d) => d.issuedById)].filter(Boolean))];
    await Promise.all(userIds.map((id) => discordUsernameFor(id))).catch(() => {});
    res.json({
      appeals: appeals.map((a) => {
        const d = byId.get(String(a.infractionId)) || {};
        return {
          ...a, _id: String(a._id),
          staffName: _discordNameCache.get(String(a.appellantId)) || null,
          infractionTypeLabel: INFRACTION_TYPE_LABELS[d.type] || d.type || null,
          infractionStatus: d.status || null,
          infractionReason: d.reason || null,
          issuerName: _discordNameCache.get(String(d.issuedById || '')) || null,
          issuedById: d.issuedById || null,
        };
      }),
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/management/discord-infraction-appeals/:id/review', requireMgmtOrDsManager, async (req, res) => {
  try {
    const decision = String((req.body || {}).decision || '');
    if (!['approve', 'deny'].includes(decision)) return res.status(400).json({ error: 'Decision must be approve or deny.' });
    const reviewReason = String((req.body || {}).reason || '').trim().slice(0, 500);
    const appeal = await DiscordStaffInfractionAppeal.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!appeal) return res.status(404).json({ error: 'Appeal not found.' });
    if (appeal.status !== 'pending') return res.status(409).json({ error: `This appeal was already ${appeal.status}.` });
    if (String(appeal.appellantId) === String(req.userId)) return res.status(403).json({ error: "You can't review your own appeal." });
    const doc = await DiscordStaffInfraction.findOne({ _id: appeal.infractionId, guildId: GUILD_ID }).catch(() => null);
    if (decision === 'approve' && (!doc || doc.status !== 'active')) {
      return res.status(409).json({ error: `${dsCaseLabel(appeal.caseNumber)} is no longer active, so approving would do nothing. Deny the appeal instead.` });
    }
    const claimed = await DiscordStaffInfractionAppeal.findOneAndUpdate(
      { _id: appeal._id, guildId: GUILD_ID, status: 'pending' },
      { $set: { status: decision === 'approve' ? 'approved' : 'denied', reviewedById: req.userId, reviewedAt: new Date(), updatedAt: new Date(), reviewReason: reviewReason || null } },
      { new: true },
    ).lean().catch(() => null);
    if (!claimed) return res.status(409).json({ error: 'This appeal was just reviewed by someone else.' });
    await writeAudit(req.userId, 'ds_infraction_appeal.review', 'infraction_appeal', String(claimed._id), { decision, caseNumber: appeal.caseNumber }).catch(() => null);
    if (decision === 'approve') {
      // Same ending flow as a manual lift (roles restored, announcement
      // embed edited in place). The review itself posts nothing new.
      await persistFields(DiscordStaffInfraction, doc, { status: 'lifted', endedAt: new Date(), endedById: req.userId, endReason: reviewReason || 'Discord Staff infraction appeal approved' });
      if (INFRACTION_STRIP_TYPES.includes(doc.type)) await dsRestoreStrippedRoles(doc).catch(() => false);
      // An approved appeal means the demotion never should have stood -
      // put their old Discord Staff rank back.
      if (doc.type === 'demotion' && doc.oldRankId) {
        const oldEntry = DS_RANK_LADDER.find((x) => x.id === doc.oldRankId);
        if (oldEntry) await applyDsRankApi(doc.userId, oldEntry, `Discord Staff demotion Case ${dsCaseLabel(doc.caseNumber)} appeal approved by ${req.userId}`).catch(() => null);
      }
      const fresh = await DiscordStaffInfraction.findById(doc._id).lean().catch(() => null);
      await refreshDsInfractionEmbed(fresh || doc).catch(() => {});
    }
    res.json({ success: true, appeal: claimed });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── PROMOTIONS (bot Promotion system) ───
// Mirrors the bot's /promote + utils/promotions.js applyPromotion(): swap
// the rank role in Discord, announce in the promotions channel, DM the
// member, then store the Promotion record. The 7-day cooldown between
// promotions is enforced too (Ownership may override).
let guildRolesCache = { data: null, fetchedAt: 0 };
async function fetchGuildRoles() {
  if (guildRolesCache.data && Date.now() - guildRolesCache.fetchedAt < 60 * 1000) return guildRolesCache.data;
  const r = await fetch(`${DISCORD_API}/guilds/${GUILD_ID}/roles`, {
    headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` },
  });
  if (!r.ok) throw new Error(`Discord roles fetch failed (${r.status})`);
  const all = await r.json();
  const roles = (Array.isArray(all) ? all : [])
    .filter(role => role.id !== GUILD_ID && !role.managed)
    .sort((a, b) => b.position - a.position)
    .map(role => ({ id: role.id, name: role.name, color: role.color, position: role.position }));
  guildRolesCache = { data: roles, fetchedAt: Date.now() };
  return roles;
}

async function fetchMemberRoleIds(discordId) {
  try {
    const r = await fetch(`${DISCORD_API}/guilds/${GUILD_ID}/members/${discordId}`, {
      headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` },
    });
    if (!r.ok) return [];
    const m = await r.json();
    return Array.isArray(m.roles) ? m.roles : [];
  } catch { return []; }
}

const PROMOTION_BANNER_URL = process.env.PROMOTION_BANNER_URL || 'https://i.ibb.co/4RJdhXhj/Arkansas-promotions.png';
let _promotionBannerCache = { at: 0, url: null };
async function promotionBannerUrl() {
  if (_promotionBannerCache.url && Date.now() - _promotionBannerCache.at < 3600e3) return _promotionBannerCache.url;
  let url = PROMOTION_BANNER_URL;
  if (!(await _bannerUsable(url))) url = await _findBannerInChannel('Arkansas-promotions.png');
  const ok = await _bannerUsable(url);
  _promotionBannerCache = { at: Date.now(), url: ok ? url : null };
  return _promotionBannerCache.url;
}

function promotionContainer(doc, banners, opts = {}) {
  const b = banners === undefined ? { top: PROMOTION_BANNER_URL, bottom: INFRACTION_BOTTOM_BANNER_URL } : banners;
  const DOT = '<:dot_Blue:1516055559219187732>';
  const ts = doc.timestamp ? Math.floor(new Date(doc.timestamp).getTime() / 1000) : Math.floor(Date.now() / 1000);
  const text =
    `## <:cheers:1515840421727834214>  ${opts.heading || 'Staff Promotion'}\n` +
    `-# CC: <@${doc.promotedById}> | <@${doc.discordId}>\n` +
    `-# <t:${ts}:F>\n` +
    `> We'd like to congratulate <@${doc.discordId}> on being promoted to <@&${doc.newRankId}>\n` +
    `### Promotion Information:\n` +
    `${DOT} **Promoted:** <@${doc.discordId}>\n` +
    `${DOT} **Promoted by:** <@${doc.promotedById}>\n\n` +
    `> ${DOT} **Old Rank:** ${doc.oldRankId ? `<@&${doc.oldRankId}>` : 'None'}\n` +
    `> ${DOT} **New Rank:** <@&${doc.newRankId}>\n\n` +
    `- **Reason:** \`${String(doc.reason || 'No reason provided').slice(0, 500)}\`\n` +
    `-# Notes: ${doc.notes || 'None provided'}` +
    (doc.cooldownOverridden ? `\n-# 7-day cooldown overridden by Ownership` : '');
  const parts = [];
  if (b.top) parts.push(C.mediaGallery([b.top]), C.separator());
  parts.push(C.text(text.slice(0, 3900)));
  if (b.bottom) parts.push(C.separator(), C.mediaGallery([b.bottom]));
  return C.container(...parts);
}

app.get('/api/management/rank-roles', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    res.json(INFRACTION_RANK_LADDER);
    return;
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/management/promotions', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const rows = await Promotion.find({ guildId: GUILD_ID }).sort({ timestamp: -1 }).limit(50).lean();
    let list = staffCache.data;
    if (!Array.isArray(list)) {
      // Warm the staff cache on demand so names resolve even on a cold cache.
      const all = [];
      let after = '0';
      for (let i = 0; i < 10; i++) {
        const r = await fetch(`${DISCORD_API}/guilds/${GUILD_ID}/members?limit=1000&after=${after}`, { headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` } });
        if (!r.ok) break;
        const batch = await r.json();
        if (!Array.isArray(batch) || !batch.length) break;
        all.push(...batch);
        if (batch.length < 1000) break;
        after = batch[batch.length - 1].user.id;
      }
      const staff = [];
      for (const m of all) {
        if (m.user.bot) continue;
        const role = getRoleFromMember(m);
        if (!role) continue;
        staff.push({ discordId: m.user.id, username: m.user.global_name || m.user.username, role, premium: Array.isArray(m.roles) && m.roles.includes('1459609014840328386'), booster: !!m.premiumSinceTimestamp });
      }
      staffCache = { data: staff, fetchedAt: Date.now() };
      list = staff;
    }
    const byId = Array.isArray(list) ? new Map(list.map(s => [s.discordId, s.username])) : null;
    res.json(byId ? rows.map(r => ({ ...r, staffName: byId.get(r.discordId) || null, promotedByName: byId.get(r.promotedById) || null })) : rows);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/management/promotions', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const { discordId, newRankId, oldRankId, reason, notes } = req.body || {};
    if (!/^\d{17,20}$/.test(String(discordId || ''))) return res.status(400).json({ error: 'Select a staff member first.' });
    if (!String(reason || '').trim()) return res.status(400).json({ error: 'A reason is required.' });

    const roles = await fetchGuildRoles();
    const newRank = roles.find(r => r.id === String(newRankId));
    if (!newRank) return res.status(400).json({ error: 'Pick a valid new rank role.' });

    let oldRank = null;
    if (oldRankId) {
      oldRank = roles.find(r => r.id === String(oldRankId)) || null;
      if (!oldRank) return res.status(400).json({ error: 'Pick a valid previous rank role.' });
    } else {
      const memberRoleIds = await fetchMemberRoleIds(String(discordId));
      oldRank = roles.find(r => memberRoleIds.includes(r.id)) || null;
    }
    if (oldRank && oldRank.id === newRank.id) return res.status(400).json({ error: 'That is already their rank.' });

    const last = await Promotion.findOne({ guildId: GUILD_ID, discordId: String(discordId) }).sort({ timestamp: -1 });
    let cooldownOverridden = false;
    if (last?.timestamp && (Date.now() - new Date(last.timestamp).getTime()) < 7 * 24 * 60 * 60 * 1000) {
      if (req.userRole === 'ownership') cooldownOverridden = true;
      else return res.status(400).json({ error: 'This member was promoted less than 7 days ago - the promotion cooldown is still active. Ownership can override it.' });
    }

    // Role swap first (bot aborts the promotion if Discord rejects it):
    // grant the new rank, then remove the previous one.
    try {
      await addRole(String(discordId), newRank.id, `Promoted to ${newRank.name} via Dashboard`);
    } catch (e) {
      return res.status(502).json({ error: `Discord rejected the role change: ${e.message}` });
    }
    if (oldRank) await removeRole(String(discordId), oldRank.id, 'Promoted via Dashboard').catch(() => {});

    let doc = await Promotion.create({
      guildId: GUILD_ID,
      discordId: String(discordId),
      oldRankId: oldRank?.id || null,
      oldRankName: oldRank?.name || null,
      newRankId: newRank.id,
      newRankName: newRank.name,
      promotedById: req.userId,
      reason: String(reason).trim().slice(0, 2000),
      notes: notes ? String(notes).slice(0, 2000) : null,
      cooldownOverridden,
      source: 'dashboard',
      timestamp: new Date(),
    });

    const promoBanners = {
      top: await promotionBannerUrl().catch(() => null),
      bottom: (await infractionBanners().catch(() => ({ top: null, bottom: null }))).bottom,
    };
    const container = promotionContainer(doc.toObject ? doc.toObject() : doc, promoBanners);
    let announced = false;
    const deliveryErrors = [];
    try {
      const _promoPrep = await prepareBannerFiles([container]);
      let msg = await sendChannelMessage(CH.PROMOTION, { components: _promoPrep.components, files: _promoPrep.files, mentionUsers: [doc.discordId, doc.promotedById] });
      if (!msg) msg = await sendChannelMessage(CH.PROMOTION, { components: stripMediaGalleries([container]), mentionUsers: [doc.discordId, doc.promotedById] });
      if (!msg) msg = await sendChannelMessage(CH.PROMOTION, { components: [container] });
      if (msg) {
        announced = true;
        doc = await Promotion.findByIdAndUpdate(doc._id, { $set: { announcementMessageId: msg.id } }, { new: true });
      } else deliveryErrors.push('announcement');
    } catch (e) { console.error('[Promotions] announcement failed:', e.message); deliveryErrors.push('announcement'); }
    let dmDelivered = false;
    try {
      let dm = await sendDM(doc.discordId, { components: _promoPrep.components, files: _promoPrep.files });
      if (!dm) dm = await sendDM(doc.discordId, { components: stripMediaGalleries([container]) });
      dmDelivered = !!dm;
      if (!dm) deliveryErrors.push('dm');
    } catch (e) { console.error('[Promotions] DM failed:', e.message); deliveryErrors.push('dm'); }

    await writeAudit(req.userId, 'promotion.create', 'infraction', doc._id.toString(), { discordId: doc.discordId, from: doc.oldRankName, to: doc.newRankName });
    res.status(201).json({ success: true, promotion: doc, announced, dmDelivered, deliveryErrors });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/management/promotions/:id/void', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const { reason } = req.body || {};
    const promo = await Promotion.findOne({ _id: req.params.id, guildId: GUILD_ID });
    if (!promo) return res.status(404).json({ error: 'Promotion not found.' });
    // Role revert: remove new rank, restore old rank (if any).
    if (promo.newRankId) await removeRole(String(promo.discordId), promo.newRankId, 'Promotion voided via Dashboard').catch(() => {});
    if (promo.oldRankId) await addRole(String(promo.discordId), promo.oldRankId, 'Promotion voided via Dashboard').catch(() => {});
    // Delete the original announcement message if we have it.
    const PROMO_CHANNEL = '1459609024805732368';
    try {
      if (promo.announcementMessageId) {
        const ch = await fetch(`${DISCORD_API}/channels/${PROMO_CHANNEL}/messages/${promo.announcementMessageId}`, { method: 'DELETE', headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` } }).catch(() => null);
      }
    } catch (e) {}
    // Post void notice.
    try {
      await sendChannelMessage(PROMO_CHANNEL, { content: `<@${req.userId}> voided <@${promo.discordId}>'s promotion to **${promo.newRankName}**${promo.oldRankName ? ` - reverted to ${promo.oldRankName}` : ''}. Reason: ${String(reason || 'No reason provided').slice(0, 500)}` });
    } catch (e) {}
    await Promotion.deleteOne({ _id: promo._id });
    await writeAudit(req.userId, 'promotion.void', 'infraction', promo._id.toString(), { discordId: promo.discordId, from: promo.oldRankName, to: promo.newRankName, reason: reason || null }).catch(() => {});
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── QUOTAS ───
app.get('/api/management/quotas', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const period = req.query.period || 'weekly';
    const now = new Date();
    const periodStart = new Date(now);
    if (period === 'weekly') { periodStart.setDate(now.getDate() - now.getDay()); periodStart.setHours(0, 0, 0, 0); }
    else if (period === 'monthly') { periodStart.setDate(1); periodStart.setHours(0, 0, 0, 0); }
    else { periodStart.setHours(0, 0, 0, 0); }
    const [staff, config] = await Promise.all([getAllStaffCached().catch(() => []), getQuotaConfigDoc().catch(() => null)]);
    const configTarget = config?.weeklyQuotaMs > 0 ? Math.round(config.weeklyQuotaMs / 60000) : 120;
    const exempt = new Set((config?.exemptUserIds || []).map(String));
    const ids = staff.map(s => s.discordId);
    const shifts = ids.length ? await Shift.find({ guildId: GUILD_ID, discordId: { $in: ids }, startedAt: { $gte: periodStart }, status: { $in: ['ended', 'active', 'break'] } }).lean().catch(() => []) : [];
    const byId = {};
    for (const s of shifts) {
      const row = (byId[s.discordId] = byId[s.discordId] || { minutes: 0, count: 0, lastShiftAt: null });
      let ms = 0;
      if (s.status === 'ended') ms = s.durationMs || ((s.endedAt && s.startedAt) ? new Date(s.endedAt) - new Date(s.startedAt) - (s.totalBreakMs || 0) : 0);
      else if (s.startedAt) { let brk = s.totalBreakMs || 0; if (s.status === 'break' && s.breakStartedAt) brk += Math.max(0, now - new Date(s.breakStartedAt)); ms = Math.max(0, now - new Date(s.startedAt) - brk); }
      row.minutes += Math.max(0, ms) / 60000;
      row.count++;
      if (!row.lastShiftAt || new Date(s.startedAt) > new Date(row.lastShiftAt)) row.lastShiftAt = s.startedAt;
    }
    const daysElapsed = Math.max(0, (now - periodStart) / 86400000);
    const periodDays = period === 'weekly' ? 7 : period === 'monthly' ? 30 : 1;
    const result = staff.map(s => {
      const r = byId[s.discordId] || { minutes: 0, count: 0, lastShiftAt: null };
      const completed = Math.round(r.minutes);
      const target = period === 'weekly' ? configTarget : 120;
      const percent = target > 0 ? Math.min(100, Math.round((completed / target) * 100)) : 0;
      let flag = 'behind';
      if (exempt.has(s.discordId)) flag = 'exempt';
      else if (percent >= 100) flag = 'met';
      else if (period === 'weekly' && daysElapsed >= 2 && percent < ((daysElapsed / periodDays) * 100) * 0.6) flag = 'at-risk';
      return { discordId: s.discordId, username: s.username, role: s.role, shifts: r.count, completedMinutes: completed, targetMinutes: target, percent, lastShiftAt: r.lastShiftAt, flag, atRisk: flag === 'at-risk' };
    }).sort((a, b) => a.percent - b.percent || b.completedMinutes - a.completedMinutes);
    res.json({ period, periodStart, targetMinutes: configTarget, quotas: result });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Quota is the same for everyone - per-member targets are not editable.
// The single global quota is configured in Administration (ownership).
app.patch('/api/management/quotas/:discordId', requireRole(MGMT_ROLES), async (req, res) => {
  return res.status(403).json({ error: 'Quotas are the same for everyone and cannot be edited per member. The single quota is set in Administration \u2192 Quotas.' });
});

// ─── AUDIT ───
app.get('/api/management/audit', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const { targetType, targetId, actorId, limit } = req.query;
    const filter = { guildId: GUILD_ID };
    if (targetType) filter.targetType = targetType;
    if (targetId) filter.targetId = targetId;
    if (actorId) filter.actorId = actorId;
    const logs = await AuditLog.find(filter).sort({ timestamp: -1 }).limit(Math.min(parseInt(limit) || 100, 500));
    res.json(logs);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── STAFF REQUEST (dashboard "Request Staff Help" button - route was missing, always 404) ───
app.post('/api/staff/request', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    // High Rank+ only - mirrors the bot /staff-request gate.
    if (!(await userHighRankAccess(req.userId).catch(() => false))) return res.status(403).json({ error: 'Only High Rank and above can request staff help.' });
    // Universal 20-minute cooldown shared with the bot (manual +
    // automatic): whoever triggered the last StaffRequest starts the
    // clock for everyone, on every surface.
    const CD_MS = 20 * 60 * 1000;
    const last = await StaffRequest.findOne({ guildId: GUILD_ID }).sort({ _id: -1 }).lean().catch(() => null);
    const lastRaw = last ? (last.timestamp || last.createdAt) : null;
    const lastAt = lastRaw ? new Date(lastRaw).getTime() : 0;
    if (lastAt && Date.now() - lastAt < CD_MS) {
      const retryAt = new Date(lastAt + CD_MS);
      const mins = Math.max(1, Math.ceil((retryAt.getTime() - Date.now()) / 60000));
      return res.status(429).json({ error: `A staff request was already sent recently - try again in ${mins} minute${mins === 1 ? '' : 's'}.`, retryAt });
    }
    const staffOnDuty = await Shift.countDocuments({ guildId: GUILD_ID, status: 'active' });
    let playerCount = null;
    try { playerCount = (await fetchErlcStatus()).players; } catch {}
    const doc = await StaffRequest.create({
      guildId: GUILD_ID, discordId: req.userId, type: 'manual', playerCount, staffOnDuty, createdAt: new Date(), timestamp: new Date(),
    }).catch(() => null);
    const sent = await sendChannelMessage(CH.STAFF_REQUEST, {
      components: [C.staffRequestContainer({
        type: 'manual', initiatorId: req.userId, playerCount: playerCount ?? '-',
        staffOnDuty, joinUrl: JOIN_URL, eligibleRoleId: ROLES.STAFF_ELIGIBLE,
      })],
      mentionRoles: [ROLES.STAFF_ELIGIBLE],
    });
    await writeAudit(req.userId, 'staff.request', 'staff_request', doc?._id?.toString() || req.userId, { playerCount, staffOnDuty });
    res.json({ success: true, doc, sent: !!sent });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── WATCHDOG ───
app.get('/api/watchdog', requireRole(STAFF_ROLES), async (req, res) => {
  const alerts = await WatchdogAlert.find({ guildId: GUILD_ID, $or: [{ status: 'pending' }, { status: null }, { status: { $exists: false } }] }).sort({ createdAt: -1 }).limit(25);
  res.json(alerts);
});

// Searchable VC transcripts (Staff page): spoken CAD-dispatch traffic
// the bot transcribed while joined to a VC (kind=speech) + voice-
// channel text chat (kind=voicechat). Staff-gated, 30-day retention.
app.get('/api/vc-transcripts', requireVcTranscriptsAccess, async (req, res) => {
  try {
    const filter = { guildId: GUILD_ID };
    const q = String(req.query.q || '').trim();
    if (q) filter.text = { $regex: q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), $options: 'i' };
    if (req.query.userId) filter.userId = String(req.query.userId);
    if (req.query.channelId) filter.channelId = String(req.query.channelId);
    if (req.query.kind) filter.kind = req.query.kind === 'voicechat' ? 'voicechat' : 'speech';
    const from = req.query.from ? new Date(req.query.from) : null;
    const to = req.query.to ? new Date(req.query.to) : null;
    if (from && !isNaN(from)) filter.createdAt = { ...(filter.createdAt || {}), $gte: from };
    if (to && !isNaN(to)) filter.createdAt = { ...(filter.createdAt || {}), $lte: to };
    const limit = Math.min(200, Math.max(1, parseInt(req.query.limit || '100', 10) || 100));
    const skip = Math.max(0, parseInt(req.query.skip || '0', 10) || 0);
    const [entries, total] = await Promise.all([
      VcTranscript.find(filter).sort({ createdAt: -1 }).skip(skip).limit(limit).lean(),
      VcTranscript.countDocuments(filter),
    ]);
    res.json({ entries, total });
  } catch (e) { res.status(500).json({ error: 'Failed to load voice transcripts' }); }
});

// Watchdog stats for Administration → Overview (last 30 days).
app.get('/api/admin/watchdog-stats', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const now = Date.now();
    const rows = await WatchdogAlert.find({ guildId: GUILD_ID, createdAt: { $gte: new Date(now - 30 * 86400000) } }).select('alertType status actionTaken actedAt createdAt targetUsername targetRobloxId').lean().catch(() => []) || [];
    const byType = {};
    const byAction = {};
    const byTarget = new Map();
    const byDay = new Array(14).fill(0);
    let pending = 0, decided = 0, actioned = 0, respSum = 0, respN = 0, total7 = 0;
    for (const a of rows) {
      const type = a.alertType || 'Kill feed alert';
      byType[type] = (byType[type] || 0) + 1;
      if (!a.status || a.status === 'pending' || a.status === 'open') pending++; else decided++;
      if (a.actionTaken) byAction[a.actionTaken] = (byAction[a.actionTaken] || 0) + 1;
      if (a.status === 'actioned') actioned++;
      if (a.createdAt && new Date(a.createdAt).getTime() > now - 7 * 86400000) total7++;
      if (a.actedAt && a.createdAt) {
        const mins = (new Date(a.actedAt).getTime() - new Date(a.createdAt).getTime()) / 60000;
        if (mins >= 0 && mins < 43200) { respSum += mins; respN++; }
      }
      const key = String(a.targetRobloxId || a.targetUsername || 'unknown');
      const cur = byTarget.get(key) || { name: a.targetUsername || key, count: 0, lastAt: null };
      cur.count++;
      if (!cur.lastAt || new Date(a.createdAt) > new Date(cur.lastAt)) cur.lastAt = a.createdAt;
      byTarget.set(key, cur);
      const dayIdx = Math.floor((now - new Date(a.createdAt).getTime()) / 86400000);
      if (dayIdx >= 0 && dayIdx < 14) byDay[13 - dayIdx]++;
    }
    res.json({
      total30: rows.length,
      total7,
      pending,
      actioned,
      dismissed: Math.max(0, decided - actioned),
      actionRate: decided ? Math.round((actioned / decided) * 100) : null,
      avgResponseMin: respN ? Math.round(respSum / respN) : null,
      byType: Object.entries(byType).map(([type, count]) => ({ type, count })).sort((x, y) => y.count - x.count),
      byAction,
      byDay,
      topRepeat: [...byTarget.values()].filter((t) => t.count > 1).sort((x, y) => y.count - x.count).slice(0, 5),
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Kick / Ban / Dismiss a watchdog alert (route was missing - buttons always failed)
app.post('/api/watchdog/:id/action', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const action = req.body?.action;
    if (!['warn', 'kick', 'ban', 'dismiss'].includes(action)) return res.status(400).json({ error: 'Invalid action' });
    if (action === 'ban' && !BAN_ROLES.includes(req.userRole)) return res.status(403).json({ error: 'Only Administration+ can ban from a watchdog alert' });
    const alert = await WatchdogAlert.findById(req.params.id).catch(() => null);
    if (!alert) return res.status(404).json({ error: 'Alert not found' });
    if (alert.status && !['pending', 'open'].includes(alert.status)) return res.status(400).json({ error: `Alert already ${alert.status}` });
    if (action === 'warn') {
      // Mirror the bot watchdog Warn flow: log a warning punishment,
      // post it to the mod log, and PM the player in-game.
      const resolvedWarn = await resolveRobloxUsername(alert.targetUsername).catch(() => null);
      const warnUsername = resolvedWarn?.name || alert.targetUsername;
      const warnId = resolvedWarn?.id || alert.targetRobloxId || null;
      const warnReason = String(req.body?.reason || alert.aiReason || 'Flagged by Watchdog').slice(0, 300);
      const warnDoc = await ErlcPunishment.create({
        punishmentId: genPunishmentId('warning'), guildId: GUILD_ID, type: 'warning',
        robloxUsername: warnUsername, robloxId: warnId,
        reason: `Watchdog (${alert.alertType || 'alert'}): ${warnReason}`,
        loggedByUsername: 'Dashboard', loggedById: req.userId, status: 'active', timestamp: new Date(),
      });
      await sendChannelMessage(CH.ERLC_MOD_LOG, { components: [C.punishmentLogContainer(warnDoc)] }).catch(() => null);
      await sendInGamePm(warnUsername, `Staff notice: a warning was logged for your account. Reason: Watchdog - ${alert.alertType || 'alert'}. Please review the server rules.`).catch(() => null);
    }
    if (action === 'kick' || action === 'ban') {
      const ok = await sendErlcCommand(`:${action} ${alert.targetUsername}`);
      if (!ok) return res.status(502).json({ error: `ER:LC rejected the ${action}; alert left pending` });
      // Log it like the bot watchdog flow (createPunishment) + the warn
      // path above: without an ErlcPunishment record + mod-log embed,
      // approved kick/ban alerts never showed in the punishment logs
      // (dashboard Recent Logs reads ErlcPunishment).
      try {
        const resolvedKb = await resolveRobloxUsername(alert.targetUsername).catch(() => null);
        const kbReason = String(req.body?.reason || alert.aiReason || 'Flagged by Watchdog').slice(0, 300);
        const kbDoc = await ErlcPunishment.create({
          punishmentId: genPunishmentId(action), guildId: GUILD_ID, type: action,
          robloxUsername: resolvedKb?.name || alert.targetUsername, robloxId: resolvedKb?.id || alert.targetRobloxId || null,
          reason: `Watchdog (${alert.alertType || 'alert'}): ${kbReason}`,
          loggedByUsername: 'Dashboard', loggedById: req.userId, status: 'active', timestamp: new Date(),
        });
        await sendChannelMessage(CH.ERLC_MOD_LOG, { components: [C.punishmentLogContainer(kbDoc)] }).catch(() => null);
      } catch (e) { console.error('[Watchdog] kick/ban punishment log failed:', e.message); }
    }
    await persistFields(WatchdogAlert, alert, { status: action === 'dismiss' ? 'dismissed' : 'actioned', actionTaken: action, actionBy: req.userId, actedAt: new Date() });
    // Mirror a dismiss in Discord: the alert message stays in the channel
    // otherwise, looking pending even though the website cleared it.
    if (action === 'dismiss' && alert.messageId) {
      try {
        const gc = await GuildConfig.findOne({ guildId: GUILD_ID }).select('channels.watchdogChannelId').lean().catch(() => null);
        const chan = alert.linkedChannelId || gc?.channels?.watchdogChannelId || (typeof CH !== 'undefined' ? CH.WATCHDOG : null);
        if (chan) {
          const body = `# <a:xmark:1482372774684000306> Watchdog Alert Dismissed\n**Target:** ${alert.targetUsername || 'Unknown'}${alert.targetRobloxId ? ` (\`${alert.targetRobloxId}\`)` : ''}\n**AI Reasoning:** ${alert.aiReason || '-'}\n\n> Dismissed by <@${req.userId}> from the dashboard.`;
          await editChannelMessage(chan, alert.messageId, { components: [C.container(C.text(body))], flags: 32768 }).catch(() => null);
        }
      } catch (e) { console.error('[Watchdog] dismiss edit failed:', e.message); }
    }
    await writeAudit(req.userId, 'watchdog.action', 'watchdog', alert._id.toString(), { action, targetUsername: alert.targetUsername });
    res.json({ success: true, alert });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post("/api/cad/admin/reset", requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const scope = String(req.body?.scope || 'all');
    const results = {};
    if (scope === 'all' || scope === 'warrants') { const r = await CadWarrant.deleteMany({ guildId: GUILD_ID }); results.warrants = r.deletedCount; }
    if (scope === 'all' || scope === 'arrests') { const r = await CadArrest.deleteMany({ guildId: GUILD_ID }); results.arrests = r.deletedCount; }
    if (scope === 'all' || scope === 'sentences') { const r = await CadSentence.deleteMany({ guildId: GUILD_ID }); results.sentences = r.deletedCount; }
    if (scope === 'all' || scope === 'bolos') { const r = await CadBolo.deleteMany({ guildId: GUILD_ID }); results.bolos = r.deletedCount; }
    if (scope === 'all' || scope === 'calls') { const r = await CadCall.deleteMany({ guildId: GUILD_ID }); results.calls = r.deletedCount; }
    if (scope === 'all' || scope === 'court') { const r = await CourtCase.deleteMany({ guildId: GUILD_ID }).catch(() => ({ deletedCount: 0 })); results.court = r.deletedCount; }
    await writeAudit(req.userId, 'cad.admin.reset', 'cad', 'reset', { scope, results }).catch(() => null);
    res.json({ success: true, scope, results });
  } catch (err) { res.status(500).json({ error: err.message }); }
});


const CourtEvidence = mongoose.model('CourtEvidence', new mongoose.Schema({}, { strict: false }));

app.post('/api/court/evidence', requireMember(), async (req, res) => {
  try {
    const { warrantId, fileName, fileType, data } = req.body || {};
    if (!warrantId || !fileName || !data) return res.status(400).json({ error: 'Missing fields.' });
    const doc = await CourtEvidence.create({ guildId: GUILD_ID, warrantId: String(warrantId), fileName: String(fileName).slice(0, 120), fileType: String(fileType || 'application/octet-stream').slice(0, 80), data: String(data).slice(0, 10 * 1024 * 1024), uploadedBy: req.userId, uploadedAt: new Date() });
    res.json({ success: true, id: String(doc._id), fileName: doc.fileName, fileType: doc.fileType });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/court/evidence', requireMember(), async (req, res) => {
  try {
    const warrantId = String(req.query.warrantId || '');
    if (!warrantId) return res.status(400).json({ error: 'warrantId required.' });
    const rows = await CourtEvidence.find({ guildId: GUILD_ID, warrantId }).select('_id fileName fileType uploadedBy uploadedAt').sort({ uploadedAt: -1 }).lean().catch(() => []);
    res.json({ files: rows.map((r) => ({ id: String(r._id), fileName: r.fileName, fileType: r.fileType, uploadedBy: r.uploadedBy, uploadedAt: r.uploadedAt })) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/court/evidence/:id', requireMember(), async (req, res) => {
  try {
    const doc = await CourtEvidence.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!doc) return res.status(404).json({ error: 'Not found.' });
    res.json({ id: String(doc._id), fileName: doc.fileName, fileType: doc.fileType, data: doc.data, uploadedBy: doc.uploadedBy, uploadedAt: doc.uploadedAt });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.delete('/api/court/evidence/:id', requireMember(), async (req, res) => {
  try {
    await CourtEvidence.deleteOne({ _id: req.params.id, guildId: GUILD_ID });
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/', (req, res) => res.json({ message: 'AKSRP API Live' }));

const PORT = process.env.PORT || 3000;
// ─── TRACKERS / MY STAFF / IN-GAME REPORTS / HIGH RANKS / SUGGESTIONS ───
const ApplicationSubmission = mongoose.model('ApplicationSubmission', new mongoose.Schema({}, { strict: false }));
const Suggestion = mongoose.model('Suggestion', new mongoose.Schema({}, { strict: false }));
const PlayerReport = mongoose.model('PlayerReport', new mongoose.Schema({}, { strict: false }));
const StaffBlacklist = mongoose.model('StaffBlacklist', new mongoose.Schema({}, { strict: false }));
const InfractionApproval = mongoose.model('InfractionApproval', new mongoose.Schema({}, { strict: false }));
const StaffQuotaStreak = mongoose.model('StaffQuotaStreak', new mongoose.Schema({}, { strict: false }));
const StaffInfractionAppeal = mongoose.model('StaffInfractionAppeal', new mongoose.Schema({}, { strict: false }));
// One pending appeal per infraction, enforced by the database itself so
// simultaneous submits cannot both create one. Partial on status so a
// reviewed (approved/denied) appeal frees the slot again.
StaffInfractionAppeal.collection.createIndex({ guildId: 1, infractionId: 1 }, { unique: true, partialFilterExpression: { status: 'pending' } }).catch((e) => console.warn('[infraction-appeal] pending-unique index not created:', e.message));
const DiscordStaffInfractionAppeal = mongoose.model('DiscordStaffInfractionAppeal', new mongoose.Schema({}, { strict: false }));
DiscordStaffInfractionAppeal.collection.createIndex({ guildId: 1, infractionId: 1 }, { unique: true, partialFilterExpression: { status: 'pending' } }).catch((e) => console.warn('[ds-infraction-appeal] pending-unique index not created:', e.message));
const PremiumVC = mongoose.model('PremiumVC', new mongoose.Schema({}, { strict: false }));

const HIGH_RANK_ROLE_ID_API = '1482033963781325002'; // bot utils/ranks.js High Rank badge (REVIEW_ROLE_ID in applicationWorkflow)
let _guildRolesCache = null;
async function getGuildRolesCached() {
  if (_guildRolesCache && Date.now() - _guildRolesCache.at < 300000) return _guildRolesCache.roles;
  const roles = await discordRest('GET', `/guilds/${GUILD_ID}/roles?limit=250`);
  _guildRolesCache = { at: Date.now(), roles: Array.isArray(roles) ? roles : [] };
  return _guildRolesCache.roles;
}
// Mirrors bot hasRoleOrHigher(member, HIGH_RANK_ROLE_ID): server owner passes;
// otherwise the member's highest role position must be >= the High Rank role's.
async function userHighRankAccess(discordId, memberRoleIds) {
  try {
    if (!discordId) return false;
    if (discordId === (await getGuildOwnerId().catch(() => null))) return true;
    const roles = memberRoleIds || await getMemberRoleIds(discordId).catch(() => []);
    if (!roles?.length) return false;
    const all = await getGuildRolesCached();
    const target = all.find((r) => r.id === HIGH_RANK_ROLE_ID_API);
    if (!target) return false;
    const pos = new Map(all.map((r) => [r.id, r.position || 0]));
    return roles.some((id) => (pos.get(id) ?? -1) >= target.position);
  } catch { return false; }
}
async function requireHighRank(req, res, next) {
  if (!req.userId) return res.status(401).json({ error: 'Sign in required.' });
  const ok = await userHighRankAccess(req.userId).catch(() => false);
  if (!ok) return res.status(403).json({ error: 'Only the High Rank role or higher can review applications.' });
  return next();
}
// Signed CDN banner URLs expire; verify before embedding or Discord rejects
// the whole message. Falls back to scanning the banner upload channel.
async function usableBannerUrl(url, filename) {
  if (!url) return null;
  try { const r = await fetch(url, { headers: { Range: 'bytes=0-0' } }); if (r.ok) return url; } catch {}
  const found = await _findBannerInChannel(filename).catch(() => null);
  return found || null;
}
const galleryComp = (url) => (url ? [{ type: 12, items: [{ media: { url } }] }] : []);
const sepComp = (spacing = 1) => ({ type: 14, divider: true, spacing });
async function discordUsername(id, cache) {
  if (!id) return null;
  if (cache?.has(id)) return cache.get(id);
  let name = null;
  try {
    const r = await fetch(`${DISCORD_API}/users/${id}`, { headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` } });
    if (r.ok) name = (await r.json()).username || null;
  } catch {}
  cache?.set(id, name);
  return name;
}

// ─── SELF-SERVICE TRACKERS (status only, no content) ───
app.get('/api/track/application', rateLimit('track', 60000, 60), async (req, res) => {
  try {
    const id = String(req.query.discordId || '').trim();
    if (!/^\d{17,20}$/.test(id)) return res.status(400).json({ error: 'Enter a valid Discord User ID (17-20 digits).' });
    const doc = await ApplicationSubmission.findOne({ guildId: GUILD_ID, applicantId: id }).sort({ createdAt: -1 }).lean();
    if (!doc) return res.json({ found: false });
    res.json({
      found: true, type: doc.type, status: doc.status, decision: doc.decision || null,
      reviewReason: doc.decision === 'denied' ? (doc.reviewReason || null) : null,
      submittedAt: doc.submittedAt || doc.createdAt || null, reviewedAt: doc.reviewedAt || null, updatedAt: doc.updatedAt || null,
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/track/appeal', rateLimit('track', 60000, 60), async (req, res) => {
  try {
    const id = String(req.query.discordId || '').trim();
    if (!/^\d{17,20}$/.test(id)) return res.status(400).json({ error: 'Enter a valid Discord User ID (17-20 digits).' });
    const doc = await Appeal.findOne({ discordId: id }).sort({ createdAt: -1 }).lean();
    if (!doc) return res.json({ found: false });
    res.json({
      found: true, type: doc.type, status: doc.status,
      reviewNote: doc.status === 'denied' ? (doc.reviewNote || null) : null,
      createdAt: doc.createdAt || null, reviewedAt: doc.reviewedAt || null,
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── MY STAFF SUMMARY ───
app.get('/api/me/staff-summary', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const meId = req.userId;
    const now = new Date();
    const weekStart = new Date(now);
    weekStart.setDate(now.getDate() - now.getDay());
    weekStart.setHours(0, 0, 0, 0);
    const histStart = new Date(weekStart); histStart.setDate(weekStart.getDate() - 21);
    const [agg, quotaDoc, activeShift, loa, receivedActive, issuedCount, pendingApps, recentShifts, recentIssued, histShifts] = await Promise.all([
      Shift.aggregate([
        { $match: { guildId: GUILD_ID, discordId: meId, status: 'ended', startedAt: { $gte: weekStart } } },
        { $group: { _id: '$discordId', totalMs: { $sum: '$durationMs' }, shifts: { $sum: 1 } } },
      ]).catch(() => []),
      getQuotaConfigDoc().catch(() => null),
      Shift.findOne({ guildId: GUILD_ID, discordId: meId, status: { $in: ['active', 'break'] } }).sort({ startedAt: -1 }).lean().catch(() => null),
      LeaveOfAbsence.findOne({ guildId: GUILD_ID, discordId: meId, $or: [{ status: 'pending' }, { status: 'approved', endsAt: { $gte: now } }] }).sort({ requestedAt: -1 }).lean().catch(() => null),
      StaffInfraction.countDocuments({ guildId: GUILD_ID, userId: meId, status: 'active' }).catch(() => 0),
      StaffInfraction.countDocuments({ guildId: GUILD_ID, issuedById: meId }).catch(() => 0),
      userHighRankAccess(meId).then((ok) => (ok ? ApplicationSubmission.countDocuments({ guildId: GUILD_ID, status: 'submitted' }).catch(() => 0) : 0)).catch(() => 0),
      Shift.find({ guildId: GUILD_ID, discordId: meId }).sort({ startedAt: -1 }).limit(8).select('startedAt endedAt durationMs status startTime endTime').lean().catch(() => []),
      StaffInfraction.find({ guildId: GUILD_ID, issuedById: meId }).sort({ timestamp: -1 }).limit(6).select('caseNumber userId type reason status timestamp').lean().catch(() => []),
      Shift.find({ guildId: GUILD_ID, discordId: meId, status: 'ended', startedAt: { $gte: histStart } }).select('startedAt durationMs').lean().catch(() => []),
    ]);
    const weeklyHistory = [3, 2, 1, 0].map((weeksAgo) => {
      const ws = new Date(weekStart); ws.setDate(weekStart.getDate() - 7 * weeksAgo);
      const we = new Date(ws); we.setDate(ws.getDate() + 7);
      const minutes = (histShifts || []).filter((s) => { const t = new Date(s.startedAt).getTime(); return t >= ws.getTime() && t < we.getTime(); }).reduce((a, s) => a + Math.floor((s.durationMs || 0) / 60000), 0);
      return { weekStart: ws.toISOString(), minutes, current: weeksAgo === 0 };
    });
    const recentIssuedDetailed = await Promise.all((recentIssued || []).map(async (r) => ({
      caseNumber: r.caseNumber || null,
      targetId: String(r.userId || ''),
      targetName: _discordNameCache.get(String(r.userId)) || await discordUsernameFor(String(r.userId)).catch(() => null) || String(r.userId || ''),
      type: r.type, reason: String(r.reason || '').slice(0, 160), status: r.status,
      timestamp: r.timestamp || r.createdAt || null,
    })));
    const completedMinutes = agg[0] ? Math.floor((agg[0].totalMs || 0) / 60000) : 0;
    const targetMinutes = quotaDoc?.weeklyQuotaMs > 0 ? Math.round(quotaDoc.weeklyQuotaMs / 60000) : 120;
    res.json({
      weekStart,
      completedMinutes, targetMinutes,
      percent: targetMinutes > 0 ? Math.min(100, Math.round((completedMinutes / targetMinutes) * 100)) : 0,
      shiftsThisWeek: agg[0]?.shifts || 0,
      activeShift: activeShift ? { status: activeShift.status, startedAt: activeShift.startedAt } : null,
      loa: loa ? { status: loa.status, startsAt: loa.startsAt, endsAt: loa.endsAt, days: loa.days } : null,
      activeInfractions: receivedActive, issuedCount, pendingApplications: pendingApps,
      recentShifts: (recentShifts || []).map((s) => ({ startedAt: s.startedAt || null, endedAt: s.endedAt || null, durationMs: s.durationMs || 0, status: s.status, startTime: s.startTime || null, endTime: s.endTime || null })),
      weeklyHistory,
      recentIssued: recentIssuedDetailed,
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── IN-GAME PLAYER REPORT (mirrors bot /report modal flow) ───
const REPORT_LOG_CHANNEL_ID_API = '1503011051011051551';
app.post('/api/member/report', requireMember(), async (req, res) => {
  try {
    const player = String(req.body?.player || '').trim().slice(0, 100);
    const rule = String(req.body?.rule || '').trim().slice(0, 120);
    const desc = String(req.body?.description || '').trim().slice(0, 1500);
    const evidence = String(req.body?.evidence || '').trim().slice(0, 500);
    const uploadedEvidence = [...new Set((Array.isArray(req.body?.evidenceUrls) ? req.body.evidenceUrls : []).map((u) => String(u || '').trim()).filter((u) => /^https:\/\//i.test(u)).slice(0, 5))];
    const evidenceAll = [...new Set([...uploadedEvidence, ...(/^https:\/\//i.test(evidence) ? [evidence] : [])])].slice(0, 5);
    if (!player || !rule || !desc) return res.status(400).json({ error: 'Player, rule and description are required.' });
    if (!evidenceAll.length) return res.status(400).json({ error: 'Evidence is required - add an evidence link or upload at least one screenshot/clip.' });
    let robloxId = 'Unknown', robloxProfile = 'Unknown';
    try {
      const r = await fetch('https://users.roblox.com/v1/usernames/users', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ usernames: [player], excludeBannedUsers: true }),
      });
      const d = await r.json().catch(() => null);
      if (d?.data?.length) { robloxId = String(d.data[0].id); robloxProfile = `https://www.roblox.com/users/${robloxId}/profile`; }
    } catch {}
    const report = await PlayerReport.create({
      guildId: GUILD_ID, submitterId: req.userId, reportedRobloxId: robloxId, reportedRobloxName: player,
      reason: `${rule} - ${desc}`, evidence: evidence || evidenceAll[0] || 'None provided', evidenceUrls: evidenceAll, status: 'pending',
    });
    const container = {
      type: 17,
      components: [
        { type: 12, items: [{ media: { url: 'https://cdn.discordapp.com/attachments/1459609025254527205/1579513889849221170/Arkansas_Banner11.png?ex=6b181c71&is=6b16caf1&hm=ed872ce1880381daf6b19b5effff6acc8c2d61e9f5de4846a15e6327cbcd97f7' } }] },
        { type: 10, content: `##  <:Arkansas_Logo:1576645425304183095>  AKSRP Player report\n-# CC: <@&1459609014873620795> \nNew player report submitted:\n- Submitted by: <@${req.userId}>\n\n### Report: \n- Reported user: ${player}\n- Roblox account: [${player}](${robloxProfile}) \n- Reported for: **${rule}**\n- Description: ${desc}\n- Proof: ||${evidence || evidenceAll[0] || 'None provided'}|| \n-# Submitted via the web dashboard` },
        ...(evidenceAll.length ? [{ type: 12, items: evidenceAll.map((u) => ({ media: { url: u, spoiler: true } })) }] : []),
        sepComp(1),
        { type: 1, components: [
          { type: 2, custom_id: `report_approve_${report._id}`, label: 'Approve report', emoji: { id: '1482036290022015014', name: 'checkmark', animated: true }, style: 3 },
          { type: 2, custom_id: `report_deny_${report._id}`, label: 'Deny report', emoji: { id: '1482372774684000306', name: 'xmark', animated: true }, style: 4 },
          { type: 2, custom_id: `report_ticket_${report._id}`, label: 'Open a ticket with submitter', emoji: { id: '1509567078250582056', name: 'shield' }, style: 2 },
        ] },
        sepComp(1),
        { type: 12, items: [{ media: { url: 'https://cdn.discordapp.com/attachments/1459609025254527205/1576582919118655709/Arkansas-footer.png?ex=6b17fec3&is=6b16ad43&hm=509c5b94e9fedb98c6a34a648821522d8616432d3594c51fc35b3616a5960dc7' } }] },
      ],
    };
    const _reportPrep = await prepareBannerFiles([container]);
    const sent = await sendChannelMessage(REPORT_LOG_CHANNEL_ID_API, { components: _reportPrep.components, files: _reportPrep.files, mentionRoles: ['1459609014873620795'] }).catch(() => null);
    if (sent?.id) { await persistFields(PlayerReport, report, { staffMessageId: sent.id }).catch(() => null); }
    await writeAudit(req.userId, 'report.create', 'playerReport', String(report._id), { player, rule });
    res.status(201).json({ success: true, reportId: String(report._id), posted: !!sent?.id });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── STAFF PANEL: PLAYER REPORTS (mirrors bot report approve/deny modals) ───
// Decisions here do everything the Discord buttons do: run the ER:LC
// punishment, DM the submitter, and flip the Discord report card to its
// resolved state (buttons removed). The claim is atomic so a report can
// never be decided twice from web + Discord at the same time.
function playerReportResolvedContainer(report, reviewerId, approved, punishmentType, reason) {
  const content = approved
    ? `### <a:checkmark:1482036290022015014> Report Approved\nApproved by <@${reviewerId}>.\nPunishment: **${String(punishmentType || '').toUpperCase()}**\nReason: ${reason}`
    : `### <a:xmark:1482372774684000306> Report Denied\nDenied by <@${reviewerId}>.\nReason: ${reason}`;
  return { type: 17, components: [{ type: 10, content }] };
}
async function updatePlayerReportCard(report, reviewerId, approved, punishmentType, reason) {
  try {
    let messageId = report.staffMessageId || null;
    if (!messageId) {
      const msgs = await fetchChannelMessages(REPORT_LOG_CHANNEL_ID_API, 100).catch(() => []);
      const hit = (Array.isArray(msgs) ? msgs : []).find(m => JSON.stringify(m.components || []).includes(String(report._id)));
      if (hit) messageId = hit.id;
    }
    if (!messageId) return false;
    const edited = await editChannelMessage(REPORT_LOG_CHANNEL_ID_API, messageId, { components: [playerReportResolvedContainer(report, reviewerId, approved, punishmentType, reason)] });
    return !!edited;
  } catch (e) { console.error('[PlayerReports] card update failed:', e.message); return false; }
}
async function executeReportPunishment(req, report, type, reason) {
  const robloxUsername = report.reportedRobloxName;
  const robloxId = report.reportedRobloxId && report.reportedRobloxId !== 'Unknown' ? report.reportedRobloxId : null;
  if (type === 'kick' || type === 'ban') {
    if (type === 'ban') await dmErlcBanNotice({ robloxUsername, robloxId, reason });
    const _run = await runErlcCommand(`:${type} ${robloxUsername} ${reason}`);
    if (!_run.ok) throw new Error(`ER:LC rejected the ${type}: ${_run.message}`);
  }
  if (type === 'bolo') {
    const existing = await ErlcPunishment.findOne({ guildId: GUILD_ID, type: 'bolo', status: 'pending', robloxUsername: new RegExp(`^${escapeRegExp(robloxUsername)}$`, 'i') });
    if (existing) throw new Error(`A BOLO for ${robloxUsername} is already pending (${existing.punishmentId}).`);
  }
  const doc = await ErlcPunishment.create({
    punishmentId: genPunishmentId(type), guildId: GUILD_ID, type, robloxUsername, robloxId, reason,
    loggedByUsername: 'Dashboard', loggedById: req.userId, status: type === 'bolo' ? 'pending' : 'active', timestamp: new Date(),
  });
  await sendChannelMessage(CH.ERLC_MOD_LOG, { components: [C.punishmentLogContainer(doc)] }).catch(() => null);
  if (type === 'bolo') {
    const reviewMsg = await sendChannelMessage(CH.BOLO_LOG, { components: [C.boloApprovalContainer(doc, ROLES.BOLO_APPROVER)] }).catch(() => null);
    if (reviewMsg?.id) await ErlcPunishment.updateOne({ _id: doc._id }, { $set: { boloReviewChannelId: CH.BOLO_LOG, boloReviewMessageId: reviewMsg.id } }).catch(() => null);
  }
  if (type === 'warning') await sendInGamePm(robloxUsername, `Staff notice: a warning was logged for your account. Reason: ${reason}. Please review the server rules.`).catch(() => null);
  return doc;
}
app.get('/api/staff/player-reports', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const docs = await PlayerReport.find({ guildId: GUILD_ID, status: 'pending' }).sort({ createdAt: -1 }).limit(50).lean();
    const cache = new Map();
    const reports = [];
    for (const d of docs) {
      reports.push({
        _id: String(d._id), reportedRobloxName: d.reportedRobloxName || 'Unknown',
        reportedRobloxId: d.reportedRobloxId || null, reason: d.reason || '', evidence: d.evidence || '',
        submitterId: d.submitterId, submitterName: await discordUsername(d.submitterId, cache).catch(() => null),
        status: d.status, createdAt: d.createdAt || null,
      });
    }
    res.json({ reports });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
async function claimPlayerReport(req, res, decision, extra) {
  const claimed = await PlayerReport.findOneAndUpdate(
    { _id: req.params.id, guildId: GUILD_ID, status: 'pending' },
    { $set: { status: decision, reviewedById: req.userId, reviewedAt: new Date(), ...extra } },
    { new: true },
  );
  if (claimed) return claimed;
  const existing = await PlayerReport.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
  if (!existing) { res.status(404).json({ error: 'Report not found.' }); return null; }
  const who = existing.reviewedById ? ` by <@${existing.reviewedById}>` : '';
  res.status(409).json({ error: `This report was already ${existing.status}${who}.` });
  return null;
}
app.post('/api/staff/player-reports/:id/approve', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    let type = String(req.body?.punishmentType || '').trim().toLowerCase();
    if (type === 'warn') type = 'warning';
    const reason = String(req.body?.reason || '').trim().slice(0, 1500);
    if (!['warning', 'kick', 'ban', 'bolo'].includes(type)) return res.status(400).json({ error: 'Punishment must be Warning, Kick, Ban, or BOLO.' });
    if (!reason) return res.status(400).json({ error: 'A reason is required.' });
    if (type === 'ban' && !BAN_ROLES.includes(req.userRole)) return res.status(403).json({ error: 'Only Administration+ can approve a report with a ban.' });
    const report = await claimPlayerReport(req, res, 'approved', { punishmentType: type, reviewReason: reason });
    if (!report) return;
    let doc = null;
    try { doc = await executeReportPunishment(req, report, type, reason); }
    catch (e) {
      await PlayerReport.updateOne({ _id: report._id }, { $set: { status: 'pending', reviewedById: null, reviewedAt: null, punishmentType: null, reviewReason: null } }).catch(() => null);
      return res.status(502).json({ error: e.message });
    }
    await sendDM(report.submitterId, { components: [C.container(C.text(`<a:checkmark:1482036290022015014> **Report Approved**\nYour report against **${report.reportedRobloxName}** has been approved and action has been taken.\n> **Punishment:** ${type.toUpperCase()}\n> **Reason:** ${reason}`))] }).catch(() => null);
    const cardUpdated = await updatePlayerReportCard(report, req.userId, true, type, reason);
    await writeAudit(req.userId, 'report.approve', 'playerReport', String(report._id), { punishmentType: type, reason, punishmentId: doc?.punishmentId || null });
    res.json({ success: true, report, punishment: doc, cardUpdated });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/staff/player-reports/:id/deny', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const reason = String(req.body?.reason || '').trim().slice(0, 1500);
    if (!reason) return res.status(400).json({ error: 'A reason is required.' });
    const report = await claimPlayerReport(req, res, 'denied', { reviewReason: reason });
    if (!report) return;
    await sendDM(report.submitterId, { components: [C.container(C.text(`<a:xmark:1482372774684000306> **Report Denied**\nYour report against **${report.reportedRobloxName}** has been reviewed and denied.\n> **Reason:** ${reason}`))] }).catch(() => null);
    const cardUpdated = await updatePlayerReportCard(report, req.userId, false, null, reason);
    await writeAudit(req.userId, 'report.deny', 'playerReport', String(report._id), { reason });
    res.json({ success: true, report, cardUpdated });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── HIGH RANKS: APPLICATION REVIEWS (mirrors bot applicationWorkflow) ───
const APPLICATION_RESULT_CHANNEL_ID = '1482131323895288071';
const APPLICATION_TYPES_API = {
  discord_staff: { label: 'Discord Staff Application', roleIds: ['1459609014865236030', '1482017095117176873'] },
  erlc_staff: { label: 'ER:LC Staff', roleIds: ['1459609014852784441'] },
  partnership_manager: { label: 'Partnership Manager', roleIds: ['1482026339790754085'] },
};
const APPLICATION_QUESTIONS_API = {
  erlc_staff: [
    { key: 'roblox', label: 'Roblox Username and User ID' }, { key: 'discord', label: 'Discord Username and User ID' },
    { key: 'standout', label: 'What sets you apart?' }, { key: 'experience', label: 'Past experience (optional)' },
    { key: 'rdm', label: 'What is RDM?' }, { key: 'vdm', label: 'What is VDM?' }, { key: 'ua', label: 'What is UA?' },
    { key: 'modcall', label: 'How would you handle this modcall?', prompt: 'You arrive on a chaotic mod scene where people are talking over each other. How would you handle it?' },
    { key: 'notes', label: 'Any notes? (optional)' },
  ],
  discord_staff: [
    { key: 'discord', label: 'Discord Username and User ID' }, { key: 'why', label: 'Why do you want to become Discord Staff?' },
    { key: 'standout', label: 'What sets you apart?' }, { key: 'history', label: 'Prior moderation history? (Yes/No)' },
    { key: 'argument', label: 'How would you handle a major argument?' }, { key: 'notes', label: 'Experience or notes (optional)' },
  ],
  partnership_manager: [
    { key: 'discord', label: 'Discord Username and User ID' }, { key: 'why', label: 'Why become a Partnership Manager?' },
    { key: 'requirements', label: 'If a server does not meet our requirements, what would you do?' },
  ],
};
// Non-expiring imgbb direct links (Discord CDN attachment URLs are signed
// and expire - the old defaults broke application banners). Env overrides win.
const APPLICATION_RESULT_TOP = process.env.APPLICATION_RESULT_TOP_URL || 'https://i.ibb.co/wFRtRH4p/Arkansas-results.png';
const APPLICATION_TOP_BANNER = process.env.APPLICATION_TOP_BANNER_URL || 'https://cdn.discordapp.com/attachments/1459609025254527205/1576574950536515824/Arkansas-application.png?ex=6b0d6b57&is=6b0c19d7&hm=bebed77999d90ee0af350c05337eff9d5f8479bac8c5244783ce69b776b999c2&';
const FOOTER_BANNER_URL = process.env.FOOTER_BANNER_URL || 'https://i.ibb.co/m5zMgn6K/Arkansas-footer.png';

async function buildApplicationResultContainerApi({ approved, applicantId, reviewerId, typeLabel }) {
  const body = approved
    ? `# Application Results\n \nHello <@${applicantId}>, we would like to announce that you have **passed** your application for ${typeLabel}, you can see information below!\n\n> ### Information:\n- Applicant: <@${applicantId}>\n- Reviewed by: <@${reviewerId}>\n- Application type: ${typeLabel}\n\n-# Information: If you did not receive your roles within **24 hours** open a Directive ticket in  <#1459609015809085492>.\n `
    : `# Application Results\n \nHello <@${applicantId}>, we regret to announce that you have **failed** your application for ${typeLabel}, you can see information below!\n\n> ### Information:\n- Applicant: <@${applicantId}>\n- Reviewed by: <@${reviewerId}>\n- Application type: ${typeLabel}\n\n-# Information: If you think that this choice was false or a mistake was made please open a ticket in  <#1459609015809085492>.\n `;
  const top = await usableBannerUrl(APPLICATION_RESULT_TOP, 'Arkansas-results.png');
  const bottom = await usableBannerUrl(FOOTER_BANNER_URL, 'Arkansas-footer.png');
  const components = [];
  components.push(...galleryComp(top));
  if (top) components.push(sepComp(1));
  components.push({ type: 9, components: [{ type: 10, content: body }], accessory: { type: 2, custom_id: 'p_344170687637753858', label: approved ? 'Status: Passed' : 'Status: Failed', style: approved ? 3 : 4, disabled: true } });
  if (bottom) components.push(sepComp(1), ...galleryComp(bottom));
  return { type: 17, accent_color: approved ? 1306958 : 15799063, components };
}

async function buildSubmissionContainerApi(doc) {
  const typeInfo = APPLICATION_TYPES_API[doc.type] || { label: doc.type };
  const robloxAnswer = doc.answers?.roblox || '';
  const typedRobloxId = robloxAnswer.match(/\b\d{5,20}\b/)?.[0];
  const verifiedId = String(doc.verifiedRoblox?.robloxId || '');
  const robloxId = /^\d{5,20}$/.test(verifiedId) ? verifiedId : typedRobloxId;
  const robloxName = robloxId === verifiedId ? doc.verifiedRoblox?.username : null;
  const robloxLine = robloxId
    ? `${robloxName ? `**${robloxName}** · ` : ''}[Roblox profile](https://www.roblox.com/users/${robloxId}/profile) · ID \`${robloxId}\`${robloxName ? ' · **Verified**' : ''}`
    : 'Not provided';
  const components = [];
  const top = await usableBannerUrl(APPLICATION_TOP_BANNER, 'Arkansas-application.png');
  components.push(...galleryComp(top));
  components.push({ type: 10, content: `## New Application\n-# CC: <@&${HIGH_RANK_ROLE_ID_API}>\n<@${doc.applicantId}> has submitted a **${typeInfo.label}**. Review the answers below.\n\n### Application\n> Applicant: <@${doc.applicantId}>\n> Discord user ID: \`${doc.applicantId}\`\n> Roblox: ${robloxLine}\n\n**Application questions**` });
  const questions = APPLICATION_QUESTIONS_API[doc.type] || [];
  const answerBlocks = questions.map((q, idx) => `**${idx + 1}. ${q.prompt || q.label}**\n${doc.answers?.[q.key] || '*No answer provided*'}`);
  for (let i = 0; i < answerBlocks.length; i += 3) components.push({ type: 10, content: answerBlocks.slice(i, i + 3).join('\n\n') });
  const reviewed = doc.status === 'reviewed';
  const decisionLabel = doc.decision === 'approved' ? 'Approved' : doc.decision === 'denied' ? 'Denied' : 'Reviewed';
  const buttons = reviewed
    ? [{ type: 2, custom_id: `application_review_status_${doc._id}`, label: decisionLabel, style: doc.decision === 'approved' ? 3 : doc.decision === 'denied' ? 4 : 2, disabled: true }]
    : [
        { type: 2, custom_id: `application_review_pass_${doc._id}`, label: 'Pass', emoji: { id: '1515840419848786012', name: 'check_mark' }, style: 3, disabled: doc.status !== 'submitted' },
        { type: 2, custom_id: `application_review_fail_${doc._id}`, label: 'Fail', emoji: { id: '1515840442023805089', name: 'shield1' }, style: 4, disabled: doc.status !== 'submitted' },
      ];
  buttons.push({ type: 2, custom_id: `application_open_ticket_${doc._id}`, label: 'Open Ticket with Applicant', emoji: { id: '1515840433547116685', name: 'id_card' }, style: 2, disabled: !!doc.ticketId });
  components.push({ type: 1, components: buttons });
  components.push(sepComp(1));
  components.push({ type: 10, content: `-# Application ID: \`${doc._id}\` · AI screening: **${doc.screening?.decision || 'review'}**` });
  const bottom = await usableBannerUrl(FOOTER_BANNER_URL, 'Arkansas-footer.png');
  components.push(...galleryComp(bottom));
  return { type: 17, components };
}

app.get('/api/highranks/overview', requireRole(STAFF_ROLES), requireHighRank, async (req, res) => {
  try {
    const canSeeDirective = MGMT_ROLES.includes(req.role);
    const hiddenDirective = canSeeDirective ? {} : { typeKey: { $ne: 'directive' } };
    const startOfToday = new Date(); startOfToday.setHours(0, 0, 0, 0);
    const [pendingApps, openTickets, pendingTickets, openedToday, closedToday, feedback, activeInfractions, highRankStaff] = await Promise.all([
      ApplicationSubmission.countDocuments({ guildId: GUILD_ID, status: 'submitted' }).catch(() => 0),
      Ticket.countDocuments({ guildId: GUILD_ID, ...hiddenDirective, status: { $in: ['open', 'claimed', 'pending'] } }).catch(() => 0),
      Ticket.countDocuments({ guildId: GUILD_ID, ...hiddenDirective, status: 'pending' }).catch(() => 0),
      Ticket.countDocuments({ guildId: GUILD_ID, ...hiddenDirective, createdAt: { $gte: startOfToday } }).catch(() => 0),
      Ticket.countDocuments({ guildId: GUILD_ID, ...hiddenDirective, status: 'closed', closedAt: { $gte: startOfToday } }).catch(() => 0),
      StaffFeedback.find({}).select("staffId rating timestamp").lean().catch(() => []),
      StaffInfraction.countDocuments({ guildId: GUILD_ID, status: { $in: ['active', 'pending'] } }).catch(() => 0),
      (async () => {
        // Count members at or above the High Rank position straight from Discord.
        const roles = await getGuildRolesCached().catch(() => []);
        const target = roles.find((r) => r.id === HIGH_RANK_ROLE_ID_API);
        if (!target) return null;
        const r = await fetch(`${DISCORD_API}/guilds/${GUILD_ID}/members?limit=1000`, { headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` } }).catch(() => null);
        if (!r || !r.ok) return null;
        const members = await r.json().catch(() => []);
        const pos = new Map(roles.map((x) => [x.id, x.position || 0]));
        return members.filter((m) => !m.user.bot && (m.roles || []).some((id) => (pos.get(id) ?? -1) >= target.position)).length;
      })().catch(() => null),
    ]);
    // Flagged = 3+ ratings in 30 days averaging 2.5 or lower (same rule as the feedback tab).
    const cut = Date.now() - 30 * 24 * 60 * 60 * 1000;
    const byUser = new Map();
    for (const f of feedback) {
      if (!f.staffId || !f.rating) continue;
      const e = byUser.get(f.staffId) || { sum: 0, n: 0, all: 0 };
      e.all++;
      if (f.timestamp && new Date(f.timestamp).getTime() >= cut) { e.sum += f.rating; e.n++; }
      byUser.set(f.staffId, e);
    }
    const flaggedCount = [...byUser.values()].filter((e) => e.n >= 3 && e.sum / e.n <= 2.5).length;
    res.json({
      pendingApplications: pendingApps,
      tickets: { openNow: openTickets, pending: pendingTickets, openedToday, closedToday },
      feedback: { flagged: flaggedCount, totalRatings: feedback.length, staffRated: byUser.size },
      infractions: { active: activeInfractions },
      highRankStaff,
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/highranks/applications', requireRole(STAFF_ROLES), requireHighRank, async (req, res) => {
  try {
    const view = req.query.view === 'recent' ? 'recent' : 'pending';
    const docs = view === 'pending'
      ? await ApplicationSubmission.find({ guildId: GUILD_ID, status: 'submitted' }).sort({ submittedAt: 1 }).limit(50).lean()
      : await ApplicationSubmission.find({ guildId: GUILD_ID, status: 'reviewed' }).sort({ reviewedAt: -1 }).limit(20).lean();
    const cache = new Map();
    const out = [];
    for (const d of docs) {
      out.push({
        id: String(d._id), type: d.type, typeLabel: APPLICATION_TYPES_API[d.type]?.label || d.type,
        applicantId: d.applicantId, applicantName: await discordUsername(d.applicantId, cache),
        answers: d.answers || {}, screening: d.screening || null,
        status: d.status, decision: d.decision || null, reviewerId: d.reviewerId || null,
        reviewReason: d.reviewReason || null, submittedAt: d.submittedAt || d.createdAt || null, reviewedAt: d.reviewedAt || null,
        verifiedRoblox: d.verifiedRoblox || null,
      });
    }
    res.json({ applications: out });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/highranks/applications/:id/decide', requireRole(STAFF_ROLES), requireHighRank, async (req, res) => {
  try {
    const decision = req.body?.decision === 'approve' ? 'approved' : req.body?.decision === 'deny' ? 'denied' : null;
    if (!decision) return res.status(400).json({ error: 'decision must be "approve" or "deny".' });
    const approved = decision === 'approved';
    const reason = approved ? 'Passed application.' : String(req.body?.reason || '').trim().slice(0, 500);
    if (!approved && reason.length < 3) return res.status(400).json({ error: 'A denial reason (3-500 characters) is required.' });
    const claimed = await ApplicationSubmission.findOneAndUpdate(
      { _id: req.params.id, guildId: GUILD_ID, status: 'submitted' },
      { $set: { status: 'processing' } }, { new: true },
    ).lean().catch(() => null);
    if (!claimed) return res.status(409).json({ error: 'This application has already been reviewed or is unavailable.' });
    const revert = () => ApplicationSubmission.updateOne({ _id: claimed._id }, { $set: { status: 'submitted' } }).catch(() => null);
    const typeInfo = APPLICATION_TYPES_API[claimed.type];
    if (!typeInfo) { await revert(); return res.status(400).json({ error: 'Unknown application type.' }); }
    try {
      if (approved) {
        const blacklist = await StaffBlacklist.findOne({ guildId: GUILD_ID, discordId: claimed.applicantId, active: true }).lean().catch(() => null);
        if (blacklist) { await revert(); return res.status(400).json({ error: `This applicant is blacklisted from staff applications (Case #${blacklist.caseNumber || 'unknown'}).` }); }
        const member = await discordRest('GET', `/guilds/${GUILD_ID}/members/${claimed.applicantId}`).catch(() => null);
        if (!member) { await revert(); return res.status(400).json({ error: 'Applicant is no longer in the server; no roles were assigned.' }); }
        const guildRoles = await getGuildRolesCached();
        const roleById = new Map(guildRoles.map((r) => [r.id, r]));
        const botId = (await discordRest('GET', '/users/@me').catch(() => null))?.id;
        const botMember = botId ? await discordRest('GET', `/guilds/${GUILD_ID}/members/${botId}`).catch(() => null) : null;
        const botHighest = botMember ? Math.max(0, ...(botMember.roles || []).map((id) => roleById.get(id)?.position || 0)) : 0;
        const assignable = typeInfo.roleIds.filter((id) => roleById.has(id) && roleById.get(id).position < botHighest);
        if (assignable.length !== typeInfo.roleIds.length) { await revert(); return res.status(400).json({ error: 'One or more application roles are missing or above the bot role. No result was applied.' }); }
        await discordRest('PATCH', `/guilds/${GUILD_ID}/members/${claimed.applicantId}`, { roles: [...new Set([...(member.roles || []), ...assignable])] });
      }
      const resultContainer = await buildApplicationResultContainerApi({ approved, applicantId: claimed.applicantId, reviewerId: req.userId, typeLabel: typeInfo.label });
      const _resultPrep = await prepareBannerFiles([resultContainer]);
      const posted = await sendChannelMessage(APPLICATION_RESULT_CHANNEL_ID, { components: _resultPrep.components, files: _resultPrep.files, mentionUsers: [...new Set([claimed.applicantId, req.userId])] }).catch(() => null);
      if (!posted?.id) throw new Error(`Application results channel ${APPLICATION_RESULT_CHANNEL_ID} is unavailable.`);
      const guildName = (await discordRest('GET', `/guilds/${GUILD_ID}`).catch(() => null))?.name || 'AKSRP';
      const text = approved
        ? `Congratulations! Your **${typeInfo.label}** for **${guildName}** has been approved.`
        : `Your **${typeInfo.label}** for **${guildName}** was not approved at this time.`;
      const dmText = `# ${approved ? '<a:checkmark:1482036290022015014>' : '<a:xmark:1482372774684000306>'} Application ${approved ? 'Approved' : 'Denied'}\n${text}\n> Reviewed by: <@${req.userId}>\n> Reason: ${reason || 'No reason provided.'}`;
      await sendDM(claimed.applicantId, { components: [{ type: 17, components: [{ type: 10, content: dmText }] }] }).catch(() => null);
    } catch (err) {
      await revert();
      return res.status(500).json({ error: err.message });
    }
    await ApplicationSubmission.updateOne({ _id: claimed._id }, { $set: { status: 'reviewed', decision, reviewerId: req.userId, reviewReason: reason, reviewedAt: new Date() } }).catch(() => null);
    let editWarning = null;
    try {
      if (claimed.reviewChannelId && claimed.reviewMessageId) {
        const submissionContainer = await buildSubmissionContainerApi({ ...claimed, status: 'reviewed', decision });
        await editChannelMessage(claimed.reviewChannelId, claimed.reviewMessageId, { components: [submissionContainer] });
      }
    } catch (e) { editWarning = e.message; }
    await writeAudit(req.userId, approved ? 'application.approve' : 'application.deny', 'application', String(claimed._id), { type: claimed.type, applicantId: claimed.applicantId, reason });
    res.json({ success: true, decision, editWarning });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── HIGH RANKS: TICKET OVERVIEW (all tickets, read-only) ───
app.get('/api/highranks/tickets/overview', requireRole(STAFF_ROLES), requireHighRank, async (req, res) => {
  try {
    const status = String(req.query.status || '');
    const type = String(req.query.type || '');
    const q = String(req.query.q || '').trim();
    const limit = Math.min(100, Math.max(1, parseInt(req.query.limit, 10) || 50));
    // Directive tickets are leadership-only - High Ranks (non-management)
    // must never see them in this overview, including in the stat counts.
    const canSeeDirective = MGMT_ROLES.includes(req.role);
    const hiddenDirective = canSeeDirective ? {} : { typeKey: { $ne: 'directive' } };
    const filter = { guildId: GUILD_ID, ...hiddenDirective };
    if (['open', 'claimed', 'pending', 'closed'].includes(status)) filter.status = status;
    if (type && !(type === 'directive' && !canSeeDirective)) filter.typeKey = type;
    else if (type === 'directive' && !canSeeDirective) filter.typeKey = '__hidden__';
    if (q) {
      const or = [{ openerUsername: new RegExp(escapeRegExp(q), 'i') }, { openerId: q }];
      if (/^\d+$/.test(q)) or.push({ ticketNumber: parseInt(q, 10) });
      filter.$or = or;
    }
    const startOfToday = new Date(); startOfToday.setHours(0, 0, 0, 0);
    const [tickets, total, openCount, pendingCount, closedToday, openedToday] = await Promise.all([
      Ticket.find(filter).sort({ createdAt: -1 }).limit(limit).lean(),
      Ticket.countDocuments(filter),
      Ticket.countDocuments({ guildId: GUILD_ID, ...hiddenDirective, status: { $in: ['open', 'claimed', 'pending'] } }),
      Ticket.countDocuments({ guildId: GUILD_ID, ...hiddenDirective, status: 'pending' }),
      Ticket.countDocuments({ guildId: GUILD_ID, ...hiddenDirective, status: 'closed', closedAt: { $gte: startOfToday } }),
      Ticket.countDocuments({ guildId: GUILD_ID, ...hiddenDirective, createdAt: { $gte: startOfToday } }),
    ]);
    res.json({ tickets, total, stats: { openNow: openCount, pending: pendingCount, closedToday, openedToday } });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── SUGGESTIONS BOARD (same Suggestion collection + Discord posts as /suggest) ───
const SUGGESTIONS_CHANNEL_ID_API = '1459609016043835403';
const SUGGESTION_TOP_BANNER_URL = process.env.SUGGESTION_BANNER_TOP_URL || 'https://cdn.discordapp.com/attachments/1459609025254527205/1576574951757189180/Arkansas-innovation.png?ex=6b0d6b57&is=6b0c19d7&hm=b73edeb03e428d23482613c8b02e04dffdeefde23fc78552a2720df9412b9bc5&';
async function suggestionContainerApi(sg) {
  const statusLabel = sg.status === 'approved'
    ? '<a:checkmark:1482036290022015014> **Approved**'
    : sg.status === 'denied'
      ? '<a:xmark:1482372774684000306> **Denied**'
      : '<:hazard:1516053028258451456> **Pending Review**';
  const up = (sg.upvotes || []).length, down = (sg.downvotes || []).length;
  const topBanner = await usableBannerUrl(SUGGESTION_TOP_BANNER_URL, 'Arkansas-innovation.png').catch(() => null);
  const bottomBanner = await usableBannerUrl(FOOTER_BANNER_URL, 'Arkansas-footer.png').catch(() => null);
  const components = [
    ...(topBanner ? [{ type: 12, items: [{ media: { url: topBanner } }] }, sepComp(1)] : []),
    { type: 10, content: `# <:directive:1516048006699548794> New Suggestion` },
    { type: 10, content: `> **<:members:1509563971190001764> Suggested By:** <@${sg.userId}>\n> **<:folder:1509564562322751719> Suggestion ID:** \`${sg.suggestionId}\`\n> **Status:** ${statusLabel}` },
    sepComp(1),
    { type: 10, content: sg.content },
    sepComp(1),
    { type: 10, content: `**<:dot:1515840430938259588> Upvotes:** \`${up}\`    **<:dot:1515840430938259588> Downvotes:** \`${down}\`` },
  ];
  if (sg.status !== 'pending' && sg.actionedBy) {
    components.push({ type: 10, content: `**<:staff:1535976101682090005> ${sg.status === 'approved' ? 'Approved' : 'Denied'} By:** <@${sg.actionedBy}>${sg.actionReason ? `\n**Reason:** ${sg.actionReason}` : ''}` });
  }
  components.push(sepComp(1));
  components.push({ type: 1, components: [
    { type: 2, custom_id: `suggestion_vote_up_${sg.suggestionId}`, label: `Upvote (${up})`, style: 3, disabled: sg.status !== 'pending' },
    { type: 2, custom_id: `suggestion_vote_down_${sg.suggestionId}`, label: `Downvote (${down})`, style: 4, disabled: sg.status !== 'pending' },
  ] });
  if (bottomBanner) components.push(sepComp(1), { type: 12, items: [{ media: { url: bottomBanner } }] });
  return { type: 17, components };
}
app.get('/api/suggestions', requireMember(), async (req, res) => {
  try {
    const docs = await Suggestion.find({ guildId: { $in: [GUILD_ID, null] } }).sort({ timestamp: -1 }).limit(50).lean().catch(() => []);
    const uniqIds = [...new Set(docs.map((d) => String(d.userId || '')).filter((id) => /^\d{17,20}$/.test(id)))];
    for (let i = 0; i < uniqIds.length; i += 25) {
      await Promise.all(uniqIds.slice(i, i + 25).map((id) => discordUsernameFor(id))).catch(() => null);
    }
    const out = [];
    for (const d of docs) {
      const up = d.upvotes || [], down = d.downvotes || [];
      out.push({
        suggestionId: d.suggestionId || d.sugId || String(d._id), userId: d.userId, username: _discordNameCache.get(String(d.userId)) || null,
        content: d.content, status: d.status, upvotes: up.length, downvotes: down.length,
        myVote: up.includes(req.userId) ? 'up' : down.includes(req.userId) ? 'down' : null,
        actionedBy: d.actionedBy || null, actionReason: d.actionReason || null,
        timestamp: d.timestamp || d.createdAt || null,
      });
    }
    res.json({ suggestions: out });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/suggestions', requireMember(), async (req, res) => {
  try {
    const content = String(req.body?.content || '').trim().slice(0, 2000);
    if (content.length < 10) return res.status(400).json({ error: 'Suggestion is too short (minimum 10 characters).' });
    const suggestionId = `SUGG-${Date.now().toString(36).toUpperCase()}`;
    // The bot's Suggestion schema has `sugId` required+unique (= suggestionId)
    // and a unique index on it in the shared collection - omitting it made
    // every web create fail with a duplicate-key error AFTER the Discord
    // message had already posted (sent, but never saved to the panel).
    // Save FIRST, then post, then persist the message ids.
    const data = { suggestionId, sugId: suggestionId, userId: req.userId, content, status: 'pending', upvotes: [], downvotes: [], guildId: GUILD_ID, timestamp: new Date() };
    let saved;
    try { saved = await Suggestion.create(data); }
    catch (e) { console.error('[Suggestions] create failed:', e.message); return res.status(500).json({ error: 'Database error saving the suggestion. Try again shortly.' }); }
    const container = await suggestionContainerApi({ ...data, _id: saved._id });
    const prep = await prepareBannerFiles([container]).catch(() => null);
    const sent = await sendChannelMessage(SUGGESTIONS_CHANNEL_ID_API, prep ? { components: prep.components, files: prep.files } : { components: [container] }).catch(() => null);
    if (!sent?.id) { await Suggestion.deleteOne({ _id: saved._id }).catch(() => null); return res.status(502).json({ error: 'Could not post the suggestion to Discord. Try again shortly.' }); }
    await persistFields(Suggestion, saved, { messageId: sent.id, channelId: sent.channel_id || SUGGESTIONS_CHANNEL_ID_API }).catch(() => null);
    await writeAudit(req.userId, 'suggestion.create', 'suggestion', suggestionId, {});
    res.status(201).json({ success: true, suggestionId });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// Bot-created suggestions carry `sugId` (sometimes without `suggestionId`);
// accept either id (or the Mongo _id) so web vote/decide/delete work on them.
async function findSuggestionByAnyId(id) {
  const v = String(id || '').trim();
  if (!v || v === 'undefined' || v === 'null') return null;
  let sg = await Suggestion.findOne({ suggestionId: v }).catch(() => null);
  if (!sg) sg = await Suggestion.findOne({ sugId: v }).catch(() => null);
  if (!sg && /^[0-9a-fA-F]{24}$/.test(v)) sg = await Suggestion.findById(v).catch(() => null);
  return sg;
}
app.post('/api/suggestions/:id/vote', requireMember(), async (req, res) => {
  try {
    const direction = req.body?.vote === 'down' ? 'down' : req.body?.vote === 'up' ? 'up' : null;
    if (!direction) return res.status(400).json({ error: 'vote must be "up" or "down".' });
    const sg = await findSuggestionByAnyId(req.params.id);
    if (!sg) return res.status(404).json({ error: 'Suggestion not found.' });
    if (sg.status !== 'pending') return res.status(400).json({ error: 'Voting is closed on this suggestion.' });
    const uid = req.userId;
    sg.upvotes = sg.upvotes || []; sg.downvotes = sg.downvotes || [];
    const isUp = direction === 'up';
    const already = isUp ? sg.upvotes.includes(uid) : sg.downvotes.includes(uid);
    if (already) {
      if (isUp) sg.upvotes = sg.upvotes.filter((x) => x !== uid); else sg.downvotes = sg.downvotes.filter((x) => x !== uid);
    } else if (isUp) { sg.upvotes.push(uid); sg.downvotes = sg.downvotes.filter((x) => x !== uid); }
    else { sg.downvotes.push(uid); sg.upvotes = sg.upvotes.filter((x) => x !== uid); }
    await persistFields(Suggestion, sg, { upvotes: sg.upvotes, downvotes: sg.downvotes });
    if (sg.channelId && sg.messageId) {
      await editChannelMessage(sg.channelId, sg.messageId, { components: [await suggestionContainerApi(sg.toObject())] }).catch(() => null);
    }
    res.json({ success: true, upvotes: sg.upvotes.length, downvotes: sg.downvotes.length, myVote: sg.upvotes.includes(uid) ? 'up' : sg.downvotes.includes(uid) ? 'down' : null });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/suggestions/:id/decide', requireRole(['ownership']), async (req, res) => {
  try {
    const decision = req.body?.decision === 'approved' ? 'approved' : req.body?.decision === 'denied' ? 'denied' : null;
    if (!decision) return res.status(400).json({ error: 'decision must be "approved" or "denied".' });
    const sg = await findSuggestionByAnyId(req.params.id);
    if (!sg) return res.status(404).json({ error: 'Suggestion not found.' });
    await persistFields(Suggestion, sg, { status: decision, actionedBy: req.userId, actionReason: String(req.body?.reason || '').trim().slice(0, 500) || null });
    if (sg.channelId && sg.messageId) {
      await editChannelMessage(sg.channelId, sg.messageId, { components: [await suggestionContainerApi(sg.toObject())] }).catch(() => null);
    }
    await writeAudit(req.userId, 'suggestion.decide', 'suggestion', sg.suggestionId, { decision, reason: sg.actionReason });
    res.json({ success: true, suggestionId: sg.suggestionId, status: sg.status });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.delete('/api/suggestions/:id', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const sg = await findSuggestionByAnyId(req.params.id);
    if (!sg) return res.status(404).json({ error: 'Suggestion not found.' });
    const suggestionId = sg.suggestionId || sg.sugId || String(sg._id);
    await Suggestion.deleteOne({ _id: sg._id });
    let discordDeleted = false;
    if (sg.channelId && sg.messageId) {
      try {
        await discordRest('DELETE', `/channels/${sg.channelId}/messages/${sg.messageId}`);
        discordDeleted = true;
      } catch (e) { console.error('[Suggestions] Discord message delete failed:', e.message); }
    }
    await writeAudit(req.userId, 'suggestion.delete', 'suggestion', suggestionId, { discordDeleted, status: sg.status });
    res.json({ success: true, suggestionId, discordDeleted });
  } catch (err) { res.status(500).json({ error: err.message }); }
});


// ─── CAD warrants + record checks + flags ───
const CadWarrant = mongoose.model('CadWarrant', new mongoose.Schema({}, { strict: false }));
// Real LEO BOLOs issued in-character through CAD. Deliberately separate
// from ErlcPunishment 'bolo' records - those are STAFF punishments
// (Staff Tools BOLO requests) and must never surface in CAD/MDT record
// checks. CAD only ever reads CadBolo here.
const CadBolo = mongoose.model('CadBolo', new mongoose.Schema({}, { strict: false }));
async function cadResolveBoloIssuer(req) {
  const tok = req.headers['x-cad-token'];
  if (tok) {
    try {
      const p = jwt.verify(tok, process.env.JWT_SECRET);
      if (p.type === 'cad') {
        const ch = await CadCharacter.findOne({ _id: p.cid, guildId: GUILD_ID }).lean().catch(() => null);
        if (ch) return ch;
      }
    } catch {}
  }
  return CadCharacter.findOne({ guildId: GUILD_ID, discordId: req.userId, division: 'le' }).lean().catch(() => null);
}
app.post('/api/cad/bolos', requireMember(), async (req, res) => {
  try {
    if (!(await cadBoardAuthority(req, 'le'))) return res.status(403).json({ error: 'Only Law Enforcement CAD users can issue BOLOs.' });
    const issuerChar = await cadResolveBoloIssuer(req);
    if (req.headers['x-cad-token'] && issuerChar && issuerChar.division !== 'le') return res.status(403).json({ error: 'Only LEO units can issue BOLOs.' });
    const subjectName = cadStripMentions(req.body?.subjectName).slice(0, 80);
    if (!subjectName) return res.status(400).json({ error: 'Subject name (Roblox username) is required.' });
    const reason = cadStripMentions(req.body?.reason).slice(0, 500);
    const b = await CadBolo.create({
      guildId: GUILD_ID, division: 'le', subjectName, reason: reason || null, status: 'active',
      issuedById: req.userId, issuedByCharacterId: issuerChar ? String(issuerChar._id) : null,
      issuedByCallsign: issuerChar?.callsign || null,
      issuedByName: issuerChar ? `${issuerChar.callsign} · ${issuerChar.name}` : await cadResolveName(req.userId),
      createdAt: new Date(), updatedAt: new Date(),
    });
    await writeAudit(req.userId, 'cad.bolo_issue', 'cad_bolo', String(b._id), { subjectName });
    res.status(201).json({ success: true, bolo: b.toObject() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/cad/bolos', requireMember(), async (req, res) => {
  try {
    if (!(await cadBoardAuthority(req, 'le'))) return res.status(403).json({ error: 'No access to the LEO board.' });
    const statusQ = String(req.query.status || 'active');
    const filter = statusQ === 'history' ? { status: { $in: ['active', 'cleared'] } } : { status: 'active' };
    const rows = await CadBolo.find({ guildId: GUILD_ID, division: 'le', ...filter }).sort({ createdAt: -1 }).limit(100).lean();
    res.json({ bolos: rows });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/cad/bolos/:id', requireMember(), async (req, res) => {
  try {
    const b = await CadBolo.findOne({ _id: req.params.id, guildId: GUILD_ID });
    if (!b) return res.status(404).json({ error: 'BOLO not found.' });
    const status = String(req.body?.status || '');
    if (!['active', 'cleared'].includes(status)) return res.status(400).json({ error: 'Invalid status.' });
    const heads = await cadHeadsMap();
    const isIssuer = b.issuedById === req.userId || (!!b.issuedByCharacterId && (await CadCharacter.countDocuments({ _id: b.issuedByCharacterId, guildId: GUILD_ID, discordId: req.userId }).catch(() => 0)) > 0);
    const allowed = isIssuer || heads['le'] === req.userId || await cadIsMgmt(req) || await cadIsDispatcherOf(req, 'le');
    if (!allowed) return res.status(403).json({ error: 'Only the issuing unit, LEO command, dispatch or management can change this BOLO.' });
    const fields = { status, updatedAt: new Date() };
    if (status === 'cleared') { fields.clearedById = req.userId; fields.clearedAt = new Date(); }
    else { fields.clearedById = null; fields.clearedAt = null; }
    await CadBolo.updateOne({ _id: b._id }, { $set: fields });
    await writeAudit(req.userId, 'cad.bolo_status', 'cad_bolo', String(b._id), { status });
    res.json({ success: true, bolo: await CadBolo.findById(b._id).lean() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
const WARRANT_EXPIRY_DAYS = Math.max(1, Number(process.env.WARRANT_EXPIRY_DAYS || 14));
const warrantExpiryDate = () => new Date(Date.now() + WARRANT_EXPIRY_DAYS * 86400000);
async function cadBoardAuthority(req, division) {
  if (await cadIsMgmt(req)) return true;
  const heads = await cadHeadsMap();
  if (heads[division] === req.userId) return true;
  if (await cadIsDispatcherOf(req, division)) return true;
  return cadHasDivisionRole(req.userId, division);
}
app.post('/api/cad/warrants', requireMember(), async (req, res) => {
  try {
    const division = String(req.body?.division || 'le');
    if (!CAD_DIVISIONS.includes(division) || division === 'civ') return res.status(400).json({ error: 'Warrants are issued from a department board.' });
    if (!(await cadBoardAuthority(req, division))) return res.status(403).json({ error: 'No access to this board.' });
    const subjectName = String(req.body?.subjectName || '').trim().slice(0, 80);
    if (!subjectName) return res.status(400).json({ error: 'Subject name is required.' });
    const warrantType = String(req.body?.warrantType || "arrest").trim().slice(0, 40);
    const headsNow = await cadHeadsMap().catch(() => ({}));
    const directSign = (await cadIsMgmt(req)) || headsNow[division] === req.userId;
    const w = await CadWarrant.create({ guildId: GUILD_ID, division, subjectName, warrantType, reason: String(req.body?.reason || '').trim().slice(0, 500), status: directSign ? 'active' : 'requested', signedById: directSign ? req.userId : null, signedByName: directSign ? (req.cadChar ? `${req.cadChar.callsign} · ${req.cadChar.name}` : null) : null, signedAt: directSign ? new Date() : null, expiresAt: directSign ? warrantExpiryDate() : null, issuedById: req.userId, issuedByName: req.cadChar ? `${req.cadChar.callsign} · ${req.cadChar.name}` : null, createdAt: new Date(), updatedAt: new Date() });
    res.status(201).json({ success: true, warrant: w.toObject() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/cad/warrants', requireMember(), async (req, res) => {
  try {
    const division = String(req.query.division || 'le');
    if (!(await cadBoardAuthority(req, division))) return res.status(403).json({ error: 'No access to this board.' });
    const statusQ = String(req.query.status || 'active');
    const filter = statusQ === 'history' ? { status: { $in: ['active', 'denied', 'expired'] }, signedById: { $exists: true, $ne: null } } : { status: 'active' };
    const rows = await CadWarrant.find({ guildId: GUILD_ID, division, ...filter }).sort(statusQ === 'history' ? { signedAt: -1 } : { createdAt: -1 }).limit(100).lean();
    res.json({ warrants: rows });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.delete("/api/cad/warrants/:id", requireMember(), async (req, res) => {
  try {
    const w = await CadWarrant.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!w) return res.status(404).json({ error: "Warrant not found." });
    if (!(await cadBoardAuthority(req, w.division))) return res.status(403).json({ error: "No access to this board." });
    await CadWarrant.updateOne({ _id: w._id }, { $set: { status: "cleared", clearedById: req.userId, clearedAt: new Date() } });
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post("/api/cad/warrants/:id/serve", requireMember(), async (req, res) => {
  try {
    const w = await CadWarrant.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!w) return res.status(404).json({ error: "Warrant not found." });
    if (!(await cadBoardAuthority(req, w.division))) return res.status(403).json({ error: "No access to this board." });
    if (w.status !== "active") return res.status(400).json({ error: "Warrant is not active." });
    await CadWarrant.updateOne({ _id: w._id }, { $set: { status: "served", servedById: req.userId, servedAt: new Date() } });
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/cad/flags', requireMember(), async (req, res) => {
  try {
    const division = String(req.query.division || 'le');
    if (!(await cadBoardAuthority(req, division))) return res.status(403).json({ error: 'No access to this board.' });
    const [warrants, bolos] = await Promise.all([
      CadWarrant.find({ guildId: GUILD_ID, division, status: 'active' }).sort({ createdAt: -1 }).limit(200).lean().catch(() => []),
      CadBolo.find({ guildId: GUILD_ID, division: 'le', status: 'active' }).sort({ createdAt: -1 }).limit(200).lean().catch(() => []),
    ]);
    res.json({ warrants: warrants.map((w) => ({ subjectName: w.subjectName, reason: w.reason, _id: String(w._id), createdAt: w.createdAt || null, expiresAt: w.expiresAt || null, hearingAt: w.hearingAt || null })), bolos: bolos.map((b) => ({ _id: String(b._id), name: b.subjectName, reason: b.reason, createdAt: b.createdAt || null, issuedByCallsign: b.issuedByCallsign || null, issuedByName: b.issuedByName || null })) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// Resolve Roblox usernames to Discord IDs via bot Verification
// (username → robloxId → discordId, or web-linked robloxUsername) so
// CAD record checks can find the duty/civilian characters belonging
// to a Roblox account even when the character record itself has no
// robloxUsername stored (typical for duty characters).
async function cadOwnersToDiscordIds(ownerNames) {
  const names = [...new Set((ownerNames || []).map((n) => String(n || '').trim()).filter(Boolean))];
  if (!names.length) return [];
  const ids = new Set();
  try {
    const byName = await robloxIdsForUsernames(names).catch(() => null);
    const or = [{ robloxUsername: new RegExp(names.map((n) => escapeRegExp(n)).join('|'), 'i') }];
    const robloxIds = names.map((n) => byName?.get(n.toLowerCase())).filter(Boolean);
    if (robloxIds.length) or.push({ robloxId: { $in: robloxIds } });
    const vers = await Verification.find({ $or: or }).select('discordId').lean().catch(() => []);
    for (const v of vers) if (v.discordId) ids.add(String(v.discordId));
  } catch {}
  return [...ids];
}
// Merge record-check characters that belong to one Discord identity
// (a department character + its linked civilian mirror) into a single
// entry so the MDT doesn't show the same person twice. The civilian
// character is primary (its licenses are authoritative); every
// character's division/callsign rides along in `characters`, records
// (name-paths are identical by construction) merge de-duplicated.
function cadGroupCheckCharacters(list) {
  const groups = new Map();
  for (const c of list || []) {
    const key = c.discordId ? `id:${c.discordId}` : `name:${String(c.name || '').toLowerCase()}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(c);
  }
  const out = [];
  for (const chars of groups.values()) {
    if (chars.length === 1) {
      out.push({ ...chars[0], divisions: [chars[0].division], characters: [{ division: chars[0].division, callsign: chars[0].callsign, isMirror: !!chars[0].isMirror }] });
      continue;
    }
    const primary = chars.find((c) => c.division === 'civ') || chars[0];
    const merged = { ...primary };
    merged.divisions = CAD_DIVISIONS.filter((d) => chars.some((c) => c.division === d));
    merged.characters = chars.map((c) => ({ division: c.division, callsign: c.callsign, isMirror: !!c.isMirror }));
    if (merged.records) {
      const seen = new Set();
      const mergedRec = {};
      for (const k of ['warrants', 'bolos', 'bans', 'sentences', 'calls']) {
        mergedRec[k] = [];
        for (const c of chars) {
          for (const r of c.records?.[k] || []) {
            const sig = `${r.subjectName || r.name || ''}|${r.reason || r.charge || ''}|${r.createdAt || ''}`;
            if (seen.has(k + sig)) continue;
            seen.add(k + sig);
            mergedRec[k].push(r);
          }
        }
      }
      merged.records = mergedRec;
    }
    out.push(merged);
  }
  return out;
}

app.get('/api/cad/check', requireMember(), async (req, res) => {
  try {
    const division = String(req.query.division || 'le');
    const q = String(req.query.q || '').trim().slice(0, 80);
    const plateQ = String(req.query.plate || '').trim().slice(0, 20);
    if (!q && !plateQ) return res.status(400).json({ error: 'Enter a name, callsign, Roblox username or license plate to check.' });
    if (!(await cadBoardAuthority(req, division))) return res.status(403).json({ error: 'No access to this board.' });
    if (plateQ) {
      const key = cadPlateKey(plateQ);
      if (!key) return res.status(400).json({ error: 'Enter a license plate (e.g. ABC-123).' });
      const registryVehicle = await CadVehicle.findOne({ guildId: GUILD_ID, plateKey: key, status: { $ne: 'sold' } }).lean().catch(() => null);
      const vehicles = await fetchErlcVehicles().catch(() => null);
      if (!vehicles && !registryVehicle) return res.status(502).json({ error: 'Could not reach the ER:LC API to look up plates right now.' });
      const matches = (vehicles || []).filter((v) => { const n = cadPlateKey(v.plate); return n && (n === key || (key.length >= 4 && n.startsWith(key))); }).slice(0, 10);
      const owners = [...new Set(matches.map((v) => v.owner).filter(Boolean))];
      let ownerCharacters = [];
      if (owners.length) {
        const ownerRx = new RegExp(owners.map((o) => `^${escapeRegExp(o)}$`).join('|'), 'i');
        const rows = await CadCharacter.find({ guildId: GUILD_ID, $or: [{ robloxUsername: ownerRx }, { name: ownerRx }] }).limit(10).lean().catch(() => []);
        // Duty characters often have no robloxUsername stored - also match
        // via bot Verification (Roblox username → discordId → that
        // account's CAD characters, e.g. their John Smith duty character).
        const ownerDiscordIds = await cadOwnersToDiscordIds(owners);
        let linkedRows = [];
        if (ownerDiscordIds.length) {
          const seen = new Set(rows.map((r) => String(r._id)));
          linkedRows = (await CadCharacter.find({ guildId: GUILD_ID, discordId: { $in: ownerDiscordIds } }).limit(10).lean().catch(() => [])).filter((r) => !seen.has(String(r._id)));
        }
        const allRows = [...rows, ...linkedRows].slice(0, 10);
        // If the ER:LC vehicle owner has a CAD character (civilian or duty),
        // attach that character's records: active warrants, LEO BOLOs,
        // court sentences and recent calls involving them. Staff
        // punishments (incl. staff BOLOs/bans) are never shown in CAD.
        ownerCharacters = await Promise.all(allRows.map(async (c) => {
          const names = [...new Set([c.name, c.robloxUsername].filter(Boolean))];
          const nameRx = names.length ? new RegExp(names.map((n) => escapeRegExp(n)).join('|'), 'i') : null;
          const empty = { warrants: [], bolos: [], bans: [], sentences: [], calls: [], arrests: [] };
          const rec = nameRx ? await Promise.all([
            CadWarrant.find({ guildId: GUILD_ID, status: 'active', subjectName: nameRx }).limit(10).lean().catch(() => []),
            CadBolo.find({ guildId: GUILD_ID, status: 'active', subjectName: nameRx }).sort({ createdAt: -1 }).limit(10).lean().catch(() => []),
            CadSentence.find({ guildId: GUILD_ID, subjectName: nameRx }).sort({ createdAt: -1 }).limit(10).lean().catch(() => []),
            CadCall.find({ guildId: GUILD_ID, $or: [{ subjectName: nameRx }, { description: nameRx }] }).sort({ createdAt: -1 }).limit(8).lean().catch(() => []),
            CadArrest.find({ guildId: GUILD_ID, subjectName: nameRx }).sort({ createdAt: -1 }).limit(10).lean().catch(() => []),
          ]).then(([warrants, bolos, sentences, calls, arrests]) => ({
            warrants: warrants.map((w) => ({ subjectName: w.subjectName, reason: w.reason, division: w.division, issuedByName: w.issuedByName, createdAt: w.createdAt, expiresAt: w.expiresAt || null, hearingAt: w.hearingAt || null })),
            bolos: bolos.map((b) => ({ name: b.subjectName, reason: b.reason, status: b.status, issuedByCallsign: b.issuedByCallsign || null, issuedByName: b.issuedByName || null, createdAt: b.createdAt || null })),
            bans: [],
            sentences: sentences.map((s) => ({ subjectName: s.subjectName, charge: s.charge, status: s.status, durationMin: s.durationMin, createdAt: s.createdAt })),
            arrests: arrests.map((a) => ({ subjectName: a.subjectName, charge: a.charge, minutes: a.minutes || 0, arrestedByName: a.arrestedByName || null, mugshotUrl: a.mugshotUrl || null, createdAt: a.createdAt })),
            calls: calls.map((call) => ({ _id: String(call._id), type: call.type, status: call.status, division: call.division, location: call.location, subjectName: call.subjectName || '', createdAt: call.createdAt })),
          })).catch(() => empty) : empty;
          return {
            callsign: c.callsign, name: c.name, division: c.division, robloxUsername: c.robloxUsername || null,
            discordId: c.discordId || null, isMirror: !!c.isMirror, job: c.job || null,
            _id: String(c._id), confiscatedLicenses: confiscatedLicensesOf(c),
            licenses: { drivers: licValid(c, 'drivers'), firearms: licValid(c, 'firearms'), business: licValid(c, 'business'), watercraft: licValid(c, 'watercraft') },
            records: rec,
          };
        }));
        ownerCharacters = cadGroupCheckCharacters(ownerCharacters);
      }
      return res.json({ plateQuery: plateQ, vehicles: matches, ownerCharacters, owners, ownerMatched: ownerCharacters.length > 0, vehiclesTotal: vehicles ? vehicles.length : 0, registryVehicle: registryVehicle || null });
    }
    const rx = new RegExp(escapeRegExp(q), 'i');
    const [characters, bolos, warrants, calls, sentences, arrests] = await Promise.all([
      CadCharacter.find({ guildId: GUILD_ID, $or: [{ name: rx }, { callsign: rx }, { robloxUsername: rx }, { discordName: rx }] }).limit(10).lean().catch(() => []),
      CadBolo.find({ guildId: GUILD_ID, status: 'active', subjectName: rx }).sort({ createdAt: -1 }).limit(10).lean().catch(() => []),
      CadWarrant.find({ guildId: GUILD_ID, division, status: 'active', subjectName: rx }).limit(10).lean().catch(() => []),
      CadCall.find({ guildId: GUILD_ID, $or: [{ subjectName: rx }, { description: rx }] }).sort({ createdAt: -1 }).limit(25).lean().catch(() => []),
      CadSentence.find({ guildId: GUILD_ID, subjectName: rx }).sort({ createdAt: -1 }).limit(15).lean().catch(() => []),
      CadArrest.find({ guildId: GUILD_ID, subjectName: rx }).sort({ createdAt: -1 }).limit(15).lean().catch(() => []),
    ]);
    // Expand by Discord identity: a Roblox username query also finds
    // that account's CAD characters via bot Verification.
    let allChars = characters;
    try {
      const dids = await cadOwnersToDiscordIds([q]);
      if (dids.length) {
        const seen = new Set(characters.map((c) => String(c._id)));
        const extra = (await CadCharacter.find({ guildId: GUILD_ID, discordId: { $in: dids } }).limit(10).lean().catch(() => [])).filter((c) => !seen.has(String(c._id)));
        allChars = [...characters, ...extra].slice(0, 10);
      }
    } catch {}
    let arrestRows = arrests;
    try {
      const charDiscordIds = [...new Set(allChars.map((c) => c.discordId).filter(Boolean).map(String))];
      if (charDiscordIds.length) {
        const byDiscord = await CadArrest.find({ guildId: GUILD_ID, discordId: { $in: charDiscordIds } }).sort({ createdAt: -1 }).limit(15).lean().catch(() => []);
        const seenArrests = new Set(arrestRows.map((a) => String(a._id)));
        arrestRows = [...arrestRows, ...byDiscord.filter((a) => !seenArrests.has(String(a._id)))].sort((a, b) => new Date(b.createdAt || 0) - new Date(a.createdAt || 0)).slice(0, 15);
      }
    } catch {}
    // Fetch reports linked to the subject's calls
    let reportRows = [];
    try {
      const callIds = calls.map((c) => String(c._id));
      if (callIds.length) {
        reportRows = await CadCallReport.find({ guildId: GUILD_ID, callId: { $in: callIds } }).sort({ createdAt: -1 }).limit(20).lean().catch(() => []);
      }
    } catch {}
    res.json({
      characters: cadGroupCheckCharacters(allChars.map((c) => ({ _id: String(c._id), confiscatedLicenses: confiscatedLicensesOf(c), callsign: c.callsign, name: c.name, division: c.division, job: c.job || null, robloxUsername: c.robloxUsername || null, discordId: c.discordId, isMirror: !!c.isMirror, licenses: { drivers: licValid(c, 'drivers'), firearms: licValid(c, 'firearms'), business: licValid(c, 'business'), watercraft: licValid(c, 'watercraft') } }))),
      bolos: bolos.map((b) => ({ name: b.subjectName, reason: b.reason, status: b.status, issuedByCallsign: b.issuedByCallsign || null, issuedByName: b.issuedByName || null, createdAt: b.createdAt || null })),
      warrants: warrants.map((w) => ({ subjectName: w.subjectName, reason: w.reason, issuedByName: w.issuedByName, createdAt: w.createdAt })),
      calls: calls.map((c) => ({ _id: String(c._id), type: c.type, status: c.status, division: c.division, location: c.location, subjectName: c.subjectName || '', priority: c.priority || '', createdAt: c.createdAt })),
      sentences: sentences.map((s) => ({ subjectName: s.subjectName, charge: s.charge, status: s.status, durationMin: s.durationMin, createdAt: s.createdAt, releasedAt: s.releasedAt || null })),
      arrests: arrestRows.map((a) => ({ subjectName: a.subjectName, charge: a.charge, minutes: a.minutes || 0, arrestedByName: a.arrestedByName || null, mugshotUrl: a.mugshotUrl || null, createdAt: a.createdAt })),
      reports: reportRows.map((r) => ({ title: r.title, body: r.body, outcome: r.outcome || null, callsign: r.callsign || null, name: r.name || null, callType: r.callType || null, callLocation: r.callLocation || null, createdAt: r.createdAt })),
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── Live bodycam (WebRTC signaling relay stored in Mongo) ───
const CadLiveSession = mongoose.model('CadLiveSession', new mongoose.Schema({}, { strict: false }));
app.post('/api/cad/bodycam/live/start', requireMember(), cadAuth, async (req, res) => {
  try {
    const ch = req.cadChar;
    if (ch.division === 'civ') return res.status(400).json({ error: 'Civilian characters do not broadcast bodycam.' });
    await CadLiveSession.updateMany({ guildId: GUILD_ID, characterId: String(ch._id), status: 'live' }, { $set: { status: 'ended', updatedAt: new Date() } }).catch(() => null);
    const s = await CadLiveSession.create({ guildId: GUILD_ID, division: ch.division, characterId: String(ch._id), callsign: ch.callsign, name: ch.name, status: 'live', viewers: [], signals: [], startedAt: new Date(), updatedAt: new Date() });
    res.status(201).json({ success: true, sessionId: String(s._id), serverNow: Date.now() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/cad/bodycam/live/:id/heartbeat', requireMember(), cadAuth, async (req, res) => {
  const s = await CadLiveSession.findOne({ _id: req.params.id, guildId: GUILD_ID, characterId: String(req.cadChar._id) }).catch(() => null);
  if (!s) return res.status(404).json({ error: 'Live session not found.' });
  await CadLiveSession.updateOne({ _id: s._id }, { $set: { status: 'live', updatedAt: new Date() } });
  res.json({ success: true });
});
app.post('/api/cad/bodycam/live/:id/stop', requireMember(), cadAuth, async (req, res) => {
  const s = await CadLiveSession.findOne({ _id: req.params.id, guildId: GUILD_ID, characterId: String(req.cadChar._id) }).catch(() => null);
  if (!s) return res.status(404).json({ error: 'Live session not found.' });
  await CadLiveSession.updateOne({ _id: s._id }, { $set: { status: 'ended', updatedAt: new Date() } });
  res.json({ success: true });
});
app.get('/api/cad/bodycam/live', requireMember(), async (req, res) => {
  try {
    const division = String(req.query.division || '');
    if (!CAD_DIVISIONS.includes(division)) return res.status(400).json({ error: 'Invalid division.' });
    const canView = await cadCanViewBodycam(req, division);
    if (!canView) return res.json({ canView: false, sessions: [] });
    const sessions = await CadLiveSession.find({ guildId: GUILD_ID, division, status: 'live', updatedAt: { $gte: new Date(Date.now() - 90000) } }).sort({ startedAt: -1 }).limit(20).lean();
    res.json({ canView: true, sessions: sessions.map((s) => ({ _id: String(s._id), callsign: s.callsign, name: s.name, startedAt: s.startedAt, updatedAt: s.updatedAt })) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/cad/bodycam/live/:id/join', requireMember(), async (req, res) => {
  try {
    const s = await CadLiveSession.findOne({ _id: req.params.id, guildId: GUILD_ID, status: 'live' }).lean().catch(() => null);
    if (!s) return res.status(404).json({ error: 'That broadcast has ended.' });
    if (!(await cadCanViewBodycam(req, s.division))) return res.status(403).json({ error: 'Your rank cannot view this division\'s bodycam.' });
    const peerId = `v-${Date.now()}-${Math.floor(Math.random() * 1e9)}`;
    const viewers = [...(s.viewers || []), { peerId, at: new Date() }].slice(-50);
    await CadLiveSession.updateOne({ _id: s._id }, { $set: { viewers, updatedAt: new Date() } });
    res.json({ success: true, peerId, callsign: s.callsign, serverNow: Date.now() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/cad/bodycam/live/:id/signal', requireMember(), async (req, res) => {
  try {
    const s = await CadLiveSession.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!s) return res.status(404).json({ error: 'Live session not found.' });
    const entry = { from: String(req.body?.peerId || 'viewer').slice(0, 60), kind: String(req.body?.kind || 'ice').slice(0, 20), target: req.body?.target ? String(req.body.target).slice(0, 60) : null, payload: req.body?.payload ?? null, at: new Date() };
    const signals = [...(s.signals || []), entry].slice(-300);
    await CadLiveSession.updateOne({ _id: s._id }, { $set: { signals, updatedAt: new Date() } });
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/cad/bodycam/live/:id/signals', requireMember(), async (req, res) => {
  try {
    const s = await CadLiveSession.findOne({ _id: req.params.id, guildId: GUILD_ID }).select('signals status division').lean().catch(() => null);
    if (!s) return res.status(404).json({ error: 'Live session not found.' });
    const since = Number(req.query.since || 0);
    const peerId = String(req.query.peerId || '');
    const signals = (s.signals || []).filter((x) => new Date(x.at).getTime() > since && (!peerId || !x.target || x.target === peerId || x.from === peerId));
    res.json({ status: s.status, signals, serverNow: Date.now() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── ER:LC rotating :hint announcements (Administration) ───
const ErlcHint = mongoose.model('ErlcHint', new mongoose.Schema({}, { strict: false }));
let hintCursor = 0;
async function sendNextHint() {
  const hints = await ErlcHint.find({ guildId: GUILD_ID, enabled: true }).sort({ createdAt: 1 }).lean().catch(() => []);
  if (!hints.length) return { sent: false };
  // Server down/unreachable: skip this cycle WITHOUT advancing the rotation or
  // queueing a :hint the bot can't deliver - avoids relay backlog + ER:LC rate limits.
  // Reachable = players actually in-game OR a session marked online. (The raw
  // isOnline flag follows the sticky session override, so after a shutdown it
  // stays false while people are connected - that silently stopped all hints.)
  const st = await fetchErlcStatus().catch(() => null);
  if (!st || (st.players === 0 && !st.isOnline)) return { sent: false, skipped: 'server-offline' };
  const h = hints[hintCursor % hints.length];
  hintCursor += 1;
  const r = await runErlcCommand(`:hint ${h.text}`).catch((e) => ({ ok: false, message: e.message }));
  await ErlcHint.updateOne({ _id: h._id }, { $set: { lastSentAt: new Date(), lastResult: r?.ok ? 'ok' : String(r?.message || 'failed').slice(0, 200) } }).catch(() => null);
  return { sent: !!r?.ok, hint: h, result: r };
}
app.get('/api/admin/erlc-hints', requireRole(['ownership']), async (req, res) => {
  const rows = await ErlcHint.find({ guildId: GUILD_ID }).sort({ createdAt: 1 }).lean().catch(() => []);
  const intervalMin = Math.max(1, Number(process.env.HINT_INTERVAL_MIN || 3));
  res.json({ hints: rows, intervalMin });
});
app.post('/api/admin/erlc-hints', requireRole(['ownership']), async (req, res) => {
  try {
    const text = String(req.body?.text || '').trim().slice(0, 200);
    if (!text) return res.status(400).json({ error: 'Hint text is required.' });
    const h = await ErlcHint.create({ guildId: GUILD_ID, text, enabled: req.body?.enabled !== false, createdAt: new Date() });
    res.status(201).json({ success: true, hint: h.toObject() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/admin/erlc-hints/:id', requireRole(['ownership']), async (req, res) => {
  try {
    const h = await ErlcHint.findOne({ _id: req.params.id, guildId: GUILD_ID }).catch(() => null);
    if (!h) return res.status(404).json({ error: 'Hint not found.' });
    const $set = {};
    if (req.body?.text !== undefined) $set.text = String(req.body.text).trim().slice(0, 200);
    if (req.body?.enabled !== undefined) $set.enabled = !!req.body.enabled;
    if ($set.text === '') return res.status(400).json({ error: 'Hint text cannot be empty.' });
    await ErlcHint.updateOne({ _id: h._id }, { $set });
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.delete('/api/admin/erlc-hints/:id', requireRole(['ownership']), async (req, res) => {
  const h = await ErlcHint.deleteOne({ _id: req.params.id, guildId: GUILD_ID }).catch(() => null);
  if (!h?.deletedCount) return res.status(404).json({ error: 'Hint not found.' });
  res.json({ success: true });
});
app.post('/api/admin/erlc-hints/send-now', requireRole(['ownership']), async (req, res) => {
  const out = await sendNextHint().catch((e) => ({ sent: false, result: { message: e.message } }));
  if (!out.sent) return res.status(400).json({ error: out.skipped === 'server-offline' ? 'The server looks offline (nobody in-game and no session running), so the hint was not sent.' : (out.result?.message || 'No enabled hints to send (or the bot could not deliver it).') });
  res.json({ success: true, text: out.hint.text });
});
setInterval(() => { sendNextHint().catch(() => null); }, Math.max(1, Number(process.env.HINT_INTERVAL_MIN || 3)) * 60 * 1000);

// ─── Licenses (apply on web, staff approve, CAD characters get flagged) ───
const LicenseApplication = mongoose.model('LicenseApplication', new mongoose.Schema({}, { strict: false }));
const LICENSE_TYPES = ['drivers', 'firearms', 'business', 'watercraft'];
const LICENSE_FEES = { drivers: 250, firearms: 500, business: 500, watercraft: 300 };
const LICENSE_VALIDITY_DAYS = Math.max(1, Number(process.env.LICENSE_VALIDITY_DAYS || 30));
const licValid = (c, t) => !!c[`license_${t}`] && (!c[`license_${t}Expires`] || new Date(c[`license_${t}Expires`]) > new Date());
const licConfiscated = (c, t) => !c[`license_${t}`] && !!c[`license_${t}ConfiscatedAt`];
function confiscatedLicensesOf(c) {
  return LICENSE_TYPES.map((t) => licConfiscated(c, t) ? { type: t, at: c[`license_${t}ConfiscatedAt`], by: c[`license_${t}ConfiscatedBy`] || null, reason: c[`license_${t}ConfiscationReason`] || null } : null).filter(Boolean);
}
async function heldLicensesFor(userId) {
  const chars = await CadCharacter.find({ guildId: GUILD_ID, discordId: userId }).lean().catch(() => []);
  const robloxName = (chars.find((c) => c.robloxUsername) || {}).robloxUsername || '';
  return LICENSE_TYPES.map((type) => {
    const has = chars.some((c) => c[`license_${type}`]);
    let exp = null;
    for (const c of chars) { const e = c[`license_${type}Expires`]; if (e && (!exp || new Date(e) > new Date(exp))) exp = e; }
    return { type, held: has, expiresAt: exp ? new Date(exp).toISOString() : null, valid: has && (!exp || new Date(exp) > new Date()), robloxName };
  }).filter((h) => h.held);
}
app.post('/api/licenses', requireMember(), async (req, res) => {
  try {
    const type = String(req.body?.type || 'drivers');
    if (!LICENSE_TYPES.includes(type)) return res.status(400).json({ error: 'Unknown license type.' });
    const pending = await LicenseApplication.findOne({ guildId: GUILD_ID, discordId: req.userId, type, status: 'pending' }).catch(() => null);
    if (pending) return res.status(400).json({ error: 'You already have a pending application for this license.' });
    const approved = await LicenseApplication.findOne({ guildId: GUILD_ID, discordId: req.userId, type, status: 'approved' }).catch(() => null);
    if (approved) {
      const heldNow = await heldLicensesFor(req.userId);
      const h = heldNow.find((x) => x.type === type);
      if (h && h.valid) return res.status(400).json({ error: `You already hold a valid ${type} license${h.expiresAt ? ` (until ${new Date(h.expiresAt).toLocaleDateString()})` : ''}. Renew it from this page when it expires.` });
    }
    const appDoc = await LicenseApplication.create({ guildId: GUILD_ID, discordId: req.userId, robloxName: String(req.body?.robloxName || '').trim().slice(0, 60), characterName: String(req.body?.characterName || '').trim().slice(0, 80), type, reason: String(req.body?.reason || '').trim().slice(0, 1000), status: 'pending', createdAt: new Date(), updatedAt: new Date() });
    res.status(201).json({ success: true, application: appDoc.toObject() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/licenses/mine', requireMember(), async (req, res) => {
  const rows = await LicenseApplication.find({ guildId: GUILD_ID, discordId: req.userId }).sort({ createdAt: -1 }).lean().catch(() => []);
  res.json({ applications: rows, held: await heldLicensesFor(req.userId), fees: LICENSE_FEES, validityDays: LICENSE_VALIDITY_DAYS });
});
app.post('/api/licenses/renew', requireMember(), async (req, res) => {
  try {
    const type = String(req.body?.type || '');
    if (!LICENSE_TYPES.includes(type)) return res.status(400).json({ error: 'Unknown license type.' });
    const heldNow = await heldLicensesFor(req.userId);
    const h = heldNow.find((x) => x.type === type);
    if (!h) return res.status(400).json({ error: 'You do not hold this license yet - apply for it first.' });
    if (h.valid && h.expiresAt && new Date(h.expiresAt) > new Date(Date.now() + 7 * 86400000)) return res.status(400).json({ error: `Your ${type} license is valid until ${new Date(h.expiresAt).toLocaleDateString()} - renewal opens 7 days before expiry.` });
    const fee = LICENSE_FEES[type] || 250;
    const rows = await civLedgerFor(req.userId);
    const { balance } = ledgerBalance(rows);
    if (balance < fee) return res.status(400).json({ error: `Renewal costs $${fee.toLocaleString()} but your balance is $${balance.toLocaleString()}. Earn wages first (in-game with a job).` });
    const expiresAt = new Date(Date.now() + LICENSE_VALIDITY_DAYS * 86400000);
    await CivLedger.create({ guildId: GUILD_ID, discordId: req.userId, robloxName: h.robloxName || '', kind: 'expense', amount: fee, reason: `License renewal - ${type}`, byId: req.userId, createdAt: new Date() });
    await CadCharacter.updateMany({ guildId: GUILD_ID, discordId: req.userId }, { $set: { [`license_${type}`]: true, [`license_${type}Expires`]: expiresAt, [`licenseRemind_${type}`]: null, [`license_${type}ConfiscatedAt`]: null, [`license_${type}ConfiscatedById`]: null, [`license_${type}ConfiscatedBy`]: null, [`license_${type}ConfiscationReason`]: null } }).catch(() => null);
    await writeAudit(req.userId, 'license.renew', 'cad_character', req.userId, { type, fee });
    res.json({ success: true, expiresAt });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/licenses', requireRole(STAFF_ROLES), async (req, res) => {
  const status = String(req.query.status || 'pending');
  const rows = await LicenseApplication.find({ guildId: GUILD_ID, ...(status !== 'all' ? { status } : {}) }).sort({ createdAt: -1 }).limit(200).lean().catch(() => []);
  res.json({ applications: rows });
});
app.patch('/api/licenses/:id', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const decision = String(req.body?.status || '');
    if (!['approved', 'denied'].includes(decision)) return res.status(400).json({ error: 'Decision must be approved or denied.' });
    const claimed = await LicenseApplication.findOneAndUpdate({ _id: req.params.id, guildId: GUILD_ID, status: 'pending' }, { $set: { status: decision, decidedById: req.userId, decidedAt: new Date(), denyReason: decision === 'denied' ? String(req.body?.reason || '').trim().slice(0, 500) : null, updatedAt: new Date() } }, { new: true }).lean().catch(() => null);
    if (!claimed) return res.status(404).json({ error: 'Application not found or already decided.' });
    if (decision === 'approved') {
      await CadCharacter.updateMany({ guildId: GUILD_ID, discordId: claimed.discordId }, { $set: { [`license_${claimed.type}`]: true, [`license_${claimed.type}Expires`]: new Date(Date.now() + LICENSE_VALIDITY_DAYS * 86400000), [`licenseRemind_${claimed.type}`]: null, [`license_${claimed.type}ConfiscatedAt`]: null, [`license_${claimed.type}ConfiscatedById`]: null, [`license_${claimed.type}ConfiscatedBy`]: null, [`license_${claimed.type}ConfiscationReason`]: null } }).catch(() => null);
    }
    const label = { drivers: "Driver's License", firearms: 'Firearm License', business: 'Business License', watercraft: 'Watercraft License' }[claimed.type] || claimed.type;
    const text = decision === 'approved'
      ? `### License approved\nYour **${label}** application has been approved. It now shows on your CAD character(s).\n\n**Application ID**\n\`${claimed._id}\``
      : `### License DENIED\nYour **${label}** application was denied.${claimed.denyReason ? `\n\n**Reason**\n> ${claimed.denyReason}` : ''}\n\n**Application ID**\n\`${claimed._id}\``;
    await sendDM(claimed.discordId, { components: [C.container(C.text(text))] }).catch(() => null);
    await writeAudit(req.userId, `license.${decision}`, 'license_application', String(claimed._id), { type: claimed.type });
    res.json({ success: true, application: claimed });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── CAD license removal / confiscation (CAD Admin + department heads + LEO) ───
app.post('/api/cad/licenses/revoke', requireMember(), async (req, res) => {
  try {
    const type = String(req.body?.type || '');
    if (!LICENSE_TYPES.includes(type)) return res.status(400).json({ error: 'Unknown license type.' });
    const action = String(req.body?.action || 'remove') === 'confiscate' ? 'confiscate' : String(req.body?.action || 'remove') === 'unconfiscate' ? 'unconfiscate' : 'remove';
    const reason = String(req.body?.reason || '').trim().slice(0, 500) || null;
    const ch = await CadCharacter.findOne({ _id: String(req.body?.characterId || ''), guildId: GUILD_ID }).lean().catch(() => null);
    if (!ch) return res.status(404).json({ error: 'Character not found.' });
    const [isDeptAdmin, heads] = await Promise.all([cadIsDeptAdmin(req).catch(() => false), cadHeadsMap().catch(() => ({}))]);
    const isHeadOfDiv = heads[ch.division] === String(req.userId);
    let isLeo = false;
    if (!isDeptAdmin && !isHeadOfDiv) {
      isLeo = !!(await CadCharacter.findOne({ guildId: GUILD_ID, discordId: String(req.userId), division: 'le' }).select('_id').lean().catch(() => null));
    }
    if (!isDeptAdmin && !isHeadOfDiv && !isLeo) return res.status(403).json({ error: 'Only CAD admins, department heads, or LEO officers can remove or confiscate licenses.' });
    const isConfiscated = !!ch[`license_${type}ConfiscatedAt`];
    if (action === 'unconfiscate') {
      if (!isConfiscated) return res.status(400).json({ error: `That ${type} license is not confiscated.` });
      const $set = { [`license_${type}`]: true, [`license_${type}Expires`]: null, [`license_${type}ConfiscatedAt`]: null, [`license_${type}ConfiscatedById`]: null, [`license_${type}ConfiscatedBy`]: null, [`license_${type}ConfiscationReason`]: null };
      const filter = ch.discordId ? { guildId: GUILD_ID, discordId: String(ch.discordId) } : { _id: ch._id };
      await CadCharacter.updateMany(filter, { $set }).catch(() => null);
      await writeAudit(req.userId, 'cad.license_unconfiscate', 'cad_character', String(ch._id), { type, discordId: ch.discordId || null, characterName: ch.name }).catch(() => null);
      if (ch.discordId && String(ch.discordId) !== String(req.userId)) {
        const label = { drivers: "Driver's License", firearms: 'Firearm License', business: 'Business License', watercraft: 'Watercraft License' }[type] || type;
        const byName = await cadResolveName(req.userId).catch(() => null);
        await sendDM(ch.discordId, { components: [C.container(C.text(`### License returned\nYour **${label}** has been returned by ${byName ? `@${byName}` : 'an officer'}. It is now valid again.`))] }).catch(() => null);
      }
      return res.json({ success: true, type, action: 'unconfiscate' });
    }
    if (!ch[`license_${type}`]) return res.status(400).json({ error: `That character does not currently hold a ${type} license.` });
    const $set = { [`license_${type}`]: false, [`license_${type}Expires`]: null };
    if (action === 'confiscate') {
      $set[`license_${type}ConfiscatedAt`] = new Date();
      $set[`license_${type}ConfiscatedById`] = String(req.userId);
      $set[`license_${type}ConfiscatedBy`] = await cadResolveName(req.userId).catch(() => null);
      $set[`license_${type}ConfiscationReason`] = reason;
    } else {
      $set[`license_${type}ConfiscatedAt`] = null;
      $set[`license_${type}ConfiscatedById`] = null;
      $set[`license_${type}ConfiscatedBy`] = null;
      $set[`license_${type}ConfiscationReason`] = null;
    }
    const filter = ch.discordId ? { guildId: GUILD_ID, discordId: String(ch.discordId) } : { _id: ch._id };
    await CadCharacter.updateMany(filter, { $set }).catch(() => null);
    await writeAudit(req.userId, action === 'confiscate' ? 'cad.license_confiscate' : 'cad.license_remove', 'cad_character', String(ch._id), { type, action, reason, discordId: ch.discordId || null, characterName: ch.name }).catch(() => null);
    if (ch.discordId && String(ch.discordId) !== String(req.userId)) {
      const label = { drivers: "Driver's License", firearms: 'Firearm License', business: 'Business License', watercraft: 'Watercraft License' }[type] || type;
      const byName = await cadResolveName(req.userId).catch(() => null);
      const dm = action === 'confiscate'
        ? `### License confiscated\nYour **${label}** was confiscated by ${byName ? `@${byName}` : 'an LEO officer'}${reason ? ` - ${reason}` : ''}. It shows as confiscated on your CAD record until it is re-issued.`
        : `### License removed\nYour **${label}** was removed by ${byName ? `@${byName}` : 'staff'}${reason ? ` - ${reason}` : ''}. You can apply for it again from the Licenses page.`;
      await sendDM(ch.discordId, { components: [C.container(C.text(dm))] }).catch(() => null);
    }
    res.json({ success: true, type, action });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── CAD call analytics (heatmap by hour x weekday, places, types) ───
app.get('/api/management/call-heatmap', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const days = Math.min(365, Math.max(1, Number(req.query.days || 90)));
    const since = new Date(Date.now() - days * 86400000);
    const calls = await CadCall.find({ guildId: GUILD_ID, createdAt: { $gte: since } }).select('createdAt location type division priority').lean().catch(() => []);
    const matrix = Array.from({ length: 7 }, () => Array(24).fill(0));
    const placeMap = new Map();
    const typeMap = new Map();
    const divMap = {};
    for (const c of calls) {
      const dt = new Date(c.createdAt);
      if (!isNaN(dt)) matrix[dt.getDay()][dt.getHours()] += 1;
      const rawLoc = String(c.location || '').trim().replace(/\s+/g, ' ');
      const key = rawLoc.toLowerCase() || 'not provided';
      if (!placeMap.has(key)) placeMap.set(key, { location: rawLoc.slice(0, 60) || 'Not provided', count: 0 });
      placeMap.get(key).count += 1;
      const t = String(c.type || 'Other');
      typeMap.set(t, (typeMap.get(t) || 0) + 1);
      const dv = String(c.division || 'unknown');
      divMap[dv] = (divMap[dv] || 0) + 1;
    }
    res.json({
      days, total: calls.length, matrix,
      places: [...placeMap.values()].sort((a, b) => b.count - a.count).slice(0, 15),
      types: [...typeMap.entries()].map(([type, count]) => ({ type, count })).sort((a, b) => b.count - a.count).slice(0, 10),
      divisions: divMap,
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Pending-review counts for the Management notifications banner.
// Populates req.userId/req.userRole/req.role/req.memberRoles from the JWT
// (role re-resolved like requireRole) WITHOUT gating - the handler itself
// decides mgmt vs Discord-Staff-only vs forbidden. (This route previously
// had no auth middleware at all, so every check read undefined and it
// always 403'd.)
async function populateAuth(req, res, next) {
  const header = req.headers.authorization;
  if (!header?.startsWith('Bearer ')) return res.status(401).json({ error: 'Auth required' });
  try {
    const payload = require('jsonwebtoken').verify(header.slice(7), process.env.JWT_SECRET);
    if (payload.type === 'cad') return res.status(401).json({ error: 'Invalid token' });
    req.userId = payload.sub;
    const fresh = await getUserRole(payload.sub).catch(() => undefined);
    req.userRole = fresh === undefined ? payload.role : fresh;
    req.role = req.userRole;
    req.memberRoles = await getMemberRoleIds(payload.sub).catch(() => []);
    return next();
  } catch { return res.status(401).json({ error: 'Invalid token' }); }
}
app.get('/api/management/pending-counts', populateAuth, async (req, res) => {
  try {
    // Management gets the full review queue; Discord-Staff-only viewers get
    // just the DS-owned counts. User reports and ban requests are reviewed
    // on the Discord Staff page, so they count toward the DS badge -
    // never toward Management's badge/total/notification.
    const mgmt = MGMT_ROLES.includes(req.role);
    const dsView = discordStaffTierFlags(req.memberRoles, req.userId).canViewDiscordStaff;
    if (!mgmt && !dsView) return res.status(403).json({ error: 'Forbidden' });
    const userReports = await Appeal.countDocuments({ guildId: GUILD_ID, status: 'pending', type: 'other' }).catch(() => 0);
    let banRequests = 0;
    try { const scan = await scanBanRequestMessages(); banRequests = [...scan.byCase.values()].filter((e) => e.status === 'pending').length; } catch {}
    const dsTotal = userReports + banRequests;
    if (!mgmt) return res.json({ userReports, banRequests, dsTotal, total: userReports });
    const [jobs, licenses, appeals, businesses, loa, expungements] = await Promise.all([
      JobApplication.countDocuments({ guildId: GUILD_ID, status: 'pending' }).catch(() => 0),
      LicenseApplication.countDocuments({ guildId: GUILD_ID, status: 'pending' }).catch(() => 0),
      Appeal.countDocuments({ guildId: GUILD_ID, status: 'pending', type: { $ne: 'other' } }).catch(() => 0),
      CadBusiness.countDocuments({ guildId: GUILD_ID, status: 'pending' }).catch(() => 0),
      LeaveOfAbsence.countDocuments({ guildId: GUILD_ID, status: 'pending' }).catch(() => 0),
      ExpungementRequest.countDocuments({ guildId: GUILD_ID, status: 'pending' }).catch(() => 0),
    ]);
    res.json({ jobs, licenses, appeals, businesses, loa, expungements, banRequests, userReports, dsTotal, total: jobs + licenses + appeals + businesses + loa + expungements });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// CAD audit trail (warrants, jail, fines, panics, expungements...).
app.get('/api/management/cad-audit', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const limit = Math.min(300, Math.max(10, Number(req.query.limit || 100)));
    const rows = await AuditLog.find({ guildId: GUILD_ID, action: { $regex: '^(cad\\.|ledger\\.)' } }).sort({ timestamp: -1 }).limit(limit).lean().catch(() => []);
    res.json({ entries: rows });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// ─── Staff trainings (bot /training hosting system, read mirror) ───
async function trainingAccess(req) {
  if (await cadIsMgmt(req).catch(() => false)) return true;
  const roles = await memberRoleIdsApi(req.userId).catch(() => []);
  return roles.includes(TRAINER_ROLE_ID);
}
async function trainingNameMap(ids) {
  const uniq = [...new Set((ids || []).filter(Boolean).map(String))].slice(0, 500);
  if (!uniq.length) return new Map();
  const vers = await Verification.find({ discordId: { $in: uniq } }).select('discordId robloxId').lean().catch(() => []);
  await robloxNamesForIds(vers.map((v) => v.robloxId)).catch(() => null);
  return new Map(vers.map((v) => [String(v.discordId), _robloxNameCache.get(String(v.robloxId)) || null]));
}
app.get('/api/management/trainings', requireMember(), async (req, res) => {
  try {
    if (!(await trainingAccess(req))) return res.status(403).json({ error: 'Training Team or management only.' });
    const rows = await StaffTraining.find({ guildId: GUILD_ID }).sort({ startAt: -1 }).limit(100).lean().catch(() => []);
    const nameMap = await trainingNameMap(rows.flatMap((r) => [r.trainerId, ...((r.attendees || []).map((a) => a.traineeId))]));
    const nm = (id) => nameMap.get(String(id)) || null;
    res.json({ trainings: rows.map((r) => ({
      _id: String(r._id), trainerId: r.trainerId, trainerName: nm(r.trainerId), startAt: r.startAt, status: r.status, visibleToTrainees: r.visibleToTrainees !== false,
      completedAt: r.completedAt || null, capacity: r.capacity,
      attendees: (r.attendees || []).map((a) => ({ discordId: a.traineeId, name: nm(a.traineeId), result: a.result || null, scores: a.scores || {}, checklist: a.checklist || null, notes: a.trainerNotes || '', signedUpAt: a.signedUpAt, resultSubmittedAt: a.resultSubmittedAt || null })),
    })) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/management/trainings/trainees', requireMember(), async (req, res) => {
  try {
    if (!(await trainingAccess(req))) return res.status(403).json({ error: 'Training Team or management only.' });
    // NOTE: Discord defaults members?role= to limit=1 - without &limit=1000
    // only the first role holder came back and got shown as the lone 'trainee'.
    const members = await discordRest('GET', `/guilds/${GUILD_ID}/members?role=${TRAINEE_ROLE_ID}&limit=1000`).catch(() => []);
    const list = (Array.isArray(members) ? members : []).filter((m) => m.user && !m.user.bot);
    const ids = list.map((m) => String(m.user?.id || '')).filter(Boolean);
    const [nameMap, sessions, shifts] = await Promise.all([
      trainingNameMap(ids),
      StaffTraining.find({ guildId: GUILD_ID, 'attendees.traineeId': { $in: ids } }).select('startAt attendees').lean().catch(() => []),
      Shift.find({ guildId: GUILD_ID, discordId: { $in: ids } }).select('discordId startedAt').sort({ startedAt: 1 }).lean().catch(() => []),
    ]);
    const firstShift = new Map();
    for (const s of shifts) if (!firstShift.has(String(s.discordId))) firstShift.set(String(s.discordId), s.startedAt);
    const att = new Map();
    for (const t of sessions) for (const a of (t.attendees || [])) {
      const k = String(a.traineeId);
      const cur = att.get(k) || { count: 0, passes: 0, lastAt: null };
      cur.count += 1;
      if (a.result === 'pass') cur.passes += 1;
      if (!cur.lastAt || new Date(t.startAt) > new Date(cur.lastAt)) cur.lastAt = t.startAt;
      att.set(k, cur);
    }
    const trainees = ids.map((id) => {
      const a = att.get(id) || { count: 0, passes: 0, lastAt: null };
      const fs = firstShift.get(id) || null;
      return { discordId: id, username: list.find((m) => String(m.user?.id) === id)?.user?.username || null, robloxName: nameMap.get(id) || null, trainings: a.count, passes: a.passes, lastTrainingAt: a.lastAt, trained: a.passes > 0, firstShiftAt: fs, firstShiftDone: !!fs };
    }).sort((a, b) => String(a.username || a.robloxName || '').localeCompare(String(b.username || b.robloxName || '')))
      // Already onboarded (did a first shift with no recorded pass - e.g.
      // trained before session tracking existed): they're staff, not trainees.
      .filter((t) => !(t.firstShiftDone && !t.trained));
    res.json({ trainees });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/management/trainings/user/:discordId', requireMember(), async (req, res) => {
  try {
    if (!(await trainingAccess(req))) return res.status(403).json({ error: 'Training Team or management only.' });
    const id = String(req.params.discordId);
    const [asTrainee, asTrainer, firstShifts] = await Promise.all([
      StaffTraining.find({ guildId: GUILD_ID, 'attendees.traineeId': id }).sort({ startAt: -1 }).limit(50).lean().catch(() => []),
      StaffTraining.find({ guildId: GUILD_ID, trainerId: id }).sort({ startAt: -1 }).limit(20).lean().catch(() => []),
      Shift.find({ guildId: GUILD_ID, discordId: id }).select('startedAt endedAt').sort({ startedAt: 1 }).limit(1).lean().catch(() => []),
    ]);
    const nameMap = await trainingNameMap([id, ...asTrainee.map((t) => t.trainerId), ...asTrainer.flatMap((t) => (t.attendees || []).map((a) => a.traineeId))]);
    const nm = (x) => nameMap.get(String(x)) || null;
    const mine = (t) => (t.attendees || []).find((a) => String(a.traineeId) === id) || {};
    res.json({
      trained: asTrainee.some((t) => mine(t).result === 'pass'),
      firstShiftAt: firstShifts[0]?.startedAt || null,
      asTrainee: asTrainee.map((t) => ({ _id: String(t._id), trainerId: t.trainerId, trainerName: nm(t.trainerId), startAt: t.startAt, status: t.status, result: mine(t).result || null, scores: mine(t).scores || {}, checklist: mine(t).checklist || null, notes: mine(t).trainerNotes || '' })),
      asTrainer: asTrainer.map((t) => ({ _id: String(t._id), startAt: t.startAt, status: t.status, attendees: (t.attendees || []).length, results: (t.attendees || []).map((a) => ({ discordId: a.traineeId, name: nm(a.traineeId), result: a.result || null })) })),
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// ─── Trainings page (write-parity with the bot /training module) ───
// Same stafftrainings collection + statuses, same notice-channel post
// (including the bot's own stafftraining_attend_ button, so Discord
// enrollments and web enrollments land in the same attendees array).
const TRAINING_NOTICE_CHANNEL_ID = process.env.TRAINING_NOTICE_CHANNEL_ID || '1482131148552536064';
async function trainingViewer(req) {
  const isTrainer = await trainingAccess(req).catch(() => false);
  const isMgmt = await cadIsMgmt(req).catch(() => false);
  const roles = await memberRoleIdsApi(req.userId).catch(() => []);
  return { isTrainer, isMgmt, isTrainee: roles.includes(TRAINEE_ROLE_ID) };
}
function trainingRow(r, nm, viewerId, viewerIsMgmt, quizFor) {
  return {
    _id: String(r._id), trainingId: r.trainingId, trainerId: String(r.trainerId), trainerName: nm(r.trainerId), startAt: r.startAt, status: r.status,
    visibleToTrainees: r.visibleToTrainees !== false, visibleAt: r.visibleAt || null, quizOpen: !!r.quizOpen, quizOpenedAt: r.quizOpenedAt || null,
    completedAt: r.completedAt || null, cancelledAt: r.cancelledAt || null, capacity: r.capacity, channelId: r.channelId,
    mine: (r.attendees || []).some((a) => String(a.traineeId) === String(viewerId || '')),
    canManage: String(r.trainerId) === String(viewerId || '') || !!viewerIsMgmt,
    attendees: (r.attendees || []).map((a) => ({ discordId: a.traineeId, isMe: String(a.traineeId) === String(viewerId || ''), name: nm(a.traineeId), result: a.result || null, scores: a.scores || {}, checklist: a.checklist || null, notes: a.trainerNotes || '', signedUpAt: a.signedUpAt, resultSubmittedAt: a.resultSubmittedAt || null, quiz: quizFor ? quizFor(r.trainingId, a.traineeId) : null })),
  };
}
function trainingAnnouncementContainer(t, banners) {
  const cancelled = t.status === 'cancelled' || t.status === 'expired';
  const epoch = Math.floor(new Date(t.startAt).getTime() / 1000);
  const accepted = Number(t.capacity) || 0;
  const signedUp = (t.attendees || []).length;
  const spotsLeft = Math.max(0, accepted - signedUp);
  const head = cancelled
    ? `## Staff Training Cancelled\n-# This session is no longer accepting trainees.`
    : `## Staff Training\n-# CC: <@&${TRAINEE_ROLE_ID}> | <@${t.trainerId}>\n` +
      `<@${t.trainerId}> has announced a staff training session. Review the details below. The session takes at least one hour, depending on the number of trainees and server conditions. Join the game within **5 minutes** before training starts.\n\n` +
      `**Information**\n- Trainer: <@${t.trainerId}>\n- Accepted trainees: ${accepted}\n- Spots left: ${spotsLeft}\n- Starts: <t:${epoch}:R>\n\n` +
      `Not attending or arriving late without a valid reason may result in an infraction or removal from the staff team.`;
  const parts = [];
  if (banners?.top) parts.push(C.mediaGallery([banners.top]));
  parts.push(C.section(head, cancelled ? undefined : C.button({ label: 'Join in-game', style: C.BTN_STYLE.LINK, url: TRAINING_QUICK_JOIN_URL })));
  parts.push(C.separator());
  parts.push(C.actionRow(
    C.button({ customId: `stafftraining_count_${t.trainingId}`, label: `Trainees: ${signedUp}/${accepted}`, disabled: true }),
    C.button({ customId: `stafftraining_attend_${t.trainingId}`, label: 'Attend Training', style: C.BTN_STYLE.SUCCESS, disabled: cancelled || signedUp >= accepted }),
  ));
  parts.push(C.separator());
  if (banners?.bottom) parts.push(C.mediaGallery([banners.bottom]));
  return C.container(...parts);
}
async function postTrainingAnnouncement(t) {
  const banners = await trainingBannersApi().catch(() => null);
  const msg = await discordRest('POST', `/channels/${TRAINING_NOTICE_CHANNEL_ID}/messages`, {
    components: [trainingAnnouncementContainer(t, banners)],
    flags: C.FLAGS_COMPONENTS_V2,
    allowed_mentions: { parse: [], roles: [TRAINEE_ROLE_ID], users: [String(t.trainerId)] },
  });
  return msg?.id || null;
}
async function refreshTrainingAnnouncement(t) {
  if (!t?.messageId || !t?.channelId) return;
  const banners = await trainingBannersApi().catch(() => null);
  await discordRest('PATCH', `/channels/${t.channelId}/messages/${t.messageId}`, {
    components: [trainingAnnouncementContainer(t, banners)],
    allowed_mentions: { parse: [] },
  }).catch(() => null);
}
function trainingIdFilter(id) {
  const clauses = [{ trainingId: String(id) }];
  if (/^[0-9a-fA-F]{24}$/.test(String(id))) clauses.push({ _id: String(id) });
  return { guildId: GUILD_ID, $or: clauses };
}
app.get('/api/trainings', requireMember(), async (req, res) => {
  try {
    const v = await trainingViewer(req);
    if (!v.isTrainer && !v.isTrainee) return res.status(403).json({ error: 'Training Team, trainees, or management only.' });
    let rows;
    if (v.isTrainer) {
      rows = await StaffTraining.find({ guildId: GUILD_ID }).sort({ startAt: -1 }).limit(100).lean().catch(() => []);
    } else {
      rows = await StaffTraining.find({ guildId: GUILD_ID, $or: [
        { status: 'announced', startAt: { $gt: new Date(Date.now() - 86400000) }, visibleToTrainees: { $ne: false } },
        { 'attendees.traineeId': req.userId },
      ] }).sort({ startAt: -1 }).limit(100).lean().catch(() => []);
    }
    const nameMap = await trainingNameMap(rows.flatMap((r) => [r.trainerId, ...((r.attendees || []).map((a) => a.traineeId))]));
    const nm = (id) => nameMap.get(String(id)) || null;
    const attendeeIds = [...new Set((rows || []).flatMap((r) => (r.attendees || []).map((a) => String(a.traineeId))))];
    const quizRows = attendeeIds.length ? await QuizAttempt.find({ guildId: GUILD_ID, discordId: { $in: attendeeIds } }).sort({ createdAt: -1 }).limit(1000).lean().catch(() => []) : [];
    const quizByUser = new Map();
    for (const q of quizRows || []) { const k = String(q.discordId); if (!quizByUser.has(k)) quizByUser.set(k, []); quizByUser.get(k).push(q); }
    // Chip only for attempts made under THIS training's open quiz
    // (stamped trainingId). Never fall back to the trainee's latest
    // attempt overall - that showed the previous training's result
    // on a new training's attendee row.
    const quizFor = (trainingId, discordId) => { const list = quizByUser.get(String(discordId)) || []; const hit = list.find((q) => q.trainingId && String(q.trainingId) === String(trainingId)) || null; return hit ? { score: hit.score, total: hit.total, passed: !!hit.passed, at: hit.createdAt } : null; };
    const reqRoles = v.isTrainee ? [TRAINEE_ROLE_ID] : await memberRoleIdsApi(req.userId).catch(() => []);
    const cooldownDoc = await TrainingRequestCooldown.findOne({ guildId: GUILD_ID, userId: req.userId }).select('lastRequestedAt').lean().catch(() => null);
    const nextReqAt = cooldownDoc?.lastRequestedAt && Date.now() - new Date(cooldownDoc.lastRequestedAt).getTime() < TRAINING_REQUEST_COOLDOWN_MS ? new Date(new Date(cooldownDoc.lastRequestedAt).getTime() + TRAINING_REQUEST_COOLDOWN_MS).toISOString() : null;
    res.json({ viewer: v, trainingSettings: await trainingSettings(), checklistItems: TRAINING_CHECKLIST_ITEMS, quizHosted: await quizHostedNow(), quizAvailable: v.isTrainer || !!(await quizOpenForUser(req.userId)), trainingRequest: { isTraineeRole: reqRoles.includes(TRAINEE_ROLE_ID), sessionActive: await sessionStartupActiveApi(), nextAvailableAt: nextReqAt }, trainings: rows.map((r) => trainingRow(r, nm, req.userId, v.isMgmt, quizFor)) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/trainings', requireMember(), async (req, res) => {
  try {
    if (!(await trainingAccess(req).catch(() => false))) return res.status(403).json({ error: 'Training Team or management only.' });
    const when = new Date(req.body?.startAt);
    if (isNaN(when.getTime()) || when.getTime() < Date.now() - 60000) return res.status(400).json({ error: 'Pick a future start time.' });
    const cap = parseInt(req.body?.capacity, 10);
    if (!cap || cap < 1 || cap > 50) return res.status(400).json({ error: 'Capacity must be between 1 and 50.' });
    const existing = await StaffTraining.findOne({ guildId: GUILD_ID, trainerId: req.userId, status: 'announced', startAt: { $gt: new Date(Date.now() - 86400000) }, visibleToTrainees: { $ne: false } }).sort({ startAt: -1 }).lean().catch(() => null);
    if (existing) return res.status(409).json({ error: `You already have a published training announcement (starts ${new Date(existing.startAt).toLocaleString()}). Cancel or complete it before publishing another.` });
    // Web-created trainings start hidden from trainees. The trainer
    // publishes with the "Make visible to trainees" button (PATCH
    // action=publish), which applies the 30-player rule and posts
    // the Discord announcement at that point.
    const trainingId = crypto.randomBytes(5).toString('hex').toUpperCase();
    const doc = await StaffTraining.create({ guildId: GUILD_ID, trainingId, trainerId: req.userId, channelId: TRAINING_NOTICE_CHANNEL_ID, startAt: when, capacity: cap, attendees: [], status: 'announced', visibleToTrainees: false });
    await writeAudit(req.userId, 'training_created', 'training', trainingId, { capacity: cap, startAt: when.toISOString(), visibleToTrainees: false }).catch(() => null);
    const nameMap = await trainingNameMap([req.userId]);
    const obj = doc.toObject ? doc.toObject() : doc;
    res.status(201).json({ training: trainingRow(obj, (id) => nameMap.get(String(id)) || null, req.userId, await cadIsMgmt(req).catch(() => false)) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// ─── Training requests (web mirror of the bot's /training request) ───
// Trainee-role members only, only while a Session Management startup
// is active, one request per hour (shared TrainingRequestCooldown
// collection with the bot), posted with the bot's request embed to
// the training requests channel.
const TrainingRequestCooldown = mongoose.model('TrainingRequestCooldown', new mongoose.Schema({}, { strict: false, timestamps: true }), 'trainingrequestcooldowns');
const TRAINING_REQUEST_CHANNEL_ID = '1482139710846402571'; // bot utils/training.js
const TRAINING_REQUEST_COOLDOWN_MS = 60 * 60 * 1000;
const TRAINING_TOP_BANNER_URL = 'https://cdn.discordapp.com/attachments/1459609025254527205/1576574950960144384/Arkansas-training.png?ex=6b0d6b57&is=6b0c19d7&hm=4a65ac31d13ae3576e2df1e95d2597343f8277f4972c10a47253a4e32792897f&';
const TRAINING_BOTTOM_BANNER_URL = 'https://cdn.discordapp.com/attachments/1459609025254527205/1576582919118655709/Arkansas-footer.png?ex=6b0d72c3&is=6b0c2143&hm=cb41bdd6a8bfbe281e2c4567ea2fc7b3f039b3630223dda25c86ba5814c9545c';
const TRAINING_QUICK_JOIN_URL = 'https://www.roblox.com/games/start?placeId=2534724415&launchData=%7B%22psCode%22%3A%22WxBCy%22%7D';
// Signed CDN banner URLs expire ~24h after upload; heal them from the
// banner channel (same pattern as infractionBanners) instead of
// posting dead galleries. Web trainings previously had NO banners in
// the API container at all, and API refreshes stripped banners from
// bot-posted announcements.
let _trainingBannerCache = { at: 0, top: null, bottom: null };
async function trainingBannersApi() {
  if (_trainingBannerCache.at && Date.now() - _trainingBannerCache.at < 3600e3) return _trainingBannerCache;
  let top = TRAINING_TOP_BANNER_URL, bottom = TRAINING_BOTTOM_BANNER_URL;
  if (!(await _bannerUsable(top))) top = await _findBannerInChannel('Arkansas-training.png');
  if (!(await _bannerUsable(bottom))) bottom = await _findBannerInChannel('Arkansas-footer.png');
  const topOk = await _bannerUsable(top), bottomOk = await _bannerUsable(bottom);
  _trainingBannerCache = { at: Date.now(), top: topOk ? top : null, bottom: bottomOk ? bottom : null };
  if (!topOk || !bottomOk) console.error('[Trainings] banner images unavailable (top=%s bottom=%s) - posting without banners.', topOk, bottomOk);
  return _trainingBannerCache;
}
async function sessionStartupActiveApi() {
  const panel = await SessionPanel.findOne({ guildId: GUILD_ID }).select('statusOverride').lean().catch(() => null);
  return panel?.statusOverride === 'online';
}
function trainingRequestContainerApi(requesterId, requestedAt, banners) {
  const rel = `<t:${Math.floor(new Date(requestedAt).getTime() / 1000)}:R>`;
  const parts = [];
  if (banners?.top) parts.push(C.mediaGallery([banners.top]));
  parts.push(C.section(
    `## Staff training request\n-# CC: <@&${TRAINER_ROLE_ID}> | <@${requesterId}>\nRequested ${rel}\n\n<@${requesterId}> has requested staff training. If you are available to host one, use \`/training announce\`.`,
    C.button({ label: 'Join in-game', style: C.BTN_STYLE.LINK, url: TRAINING_QUICK_JOIN_URL })
  ));
  parts.push(C.separator(true));
  if (banners?.bottom) parts.push(C.mediaGallery([banners.bottom]));
  return C.container(...parts);
}
app.post('/api/trainings/request', requireMember(), async (req, res) => {
  try {
    const roles = await memberRoleIdsApi(req.userId).catch(() => []);
    if (!roles.includes(TRAINEE_ROLE_ID)) return res.status(403).json({ error: 'Only members with the Trainee role may request staff training.' });
    if (!(await sessionStartupActiveApi())) return res.status(403).json({ error: 'Training requests are available only while a Session Management startup is active.' });
    const now = new Date();
    const cooldownError = (nextAt) => res.status(429).json({ error: `You can request another training at ${new Date(nextAt).toLocaleString()}.`, nextAvailableAt: new Date(nextAt).toISOString() });
    let cooldown = await TrainingRequestCooldown.findOne({ guildId: GUILD_ID, userId: req.userId }).lean().catch(() => null);
    if (cooldown && now.getTime() - new Date(cooldown.lastRequestedAt).getTime() < TRAINING_REQUEST_COOLDOWN_MS) {
      return cooldownError(new Date(cooldown.lastRequestedAt).getTime() + TRAINING_REQUEST_COOLDOWN_MS);
    }
    const previousRequestAt = cooldown?.lastRequestedAt || null;
    if (cooldown) {
      const updated = await TrainingRequestCooldown.findOneAndUpdate({ _id: cooldown._id, lastRequestedAt: previousRequestAt }, { $set: { lastRequestedAt: now } }, { new: true }).lean().catch(() => null);
      if (!updated) {
        cooldown = await TrainingRequestCooldown.findOne({ guildId: GUILD_ID, userId: req.userId }).lean().catch(() => null);
        return cooldownError(cooldown ? new Date(cooldown.lastRequestedAt).getTime() + TRAINING_REQUEST_COOLDOWN_MS : now.getTime() + TRAINING_REQUEST_COOLDOWN_MS);
      }
    } else {
      try {
        await TrainingRequestCooldown.create({ guildId: GUILD_ID, userId: req.userId, lastRequestedAt: now });
      } catch (error) {
        if (error.code === 11000) return cooldownError(now.getTime() + TRAINING_REQUEST_COOLDOWN_MS);
        throw error;
      }
    }
    const rollback = async () => {
      if (previousRequestAt) await TrainingRequestCooldown.updateOne({ guildId: GUILD_ID, userId: req.userId, lastRequestedAt: now }, { $set: { lastRequestedAt: previousRequestAt } }).catch(() => null);
      else await TrainingRequestCooldown.deleteOne({ guildId: GUILD_ID, userId: req.userId, lastRequestedAt: now }).catch(() => null);
    };
    let sent = null;
    try {
      const banners = await trainingBannersApi().catch(() => null);
      sent = await discordRest('POST', `/channels/${TRAINING_REQUEST_CHANNEL_ID}/messages`, {
        components: [trainingRequestContainerApi(req.userId, now, banners)],
        flags: C.FLAGS_COMPONENTS_V2,
        allowed_mentions: { roles: [TRAINER_ROLE_ID], users: [req.userId], parse: [] },
      });
    } catch (err) {
      await rollback();
      console.error('[training-request] could not post:', err.message);
      return res.status(502).json({ error: 'The training request could not be posted. Please try again in a moment.' });
    }
    await writeAudit(req.userId, 'training_request.create', 'training_request', String(sent?.id || ''), { channelId: TRAINING_REQUEST_CHANNEL_ID }).catch(() => null);
    res.json({ success: true, channelId: TRAINING_REQUEST_CHANNEL_ID, messageId: sent?.id || null, nextAvailableAt: new Date(now.getTime() + TRAINING_REQUEST_COOLDOWN_MS).toISOString() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/trainings/:id/enroll', requireMember(), async (req, res) => {
  try {
    const roles = await memberRoleIdsApi(req.userId).catch(() => []);
    if (!roles.includes(TRAINEE_ROLE_ID)) return res.status(403).json({ error: 'Only members with the Trainee role may reserve a trainee spot.' });
    const base = trainingIdFilter(req.params.id);
    const existingDoc = await StaffTraining.findOne(base).lean().catch(() => null);
    if (!existingDoc) return res.status(404).json({ error: 'Training not found.' });
    if (existingDoc.visibleToTrainees === false && String(existingDoc.trainerId) !== String(req.userId) && !(await cadIsMgmt(req).catch(() => false))) return res.status(403).json({ error: 'This training is not visible to trainees yet.' });
    const updated = await StaffTraining.findOneAndUpdate(
      { ...base, status: 'announced', 'attendees.traineeId': { $ne: req.userId }, $expr: { $lt: [{ $size: '$attendees' }, '$capacity'] } },
      { $push: { attendees: { traineeId: req.userId, signedUpAt: new Date() } } },
      { new: true },
    ).catch(() => null);
    if (!updated) {
      const doc = await StaffTraining.findOne(base).lean().catch(() => null);
      if (!doc) return res.status(404).json({ error: 'Training not found.' });
      if (doc.status !== 'announced') return res.status(409).json({ error: 'This training is no longer accepting trainees.' });
      if ((doc.attendees || []).some((a) => String(a.traineeId) === String(req.userId))) return res.status(409).json({ error: 'You already reserved a spot in this training.' });
      return res.status(409).json({ error: 'This training is full.' });
    }
    await refreshTrainingAnnouncement(updated.toObject ? updated.toObject() : updated).catch(() => null);
    await writeAudit(req.userId, 'training_enroll', 'training', updated.trainingId, {}).catch(() => null);
    res.json({ ok: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/trainings/:id', requireMember(), async (req, res) => {
  try {
    const v = await trainingViewer(req);
    if (!v.isTrainer) return res.status(403).json({ error: 'Training Team or management only.' });
    const doc = await StaffTraining.findOne(trainingIdFilter(req.params.id)).lean().catch(() => null);
    if (!doc) return res.status(404).json({ error: 'Training not found.' });
    if (String(doc.trainerId) !== String(req.userId) && !v.isMgmt) return res.status(403).json({ error: 'Only the hosting trainer or management can do that.' });
    const action = String(req.body?.action || '');
    if (action === 'publish') {
      if (doc.status !== 'announced') return res.status(409).json({ error: 'Only an announced training can be made visible to trainees.' });
      if (doc.visibleToTrainees !== false) return res.status(409).json({ error: 'This training is already visible to trainees.' });
      const open = await StaffTraining.findOne({ guildId: GUILD_ID, trainerId: doc.trainerId, status: 'announced', startAt: { $gt: new Date(Date.now() - 86400000) }, visibleToTrainees: { $ne: false }, _id: { $ne: doc._id } }).sort({ startAt: -1 }).lean().catch(() => null);
      if (open) return res.status(409).json({ error: `That trainer already has a published training announcement (starts ${new Date(open.startAt).toLocaleString()}). Cancel or complete it before publishing another.` });
      const ts = await trainingSettings();
      const st = await fetchErlcStatus().catch(() => null);
      const playerCount = st?.players ?? null;
      if (playerCount === null) return res.status(502).json({ error: `The ER:LC API did not return a player list, so the ${ts.minPlayers}-player minimum cannot be verified (same rule as the bot command).` });
      if (playerCount < ts.minPlayers) return res.status(400).json({ error: `Training announcements require at least ${ts.minPlayers} players in ER:LC. The server currently has ${playerCount}.` });
      let messageId = null;
      try { messageId = await postTrainingAnnouncement(doc); }
      catch (e) { return res.status(502).json({ error: `The training announcement could not be sent: ${e.message}` }); }
      const visibleAt = new Date();
      await StaffTraining.updateOne({ _id: doc._id, visibleToTrainees: false }, { $set: { visibleToTrainees: true, visibleAt, ...(messageId ? { messageId } : {}) } }).catch(() => null);
      await writeAudit(req.userId, 'training_published', 'training', doc.trainingId, { players: playerCount }).catch(() => null);
      res.json({ ok: true, visibleToTrainees: true, visibleAt, messageId });
      return;
    }
    if (action === 'quiz-open' || action === 'quiz-close') {
      if (doc.status === 'cancelled') return res.status(409).json({ error: 'A cancelled training has no quiz.' });
      const open = action === 'quiz-open';
      await StaffTraining.updateOne({ _id: doc._id }, { $set: { quizOpen: open, ...(open ? { quizOpenedAt: new Date() } : {}) } }).catch(() => null);
      await writeAudit(req.userId, open ? 'training_quiz_opened' : 'training_quiz_closed', 'training', doc.trainingId, { attendees: (doc.attendees || []).length }).catch(() => null);
      // Opening the quiz pings every attendee by DM so it actually
      // "pops up" for them instead of silently appearing as a tab.
      if (open) {
        const epoch = Math.floor(new Date(doc.startAt).getTime() / 1000);
        const quizUrl = `${String(process.env.FRONTEND_ORIGIN || 'https://aksrp-dashboard-frontend.vercel.app').split(',')[0].trim().replace(/\/+$/, '')}/trainings#quiz`;
        const attendeeIds = [...new Set((doc.attendees || []).map((a) => String(a.traineeId)).filter(Boolean))];
        for (const tid of attendeeIds) {
          await sendDM(tid, { components: [C.container(C.text(`# <a:checkmark:1482036290022015014> Training Quiz Open\n<@${tid}>, your trainer has opened the quiz for your staff training starting <t:${epoch}:R>.\n\nTake it now on the dashboard: **[Training Quiz](${quizUrl})** The quiz is one part of your training \u2014 your trainer still records your overall result, and your quiz answers are shared with them.\n\n**Training ID:** \`${doc.trainingId}\``))] }).catch(() => null);
        }
      }
      res.json({ ok: true, quizOpen: open });
      return;
    }
    if (action === 'cancel' || action === 'complete') {
      if (doc.status !== 'announced') return res.status(409).json({ error: `This training is already ${doc.status}.` });
      const now = new Date();
      const set = action === 'cancel' ? { status: 'cancelled', cancelledAt: now, quizOpen: false } : { status: 'completed', completedAt: now, quizOpen: false };
      await StaffTraining.updateOne({ _id: doc._id, status: 'announced' }, { $set: set }).catch(() => null);
      await refreshTrainingAnnouncement({ ...doc, ...set }).catch(() => null);
      await writeAudit(req.userId, action === 'cancel' ? 'training_cancelled' : 'training_completed', 'training', doc.trainingId, {}).catch(() => null);
      res.json({ ok: true, status: set.status });
      return;
    }
    if (action === 'attendee') {
      const traineeId = String(req.body?.traineeId || '');
      if (!traineeId) return res.status(400).json({ error: 'Missing trainee.' });
      // Nobody records their own result - not even trainer/management
      // attendees. The host (or another trainer/manager) records it.
      if (traineeId === String(req.userId)) return res.status(403).json({ error: 'You cannot record your own training result. Ask the trainer hosting this training to record it.' });
      const scoresIn = req.body?.scores || {};
      const cleanScores = {};
      for (const k of ['driving', 'spag', 'modcallHandling', 'professionalism']) {
        const n = scoresIn[k];
        cleanScores[k] = (n === null || n === '' || n === undefined) ? null : Math.max(0, Math.min(100, Number(n) || 0));
      }
      const cleanResult = ['pass', 'fail'].includes(req.body?.result) ? req.body.result : null;
      let cleanChecklist = null;
      if (req.body?.checklist && typeof req.body.checklist === 'object' && !Array.isArray(req.body.checklist)) {
        cleanChecklist = {};
        for (const item of TRAINING_CHECKLIST_ITEMS) if (item.key in req.body.checklist) cleanChecklist[item.key] = !!req.body.checklist[item.key];
        if (!Object.keys(cleanChecklist).length) cleanChecklist = null;
      }
      const attendeeSet = { 'attendees.$[a].result': cleanResult, 'attendees.$[a].scores': cleanScores, 'attendees.$[a].trainerNotes': String(req.body?.notes || '').slice(0, 1000), 'attendees.$[a].resultSubmittedAt': new Date() };
      if (cleanChecklist) attendeeSet['attendees.$[a].checklist'] = cleanChecklist;
      const r = await StaffTraining.updateOne(
        { _id: doc._id, 'attendees.traineeId': traineeId },
        { $set: attendeeSet },
        { arrayFilters: [{ 'a.traineeId': traineeId }] },
      ).catch(() => null);
      if (!r?.matchedCount) return res.status(404).json({ error: 'Attendee not found on this training.' });
      await writeAudit(req.userId, 'training_result', 'training', doc.trainingId, { traineeId, result: cleanResult }).catch(() => null);
      if (cleanResult) {
        const passed = cleanResult === 'pass';
        const scoreLines = [
          ['Driving', cleanScores.driving], ['SPaG', cleanScores.spag],
          ['Modcall handling', cleanScores.modcallHandling], ['Professionalism', cleanScores.professionalism],
        ].filter(([, v]) => v !== null && v !== undefined).map(([k, v]) => `> **${k}:** ${v}`).join('\n');
        const notes = String(req.body?.notes || '').trim();
        const detail = `${scoreLines ? `**Scores**\n${scoreLines}\n` : ''}${notes ? `**Trainer notes**\n> ${notes}\n` : ''}**Training ID:** \`${doc.trainingId}\``;
        const mark = passed ? '<a:checkmark:1482036290022015014>' : '<a:xmark:1482372774684000306>';
        await sendDM(traineeId, { components: [C.container(C.text(`# ${mark} Training Result - ${passed ? 'Passed' : 'Failed'}\n<@${traineeId}>, your result for this staff training has been recorded by <@${doc.trainerId}>.\n\n${detail}`))] }).catch(() => null);
        if (String(doc.trainerId) && String(doc.trainerId) !== String(traineeId)) {
          const recordedBy = String(req.userId) !== String(doc.trainerId) ? `\nRecorded by <@${req.userId}>.` : '';
          await sendDM(doc.trainerId, { components: [C.container(C.text(`# ${mark} Training Result Recorded - ${passed ? 'Passed' : 'Failed'}\nA result has been recorded for <@${traineeId}> on your training.${recordedBy}\n\n${detail}`))] }).catch(() => null);
        }
        // Mirror the bot: post the result container to the training
        // results channel. Web-recorded results were DM-only before,
        // so they never appeared there.
        try {
          const banners = await trainingBannersApi().catch(() => null);
          const scoreFmt = (v) => (v === null || v === undefined ? '-' : `${v}/10`);
          const rLines = [
            `## Staff Training Results\n-# CC: <@${traineeId}> | <@${doc.trainerId}>`,
            `<@${traineeId}>, you have reached the end of this training. Your result and score breakdown are below.`,
            '<:divider_White:1482034782891147435>'.repeat(8),
            '**Information**',
            `> Status: ${passed ? 'Passed' : 'Failed'}`,
            `> Driving: ${scoreFmt(cleanScores.driving)}`,
            `> SPaG: ${scoreFmt(cleanScores.spag)}`,
            `> Modcall handling: ${scoreFmt(cleanScores.modcallHandling)}`,
            `> Professionalism: ${scoreFmt(cleanScores.professionalism)}`,
          ];
          if (cleanChecklist) {
            const met = TRAINING_CHECKLIST_ITEMS.filter((i) => cleanChecklist[i.key]).length;
            const missed = TRAINING_CHECKLIST_ITEMS.filter((i) => cleanChecklist[i.key] === false).map((i) => i.label);
            rLines.push(`> Checklist: ${met}/${TRAINING_CHECKLIST_ITEMS.length} met`);
            if (missed.length) rLines.push(`> Not met: ${missed.join('; ')}`);
          }
          rLines.push(`> Trainer notes: ${notes || 'No additional notes provided.'}`, '');
          rLines.push(passed
            ? `Congratulations on passing your **Staff Training**. Head to <#1459609024507940974>, review the handbook, and get started.`
            : 'You did not pass this session. Please review the trainer notes and arrange another training with the Staff Training Team.');
          rLines.push('', `**Training ID:** \`${doc.trainingId}\``);
          const parts = [];
          if (banners?.top) parts.push(C.mediaGallery([banners.top]));
          parts.push(C.text(rLines.join('\n')), C.separator(true));
          if (banners?.bottom) parts.push(C.mediaGallery([banners.bottom]));
          await sendChannelMessage('1482460045055758367', { components: [C.container(...parts)], mentionUsers: [traineeId, String(doc.trainerId)] });
        } catch (e) { console.error('[Trainings] results-channel post failed:', e.message); }
      }
      res.json({ ok: true });
      return;
    }
    return res.status(400).json({ error: 'Unknown action.' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// ─── Management: activity heatmap, member timeline, CAD quota ───
app.get('/api/management/activity-heatmap', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const days = Math.min(90, Math.max(1, Number(req.query.days || 30)));
    const since = new Date(Date.now() - days * 86400000);
    const grid = Array.from({ length: 7 }, () => Array(24).fill(0));
    let total = 0;
    const bucket = (d) => { const dt = new Date(d); if (isNaN(dt)) return; grid[dt.getDay()][dt.getHours()] += 1; total += 1; };
    const shifts = await Shift.find({ createdAt: { $gte: since } }).select('createdAt clockInAt startTime').lean().catch(() => []);
    for (const s of shifts) bucket(s.clockInAt || s.startTime || s.createdAt);
    const calls = await CadCall.find({ createdAt: { $gte: since } }).select('timeline').lean().catch(() => []);
    for (const c of calls) for (const t of (c.timeline || [])) bucket(t.at);
    res.json({ days, grid, total, note: 'Rows are Sunday→Saturday (local server time). Sources: shift clock-ins + CAD call activity.' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/management/cad-quota', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const days = Math.min(90, Math.max(1, Number(req.query.days || 7)));
    const since = new Date(Date.now() - days * 86400000);
    const calls = await CadCall.find({ guildId: GUILD_ID, status: 'closed', updatedAt: { $gte: since }, assignedCharacterId: { $exists: true, $ne: null } }).select('assignedCharacterId division').lean().catch(() => []);
    const byChar = new Map();
    for (const c of calls) byChar.set(c.assignedCharacterId, (byChar.get(c.assignedCharacterId) || 0) + 1);
    const out = [];
    for (const [cid, handled] of byChar.entries()) {
      const ch = await CadCharacter.findById(cid).select('discordId callsign name division').lean().catch(() => null);
      if (!ch) continue;
      out.push({ characterId: cid, discordId: ch.discordId, callsign: ch.callsign, name: ch.name, division: ch.division, callsHandled: handled });
    }
    out.sort((a, b) => b.callsHandled - a.callsHandled);
    const byUser = {};
    for (const r of out) byUser[r.discordId] = (byUser[r.discordId] || 0) + r.callsHandled;
    res.json({ days, rows: out, byUser });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/management/timeline/:discordId', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const id = String(req.params.discordId || '');
    if (!/^\d{17,20}$/.test(id)) return res.status(400).json({ error: 'Enter a valid Discord user ID.' });
    const entries = [];
    const run = async (model, fields, map) => {
      try {
        const rows = await model.find({ $or: fields.map((f) => ({ [f]: id })) }).limit(100).lean();
        for (const r of rows) { const e = map(r); if (e) entries.push(e); }
      } catch {}
    };
    const at = (r) => r.timestamp || r.createdAt || r.decidedAt || r.closedAt || null;
    await run(ModCase, ['targetId', 'userId', 'discordId', 'targetDiscordId'], (r) => ({ at: at(r), type: 'Discord moderation', label: `${r.action || r.type || 'Case'}${r.caseId ? ` · ${r.caseId}` : ''}`, detail: r.reason || r.notes || null, status: r.status || null }));
    await run(ErlcPunishment, ['loggedById', 'discordId', 'targetId'], (r) => ({ at: at(r), type: 'ER:LC punishment', label: `${r.type || 'Punishment'} · ${r.robloxUsername || 'player'}${r.punishmentId ? ` · ${r.punishmentId}` : ''}`, detail: r.reason || null, status: r.status || null }));
    await run(Appeal, ['discordId', 'authorId', 'userId', 'submittedBy'], (r) => ({ at: at(r), type: 'Appeal', label: `Appeal (${r.type || 'ban'}) · ${r.robloxName || ''}`, detail: r.reason || null, status: r.status || null }));
    await run(Ticket, ['authorId', 'userId', 'createdBy', 'openedBy'], (r) => ({ at: at(r), type: 'Ticket', label: `Ticket ${r.ticketId || r._id}`, detail: r.subject || r.title || null, status: r.status || null }));
    await run(LeaveOfAbsence, ['discordId', 'userId'], (r) => ({ at: at(r), type: 'LOA', label: `LOA ${r.loaId || ''}`, detail: r.reason || null, status: r.status || null }));
    await run(Partnership, ['representativeId', 'managerId'], (r) => ({ at: at(r), type: 'Partnership', label: `Partnership · ${r.serverName || ''}`, detail: r.partnershipId || null, status: 'active' }));
    await run(Suggestion, ['authorId', 'userId', 'discordId'], (r) => ({ at: at(r), type: 'Suggestion', label: `Suggestion ${r.sugId || r.suggestionId || ''}`, detail: String(r.content || r.text || '').slice(0, 200) || null, status: r.status || null }));
    await run(PlayerReport, ['reporterId', 'targetId', 'reportedId', 'targetDiscordId'], (r) => ({ at: at(r), type: 'Player report', label: `Report · ${r.robloxUsername || r.targetName || ''}`, detail: r.reason || r.description || null, status: r.status || null }));
    await run(LicenseApplication, ['discordId'], (r) => ({ at: at(r), type: 'License', label: `${r.type} license application`, detail: r.denyReason || null, status: r.status || null }));
    entries.sort((a, b2) => new Date(b2.at || 0) - new Date(a.at || 0));
    res.json({ discordId: id, entries: entries.slice(0, 250) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── Member 360 search + profile (Administration) ─────────────────────
app.get('/api/admin/members/search', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const q = String(req.query.q || '').trim();
    if (q.length < 2) return res.json({ results: [] });
    const found = new Map();
    const add = (discordId, extra = {}) => {
      if (!discordId) return;
      const id = String(discordId);
      if (!found.has(id)) found.set(id, { discordId: id, discordUsername: null, robloxId: null, robloxUsername: null, characterNames: [], ...extra });
      else Object.assign(found.get(id), extra);
    };
    const list = Array.isArray(staffCache.data) ? staffCache.data : [];
    for (const s of list) {
      if (String(s.username || '').toLowerCase().includes(q.toLowerCase())) add(s.discordId, { discordUsername: s.username });
    }
    if (/^\d{17,20}$/.test(q)) add(q);
    if (/^\d+$/.test(q)) {
      const v = await Verification.findOne({ robloxId: q }).lean().catch(() => null);
      if (v) add(v.discordId, { robloxId: String(v.robloxId) });
    } else {
      try {
        const r = await fetch('https://users.roblox.com/v1/usernames', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ usernames: [q], excludeBannedUsers: false }) });
        if (r.ok) {
          const d = await r.json();
          const hit = (d.data || [])[0];
          if (hit) {
            const v = await Verification.findOne({ robloxId: String(hit.id) }).lean().catch(() => null);
            if (v) add(v.discordId, { robloxId: String(hit.id), robloxUsername: hit.name });
          }
        }
      } catch {}
    }
    const chars = await CadCharacter.find({ guildId: GUILD_ID, name: new RegExp(escapeRegExp(q), 'i') }).select('discordId name').limit(20).lean().catch(() => []);
    for (const c of chars) {
      add(c.discordId);
      const e = found.get(String(c.discordId));
      if (e && !e.characterNames.includes(c.name)) e.characterNames.push(c.name);
    }
    const ids = [...found.keys()];
    const verifs = ids.length ? await Verification.find({ discordId: { $in: ids } }).lean().catch(() => []) : [];
    for (const v of verifs) {
      const e = found.get(String(v.discordId));
      if (e) { e.robloxId = String(v.robloxId); e.verifiedAt = v.verifiedAt || null; }
    }
    await robloxNamesForIds([...found.values()].map((e) => e.robloxId).filter(Boolean));
    for (const e of found.values()) if (e.robloxId && !e.robloxUsername) e.robloxUsername = _robloxNameCache.get(String(e.robloxId)) || null;
    res.json({ results: [...found.values()].slice(0, 20) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/admin/member/:discordId', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const discordId = String(req.params.discordId || '');
    if (!/^\d{17,20}$/.test(discordId)) return res.status(400).json({ error: 'Invalid Discord ID.' });
    const [verif, chars] = await Promise.all([
      Verification.findOne({ discordId }).lean().catch(() => null),
      CadCharacter.find({ guildId: GUILD_ID, discordId }).lean().catch(() => []),
    ]);
    if (verif?.robloxId) await robloxNamesForIds([verif.robloxId]);
    let roles = [];
    try {
      const member = await discordRest('GET', `/guilds/${GUILD_ID}/members/${discordId}`);
      const rolesMap = await guildRolesMap();
      roles = (Array.isArray(member?.roles) ? member.roles : [])
        .map((id) => rolesMap.get(id) && { id, name: rolesMap.get(id).name, position: rolesMap.get(id).position || 0 })
        .filter(Boolean).sort((a, b) => b.position - a.position).map((r) => ({ id: r.id, name: r.name }));
    } catch {}
    const staffEntry = (Array.isArray(staffCache.data) ? staffCache.data.find((s) => s.discordId === discordId) : null) || null;
    const [infractions, issuedCount, tickets, appeals, licenseApps, jobApps, ledger, shifts, loas] = await Promise.all([
      StaffInfraction.find({ guildId: GUILD_ID, userId: discordId }).sort({ createdAt: -1 }).limit(20).lean().catch(() => []),
      StaffInfraction.countDocuments({ guildId: GUILD_ID, issuedById: discordId }).catch(() => 0),
      Ticket.find({ guildId: GUILD_ID, openerId: discordId }).sort({ createdAt: -1 }).limit(10).lean().catch(() => []),
      Appeal.find({ guildId: GUILD_ID, userId: discordId }).sort({ createdAt: -1 }).limit(10).lean().catch(() => []),
      LicenseApplication.find({ guildId: GUILD_ID, discordId }).sort({ createdAt: -1 }).lean().catch(() => []),
      JobApplication.find({ guildId: GUILD_ID, discordId }).sort({ createdAt: -1 }).lean().catch(() => []),
      CivLedger.find({ guildId: GUILD_ID, $or: [{ discordId }, { robloxName: { $in: [...new Set(chars.map((c) => c.robloxUsername).filter(Boolean))] } }] }).sort({ createdAt: -1 }).limit(20).lean().catch(() => []),
      Shift.find({ $or: [{ discordId }, { userId: discordId }] }).sort({ createdAt: -1 }).limit(200).lean().catch(() => []),
      LeaveOfAbsence.find({ guildId: GUILD_ID, discordId }).sort({ requestedAt: -1 }).limit(5).lean().catch(() => []),
    ]);
    const infCounts = {};
    for (const i of infractions) { const k = `${i.type}/${i.status}`; infCounts[k] = (infCounts[k] || 0) + 1; }
    const since30 = Date.now() - 30 * 86400000;
    let shiftCount30 = 0; let shiftMins30 = 0;
    for (const s of shifts) {
      const start = new Date(s.clockInAt || s.startTime || s.createdAt).getTime();
      if (isNaN(start) || start < since30) continue;
      shiftCount30 += 1;
      let mins = Number(s.durationMinutes || s.durationMins || s.minutes || 0);
      if (!mins) {
        const end = new Date(s.clockOutAt || s.endTime || 0).getTime();
        if (end > start) mins = (end - start) / 60000;
      }
      shiftMins30 += mins;
    }
    const [staffNotesRaw, feedback] = await Promise.all([
      StaffNote.find({ guildId: GUILD_ID, targetId: discordId }).sort({ createdAt: -1 }).limit(50).lean().catch(() => []),
      feedbackSummaryFor(discordId).catch(() => null),
    ]);
    const altFlag = (await altFlagsForAll().catch(() => [])).find((f) => f.discordId === discordId) || null;
    res.json({
      profile: {
        discordId,
        discordUsername: staffEntry?.username || verif?.discordUsername || null,
        roles,
        verification: verif ? { robloxId: String(verif.robloxId), robloxUsername: _robloxNameCache.get(String(verif.robloxId)) || null, verifiedAt: verif.verifiedAt || null } : null,
        characters: chars.map((c) => ({ name: c.name, callsign: c.callsign, division: c.division, job: c.job || null, robloxUsername: c.robloxUsername || null, available: !!c.available, licenses: { drivers: licValid(c, 'drivers'), firearms: licValid(c, 'firearms'), business: licValid(c, 'business'), watercraft: licValid(c, 'watercraft') } })),
        infractions: infractions.map((i) => ({ type: i.type, status: i.status, caseNumber: i.caseNumber, reason: i.reason, issuedById: i.issuedById, createdAt: i.createdAt, endsAt: i.endsAt || null })),
        infractionCounts: infCounts,
        issuedCount,
        tickets: tickets.map((t) => ({ ticketNumber: t.ticketNumber, typeKey: t.typeKey, status: t.status, channelName: t.channelName, createdAt: t.createdAt })),
        appeals: appeals.map((a) => ({ type: a.type, status: a.status, createdAt: a.createdAt })),
        licenseApplications: licenseApps.map((l) => ({ type: l.type, status: l.status, createdAt: l.createdAt })),
        jobApplications: jobApps.map((j) => ({ job: j.job, status: j.status, createdAt: j.createdAt })),
        ledger,
        loa: loas.map((l) => ({ status: l.status, requestedAt: l.requestedAt || l.createdAt, endsAt: l.endsAt || null })),
        shifts30d: { count: shiftCount30, minutes: Math.round(shiftMins30) },
        staffNotes: staffNotesRaw.map((n) => ({ _id: String(n._id), authorId: n.authorId, authorName: staffCacheName(n.authorId), text: n.text, createdAt: n.createdAt })),
        feedback,
        altFlag,
      },
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── Staff notes (Member 360) + staff feedback viewer + on-duty roster ───
// Feedback is anonymous by design (bot /feedback): submitterId is NEVER
// selected or returned by any endpoint here.
function feedbackStats(rows) {
  const since30 = Date.now() - 30 * 86400000;
  const r30 = (rows || []).filter((f) => new Date(f.timestamp).getTime() >= since30);
  const avg = (arr) => (arr.length ? arr.reduce((s, f) => s + Number(f.rating || 0), 0) / arr.length : null);
  const avg30 = avg(r30);
  return {
    count: (rows || []).length,
    avg: avg(rows || []),
    count30d: r30.length,
    avg30d: avg30,
    flagged: r30.length >= 3 && avg30 !== null && avg30 <= 2.5,
  };
}
async function feedbackSummaryFor(discordId) {
  const rows = await StaffFeedback.find({ staffId: String(discordId) }).select('rating note timestamp').sort({ timestamp: -1 }).limit(500).lean().catch(() => []);
  return { ...feedbackStats(rows), recent: rows.slice(0, 20).map((f) => ({ rating: f.rating, note: f.note, timestamp: f.timestamp })) };
}
function staffCacheName(id) {
  return (Array.isArray(staffCache.data) ? staffCache.data.find((s) => String(s.discordId) === String(id))?.username : null) || null;
}
async function feedbackAccess(req) {
  if (await cadIsMgmt(req).catch(() => false)) return true;
  const roles = await memberRoleIdsApi(req.userId).catch(() => []);
  return userHighRankAccess(req.userId, roles).catch(() => false);
}
app.post('/api/admin/member/:discordId/notes', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const discordId = String(req.params.discordId || '');
    if (!/^\d{17,20}$/.test(discordId)) return res.status(400).json({ error: 'Invalid Discord ID.' });
    const text = String(req.body?.text || '').trim().slice(0, 1000);
    if (!text) return res.status(400).json({ error: 'Note text is required.' });
    const note = await StaffNote.create({ guildId: GUILD_ID, targetId: discordId, authorId: req.userId, text });
    await writeAudit(req.userId, 'staff_note_added', 'member', discordId, { noteId: String(note._id) }).catch(() => null);
    res.status(201).json({ note: { _id: String(note._id), authorId: note.authorId, authorName: staffCacheName(note.authorId), text: note.text, createdAt: note.createdAt } });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/admin/member/:discordId/notes', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const rows = await StaffNote.find({ guildId: GUILD_ID, targetId: String(req.params.discordId || '') }).sort({ createdAt: -1 }).limit(100).lean().catch(() => []);
    res.json({ notes: rows.map((n) => ({ _id: String(n._id), authorId: n.authorId, authorName: staffCacheName(n.authorId), text: n.text, createdAt: n.createdAt })) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.delete('/api/admin/member/:discordId/notes/:noteId', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const note = await StaffNote.findOne({ _id: String(req.params.noteId || ''), guildId: GUILD_ID, targetId: String(req.params.discordId || '') }).lean().catch(() => null);
    if (!note) return res.status(404).json({ error: 'Note not found.' });
    if (String(note.authorId) !== String(req.userId) && req.userRole !== 'ownership') return res.status(403).json({ error: 'You can only delete your own notes.' });
    await StaffNote.deleteOne({ _id: note._id }).catch(() => null);
    await writeAudit(req.userId, 'staff_note_deleted', 'member', String(req.params.discordId || ''), { noteId: String(note._id) }).catch(() => null);
    res.json({ ok: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// ─── HANDBOOKS ─── Docs with ordered sections (Google-Docs-lite).
// Administration members create/edit/delete in every area; viewing uses
// the same gate as the page that embeds the section.
const Handbook = mongoose.model('Handbook', new mongoose.Schema({}, { strict: false }));
// Pending staff-channel change posts written on handbook edits; the bot
// relays them (utils/handbookRelay.js) to the staff changelog channel.
const HandbookChangePost = mongoose.model('HandbookChangePost', new mongoose.Schema({}, { strict: false }));
function handbookChangeLines(oldTitle, oldSections, newTitle, newSections) {
  const lines = [];
  if (String(oldTitle || '') !== String(newTitle || '')) lines.push(`Title changed: "${String(oldTitle || '').slice(0, 80)}" → "${String(newTitle || '').slice(0, 80)}"`);
  const oldById = new Map((Array.isArray(oldSections) ? oldSections : []).map((s) => [String(s?.id || ''), s]));
  const newIds = new Set((Array.isArray(newSections) ? newSections : []).map((s) => String(s?.id || '')));
  for (const s of newSections || []) {
    const old = oldById.get(String(s?.id || ''));
    if (!old) lines.push(`+ Section added: "${String(s.heading || 'Untitled').slice(0, 80)}"`);
    else if (String(old.heading || '') !== String(s.heading || '') || String(old.body || '') !== String(s.body || '')) lines.push(`~ Section edited: "${String(s.heading || old.heading || 'Untitled').slice(0, 80)}"`);
  }
  for (const s of oldSections || []) {
    if (!newIds.has(String(s?.id || ''))) lines.push(`- Section removed: "${String(s.heading || 'Untitled').slice(0, 80)}"`);
  }
  return lines.slice(0, 12);
}
async function queueHandbookChangePost({ handbookId, title, area, editorId, lines }) {
  if (!lines?.length) return;
  await HandbookChangePost.create({ guildId: GUILD_ID, handbookId: String(handbookId || ''), title: String(title || 'Handbook').slice(0, 200), area: String(area || ''), editorId: String(editorId || ''), lines: lines.slice(0, 12), posted: false, attempts: 0, createdAt: new Date() }).catch(() => null);
}
const HANDBOOK_AREAS = ['staff', 'management', 'highranks', 'discordstaff', 'administration', 'trainings'];
function cleanHandbookSections(arr) {
  return (Array.isArray(arr) ? arr : []).slice(0, 60).map((s, i) => ({
    id: String(s?.id || '').slice(0, 60) || `s${i}-${Date.now().toString(36)}`,
    heading: String(s?.heading || '').trim().replace(/\s+/g, ' ').slice(0, 140) || 'Untitled section',
    body: String(s?.body || '').slice(0, 30000),
  }));
}
async function handbookAuth(req, area) {
  const header = req.headers.authorization;
  if (!header?.startsWith('Bearer ')) return { ok: false };
  let payload = null;
  try { payload = require('jsonwebtoken').verify(header.slice(7), process.env.JWT_SECRET); if (payload.type === 'cad') return { ok: false }; } catch { return { ok: false }; }
  req.userId = payload.sub;
  const fresh = await getUserRole(payload.sub).catch(() => undefined);
  const role = fresh === undefined ? payload.role : fresh;
  req.userRole = role;
  req.role = role;
  const canEdit = role === 'administration' || role === 'ownership';
  if (area === 'discordstaff') {
    if (canEdit) return { ok: true, canEdit };
    const roles = await getMemberRoleIds(payload.sub).catch(() => []);
    return { ok: !!discordStaffTierFlags(roles, payload.sub).canViewDiscordStaff, canEdit };
  }
  if (area === 'administration') return { ok: canEdit, canEdit };
  // Trainings handbook: Training Team / management only - trainees
  // (member role + Trainee Discord role) must NOT see it.
  if (area === 'trainings') {
    if (canEdit || MGMT_ROLES.includes(role)) return { ok: true, canEdit };
    const roles = await getMemberRoleIds(payload.sub).catch(() => []);
    return { ok: roles.includes(TRAINER_ROLE_ID), canEdit };
  }
  if (!role) return { ok: false };
  if (area === 'staff') return { ok: STAFF_ROLES.includes(role), canEdit };
  if (canEdit || MGMT_ROLES.includes(role)) return { ok: true, canEdit };
  if (area === 'highranks' && await userHighRankAccess(payload.sub).catch(() => false)) return { ok: true, canEdit };
  return { ok: false, canEdit };
}
app.get('/api/handbooks', async (req, res) => {
  try {
    const area = String(req.query.area || '');
    if (!HANDBOOK_AREAS.includes(area)) return res.status(400).json({ error: 'Unknown handbook area.' });
    const auth = await handbookAuth(req, area).catch(() => ({ ok: false }));
    if (!auth.ok) return res.status(403).json({ error: 'No access to this handbook section.' });
    const docs = await Handbook.find({ guildId: GUILD_ID, area }).sort({ updatedAt: -1 }).lean().catch(() => []);
    res.json({ canEdit: !!auth.canEdit, handbooks: docs.map((d) => ({ _id: d._id, title: d.title, area: d.area, sectionCount: (d.sections || []).length, createdBy: d.createdBy || null, updatedBy: d.updatedBy || null, createdAt: d.createdAt || null, updatedAt: d.updatedAt || null })) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/handbooks/:id', async (req, res) => {
  try {
    const doc = await Handbook.findOne({ guildId: GUILD_ID, _id: req.params.id }).lean().catch(() => null);
    if (!doc) return res.status(404).json({ error: 'Handbook not found.' });
    const auth = await handbookAuth(req, doc.area).catch(() => ({ ok: false }));
    if (!auth.ok) return res.status(403).json({ error: 'No access to this handbook section.' });
    res.json({ canEdit: !!auth.canEdit, handbook: doc });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/handbooks', async (req, res) => {
  try {
    const area = String(req.body?.area || '');
    if (!HANDBOOK_AREAS.includes(area)) return res.status(400).json({ error: 'Unknown handbook area.' });
    const auth = await handbookAuth(req, area).catch(() => ({ ok: false }));
    if (!auth.canEdit) return res.status(403).json({ error: 'Only Administration can create handbooks.' });
    const title = String(req.body?.title || '').trim().slice(0, 120) || 'Untitled handbook';
    const now = new Date();
    const doc = await Handbook.create({ guildId: GUILD_ID, area, title, sections: [{ id: `s-${Date.now().toString(36)}`, heading: 'Introduction', body: '' }], createdBy: req.userId, updatedBy: req.userId, createdAt: now, updatedAt: now });
    await queueHandbookChangePost({ handbookId: doc._id, title, area, editorId: req.userId, lines: ['Handbook created.'] });
    await writeAudit(req.userId, 'handbook.create', 'handbook', String(doc._id), { area, title });
    res.status(201).json({ success: true, canEdit: true, handbook: doc.toObject() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/handbooks/:id', async (req, res) => {
  try {
    const doc = await Handbook.findOne({ guildId: GUILD_ID, _id: req.params.id }).catch(() => null);
    if (!doc) return res.status(404).json({ error: 'Handbook not found.' });
    const auth = await handbookAuth(req, doc.area).catch(() => ({ ok: false }));
    if (!auth.canEdit) return res.status(403).json({ error: 'Only Administration can edit handbooks.' });
    const title = String(req.body?.title || '').trim().slice(0, 120) || doc.title;
    const sections = cleanHandbookSections(req.body?.sections);
    const changeLines = handbookChangeLines(doc.title, doc.sections, title, sections);
    const now = new Date();
    await persistFields(Handbook, doc, { title, sections, updatedBy: req.userId, updatedAt: now });
    await queueHandbookChangePost({ handbookId: doc._id, title, area: doc.area, editorId: req.userId, lines: changeLines });
    await writeAudit(req.userId, 'handbook.update', 'handbook', String(doc._id), { area: doc.area, title, sections: sections.length });
    res.json({ success: true, canEdit: true, handbook: { guildId: GUILD_ID, _id: doc._id, area: doc.area, title, sections, createdBy: doc.createdBy || null, updatedBy: req.userId, createdAt: doc.createdAt || null, updatedAt: now } });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.delete('/api/handbooks/:id', async (req, res) => {
  try {
    const doc = await Handbook.findOne({ guildId: GUILD_ID, _id: req.params.id }).lean().catch(() => null);
    if (!doc) return res.status(404).json({ error: 'Handbook not found.' });
    const auth = await handbookAuth(req, doc.area).catch(() => ({ ok: false }));
    if (!auth.canEdit) return res.status(403).json({ error: 'Only Administration can delete handbooks.' });
    await Handbook.deleteOne({ _id: doc._id });
    await queueHandbookChangePost({ handbookId: doc._id, title: doc.title, area: doc.area, editorId: req.userId, lines: [`Handbook deleted (${(doc.sections || []).length} sections).`] });
    await writeAudit(req.userId, 'handbook.delete', 'handbook', String(doc._id), { area: doc.area, title: doc.title });
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// Discord server emojis for the handbook editor picker (cached 5 min).
let _emojiCache = { at: 0, data: null };
app.get('/api/emojis', requireMember(), async (req, res) => {
  try {
    if (_emojiCache.data && Date.now() - _emojiCache.at < 300000) return res.json({ emojis: _emojiCache.data });
    const r = await fetch(`${DISCORD_API}/guilds/${GUILD_ID}/emojis`, { headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` } });
    if (!r.ok) return res.status(502).json({ error: `Discord emoji list failed (${r.status}).` });
    const arr = await r.json().catch(() => []);
    const emojis = (Array.isArray(arr) ? arr : []).map((e) => ({ id: String(e.id), name: e.name, animated: !!e.animated, url: `https://cdn.discordapp.com/emojis/${e.id}.${e.animated ? 'gif' : 'png'}?size=64` }));
    _emojiCache = { at: Date.now(), data: emojis };
    res.json({ emojis });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/roles', requireMember(), async (req, res) => {
  try { res.json(await fetchGuildRoles()); }
  catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/management/feedback', requireMember(), async (req, res) => {
  try {
    if (!(await feedbackAccess(req))) return res.status(403).json({ error: 'Management or High Ranks only.' });
    const rows = await StaffFeedback.find({}).select('staffId rating note timestamp').sort({ timestamp: -1 }).limit(5000).lean().catch(() => []);
    const byStaff = new Map();
    for (const f of rows) {
      const id = String(f.staffId);
      if (!byStaff.has(id)) byStaff.set(id, []);
      byStaff.get(id).push(f);
    }
    const nameMap = await trainingNameMap([...byStaff.keys()]).catch(() => new Map());
    const unresolved = [...byStaff.keys()].filter((id) => !staffCacheName(id) && !_discordNameCache.has(id));
    for (let i = 0; i < unresolved.length; i += 25) {
      await Promise.all(unresolved.slice(i, i + 25).map((id) => discordUsernameFor(id))).catch(() => null);
    }
    const staff = [...byStaff.entries()].map(([id, list]) => ({
      discordId: id,
      name: staffCacheName(id) || _discordNameCache.get(id) || nameMap.get(id) || id,
      ...feedbackStats(list),
    })).sort((a, b) => (b.flagged - a.flagged) || (b.count30d - a.count30d) || (b.count - a.count));
    res.json({ staff, flaggedCount: staff.filter((s) => s.flagged).length });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/management/feedback/:discordId', requireMember(), async (req, res) => {
  try {
    if (!(await feedbackAccess(req))) return res.status(403).json({ error: 'Management or High Ranks only.' });
    const discordId = String(req.params.discordId || '');
    const rows = await StaffFeedback.find({ staffId: discordId }).select('rating note timestamp').sort({ timestamp: -1 }).limit(100).lean().catch(() => []);
    const nameMap = await trainingNameMap([discordId]).catch(() => new Map());
    res.json({
      discordId,
      name: staffCacheName(discordId) || (await discordUsernameFor(discordId).catch(() => null)) || nameMap.get(discordId) || discordId,
      ...feedbackStats(rows),
      recent: rows.map((f) => ({ rating: f.rating, note: f.note, timestamp: f.timestamp })),
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/staff/on-duty', requireMember(), async (req, res) => {
  try {
    const [chars, shifts] = await Promise.all([
      CadCharacter.find({ guildId: GUILD_ID, available: true, division: { $in: ['le', 'fd', 'dot'] } }).select('discordId name callsign division availableSince').lean().catch(() => []),
      Shift.find({ guildId: GUILD_ID, status: { $in: ['active', 'break'] } }).select('discordId userId startedAt startTime status').lean().catch(() => []),
    ]);
    const byId = new Map();
    for (const c of chars) byId.set(String(c.discordId), { discordId: String(c.discordId), name: c.name, callsign: c.callsign || null, division: c.division, source: 'cad', since: c.availableSince || null });
    for (const s of shifts) {
      const id = String(s.discordId || s.userId || '');
      if (!id || byId.has(id)) continue;
      byId.set(id, { discordId: id, name: null, callsign: null, division: null, source: 'shift', since: s.startedAt || s.startTime || null });
    }
    const nameMap = await trainingNameMap([...byId.keys()]).catch(() => new Map());
    const divRank = { le: 0, fd: 1, dot: 2 };
    const onDuty = [...byId.values()]
      .map((p) => ({ ...p, name: p.name || nameMap.get(p.discordId) || staffCacheName(p.discordId) || p.discordId }))
      .sort((a, b) => ((divRank[a.division] ?? 3) - (divRank[b.division] ?? 3)) || String(a.name).localeCompare(String(b.name)));
    res.json({ onDuty, count: onDuty.length });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// ─── Alt-account flags + onboarding tracker + staff leaderboard ───
// Alt flags are computed live from Verification + active ER:LC bans:
//  - shared_roblox: same Roblox account linked to 2+ Discord accounts
//  - banned_roblox: linked Roblox account has an active ER:LC ban
//  - banned_alt: both (shared account, at least one match banned)
async function altFlagsForAll() {
  const [verifs, bans] = await Promise.all([
    Verification.find({}).select('discordId robloxId verifiedAt').lean().catch(() => []),
    ErlcPunishment.find({ guildId: GUILD_ID, type: 'ban', status: 'active' }).select('robloxId robloxUsername').lean().catch(() => []),
  ]);
  await robloxNamesForIds(verifs.map((v) => v.robloxId)).catch(() => null);
  for (const v of verifs) v.robloxUsername = _robloxNameCache.get(String(v.robloxId)) || null;
  const bannedIds = new Set(bans.map((b) => String(b.robloxId || '')).filter(Boolean));
  const bannedNames = new Set(bans.map((b) => String(b.robloxUsername || '').toLowerCase()).filter(Boolean));
  const byRoblox = new Map();
  for (const v of verifs) {
    if (!v.robloxId || !v.discordId) continue;
    const k = String(v.robloxId);
    if (!byRoblox.has(k)) byRoblox.set(k, []);
    byRoblox.get(k).push(v);
  }
  const out = [];
  for (const v of verifs) {
    if (!v.robloxId || !v.discordId) continue;
    const k = String(v.robloxId);
    const others = (byRoblox.get(k) || []).filter((o) => String(o.discordId) !== String(v.discordId));
    const banned = bannedIds.has(k) || bannedNames.has(String(v.robloxUsername || '').toLowerCase());
    if (!others.length && !banned) continue;
    out.push({
      discordId: String(v.discordId),
      robloxId: k,
      robloxUsername: v.robloxUsername || null,
      reason: banned ? (others.length ? 'banned_alt' : 'banned_roblox') : 'shared_roblox',
      matched: others.map((o) => ({ discordId: String(o.discordId), robloxUsername: o.robloxUsername || null })),
      verifiedAt: v.verifiedAt || null,
    });
  }
  const sev = { banned_alt: 0, banned_roblox: 1, shared_roblox: 2 };
  return out.sort((a, b) => ((sev[a.reason] ?? 9) - (sev[b.reason] ?? 9)) || String(a.robloxUsername || '').localeCompare(String(b.robloxUsername || '')));
}
app.get('/api/admin/alt-flags', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const flags = await altFlagsForAll();
    const withNames = flags.map((f) => ({
      ...f,
      discordUsername: staffCacheName(f.discordId) || null,
      matched: f.matched.map((m) => ({ ...m, discordUsername: staffCacheName(m.discordId) || null })),
    }));
    res.json({ flags: withNames, count: withNames.length, bannedCount: withNames.filter((f) => f.reason !== 'shared_roblox').length });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/management/onboarding', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const staff = (Array.isArray(staffCache.data) ? staffCache.data : []).map((s) => ({ discordId: String(s.discordId), username: s.username || null }));
    const ids = staff.map((s) => s.discordId);
    const idOr = [{ discordId: { $in: ids } }, { userId: { $in: ids } }];
    const [verifs, trainings, shifts] = await Promise.all([
      Verification.find({ discordId: { $in: ids } }).select('discordId verifiedAt').lean().catch(() => []),
      StaffTraining.find({ guildId: GUILD_ID, 'attendees.traineeId': { $in: ids } }).select('startAt attendees').lean().catch(() => []),
      Shift.find({ guildId: GUILD_ID, $or: idOr }).select('discordId userId startedAt').lean().catch(() => []),
    ]);
    const verMap = new Map(verifs.map((v) => [String(v.discordId), v.verifiedAt || null]));
    const trainInfo = new Map();
    for (const t of trainings) {
      for (const a of (t.attendees || [])) {
        const id = String(a.traineeId);
        if (!trainInfo.has(id)) trainInfo.set(id, { attendedAt: null, passedAt: null });
        const info = trainInfo.get(id);
        const su = a.signedUpAt ? new Date(a.signedUpAt).getTime() : NaN;
        if (!isNaN(su) && (!info.attendedAt || su < info.attendedAt)) info.attendedAt = su;
        if (a.result === 'pass') {
          const st = new Date(t.startAt).getTime();
          if (!isNaN(st) && (!info.passedAt || st < info.passedAt)) info.passedAt = st;
        }
      }
    }
    const shiftInfo = new Map();
    for (const s of shifts) {
      const id = String(s.discordId || s.userId || '');
      if (!id) continue;
      if (!shiftInfo.has(id)) shiftInfo.set(id, { firstAt: null, count: 0 });
      const info = shiftInfo.get(id);
      info.count += 1;
      const st = new Date(s.startedAt || s.createdAt).getTime();
      if (!isNaN(st) && (!info.firstAt || st < info.firstAt)) info.firstAt = st;
    }
    const now = Date.now();
    const members = staff.map((s) => {
      const verifiedAt = verMap.get(s.discordId) || null;
      const ti = trainInfo.get(s.discordId) || {};
      const si = shiftInfo.get(s.discordId) || {};
      const attendedAt = ti.attendedAt || null;
      const passedAt = ti.passedAt || null;
      const firstShiftAt = si.firstAt || null;
      const shiftsCount = si.count || 0;
      let stage = 0;
      if (verifiedAt) stage = 1;
      if (attendedAt) stage = 2;
      if (passedAt) stage = 3;
      if (firstShiftAt) stage = 4;
      if (firstShiftAt && (now - firstShiftAt >= 30 * 86400000 || shiftsCount >= 14)) stage = 5;
      const stepTimes = [null, verifiedAt, attendedAt, passedAt, firstShiftAt, firstShiftAt];
      const lastProgressAt = stage > 0 ? (stepTimes[stage] ? new Date(stepTimes[stage]).toISOString() : null) : null;
      const lastMs = lastProgressAt ? new Date(lastProgressAt).getTime() : (verifiedAt ? new Date(verifiedAt).getTime() : null);
      return {
        discordId: s.discordId, username: s.username, stage, shiftsCount,
        verifiedAt: verifiedAt ? new Date(verifiedAt).toISOString() : null,
        attendedAt: attendedAt ? new Date(attendedAt).toISOString() : null,
        passedAt: passedAt ? new Date(passedAt).toISOString() : null,
        firstShiftAt: firstShiftAt ? new Date(firstShiftAt).toISOString() : null,
        lastProgressAt,
        stuckDays: stage < 5 && lastMs ? Math.floor((now - lastMs) / 86400000) : null,
      };
    }).sort((a, b) => (a.stage - b.stage) || ((b.stuckDays || 0) - (a.stuckDays || 0)));
    const counts = {};
    for (const m of members) counts[m.stage] = (counts[m.stage] || 0) + 1;
    res.json({ members, counts, total: members.length });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// Discord username resolver with cache. staffCacheName() only works once
// the staff-list endpoint has warmed staffCache, so leaderboard rows
// otherwise fell back to raw Discord IDs.
const _discordNameCache = new Map();
async function discordUsernameFor(id) {
  const k = String(id || '');
  if (!k) return null;
  if (_discordNameCache.has(k)) return _discordNameCache.get(k);
  const me = await fetchDiscordUserById(k).catch(() => null);
  const name = me ? (me.global_name || me.username || null) : null;
  if (name) _discordNameCache.set(k, name);
  return name;
}
app.get('/api/staff/leaderboard', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const days = req.query.days === 'all' ? 0 : Math.max(1, Math.min(365, parseInt(req.query.days, 10) || 30));
    const since = days ? new Date(Date.now() - days * 86400000) : new Date(0);
    const [shifts, calls, tickets, feedback, infractions, allChars] = await Promise.all([
      Shift.find({ guildId: GUILD_ID, startedAt: { $gte: since } }).select('discordId userId startedAt createdAt clockOutAt endedAt durationMinutes').lean().catch(() => []),
      CadCall.find({ guildId: GUILD_ID, status: 'closed', createdAt: { $gte: since } }).select('assignedCharacterId').lean().catch(() => []),
      Ticket.find({ guildId: GUILD_ID, closedBy: { $ne: null }, closedAt: { $gte: since } }).select('closedBy').lean().catch(() => []),
      StaffFeedback.find({ timestamp: { $gte: since } }).select('staffId rating').lean().catch(() => []),
      StaffInfraction.find({ guildId: GUILD_ID, createdAt: { $gte: since } }).select('issuedById').lean().catch(() => []),
      CadCharacter.find({ guildId: GUILD_ID }).select('discordId').lean().catch(() => []),
    ]);
    const charDiscord = new Map(allChars.map((c) => [String(c._id), String(c.discordId)]));
    const rows = new Map();
    const row = (id) => { const k = String(id || ''); if (!k) return null; if (!rows.has(k)) rows.set(k, { discordId: k, shiftMinutes: 0, calls: 0, tickets: 0, feedbackSum: 0, feedbackCount: 0, infractionsIssued: 0 }); return rows.get(k); };
    for (const s of shifts) { const r = row(s.discordId || s.userId); if (!r) continue; let m = Number(s.durationMinutes || 0); if (!m) { const a = new Date(s.startedAt || s.createdAt).getTime(); const b = new Date(s.clockOutAt || s.endedAt || 0).getTime(); if (b > a) m = (b - a) / 60000; } r.shiftMinutes += m; }
    for (const c of calls) { const d = charDiscord.get(String(c.assignedCharacterId || '')); const r = d && row(d); if (r) r.calls += 1; }
    for (const t of tickets) { const r = row(t.closedBy); if (r) r.tickets += 1; }
    for (const f of feedback) { const r = row(f.staffId); if (r) { r.feedbackSum += Number(f.rating || 0); r.feedbackCount += 1; } }
    for (const i of infractions) { const r = row(i.issuedById); if (r) r.infractionsIssued += 1; }
    const nameMap = await trainingNameMap([...rows.keys()]).catch(() => new Map());
    const unresolved = [...rows.keys()].filter((id) => !staffCacheName(id) && !_discordNameCache.has(id));
    for (let i = 0; i < unresolved.length; i += 25) {
      await Promise.all(unresolved.slice(i, i + 25).map((id) => discordUsernameFor(id))).catch(() => null);
    }
    const out = [...rows.values()].map((r) => {
      const discordName = staffCacheName(r.discordId) || _discordNameCache.get(r.discordId) || null;
      return {
        discordId: r.discordId,
        username: discordName,
        name: discordName || nameMap.get(r.discordId) || r.discordId,
        shiftMinutes: Math.round(r.shiftMinutes), calls: r.calls, tickets: r.tickets,
        feedbackAvg: r.feedbackCount ? +(r.feedbackSum / r.feedbackCount).toFixed(2) : null, feedbackCount: r.feedbackCount,
        infractionsIssued: r.infractionsIssued,
      };
    });
    out.sort((a, b) => b.shiftMinutes - a.shiftMinutes);
    res.json({ days: days || 'all', rows: out });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// ─── Role / account audit report (Administration) ──────────────────────
// rankSync (bot) silently auto-fixes ER:LC perms from Discord roles;
// this is the visibility report it doesn't provide: unverified staff,
// duplicate Roblox links, and inactive staff.
app.get('/api/admin/role-audit', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const staff = (Array.isArray(staffCache.data) ? staffCache.data : []).map((s) => ({ discordId: String(s.discordId), username: s.username || null }));
    const verifs = await Verification.find({}).select('discordId robloxId').lean().catch(() => []);
    const verSet = new Set(verifs.map((v) => String(v.discordId)));
    const unverified = staff.filter((s) => !verSet.has(s.discordId)).slice(0, 200);
    const byRoblox = new Map();
    for (const v of verifs) {
      const k = String(v.robloxId);
      if (!byRoblox.has(k)) byRoblox.set(k, []);
      byRoblox.get(k).push(String(v.discordId));
    }
    const dupIds = [...byRoblox.entries()].filter(([, ids]) => ids.length > 1).map(([robloxId, discordIds]) => ({ robloxId, discordIds }));
    await robloxNamesForIds(dupIds.map((d) => d.robloxId));
    const duplicates = dupIds.slice(0, 50).map((d) => ({ ...d, robloxId: d.robloxId, robloxUsername: _robloxNameCache.get(d.robloxId) || null }));
    const since14 = new Date(Date.now() - 14 * 86400000);
    const recentShifts = await Shift.find({ createdAt: { $gte: since14 } }).select('discordId userId').lean().catch(() => []);
    const recentSet = new Set(recentShifts.flatMap((s) => [s.discordId, s.userId].filter(Boolean).map(String)));
    const inactive = staff.filter((s) => !recentSet.has(s.discordId)).slice(0, 200);
    res.json({
      counts: { staff: staff.length, verified: verifs.length, unverified: unverified.length, duplicateRoblox: duplicates.length, inactive14d: inactive.length },
      unverified, duplicates, inactive14d: inactive,
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── Verified members (Administration → Verified Members) ─────────────
const _robloxNameCache = new Map();
// Batch username → Roblox ID lookup (cached) for filling robloxId on
// ER:LC player entries that arrive without one - the frontend uses the
// id to fetch avatar headshots + profile links.
const _robloxIdByName = new Map();
async function robloxIdsForUsernames(names) {
  const want = [...new Set((names || []).map((n) => String(n || '').trim()).filter(Boolean))].filter((n) => !_robloxIdByName.has(n.toLowerCase()));
  // Called while Roblox is rate limiting us: skip (cached ids are still used).
  const { robloxCoolingDown } = require('./lib/roblox');
  if (robloxCoolingDown()) return _robloxIdByName;
  for (let i = 0; i < want.length; i += 100) {
    const chunk = want.slice(i, i + 100);
    try {
      const r = await fetch('https://users.roblox.com/v1/usernames/users', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ usernames: chunk, excludeBannedUsers: false }) });
      if (!r.ok) continue;
      const d = await r.json();
      for (const u of (d.data || [])) { _robloxIdByName.set(String(u.name).toLowerCase(), String(u.id)); if (u.name && u.id) _robloxNameCache.set(String(u.id), u.name); }
    } catch {}
  }
  return _robloxIdByName;
}
async function enrichPlayerIds(list) {
  const arr = Array.isArray(list) ? list : [];
  const missing = arr.filter((p) => p && !p.robloxId && p.username).map((p) => p.username);
  if (!missing.length) return arr;
  const byName = await robloxIdsForUsernames(missing);
  return arr.map((p) => (!p?.robloxId && p?.username && byName.has(String(p.username).toLowerCase())) ? { ...p, robloxId: byName.get(String(p.username).toLowerCase()) } : p);
}
// Roblox headshot URLs (head + shoulders) for player/staff lists. Done
// server-side because thumbnails.roblox.com sends no CORS headers - the
// browser fetch the frontend used before always failed silently and the
// UI fell back to letter placeholders forever. Cached 10 min per user id
// (nulls cached too, for accounts whose headshot is still Pending).
const _avatarUrlCache = new Map();
async function robloxAvatarUrls(ids) {
  const want = [...new Set((ids || []).map((s) => String(s ?? '')).filter((id) => /^\d+$/.test(id)))];
  const map = new Map();
  const now = Date.now();
  const missing = [];
  for (const id of want) {
    const hit = _avatarUrlCache.get(id);
    if (hit && now - hit.at < 600000) { if (hit.url) map.set(id, hit.url); }
    else missing.push(id);
  }
  for (let i = 0; i < missing.length; i += 100) {
    const chunk = missing.slice(i, i + 100);
    try {
      const r = await fetch(`https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds=${chunk.join(',')}&size=150x150&format=Png&isCircular=false`, { signal: AbortSignal.timeout(4000) });
      if (!r.ok) continue;
      const d = await r.json().catch(() => null);
      const byId = new Map((d?.data || []).filter((it) => it?.targetId).map((it) => [String(it.targetId), it.imageUrl || null]));
      for (const id of chunk) {
        const url = byId.get(id) || null;
        _avatarUrlCache.set(id, { url, at: now });
        if (url) map.set(id, url);
      }
    } catch {}
  }
  if (_avatarUrlCache.size > 1000) _avatarUrlCache.clear();
  return map;
}
async function withAvatarUrls(list) {
  const arr = Array.isArray(list) ? list : [];
  if (!arr.length) return arr;
  const av = await robloxAvatarUrls(arr.map((p) => p?.robloxId)).catch(() => new Map());
  if (!av.size) return arr;
  return arr.map((p) => (p?.robloxId && av.has(String(p.robloxId))) ? { ...p, avatarUrl: av.get(String(p.robloxId)) } : p);
}
async function robloxNamesForIds(ids) {
  const want = [...new Set((ids || []).map(String))].filter((id) => /^\d+$/.test(id) && !_robloxNameCache.has(id));
  for (let i = 0; i < want.length; i += 100) {
    const chunk = want.slice(i, i + 100);
    try {
      const r = await fetch('https://users.roblox.com/v1/users', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ userIds: chunk.map(Number) }) });
      if (!r.ok) continue;
      const d = await r.json();
      for (const u of (d.data || [])) _robloxNameCache.set(String(u.id), u.name);
    } catch {}
  }
  return _robloxNameCache;
}
// The bot's Verification docs store { discordId, robloxId, verifiedAt }
// only - no robloxUsername. Resolve the name from the id (and backfill
// it onto the doc) so username-based features (teleport-to-player,
// shift character, appeal eligibility) work for bot-verified users,
// not just users who linked through the website's Play page.
async function verifRobloxName(verif) {
  if (!verif) return null;
  if (verif.robloxUsername) return verif.robloxUsername;
  if (!verif.robloxId) return null;
  try {
    const cache = await robloxNamesForIds([String(verif.robloxId)]);
    const name = cache.get(String(verif.robloxId)) || null;
    if (name && verif.discordId) Verification.updateOne({ discordId: verif.discordId }, { $set: { robloxUsername: name } }).catch(() => {});
    return name;
  } catch { return null; }
}
app.get('/api/admin/verifications', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const rows = await Verification.find({}).sort({ verifiedAt: -1 }).limit(2000).lean();
    await robloxNamesForIds(rows.map((r) => r.robloxId));
    const list = staffCache.data;
    const byId = Array.isArray(list) ? new Map(list.map((s) => [s.discordId, s.username])) : new Map();
    // The staff cache only covers tracked staff - resolve everyone else
    // directly from Discord so the list shows usernames, not raw IDs.
    const nameCache = new Map();
    const resolvedNames = await Promise.all(rows.map(async (r) => {
      if (byId.has(r.discordId)) return byId.get(r.discordId);
      if (!nameCache.has(r.discordId)) nameCache.set(r.discordId, await cadResolveName(r.discordId).catch(() => null));
      const n = nameCache.get(r.discordId);
      return n && n !== r.discordId ? n : null;
    }));
    const altRows = await AltLink.find({ guildId: GUILD_ID, discordId: { $in: rows.map((r) => String(r.discordId)) } }).select('discordId linkedDiscordId').lean().catch(() => []);
    const altBanned = await altBannedSet((altRows || []).map((r) => r.linkedDiscordId));
    const altById = new Map();
    for (const l of altRows || []) {
      const key = String(l.discordId);
      const cur = altById.get(key) || { links: 0, bannedLinked: false };
      cur.links++;
      if (altBanned.has(String(l.linkedDiscordId))) cur.bannedLinked = true;
      altById.set(key, cur);
    }
    res.json({
      verifications: rows.map((r, i) => ({
        discordId: r.discordId,
        discordUsername: resolvedNames[i] || byId.get(r.discordId) || null,
        robloxId: r.robloxId,
        robloxUsername: _robloxNameCache.get(String(r.robloxId)) || null,
        alt: altById.get(String(r.discordId)) || null,
        verifiedAt: r.verifiedAt || null,
      })),
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Verification roles (mirror constants in the bot's commands/verification.js).
const VERIFIED_ROLE_ID = '1459609014852784439';
const UNVERIFIED_ROLE_ID = '1459609014806511775';

// Remove a member's verification: delete their Verification record and
// strip the verified role (back to Unverified, nickname reset) so they
// must run the verification panel again to regain access.
app.delete('/api/admin/verifications/:discordId', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const discordId = String(req.params.discordId || '');
    if (!/^\d{17,20}$/.test(discordId)) return res.status(400).json({ error: 'Invalid Discord user ID.' });
    const doc = await Verification.findOne({ discordId }).lean().catch(() => null);
    if (!doc) return res.status(404).json({ error: 'No verification record found for this user.' });
    await Verification.deleteOne({ discordId });
    let roleStripped = false;
    try { await discordRest('DELETE', `/guilds/${GUILD_ID}/members/${discordId}/roles/${VERIFIED_ROLE_ID}`); roleStripped = true; } catch {}
    try { await discordRest('PUT', `/guilds/${GUILD_ID}/members/${discordId}/roles/${UNVERIFIED_ROLE_ID}`); } catch {}
    try { await discordRest('PATCH', `/guilds/${GUILD_ID}/members/${discordId}`, { nick: null }); } catch {}
    await writeAudit(req.userId, 'verification.remove', 'verification', discordId, { robloxId: doc.robloxId, roleStripped });
    res.json({ success: true, discordId, robloxId: doc.robloxId, roleStripped });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── Training knowledge quiz (auto-graded; one part of a hosted training -
// passing awards NO role) + editable training requirements ───
// Requirements live in GuildConfig.settings (trainingMinPlayers /
// trainingQuizPassScore), edited in Administration → Training
// Requirements and read by both this API and the bot's /training.
// End-of-training trainer checklist (mirrors bot utils/training.js
// TRAINING_CHECKLIST_ITEMS). Stored per attendee as {key: bool}.
const TRAINING_CHECKLIST_ITEMS = [
  { key: 'ontime', label: 'Arrived on time & stayed for the full training' },
  { key: 'instructions', label: 'Followed trainer instructions' },
  { key: 'driving', label: 'Driving met the required standard' },
  { key: 'spag', label: 'SPaG was acceptable' },
  { key: 'modcall', label: 'Modcall handling demonstrated' },
  { key: 'professionalism', label: 'Professionalism & conduct throughout' },
  { key: 'rules', label: 'Understands key rules (RDM/VDM/SEV, scenes)' },
];
async function trainingSettings() {
  const cfg = await GuildConfig.findOne({ guildId: GUILD_ID }).select('settings.trainingMinPlayers settings.trainingQuizPassScore settings.trainingRecertDays').lean().catch(() => null);
  const s = cfg?.settings || {};
  const minPlayers = Number.isFinite(Number(s.trainingMinPlayers)) && s.trainingMinPlayers != null ? Math.max(0, Math.min(500, Math.floor(Number(s.trainingMinPlayers)))) : 30;
  const quizPassScore = Number.isFinite(Number(s.trainingQuizPassScore)) && s.trainingQuizPassScore != null ? Math.max(1, Math.min(QUIZ_QUESTIONS.length, Math.floor(Number(s.trainingQuizPassScore)))) : QUIZ_QUESTIONS.length;
  const trainingRecertDays = Number.isFinite(Number(s.trainingRecertDays)) && s.trainingRecertDays != null ? Math.max(7, Math.min(3650, Math.floor(Number(s.trainingRecertDays)))) : 90;
  return { minPlayers, quizPassScore, trainingRecertDays };
}
// The quiz is only available while a training is being hosted: a
// published (visible to trainees) training in 'announced' status.
async function quizHostedNow() {
  return !!(await StaffTraining.findOne({ guildId: GUILD_ID, status: 'announced', visibleToTrainees: { $ne: false }, startAt: { $gt: new Date(Date.now() - 86400000) } }).select('_id').lean().catch(() => null));
}
// Per-training quiz access: a trainer opens the quiz from Manage
// Trainings (PATCH action quiz-open); only trainees ATTENDING that
// training can then see/take the quiz. Replaces the old global
// "any training hosted" gate for trainees.
async function quizOpenForUser(userId) {
  // Only while the training is still announced: completing or
  // cancelling the training closes the quiz for its trainees.
  const t = await StaffTraining.findOne({ guildId: GUILD_ID, quizOpen: true, status: 'announced', 'attendees.traineeId': String(userId) }).select('_id trainingId').lean().catch(() => null);
  return t ? { trainingId: t.trainingId } : null;
}
const QuizAttempt = mongoose.model('QuizAttempt', new mongoose.Schema({}, { strict: false }));
// Indexes: see ensureApiIndexes (Model.index is not a Mongoose model API).
const QUIZ_QUESTIONS = [
  { id: 'rdm', prompt: 'What does RDM stand for?', type: 'exact', accepted: ['random death match', 'random deathmatch'], answerLabel: 'Random Death Match' },
  { id: 'vdm', prompt: 'What does VDM stand for?', type: 'exact', accepted: ['vehicle death match', 'vehicle deathmatch'], answerLabel: 'Vehicle Death Match' },
  { id: 'sev', prompt: 'What does SEV stand for?', type: 'exact', accepted: ['staff evasion'], answerLabel: 'Staff Evasion' },
  // Keyword grading is meaning-based: each group is a concept with
  // many synonym phrasings, and `needed` says how many of the
  // concepts must be present - right idea in own words passes, not
  // just word-for-word matches.
  { id: 'chaotic', prompt: 'A mod scene in-game is chaotic and out of control. Walk me through exactly what you do.', type: 'keywords', needed: 2, groups: [['calm', 'calm down', 'settle', 'de-escalate', 'deescalate', 'take control', 'gain control'], ['figure out', 'find out', 'investigate', 'what happened', 'figure it out', 'assess', 'look into', 'looking into', 'check what', 'get the facts', 'hear both', 'hear them out', 'listen to both', 'sort out', 'understand what', 'find what'], ['punish', 'punishment', 'take action', 'enforcement', 'warn', 'kick', 'ban', 'consequence', 'deal with', 'action against']], answerLabel: 'Calm the scene down by explaining, figure out what happened, then punish accordingly.' },
  { id: 'avatar', prompt: 'A player has an unrealistic avatar and refuses to change it when asked. What do you do?', type: 'keywords', groups: [['multiple asks', 'asked multiple', 'multiple times', 'after asking', 'warned multiple', 'told multiple', 'ask multiple', 'several', 'chances', 'chance', 'warn', 'warned', 'warnings', 'repeatedly', 'more than once', 'ask them', 'told them', 'still refuses'], ['kick']], answerLabel: 'Ask them multiple times to change it; if they still refuse, kick them.' },
];
const QUIZ_PASS_SCORE = QUIZ_QUESTIONS.length;
function quizNorm(s) {
  return String(s || '').toLowerCase().replace(/[^a-z0-9\s]/g, ' ').replace(/\s+/g, ' ').trim().replace(/^(a|an|the)\s+/, '');
}
function gradeQuiz(answers) {
  return QUIZ_QUESTIONS.map((q) => {
    const yourAnswer = String(answers?.[q.id] ?? '').slice(0, 1000);
    const norm = quizNorm(yourAnswer);
    const correct = q.type === 'exact'
      ? q.accepted.some((a) => norm === a || norm.includes(a))
      : q.groups.filter((g) => g.some((kw) => norm.includes(kw))).length >= (q.needed ?? q.groups.length);
    return { id: q.id, prompt: q.prompt, correct, yourAnswer, answerLabel: q.answerLabel };
  });
}
app.get('/api/trainings/quiz', requireMember(), async (req, res) => {
  try {
    const v = await trainingViewer(req);
    if (!v.isTrainer && !v.isTrainee) return res.status(403).json({ error: 'The training quiz is for trainees and the Training Team only.' });
    const ts = await trainingSettings();
    const canTake = v.isTrainer || !!(await quizOpenForUser(req.userId));
    res.json({
      // Trainees only receive the questions once their trainer has
      // opened the quiz for a training they attend.
      questions: canTake ? QUIZ_QUESTIONS.map((q) => ({ id: q.id, prompt: q.prompt, type: q.type })) : [],
      passScore: ts.quizPassScore,
      total: QUIZ_QUESTIONS.length,
      // Trainers/management can always open the quiz (preview/review);
      // trainees only when a trainer opened it for their training.
      hosted: canTake,
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/trainings/quiz/submit', requireMember(), async (req, res) => {
  try {
    const v = await trainingViewer(req);
    if (!v.isTrainer && !v.isTrainee) return res.status(403).json({ error: 'The training quiz is for trainees and the Training Team only.' });
    const openFor = v.isTrainer ? null : await quizOpenForUser(req.userId);
    if (!v.isTrainer && !openFor) return res.status(403).json({ error: 'The training quiz is not open for you yet - it opens when your trainer starts the quiz for your training in Manage Trainings.' });
    const ts = await trainingSettings();
    const last = await QuizAttempt.findOne({ guildId: GUILD_ID, discordId: req.userId }).sort({ createdAt: -1 }).select('createdAt').lean().catch(() => null);
    if (last?.createdAt && Date.now() - new Date(last.createdAt).getTime() < 120000) {
      return res.status(429).json({ error: 'Wait a couple of minutes between attempts - read through the corrections first.' });
    }
    const answers = (req.body && typeof req.body.answers === 'object' && req.body.answers !== null) ? req.body.answers : {};
    const results = gradeQuiz(answers);
    const score = results.filter((r) => r.correct).length;
    const passed = score >= ts.quizPassScore;
    const attempt = await QuizAttempt.create({
      guildId: GUILD_ID, discordId: req.userId, trainingId: openFor?.trainingId || null, score, total: QUIZ_QUESTIONS.length, passed,
      answers: Object.fromEntries(results.map((r) => [r.id, r.yourAnswer])),
      results: results.map((r) => ({ id: r.id, correct: r.correct })),
      createdAt: new Date(),
    });
    // The quiz is only one part of a training - passing it awards no
    // role. Trainers record the real pass/fail per attendee on the
    // training itself.
    await writeAudit(req.userId, passed ? 'training_quiz.pass' : 'training_quiz.attempt', 'quiz_attempt', String(attempt._id), { score, total: QUIZ_QUESTIONS.length });
    res.json({ success: true, attemptId: String(attempt._id), score, total: QUIZ_QUESTIONS.length, passed, results });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/trainings/quiz/mine', requireMember(), async (req, res) => {
  try {
    const attempts = await QuizAttempt.find({ guildId: GUILD_ID, discordId: req.userId }).sort({ createdAt: -1 }).limit(20).lean().catch(() => []);
    const passedAttempt = (attempts || []).find((a) => a.passed) || null;
    res.json({ attempts, passed: !!passedAttempt, passedAt: passedAttempt?.createdAt || null, bestScore: (attempts || []).reduce((m, a) => Math.max(m, a.score || 0), 0) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/trainings/quiz/attempts', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const v = await trainingViewer(req).catch(() => ({}));
    let filter = { guildId: GUILD_ID };
    // Trainers only see attempts from THEIR trainees (attendees of
    // trainings they host, or attempts made under their training's
    // open quiz); management sees everything.
    if (!v.isMgmt) {
      const mine = await StaffTraining.find({ guildId: GUILD_ID, trainerId: req.userId }).select('trainingId attendees').lean().catch(() => []);
      const ids = new Set(); const tids = new Set();
      for (const t of mine || []) { if (t.trainingId) tids.add(String(t.trainingId)); for (const a of t.attendees || []) ids.add(String(a.traineeId)); }
      filter = { guildId: GUILD_ID, $or: [{ discordId: { $in: [...ids] } }, { trainingId: { $in: [...tids] } }] };
    }
    const rows = await QuizAttempt.find(filter).sort({ createdAt: -1 }).limit(100).lean().catch(() => []);
    const attempts = await Promise.all((rows || []).map(async (a) => ({
      _id: a._id, discordId: a.discordId, username: await cadResolveName(a.discordId).catch(() => null), score: a.score, total: a.total, passed: !!a.passed, at: a.createdAt, trainingId: a.trainingId || null,
      answers: QUIZ_QUESTIONS.map((q) => ({ id: q.id, prompt: q.prompt, yourAnswer: a.answers?.[q.id] ?? '', correct: (a.results || []).find((r) => r.id === q.id)?.correct ?? null, answerLabel: q.answerLabel })),
    })));
    res.json({ attempts });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// Training passport: one member's full training history (passes,
// scores, trainer checklists) + quiz record + recertification status.
// Visible to the member themselves, trainers, and management.
app.get('/api/trainings/passport/:discordId', requireMember(), async (req, res) => {
  try {
    const paramId = String(req.params.discordId || '');
    const targetId = paramId === 'me' ? String(req.userId) : paramId;
    if (!/^\d{17,20}$/.test(targetId)) return res.status(400).json({ error: 'Invalid member ID.' });
    const v = await trainingViewer(req).catch(() => ({}));
    if (String(req.userId) !== targetId && !v.isTrainer && !v.isMgmt) return res.status(403).json({ error: 'Trainers, management, or the member themselves only.' });
    const { trainingRecertDays } = await trainingSettings();
    const rows = await StaffTraining.find({ guildId: GUILD_ID, 'attendees.traineeId': targetId }).sort({ startAt: -1 }).limit(200).lean().catch(() => []);
    const nameCache = new Map();
    const nm = async (id) => {
      const key = String(id || '');
      if (!key) return 'Unknown';
      if (!nameCache.has(key)) nameCache.set(key, (await fetchDiscordUserById(key).catch(() => null))?.username || key);
      return nameCache.get(key);
    };
    const entries = [];
    for (const r of rows || []) {
      for (const a of r.attendees || []) {
        if (String(a.traineeId) !== targetId) continue;
        entries.push({
          trainingId: String(r._id),
          trainerId: String(r.trainerId || ''),
          trainerName: await nm(r.trainerId),
          startAt: r.startAt,
          status: r.status,
          result: a.result || null,
          scores: a.scores || {},
          checklist: a.checklist || null,
          notes: a.trainerNotes || '',
          resultSubmittedAt: a.resultSubmittedAt || null,
        });
      }
    }
    const passed = entries.filter((e) => e.result === 'pass');
    let lastPassedAt = null;
    for (const e of passed) {
      const t = new Date(e.resultSubmittedAt || e.startAt || 0).getTime();
      if (t && (!lastPassedAt || t > new Date(lastPassedAt).getTime())) lastPassedAt = new Date(t).toISOString();
    }
    const attempts = await QuizAttempt.find({ guildId: GUILD_ID, discordId: targetId }).sort({ createdAt: -1 }).lean().catch(() => []);
    const dueAt = lastPassedAt ? new Date(new Date(lastPassedAt).getTime() + trainingRecertDays * 86400000).toISOString() : null;
    const now = Date.now();
    const recertStatus = !lastPassedAt ? 'none' : (new Date(dueAt).getTime() < now ? 'overdue' : (new Date(dueAt).getTime() - now <= 14 * 86400000 ? 'due-soon' : 'current'));
    res.json({
      discordId: targetId,
      entries,
      passedCount: passed.length,
      attemptedCount: entries.length,
      lastPassedAt,
      quiz: { attempts: (attempts || []).length, passed: (attempts || []).filter((a) => a.passed).length, lastAttemptAt: attempts?.[0]?.createdAt || null },
      recert: { days: trainingRecertDays, dueAt, status: recertStatus },
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Admin data export: one-click JSON backup of the key collections.
// Administration/ownership only; every export is audit-logged.
// Built lazily: some models (e.g. StaffTraining) are declared further
// down this file, so resolving them at module load would TDZ-crash.
function exportModelMap() {
  return {
    verifications: Verification,
    infractions: StaffInfraction,
    appeals: Appeal,
    trainings: StaffTraining,
    modCases: ModCase,
    staffBlacklist: StaffBlacklist,
    ticketBlacklist: TicketBlacklist,
    quizAttempts: QuizAttempt,
    watchdogAlerts: WatchdogAlert,
    erlcPunishments: ErlcPunishment,
    auditLog: AuditLog,
  };
}
app.get('/api/admin/export', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const MODELS = exportModelMap();
    const wanted = String(req.query.collections || '').split(',').map((s) => s.trim()).filter((s) => MODELS[s]);
    const keys = wanted.length ? [...new Set(wanted)] : Object.keys(MODELS);
    const data = {};
    const counts = {};
    for (const key of keys) {
      const docs = await MODELS[key].find({}).sort({ _id: 1 }).limit(20000).lean().catch(() => []);
      data[key] = docs || [];
      counts[key] = (docs || []).length;
    }
    await writeAudit(req.userId, 'data.export', 'data_export', GUILD_ID, counts).catch(() => null);
    const payload = JSON.stringify({ exportedAt: new Date().toISOString(), exportedBy: req.userId, guildId: GUILD_ID, counts, data });
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', `attachment; filename="aksrp-export-${new Date().toISOString().slice(0, 10)}.json"`);
    res.send(payload);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/admin/training-settings', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const ts = await trainingSettings();
    res.json({ ...ts, defaults: { minPlayers: 30, quizPassScore: QUIZ_QUESTIONS.length }, totalQuestions: QUIZ_QUESTIONS.length });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.put('/api/admin/training-settings', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const minPlayers = Math.floor(Number(req.body?.minPlayers));
    const quizPassScore = Math.floor(Number(req.body?.quizPassScore));
    if (!Number.isFinite(minPlayers) || minPlayers < 0 || minPlayers > 500) return res.status(400).json({ error: 'Minimum players must be a whole number between 0 and 500.' });
    if (!Number.isFinite(quizPassScore) || quizPassScore < 1 || quizPassScore > QUIZ_QUESTIONS.length) return res.status(400).json({ error: `Quiz pass mark must be between 1 and ${QUIZ_QUESTIONS.length} correct answers.` });
    const recertRaw = req.body?.trainingRecertDays;
    const trainingRecertDays = recertRaw === undefined || recertRaw === null || recertRaw === '' ? null : Math.floor(Number(recertRaw));
    if (trainingRecertDays !== null && (!Number.isFinite(trainingRecertDays) || trainingRecertDays < 7 || trainingRecertDays > 3650)) return res.status(400).json({ error: 'Recertification interval must be between 7 and 3650 days.' });
    const setObj = { 'settings.trainingMinPlayers': minPlayers, 'settings.trainingQuizPassScore': quizPassScore };
    if (trainingRecertDays !== null) setObj['settings.trainingRecertDays'] = trainingRecertDays;
    await GuildConfig.updateOne({ guildId: GUILD_ID }, { $set: setObj }, { upsert: true }).catch(() => null);
    await writeAudit(req.userId, 'training_requirements.update', 'guild_config', GUILD_ID, { minPlayers, quizPassScore, trainingRecertDays });
    res.json({ success: true, minPlayers, quizPassScore, trainingRecertDays });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── Watchdog tuning (Administration → Watchdog) ───
// Stored loose in GuildConfig.settings.watchdog; the bot (utils/
// watchdog.js loadWatchdogSettings) reads it live - poll cadence and
// thresholds apply without a redeploy. Bot env off-switches
// (WATCHDOG_AVATAR_SCAN=off etc.) still win over the panel toggles.
const WATCHDOG_SETTING_DEFAULTS = { pollSeconds: 20, heuristicMinKills: 2, massMinKills: 3, heuristicWindowMinutes: 10, aiKills: true, avatarScan: true, avatarVision: true, nameScan: true, savezoneProtection: true, savezoneKick: true, savezoneRadius: 200 };
async function readWatchdogSettings() {
  const cfg = await GuildConfig.findOne({ guildId: GUILD_ID }).select('settings.watchdog').lean().catch(() => null);
  const saved = (cfg?.settings?.watchdog && typeof cfg.settings.watchdog === 'object' && !Array.isArray(cfg.settings.watchdog)) ? cfg.settings.watchdog : {};
  return { ...WATCHDOG_SETTING_DEFAULTS, ...saved };
}
app.get('/api/admin/watchdog-settings', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    res.json({ settings: await readWatchdogSettings(), defaults: WATCHDOG_SETTING_DEFAULTS });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.put('/api/admin/watchdog-settings', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const body = req.body || {};
    const num = (v, lo, hi) => { const n = Math.floor(Number(v)); return Number.isFinite(n) && n >= lo && n <= hi ? n : null; };
    const pollSeconds = num(body.pollSeconds, 10, 300);
    const heuristicMinKills = num(body.heuristicMinKills, 2, 20);
    const massMinKills = num(body.massMinKills, 3, 50);
    const heuristicWindowMinutes = num(body.heuristicWindowMinutes, 1, 60);
    const savezoneRadius = num(body.savezoneRadius, 60, 600);
    if (pollSeconds === null || heuristicMinKills === null || massMinKills === null || heuristicWindowMinutes === null || savezoneRadius === null) {
      return res.status(400).json({ error: 'Poll interval 10-300s, heuristic kills 2-20, mass kills 3-50, window 1-60 minutes, savezone radius 60-600px.' });
    }
    if (massMinKills < heuristicMinKills) return res.status(400).json({ error: 'Mass-RDM kills must be at least the heuristic kills threshold.' });
    const bool = (v, d) => (v === undefined || v === null) ? d : !!v;
    const settings = {
      pollSeconds, heuristicMinKills, massMinKills, heuristicWindowMinutes, savezoneRadius,
      aiKills: bool(body.aiKills, true),
      avatarScan: bool(body.avatarScan, true),
      avatarVision: bool(body.avatarVision, true),
      nameScan: bool(body.nameScan, true),
      savezoneProtection: bool(body.savezoneProtection, true),
      savezoneKick: bool(body.savezoneKick, true),
    };
    await GuildConfig.updateOne({ guildId: GUILD_ID }, { $set: { 'settings.watchdog': settings } }, { upsert: true }).catch(() => null);
    await writeAudit(req.userId, 'watchdog_settings.update', 'guild_config', GUILD_ID, settings);
    res.json({ success: true, settings });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── Alt detection (shared-Roblox link graph from Verifications) ───
const AltLink = mongoose.model('AltLink', new mongoose.Schema({}, { strict: false }));
// (AltLink indexes live in ensureApiIndexes.)
async function altBannedSet(ids) {
  const wanted = [...new Set((ids || []).map(String).filter(Boolean))];
  if (!wanted.length) return new Set();
  const [sb, tb, mc] = await Promise.all([
    StaffBlacklist.find({ guildId: GUILD_ID, discordId: { $in: wanted }, active: { $ne: false } }).select('discordId').lean().catch(() => []),
    TicketBlacklist.find({ guildId: GUILD_ID, discordId: { $in: wanted } }).select('discordId').lean().catch(() => []),
    ModCase.find({ guildId: GUILD_ID, userId: { $in: wanted }, action: 'ban' }).select('userId').lean().catch(() => []),
  ]);
  return new Set([...(sb || []).map((x) => String(x.discordId)), ...(tb || []).map((x) => String(x.discordId)), ...(mc || []).map((x) => String(x.userId))]);
}
async function runAltScan() {
  if (mongoose.connection.readyState !== 1) return { links: 0, groups: 0, skipped: true };
  const rows = await Verification.find({}).select('discordId robloxId').lean().catch(() => []);
  const byRoblox = new Map();
  for (const r of rows || []) {
    const robloxId = String(r.robloxId || '');
    const discordId = String(r.discordId || '');
    if (!robloxId || !discordId) continue;
    if (!byRoblox.has(robloxId)) byRoblox.set(robloxId, new Set());
    byRoblox.get(robloxId).add(discordId);
  }
  const ops = [];
  let groups = 0;
  const now = new Date();
  for (const [robloxId, members] of byRoblox) {
    const arr = [...members];
    if (arr.length < 2) continue;
    groups++;
    for (let i = 0; i < arr.length; i++) {
      for (let j = 0; j < arr.length; j++) {
        if (i === j || ops.length >= 5000) continue;
        ops.push({
          updateOne: {
            filter: { guildId: GUILD_ID, discordId: arr[i], linkedDiscordId: arr[j], robloxId },
            update: { $set: { guildId: GUILD_ID, discordId: arr[i], linkedDiscordId: arr[j], robloxId, lastSeenAt: now }, $setOnInsert: { firstSeenAt: now } },
            upsert: true,
          },
        });
      }
    }
  }
  if (ops.length) await AltLink.bulkWrite(ops, { ordered: false }).catch((e) => console.warn('alt scan bulkWrite:', e.message));
  return { links: ops.length, groups, scanned: (rows || []).length };
}
setInterval(() => { runAltScan().catch(() => null); }, 3600000);
async function altLinksFor(discordId) {
  const rows = await AltLink.find({ guildId: GUILD_ID, discordId: String(discordId) }).sort({ lastSeenAt: -1 }).limit(50).lean().catch(() => []);
  if (!rows.length) return { links: [], risk: null };
  const banned = await altBannedSet(rows.map((r) => r.linkedDiscordId));
  const links = await Promise.all(rows.map(async (r) => ({
    discordId: String(r.linkedDiscordId),
    username: await cadResolveName(String(r.linkedDiscordId)).catch(() => null),
    robloxId: r.robloxId || null,
    banned: banned.has(String(r.linkedDiscordId)),
    firstSeenAt: r.firstSeenAt || null,
    lastSeenAt: r.lastSeenAt || null,
  })));
  return { links, risk: links.some((l) => l.banned) ? 'banned-link' : 'shared-roblox' };
}
const ALT_ROLES = ['management', 'ownership', 'administration', 'internal_affairs'];
app.post('/api/management/alt-scan', requireRole(ALT_ROLES), async (req, res) => {
  try {
    const result = await runAltScan();
    const totalLinks = await AltLink.countDocuments({ guildId: GUILD_ID }).catch(() => 0);
    await writeAudit(req.userId, 'alt.scan', 'alt_link', GUILD_ID, result);
    res.json({ success: true, ...result, totalLinks });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/management/alt-links/:discordId', requireRole(ALT_ROLES), async (req, res) => {
  try {
    const id = String(req.params.discordId || '');
    if (!/^\d{17,20}$/.test(id)) return res.status(400).json({ error: 'Invalid Discord ID.' });
    const { links, risk } = await altLinksFor(id);
    const banned = await altBannedSet([id]);
    res.json({ discordId: id, risk, selfBanned: banned.has(id), links });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/admin/verify-hold', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const cfg = await GuildConfig.findOne({ guildId: GUILD_ID }).select('settings').lean().catch(() => null);
    res.json({ verifyHoldAlt: !!cfg?.settings?.verifyHoldAlt });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.put('/api/admin/verify-hold', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const enabled = req.body?.verifyHoldAlt === true;
    await GuildConfig.updateOne({ guildId: GUILD_ID }, { $set: { 'settings.verifyHoldAlt': enabled } }, { upsert: true }).catch(() => null);
    await writeAudit(req.userId, 'verification.hold_toggle', 'guild_config', GUILD_ID, { verifyHoldAlt: enabled });
    res.json({ success: true, verifyHoldAlt: enabled });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── Automations (Administration → Automations; executed by the bot) ───
const AUTOMATION_TRIGGERS = ['ticket.created', 'ticket.unclaimed', 'ticket.claimed', 'ticket.closed', 'appeal.submitted', 'appeal.decided', 'application.submitted', 'application.decided', 'report.created', 'report.decided', 'infraction.issued', 'modcase.created', 'promotion.recorded', 'loa.ending', 'loa.overdue', 'watchdog.alert', 'member.verified', 'session.started', 'shift.ended', 'training.announced', 'training.completed', 'training.result', 'erlc.playersAbove', 'erlc.teamJoined', 'giveaway.endingSoon', 'marketplace.pending', 'changelog.published', 'court.caseFiled', 'court.hearingSoon', 'court.verdict'];
const AUTOMATION_ACTIONS = ['message.channel', 'message.dm', 'role.add', 'role.remove'];
function sanitiseAutomation(body) {
  const triggerType = AUTOMATION_TRIGGERS.includes(body?.triggerType) ? body.triggerType : null;
  const num = (v, d) => { const n = Number(v); return Number.isFinite(n) ? n : d; };
  const triggerParams = {};
  const tp = body?.triggerParams || {};
  if (triggerType === 'ticket.unclaimed') triggerParams.minutes = Math.min(10080, Math.max(1, Math.round(num(tp.minutes, 10))));
  if (triggerType === 'loa.ending') triggerParams.hours = Math.min(720, Math.max(1, Math.round(num(tp.hours, 24))));
  if (triggerType === 'court.hearingSoon') triggerParams.hours = Math.min(720, Math.max(1, Math.round(num(tp.hours, 24))));
  if (triggerType === 'erlc.playersAbove') triggerParams.count = Math.min(1000, Math.max(1, Math.round(num(tp.count, 30))));
  if (triggerType === 'erlc.teamJoined' && String(tp.team || '').trim()) triggerParams.team = String(tp.team).trim().slice(0, 60);
  if (triggerType === 'ticket.created' && String(tp.typeKey || '').trim()) triggerParams.typeKey = String(tp.typeKey).trim().slice(0, 40);
  if (triggerType === 'giveaway.endingSoon') triggerParams.hours = Math.min(168, Math.max(1, Math.round(num(tp.hours, 1))));
  const actions = (Array.isArray(body?.actions) ? body.actions : []).slice(0, 10).map((a) => {
    if (!AUTOMATION_ACTIONS.includes(a?.type)) return null;
    const content = String(a.content || '').slice(0, 1500);
    if (a.type === 'message.channel') return String(a.channelId || '').trim() ? { type: a.type, channelId: String(a.channelId).trim().slice(0, 32), content } : null;
    if (a.type === 'message.dm') return { type: a.type, target: a.target === 'explicit' ? 'explicit' : 'actor', userId: a.target === 'explicit' ? String(a.userId || '').trim().slice(0, 32) : null, content };
    return String(a.roleId || '').trim() ? { type: a.type, roleId: String(a.roleId).trim().slice(0, 32) } : null;
  }).filter(Boolean);
  return {
    name: String(body?.name || 'Untitled rule').trim().slice(0, 80) || 'Untitled rule',
    enabled: body?.enabled !== false,
    triggerType,
    triggerParams,
    actions,
    cooldownMinutes: Math.min(1440, Math.max(0, Math.round(num(body?.cooldownMinutes, 0)))),
  };
}
app.get('/api/admin/automations', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const rules = await AutomationRule.find({ guildId: GUILD_ID }).sort({ updatedAt: -1 }).lean();
    res.json({ rules });
  } catch (e) { error500(res, 'GET automations', e); }
});
app.post('/api/admin/automations', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const v = sanitiseAutomation(req.body);
    if (!v.triggerType) return res.status(400).json({ error: 'Pick a trigger.' });
    if (!v.actions.length) return res.status(400).json({ error: 'Add at least one action.' });
    const rule = await AutomationRule.create({ ...v, guildId: GUILD_ID, createdBy: req.user.discordId });
    await writeAudit(req.userId, 'automation.create', 'AutomationRule', String(rule._id), { name: v.name, triggerType: v.triggerType });
    res.json({ rule });
  } catch (e) { error500(res, 'POST automations', e); }
});
app.put('/api/admin/automations/:id', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const v = sanitiseAutomation(req.body);
    if (!v.triggerType) return res.status(400).json({ error: 'Pick a trigger.' });
    if (!v.actions.length) return res.status(400).json({ error: 'Add at least one action.' });
    const rule = await AutomationRule.findOneAndUpdate(
      { _id: req.params.id, guildId: GUILD_ID },
      { $set: { ...v, updatedAt: new Date() } },
      { new: true },
    ).lean();
    if (!rule) return res.status(404).json({ error: 'Rule not found.' });
    await writeAudit(req.userId, 'automation.update', 'AutomationRule', req.params.id, { name: v.name, triggerType: v.triggerType, enabled: v.enabled });
    res.json({ rule });
  } catch (e) { error500(res, 'PUT automations/:id', e); }
});
app.delete('/api/admin/automations/:id', requireRole(['administration', 'ownership']), async (req, res) => {
  try {
    const rule = await AutomationRule.findOneAndDelete({ _id: req.params.id, guildId: GUILD_ID }).lean();
    if (!rule) return res.status(404).json({ error: 'Rule not found.' });
    await AutomationRun.deleteMany({ ruleId: req.params.id }).catch(() => null);
    await writeAudit(req.userId, 'automation.delete', 'AutomationRule', req.params.id, { name: rule.name, triggerType: rule.triggerType });
    res.json({ success: true });
  } catch (e) { error500(res, 'DELETE automations/:id', e); }
});

// ─── Ownership: full data export (Bot Control) ───
app.get('/api/admin/export', requireRole(['ownership']), async (req, res) => {
  try {
    const out = { exportedAt: new Date(), guildId: GUILD_ID, collections: {} };
    for (const name of mongoose.modelNames()) {
      if (['CadLiveSession', 'ErlcCommandQueue'].includes(name)) continue;
      try { out.collections[name] = await mongoose.model(name).find({}).limit(5000).lean(); } catch {}
    }
    res.setHeader('Content-Disposition', `attachment; filename="aksrp-export-${Date.now()}.json"`);
    res.json(out);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── Public status widget data (ER:LC players + API health) ───
let _statusCache = { at: 0, data: null };
// Bot uptime accounting: every minute, record whether the bot heartbeat
// was fresh, into a per-day bucket. /api/status turns the last 30 days
// of buckets into a public uptime % (null until ~30 samples exist).
const BotUptime = mongoose.model('BotUptime', new mongoose.Schema({}, { strict: false }));
let _uptimeAcc = { day: null, up: 0, down: 0 };
async function _flushUptimeAcc() {
  if (!_uptimeAcc.day || (!_uptimeAcc.up && !_uptimeAcc.down)) return;
  const { day, up, down } = _uptimeAcc;
  _uptimeAcc.up = 0;
  _uptimeAcc.down = 0;
  await BotUptime.updateOne(
    { guildId: GUILD_ID, date: day },
    { $inc: { up, down }, $setOnInsert: { guildId: GUILD_ID, date: day } },
    { upsert: true }
  ).catch((e) => console.warn('[uptime] flush failed:', e.message));
}
setInterval(async () => {
  try {
    const day = new Date().toISOString().slice(0, 10);
    if (_uptimeAcc.day !== day) {
      await _flushUptimeAcc().catch(() => null);
      _uptimeAcc.day = day;
    }
    if (mongoose.connection.readyState === 1) {
      const bc = await BotControl.findOne({ guildId: GUILD_ID }).select('botHeartbeatAt').lean().catch(() => null);
      const hb = bc?.botHeartbeatAt ? new Date(bc.botHeartbeatAt).getTime() : 0;
      if (hb > 0 && Date.now() - hb < 180000) _uptimeAcc.up++;
      else _uptimeAcc.down++;
      if (_uptimeAcc.up + _uptimeAcc.down >= 10) await _flushUptimeAcc().catch(() => null);
    }
  } catch {}
}, 60000).unref?.();
app.get('/api/status', async (req, res) => {
  if (Date.now() - _statusCache.at < 20000 && _statusCache.data) return res.json(_statusCache.data);
  const data = { ok: true, at: new Date(), apiUptimeSec: Math.round(process.uptime()), mongoConnected: mongoose.connection.readyState === 1, erlc: null, botOnline: false, botHeartbeatAt: null };
  // Real bot liveness: the bot stamps botHeartbeatAt on the shared
  // BotControl doc every 60s while running. >3 min stale = offline.
  try {
    const bc = await BotControl.findOne({ guildId: GUILD_ID }).select('botHeartbeatAt').lean();
    const hb = bc?.botHeartbeatAt ? new Date(bc.botHeartbeatAt).getTime() : 0;
    data.botHeartbeatAt = hb ? new Date(hb).toISOString() : null;
    data.botOnline = hb > 0 && Date.now() - hb < 180000;
  } catch {}
  try {
    const r = await fetch('https://api.erlc.gg/v2/server?Players=true&Queue=true', { headers: { 'server-key': process.env.ERLC_API_KEY || process.env.ERLC_SERVER_KEY || '' } });
    if (r.ok) {
      const j = await r.json().catch(() => ({}));
      const players = Array.isArray(j.Players) ? j.Players.length : (j.PlayerCount ?? j.playerCount ?? null);
      data.erlc = { name: j.Name || j.ServerName || null, players, maxPlayers: j.MaxPlayers ?? j.maxPlayers ?? null, queue: j.QueueCount ?? j.queueCount ?? (Array.isArray(j.Queue) ? j.Queue.length : null) };
    }
  } catch {}
  try {
    const since = new Date(Date.now() - 30 * 86400000).toISOString().slice(0, 10);
    const days = await BotUptime.find({ guildId: GUILD_ID, date: { $gte: since } }).select('up down').lean().catch(() => []);
    const up = (days || []).reduce((a, d) => a + (d.up || 0), 0);
    const down = (days || []).reduce((a, d) => a + (d.down || 0), 0);
    data.botUptime30d = (up + down) >= 30 ? Math.round((up / (up + down)) * 1000) / 10 : null;
  } catch {}
  try {
    const sinceH = new Date(Date.now() - 24 * 3600000);
    const samples = await StatusSample.find({ at: { $gte: sinceH } }).sort({ at: 1 }).select('at players queue isOnline').lean().catch(() => []);
    const step = Math.max(1, Math.ceil((samples?.length || 0) / 288));
    data.playerHistory = (samples || []).filter((_, i) => i % step === 0 || i === samples.length - 1).map((s) => ({ at: s.at, players: s.players || 0, queue: s.queue || 0, online: !!s.isOnline }));
  } catch { data.playerHistory = []; }
  try {
    const since84 = new Date(Date.now() - 84 * 86400000).toISOString().slice(0, 10);
    const days = await BotUptime.find({ guildId: GUILD_ID, date: { $gte: since84 } }).select('date up down').lean().catch(() => []);
    data.uptimeHeatmap = (days || []).map((d) => {
      const t = (d.up || 0) + (d.down || 0);
      return { date: d.date, pct: t >= 30 ? Math.round((d.up / t) * 1000) / 10 : null };
    }).sort((a, b) => (a.date < b.date ? -1 : 1));
  } catch { data.uptimeHeatmap = []; }
  try {
    const deps = await BotDeploy.find({ guildId: GUILD_ID }).sort({ startedAt: -1 }).limit(5).select('startedAt commit version buildSeq').lean().catch(() => []);
    data.recentDeploys = (deps || []).map((d) => ({ at: d.startedAt, version: d.version || null, commit: d.commit && d.commit !== 'unknown' ? String(d.commit).slice(0, 7) : null }));
  } catch { data.recentDeploys = []; }
  _statusCache = { at: Date.now(), data };
  res.json(data);
});

// ─── Public player profile (shareable; RP-public data only) ───
const _pubPlayerHits = new Map();
app.get('/api/public/player/:id', async (req, res) => {
  try {
    const id = String(req.params.id || '');
    if (!/^\d{17,20}$/.test(id)) return res.status(400).json({ error: 'Invalid Discord user ID.' });
    const ip = req.ip || 'unknown';
    const now = Date.now();
    const hits = (_pubPlayerHits.get(ip) || []).filter((t) => now - t < 60000);
    if (hits.length >= 30) return res.status(429).json({ error: 'Too many lookups - try again in a minute.' });
    hits.push(now); _pubPlayerHits.set(ip, hits);
    const characters = await CadCharacter.find({ guildId: GUILD_ID, discordId: id }).select('name division callsign robloxUsername available licensePointsDemerit').lean().catch(() => []);
    if (!characters.length) return res.status(404).json({ found: false, error: 'No CAD character found for this user.' });
    const names = characters.map((c) => c.name).filter(Boolean);
    const nameRx = names.length ? new RegExp(`^(${names.map((n) => escapeRegExp(n)).join('|')})$`, 'i') : null;
    const ownerKeys = new Set([...names, ...characters.map((c) => c.robloxUsername).filter(Boolean)].map((s) => String(s).toLowerCase()));
    const [licenses, businesses, sentences, warrantCount, vehiclesAll, user, courtCases] = await Promise.all([
      heldLicensesFor(id).catch(() => []),
      CadBusiness.find({ guildId: GUILD_ID, ownerDiscordId: id, status: 'approved' }).select('businessName type location').sort({ businessName: 1 }).lean().catch(() => []),
      nameRx ? CadSentence.find({ guildId: GUILD_ID, subjectName: nameRx }).select('subjectName charge durationMin status createdAt').sort({ createdAt: -1 }).limit(10).lean().catch(() => []) : [],
      nameRx ? CadWarrant.countDocuments({ guildId: GUILD_ID, status: 'active', subjectName: nameRx }).catch(() => 0) : 0,
      fetchErlcVehicles().catch(() => []),
      discordRest('GET', `/users/${id}`).catch(() => null),
      CourtCase.find({ guildId: GUILD_ID, $or: [{ defendantDiscordId: id }, ...(nameRx ? [{ defendantName: nameRx }] : [])] }).select('caseNumber defendantName charges status hearingAt verdict createdAt').sort({ createdAt: -1 }).limit(10).lean().catch(() => []),
    ]);
    const vehicles = (vehiclesAll || []).filter((v) => v.owner && ownerKeys.has(String(v.owner).toLowerCase())).map((v) => ({ name: v.name, plate: v.plate, colorHex: v.colorHex || null }));
    res.json({
      found: true,
      username: user?.username || await cadResolveName(id).catch(() => null) || id,
      avatar: user?.avatar ? `https://cdn.discordapp.com/avatars/${id}/${user.avatar}.png?size=128` : null,
      characters: characters.map((c) => ({ name: c.name, division: c.division, callsign: c.callsign || null, available: !!c.available })),
      licenses: (licenses || []).map((l) => ({ type: l.type, valid: !!l.valid, expiresAt: l.expiresAt })),
      vehicles,
      businesses: (businesses || []).map((b) => ({ name: b.businessName, type: b.type, location: b.location || null })),
      sentences: (sentences || []).map((s) => ({ subjectName: s.subjectName, charge: s.charge, durationMin: s.durationMin, status: s.status, at: s.createdAt })),
      activeWarrants: warrantCount || 0,
      courtCases: (courtCases || []).map((c) => ({ caseNumber: c.caseNumber || null, charges: c.charges || [], status: c.status, hearingAt: c.hearingAt || null, outcome: c.verdict?.outcome || null, sentenceMinutes: c.verdict?.sentenceMinutes || 0, fineAmount: c.verdict?.fineAmount || 0, at: c.createdAt })),
      licensePoints: Math.max(0, ...characters.map((c) => Number(c.licensePointsDemerit) || 0)),
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── CAD quick search (command palette: characters + plates) ───
app.get('/api/cad/search', requireMember(), async (req, res) => {
  try {
    const q = String(req.query.q || '').trim().slice(0, 60);
    if (q.length < 2) return res.json({ characters: [], vehicles: [] });
    const rx = new RegExp(escapeRegExp(q), 'i');
    const [characters, vehiclesAll] = await Promise.all([
      CadCharacter.find({ guildId: GUILD_ID, name: rx }).select('name division callsign discordId').sort({ name: 1 }).limit(6).lean().catch(() => []),
      fetchErlcVehicles().catch(() => []),
    ]);
    const key = cadPlateKey(q);
    const vehicles = key ? (vehiclesAll || []).filter((v) => v.plate && cadPlateKey(v.plate).includes(key)).slice(0, 6) : [];
    const outVehicles = [];
    if (vehicles.length) {
      const owners = [...new Set(vehicles.map((v) => v.owner).filter(Boolean))];
      const byKey = new Map();
      if (owners.length) {
        const ownerRx = new RegExp(`^(${owners.map((o) => escapeRegExp(o)).join('|')})$`, 'i');
        const rows = await CadCharacter.find({ guildId: GUILD_ID, $or: [{ robloxUsername: ownerRx }, { name: ownerRx }] }).select('name robloxUsername discordId').limit(20).lean().catch(() => []);
        for (const r of rows || []) { byKey.set(String(r.robloxUsername || '').toLowerCase(), r); byKey.set(String(r.name || '').toLowerCase(), r); }
      }
      for (const v of vehicles) {
        const o = byKey.get(String(v.owner || '').toLowerCase());
        outVehicles.push({ name: v.name, plate: v.plate, ownerName: v.owner || null, ownerDiscordId: o?.discordId || null, ownerCharacter: o?.name || null });
      }
    }
    res.json({
      characters: (characters || []).map((c) => ({ name: c.name, division: c.division, callsign: c.callsign || null, discordId: c.discordId })),
      vehicles: outVehicles,
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── Public ban-status lookup (rate-limited, minimal disclosure) ───
app.get('/api/public/ban-check', rateLimit('bancheck', 60000, 10), async (req, res) => {
  try {
    const q = String(req.query.q || '').trim().slice(0, 64);
    if (!q) return res.status(400).json({ error: 'Enter a Discord username, Discord ID, or in-game (Roblox) name.' });
    let discordId = /^\d{17,20}$/.test(q) ? q : null;
    let displayName = q;
    if (!discordId) {
      try {
        const found = await discordRest('GET', `/guilds/${GUILD_ID}/members/search?query=${encodeURIComponent(q)}&limit=1`);
        const m = Array.isArray(found) ? found[0] : null;
        if (m?.user?.id) { discordId = m.user.id; displayName = m.user.username; }
      } catch {}
    }
    let discordBan = null;
    if (discordId) {
      const mc = await ModCase.findOne({ guildId: GUILD_ID, userId: discordId, action: 'ban' }).sort({ timestamp: -1 }).lean().catch(() => null);
      if (mc) discordBan = { caseId: mc.caseId || null, date: mc.timestamp || mc.createdAt || null, reason: String(mc.reason || '').slice(0, 140) || null };
    }
    let erlcBan = null;
    try {
      const ep = await ErlcPunishment.findOne({ guildId: GUILD_ID, type: 'ban', status: 'approved', $or: [{ robloxName: new RegExp(`^${escapeRegExp(q)}$`, 'i') }, { username: new RegExp(`^${escapeRegExp(q)}$`, 'i') }] }).sort({ createdAt: -1 }).lean().catch(() => null);
      if (ep) erlcBan = { date: ep.createdAt || ep.timestamp || null, reason: String(ep.reason || '').slice(0, 140) || null };
    } catch {}
    res.json({ query: q, displayName, banned: !!(discordBan || erlcBan), discordBan, erlcBan });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// ─── Public changelog + appeal/application status lookup ───
const ChangelogEntry = mongoose.model('ChangelogEntry', new mongoose.Schema({}, { strict: false }));
const CHANGELOG_TAGS = ['update', 'event', 'fix', 'announcement'];
async function seedChangelog() {
  try {
    const n = await ChangelogEntry.countDocuments({}).catch(() => 0);
    if (n > 0) return;
    await ChangelogEntry.create({
      title: 'Welcome to the AKSRP Changelog',
      body: 'This is where we post server updates, events and fixes so everyone can follow along.\n\nRecent additions include the MDT tablet in CAD, watchdog alerts with suggested punishments, LOA coverage warnings and early returns, ticket transcripts, and staff investigation files in the user dossier.',
      tag: 'announcement', pinned: true, published: true, publishedAt: new Date(), createdBy: 'system', createdAt: new Date(),
    });
  } catch {}
}
app.get('/api/public/changelog', rateLimit('changelog', 60000, 30), async (req, res) => {
  try {
    await seedChangelog();
    const rows = await ChangelogEntry.find({ published: true, audience: { $ne: 'staff' } }).sort({ pinned: -1, createdAt: -1 }).limit(50).lean();
    res.json({ entries: rows.map((e) => ({ _id: e._id, title: e.title, body: e.body, tag: e.tag || 'update', pinned: !!e.pinned, createdAt: e.createdAt })) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/admin/changelog', requireRole(['ownership']), async (req, res) => {
  try {
    const rows = await ChangelogEntry.find({}).sort({ pinned: -1, createdAt: -1 }).limit(100).lean();
    res.json({ entries: rows });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/admin/changelog', requireRole(['ownership']), async (req, res) => {
  try {
    const title = String(req.body?.title || '').trim().slice(0, 140);
    const body = String(req.body?.body || '').trim().slice(0, 6000);
    const tag = CHANGELOG_TAGS.includes(req.body?.tag) ? req.body.tag : 'update';
    if (title.length < 3) return res.status(400).json({ error: 'Give the entry a title (at least 3 characters).' });
    if (body.length < 3) return res.status(400).json({ error: 'Write something in the entry body.' });
    const now = new Date();
    const published = req.body?.published !== false;
    const audience = req.body?.audience === 'staff' ? 'staff' : 'public';
    const doc = await ChangelogEntry.create({ title, body, tag, audience, pinned: !!req.body?.pinned, published, publishedAt: published ? now : null, createdBy: req.userId, createdAt: now, updatedAt: now });
    await writeAudit(req.userId, 'changelog.create', 'changelog', String(doc._id), { title, tag, audience }).catch(() => {});
    res.status(201).json({ entry: doc });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/admin/changelog/:id', requireRole(['ownership']), async (req, res) => {
  try {
    const doc = await ChangelogEntry.findById(req.params.id).lean().catch(() => null);
    if (!doc) return res.status(404).json({ error: 'Entry not found.' });
    const set = { updatedAt: new Date() };
    if (typeof req.body?.title === 'string' && req.body.title.trim().length >= 3) set.title = req.body.title.trim().slice(0, 140);
    if (typeof req.body?.body === 'string' && req.body.body.trim().length >= 3) set.body = req.body.body.trim().slice(0, 6000);
    if (CHANGELOG_TAGS.includes(req.body?.tag)) set.tag = req.body.tag;
    if (typeof req.body?.pinned === 'boolean') set.pinned = req.body.pinned;
    if (req.body?.audience === 'staff' || req.body?.audience === 'public') {
      if (req.body.audience !== (doc.audience === 'staff' ? 'staff' : 'public') && doc.discordRelayedAt) return res.status(400).json({ error: 'This entry is already posted to Discord - its audience (public/staff) can no longer be changed.' });
      set.audience = req.body.audience;
    }
    if (typeof req.body?.published === 'boolean') { set.published = req.body.published; if (req.body.published && doc.published !== true) set.publishedAt = new Date(); }
    await ChangelogEntry.updateOne({ _id: doc._id }, { $set: set });
    await writeAudit(req.userId, 'changelog.update', 'changelog', String(doc._id), { fields: Object.keys(set) }).catch(() => {});
    res.json({ entry: await ChangelogEntry.findById(doc._id).lean() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.delete('/api/admin/changelog/:id', requireRole(['ownership']), async (req, res) => {
  try {
    const doc = await ChangelogEntry.findById(req.params.id).lean().catch(() => null);
    if (!doc) return res.status(404).json({ error: 'Entry not found.' });
    await ChangelogEntry.deleteOne({ _id: doc._id });
    await writeAudit(req.userId, 'changelog.delete', 'changelog', String(doc._id), { title: doc.title }).catch(() => {});
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// Unified status timeline: recent applications + appeals for one Discord
// ID (public, rate-limited, minimal disclosure - same pattern as ban-check).
app.get('/api/public/appeal-check', rateLimit('appealcheck', 60000, 15), async (req, res) => {
  try {
    const id = String(req.query.discordId || '').trim();
    if (!/^\d{17,20}$/.test(id)) return res.status(400).json({ error: 'Enter a valid Discord User ID (17-20 digits).' });
    const [apps, appeals] = await Promise.all([
      ApplicationSubmission.find({ guildId: GUILD_ID, applicantId: id }).sort({ createdAt: -1 }).limit(5).lean().catch(() => []),
      Appeal.find({ guildId: GUILD_ID, discordId: id }).sort({ createdAt: -1 }).limit(5).lean().catch(() => []),
    ]);
    res.json({
      found: apps.length + appeals.length,
      applications: apps.map((a) => ({ type: a.type, status: a.status, decision: a.decision || null, reviewReason: a.decision === 'denied' ? (a.reviewReason || null) : null, submittedAt: a.submittedAt || a.createdAt || null, reviewedAt: a.reviewedAt || null })),
      appeals: appeals.map((a) => ({ type: a.type, status: a.status, reviewNote: a.status === 'denied' ? (a.reviewNote || null) : null, createdAt: a.createdAt || null, reviewedAt: a.reviewedAt || null })),
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── User dossier (staff investigation view) ───
const DOSSIER_ROLES = ['management', 'ownership', 'administration', 'internal_affairs'];
app.get('/api/management/dossier/search', requireRole(DOSSIER_ROLES), async (req, res) => {
  try {
    const q = String(req.query.q || '').trim().slice(0, 64);
    if (!q) return res.json({ results: [] });
    if (/^\d{17,20}$/.test(q)) { const u = await fetchDiscordUserById(q).catch(() => null); return res.json({ results: u ? [{ id: u.id, username: u.username, globalName: u.global_name || null }] : [] }); }
    const found = await discordRest('GET', `/guilds/${GUILD_ID}/members/search?query=${encodeURIComponent(q)}&limit=10`).catch(() => []);
    const results = (Array.isArray(found) ? found : []).map(m => ({ id: m.user?.id, username: m.user?.username, globalName: m.user?.global_name || null, nick: m.nick || null })).filter(r => r.id);
    res.json({ results });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/management/dossier/:id', requireRole(DOSSIER_ROLES), async (req, res) => {
  try {
    const id = String(req.params.id || '');
    if (!/^\d{17,20}$/.test(id)) return res.status(400).json({ error: 'Invalid Discord ID.' });
    const [user, role, staffInfr, dsInfr, modCases, tickets, appeals, loas, recentShifts] = await Promise.all([
      fetchDiscordUserById(id).catch(() => null),
      getUserRole(id).catch(() => null),
      StaffInfraction.find({ guildId: GUILD_ID, userId: id }).sort({ timestamp: -1 }).limit(50).lean().catch(() => []),
      DiscordStaffInfraction.find({ guildId: GUILD_ID, userId: id }).sort({ timestamp: -1 }).limit(50).lean().catch(() => []),
      ModCase.find({ guildId: GUILD_ID, $or: [{ userId: id }, { discordId: id }] }).sort({ timestamp: -1 }).limit(50).lean().catch(() => []),
      Ticket.find({ guildId: GUILD_ID, openerId: id }).sort({ createdAt: -1 }).limit(30).lean().catch(() => []),
      Appeal.find({ guildId: GUILD_ID, discordId: id }).sort({ createdAt: -1 }).limit(30).lean().catch(() => []),
      LeaveOfAbsence.find({ guildId: GUILD_ID, discordId: id }).sort({ createdAt: -1 }).limit(20).lean().catch(() => []),
      Shift.find({ guildId: GUILD_ID, discordId: id }).sort({ startedAt: -1 }).limit(10).lean().catch(() => []),
    ]);
    // Investigation files: linked Roblox identity → watchdog alerts +
    // ER:LC punishments; tickets this person handled as staff.
    const verif = await Verification.findOne({ discordId: id }).lean().catch(() => null);
    const robloxUsername = verif ? await verifRobloxName(verif).catch(() => null) : null;
    const robloxId = verif?.robloxId ? String(verif.robloxId) : null;
    let altInfo = verif ? await altLinksFor(id).catch(() => ({ links: [], risk: null })) : { links: [], risk: null };
    if (verif && !altInfo.links.length && robloxId) {
      const sibs = await Verification.find({ robloxId, discordId: { $ne: id } }).select('discordId verifiedAt').lean().catch(() => []);
      if ((sibs || []).length) {
        const bannedS = await altBannedSet(sibs.map((s) => s.discordId));
        altInfo = {
          links: await Promise.all(sibs.map(async (s) => ({ discordId: String(s.discordId), username: await cadResolveName(String(s.discordId)).catch(() => null), robloxId, banned: bannedS.has(String(s.discordId)), firstSeenAt: s.verifiedAt || null, lastSeenAt: s.verifiedAt || null }))),
          risk: sibs.some((s) => bannedS.has(String(s.discordId))) ? 'banned-link' : 'shared-roblox',
        };
      }
    }
    const nameRe = robloxUsername ? new RegExp(`^${escapeRegExp(robloxUsername)}$`, 'i') : null;
    const [watchdogAlerts, erlcPunishments, handledTickets] = await Promise.all([
      (robloxId || nameRe) ? WatchdogAlert.find({ guildId: GUILD_ID, $or: [...(robloxId ? [{ targetRobloxId: robloxId }] : []), ...(nameRe ? [{ targetUsername: nameRe }] : [])] }).sort({ createdAt: -1 }).limit(30).lean().catch(() => []) : [],
      (robloxId || nameRe) ? ErlcPunishment.find({ guildId: GUILD_ID, $or: [...(robloxId ? [{ robloxId }] : []), ...(nameRe ? [{ robloxUsername: nameRe }, { robloxName: nameRe }, { username: nameRe }] : [])] }).sort({ createdAt: -1 }).limit(30).lean().catch(() => []) : [],
      Ticket.find({ guildId: GUILD_ID, $or: [{ claimedBy: id }, { closedBy: id }] }).sort({ createdAt: -1 }).limit(20).lean().catch(() => []),
    ]);
    const slimTicket = (t) => ({ _id: t._id, ticketNumber: t.ticketNumber ?? null, typeKey: t.typeKey || t.type || null, status: t.status, createdAt: t.createdAt, closedAt: t.closedAt || null, rating: t.rating ?? null });
    const slimAppeal = (a) => ({ _id: a._id, type: a.type, status: a.status, reason: String(a.reason || '').slice(0, 200) || null, reportedUser: a.reportedUser || null, createdAt: a.createdAt, reviewedBy: a.reviewedBy || null });
    res.json({
      user: user ? { id: user.id, username: user.username, globalName: user.global_name || null, avatar: user.avatar || null } : { id },
      role,
      staffInfractions: staffInfr, discordStaffInfractions: dsInfr, modCases,
      tickets: tickets.map(slimTicket), appeals: appeals.map(slimAppeal), loas,
      recentShifts: recentShifts.map(s => ({ startedAt: s.startedAt, endedAt: s.endedAt || null, durationMs: s.durationMs || null, status: s.status })),
      verification: verif ? { robloxId, robloxUsername, verifiedAt: verif.verifiedAt || null } : null,
      altLinks: altInfo.links, altRisk: altInfo.risk,
      watchdogAlerts: watchdogAlerts.map(a => ({ _id: a._id, type: a.alertType || a.type || 'Alert', status: a.status || 'pending', reason: String(a.aiReason || a.reason || '').slice(0, 240) || null, suggestedPunishment: a.suggestedPunishment || null, repeatWindowCount: a.repeatWindowCount ?? null, kills: Array.isArray(a.recentKills) ? a.recentKills.length : null, createdAt: a.createdAt || null })),
      erlcPunishments: erlcPunishments.map(p => ({ _id: p._id, type: p.type || 'punishment', status: p.status || null, reason: String(p.reason || '').slice(0, 200) || null, punishmentId: p.punishmentId || null, createdAt: p.createdAt || p.timestamp || null })),
      handledTickets: handledTickets.map(slimTicket),
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// Chronological merge of every dossier source into one timeline
// (newest first) - infractions, mod cases, tickets opened/handled,
// appeals, LOAs and shifts.
app.get('/api/management/dossier/:id/timeline', requireRole(DOSSIER_ROLES), async (req, res) => {
  try {
    const id = String(req.params.id || '');
    if (!/^\d{17,20}$/.test(id)) return res.status(400).json({ error: 'Invalid Discord ID.' });
    const [staffInfr, dsInfr, modCases, tickets, handled, appeals, loas, shifts] = await Promise.all([
      StaffInfraction.find({ guildId: GUILD_ID, userId: id }).sort({ timestamp: -1 }).limit(50).lean().catch(() => []),
      DiscordStaffInfraction.find({ guildId: GUILD_ID, userId: id }).sort({ timestamp: -1 }).limit(50).lean().catch(() => []),
      ModCase.find({ guildId: GUILD_ID, $or: [{ userId: id }, { discordId: id }] }).sort({ timestamp: -1 }).limit(50).lean().catch(() => []),
      Ticket.find({ guildId: GUILD_ID, openerId: id }).sort({ createdAt: -1 }).limit(30).lean().catch(() => []),
      Ticket.find({ guildId: GUILD_ID, $or: [{ claimedBy: id }, { closedBy: id }] }).sort({ createdAt: -1 }).limit(20).lean().catch(() => []),
      Appeal.find({ guildId: GUILD_ID, discordId: id }).sort({ createdAt: -1 }).limit(30).lean().catch(() => []),
      LeaveOfAbsence.find({ guildId: GUILD_ID, discordId: id }).sort({ createdAt: -1 }).limit(20).lean().catch(() => []),
      Shift.find({ guildId: GUILD_ID, discordId: id }).sort({ startedAt: -1 }).limit(20).lean().catch(() => []),
    ]);
    const ev = (kind, at, title, detail) => ({ kind, at: at || null, title: title || '', detail: detail || null });
    const events = [
      ...staffInfr.map(i => ev('Staff infraction', i.timestamp || i.createdAt, i.type || i.infractionType || 'Infraction', String(i.reason || i.description || '').slice(0, 200) || null)),
      ...dsInfr.map(i => ev('Discord infraction', i.timestamp || i.createdAt, i.type || i.infractionType || 'Infraction', String(i.reason || i.description || '').slice(0, 200) || null)),
      ...modCases.map(c => ev('Mod case', c.timestamp || c.createdAt, c.action || c.type || 'Case', String(c.reason || '').slice(0, 200) || null)),
      ...tickets.map(t => ev('Ticket opened', t.createdAt, `#${t.ticketNumber ?? '-'} ${t.typeKey || t.type || 'ticket'}`, t.status || null)),
      ...handled.map(t => ev('Ticket handled', t.closedAt || t.createdAt, `#${t.ticketNumber ?? '-'} ${t.typeKey || t.type || 'ticket'}`, t.status || null)),
      ...appeals.map(a => ev('Appeal', a.createdAt, a.type || 'Appeal', a.status || (a.reason ? String(a.reason).slice(0, 120) : null))),
      ...loas.map(l => ev('LOA', l.createdAt || l.startsAt, l.status || 'LOA', `${l.startsAt ? new Date(l.startsAt).toISOString().slice(0, 10) : '?'} → ${l.endsAt ? new Date(l.endsAt).toISOString().slice(0, 10) : '?'}`)),
      ...shifts.map(s => ev('Shift', s.startedAt, 'Shift', s.durationMs ? `${Math.round(s.durationMs / 3600e3 * 10) / 10}h` : (s.status || null))),
    ].filter(e => e.at).sort((a, b) => new Date(b.at) - new Date(a.at)).slice(0, 100);
    res.json({ events });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// ─── Giveaways: website connection to the bot's giveaway system ───
// Shared `giveaways` collection (bot model Giveaway). The bot's 15s sweep
// ends expired giveaways and announces winners; the website can list,
// create (posts the bot's exact container - Join/Check Odds handled by
// the bot) and end early.
const Giveaway = mongoose.model('Giveaway', new mongoose.Schema({}, { strict: false }));
app.get('/api/giveaways', requireMember(), async (req, res) => {
  try {
    let rows = await Giveaway.find({ guildId: GUILD_ID }).sort({ createdAt: -1 }).limit(50).lean().catch(() => []);
    if (!rows.length) rows = await Giveaway.find({}).sort({ createdAt: -1 }).limit(50).lean().catch(() => []);
    res.json({ giveaways: rows.map(g => ({ _id: g._id, prize: g.prize, winnerCount: g.winnerCount, channelId: g.channelId, messageId: g.messageId || null, endTime: g.endTime || null, ended: !!g.ended, entries: Array.isArray(g.entries) ? g.entries.length : 0, hostId: g.hostId || g.hostedBy || null, pingContent: g.pingContent || null, createdAt: g.createdAt || null, winners: g.winners || null })) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/giveaways/channels', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const channels = await discordRest('GET', `/guilds/${GUILD_ID}/channels`);
    const list = (Array.isArray(channels) ? channels : []).filter(c => [0, 5].includes(c.type)).map(c => ({ id: c.id, name: c.name, type: c.type })).sort((a, b) => a.name.localeCompare(b.name));
    res.json({ channels: list });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// Port of the bot's buildGiveawayContainer (commands/giveaway.js) - the
// website posts the bot's exact embed (same banner media, text and
// in-container buttons) so web-created giveaways are indistinguishable
// from bot-created ones: Join/Check Odds work, entries count up, and the
// bot sweep ends + announces them. Banner URLs keep the bot's filenames
// so prepareBannerFiles rewrites them to durable file attachments
// (the bot's signed CDN links have expired - same fix as sessions).
const GIVEAWAY_BANNER_TOP = 'https://cdn.discordapp.com/attachments/1459609025254527205/1576643757359763599/Arkansas_Banner.png?ex=6b0dab6c&is=6b0c59ec&hm=042997752f098a84f032013aca4835888cf5641fd878e00e0ab9ef4fed97bc51';
const GIVEAWAY_BANNER_BOTTOM = 'https://cdn.discordapp.com/attachments/1459609025254527205/1576582919118655709/Arkansas-footer.png?ex=6b0d72c3&is=6b0c2143&hm=cb41bdd6a8bfbe281e2c4567ea2fc7b3f039b3630223dda25c86ba5814c9545c';
function buildGiveawayContainer({ prize, hostMention, pingContent, entries, winners, unixEnd, giveawayId }) {
  return C.container(
    C.mediaGallery([{ url: GIVEAWAY_BANNER_TOP }]),
    C.text(
      `# <:cheers:1515840421727834214> Giveaway\n` +
      `-# CC: ${pingContent || 'None Specified'}\n\n` +
      `**${hostMention}** hosted a new giveaway where you can win <:robux:1515840439452696586> **${prize}**, to join click the button below and make sure you meet the Requirements!\n\n` +
      `<:cmgt:1516048706707914903> **Entries:** \`${entries}\`\n\n` +
      `<:directive:1516048006699548794> **Host:** ${hostMention}\n\n` +
      `<:clock_var_2:1515840425628270653> **Duration:** <t:${unixEnd}:R> (<t:${unixEnd}:F>)\n\n` +
      `<:confetti:1515840427251597332> **Winners:** \`${winners}\`\n\n` +
      `> You must stay active throughout the giveaway and have **24** hours to claim it via opening a ticket, otherwise it will be rerolled!\n\n` +
      `-# ID: ${giveawayId}`
    ),
    C.actionRow(
      C.button({ customId: 'giveaway_join', label: 'Join', style: C.BTN_STYLE.SUCCESS, emoji: { id: '1516101614229000212', name: '_active' } }),
      C.button({ customId: 'giveaway_odds', label: 'Check Odds', style: C.BTN_STYLE.SECONDARY, emoji: { id: '1515840433547116685', name: 'id_card' } })
    ),
    C.mediaGallery([{ url: GIVEAWAY_BANNER_BOTTOM }]),
  );
}
app.post('/api/giveaways', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const channelId = String(req.body?.channelId || '');
    if (!/^\d{17,20}$/.test(channelId)) return res.status(400).json({ error: 'Pick a channel first.' });
    const prize = String(req.body?.prize || '').trim().slice(0, 200);
    if (!prize) return res.status(400).json({ error: 'A prize is required.' });
    const winnerCount = Math.min(10, Math.max(1, parseInt(req.body?.winnerCount, 10) || 1));
    const minutes = Math.min(60 * 24 * 30, Math.max(1, parseInt(req.body?.durationMinutes, 10) || 60));
    const ch = await discordRest('GET', `/channels/${channelId}`).catch(() => null);
    if (!ch || ![0, 5].includes(ch.type)) return res.status(400).json({ error: 'That channel cannot receive giveaways - pick a text or announcement channel the bot can post in.' });
    // Ping scope mirrors the bot's /giveaway create exactly: @everyone,
    // @here, a role mention, or none. The ping is its own throwaway
    // message (deleted right away); the container CC line is the record.
    const pingChoice = ['everyone', 'here', 'role'].includes(req.body?.ping) ? req.body.ping : 'none';
    let pingContent = '';
    if (pingChoice === 'everyone') pingContent = '@everyone';
    else if (pingChoice === 'here') pingContent = '@here';
    else if (pingChoice === 'role') {
      const roleId = String(req.body?.pingRoleId || '');
      if (!/^\d{17,20}$/.test(roleId) || roleId === GUILD_ID) return res.status(400).json({ error: 'Pick a valid role to ping.' });
      const roles = await discordRest('GET', `/guilds/${GUILD_ID}/roles`).catch(() => null);
      if (!Array.isArray(roles) || !roles.some((r) => String(r.id) === roleId)) return res.status(400).json({ error: 'That role does not exist in this server.' });
      pingContent = `<@&${roleId}>`;
    }
    if (pingContent) {
      let pingMsg;
      try {
        pingMsg = await discordRest('POST', `/channels/${channelId}/messages`, { content: pingContent, allowed_mentions: { parse: pingChoice === 'role' ? ['roles'] : ['everyone'] } });
      } catch (e) { return res.status(502).json({ error: `Discord rejected the ping: ${e.message}` }); }
      if (pingMsg?.id) await discordRest('DELETE', `/channels/${channelId}/messages/${pingMsg.id}`).catch(() => null);
    }
    const endTime = new Date(Date.now() + minutes * 60000);
    const doc = await Giveaway.create({ guildId: GUILD_ID, channelId, prize, winnerCount, endTime, ended: false, entries: [], hostId: req.userId, pingContent, createdAt: new Date() });
    const container = buildGiveawayContainer({
      prize,
      hostMention: `<@${req.userId}>`,
      pingContent,
      entries: 0,
      winners: winnerCount,
      unixEnd: Math.floor(endTime.getTime() / 1000),
      giveawayId: `GWAY-${Date.now().toString(36).toUpperCase()}`,
    });
    const prep = await prepareBannerFiles([container]).catch(() => null);
    const sent = await sendChannelMessage(channelId, prep ? { components: prep.components, files: prep.files } : { components: [container] });
    if (!sent?.id) { await Giveaway.deleteOne({ _id: doc._id }).catch(() => {}); return res.status(502).json({ error: 'Discord rejected the giveaway post - check the bot can post in that channel.' }); }
    await Giveaway.updateOne({ _id: doc._id }, { $set: { messageId: sent.id } });
    await writeAudit(req.userId, 'giveaway.create', 'giveaway', String(doc._id), { prize, winnerCount, channelId, ping: pingChoice, pingContent: pingContent || null }).catch(() => {});
    res.status(201).json({ success: true, giveawayId: String(doc._id), messageId: sent.id });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/giveaways/:id/end', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const g = await Giveaway.findById(req.params.id).lean().catch(() => null);
    if (!g) return res.status(404).json({ error: 'Giveaway not found.' });
    if (g.ended) return res.status(400).json({ error: 'That giveaway already ended.' });
    await Giveaway.updateOne({ _id: g._id }, { $set: { endTime: new Date() } });
    await writeAudit(req.userId, 'giveaway.end', 'giveaway', String(g._id), { prize: g.prize }).catch(() => {});
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// ─── WEB CONTROL (server-owner site/module locks + detailed audit) ───
// The guild owner can lock the whole website (nobody but them gets in)
// or lock individual modules for everyone else. Enforced by
// webControlGate (registered early above; hoisted) on every /api route
// except /api/me/role + the public status probe. The frontend mirrors
// this with lock screens via the webControl field on /api/me/role.
const WebControl = mongoose.model('WebControl', new mongoose.Schema({}, { strict: false }));
// Live web presence: one row per user, upserted by the proxy heartbeat. lastSeen
// refreshes every heartbeat; firstSeen/logins persist. Rows older than 7 days
// are pruned by the endpoint so "recently online" stays meaningful.
const WebPresence = mongoose.model('WebPresence', new mongoose.Schema({ discordId: String, guildId: String, username: String, globalName: String, avatar: String, role: String, section: String, lastSeen: Date, firstSeen: Date, logins: Number }, { strict: false }));
// Website blacklist: blocked users can only reach the blocked page and appeal.
const WebBlock = mongoose.model('WebBlock', new mongoose.Schema({ guildId: String, discordId: String, reason: String, blockedBy: String, blockedAt: Date, removedBy: String, removedAt: Date }, { strict: false }));
const WebBlockAppeal = mongoose.model('WebBlockAppeal', new mongoose.Schema({ guildId: String, discordId: String, discordUsername: String, reason: String, status: String, decidedBy: String, decisionReason: String, createdAt: Date, decidedAt: Date }, { strict: false }));
let _webBlockCache = { at: 0, ids: null };
// A block is active unless it was explicitly removed. `{ removedAt: null }`
// alone is not enough: Mongo also matches documents where the field is
// missing, so a block that was removed and later re-added (or written
// without the field) could be treated as both active and removed.
const ACTIVE_BLOCK = { removedAt: { $in: [null, undefined] } };
async function getWebBlockedIds() {
  if (_webBlockCache.ids && Date.now() - _webBlockCache.at < 30000) return _webBlockCache.ids;
  const rows = await WebBlock.find({ guildId: GUILD_ID, ...ACTIVE_BLOCK }).select('discordId').lean().catch(() => []);
  _webBlockCache = { at: Date.now(), ids: new Set((rows || []).map((r) => String(r.discordId))) };
  return _webBlockCache.ids;
}
function invalidateWebBlockCache() { _webBlockCache = { at: 0, ids: null }; }
async function isWebBlocked(discordId) { return (await getWebBlockedIds()).has(String(discordId || '')); }
const PRESENCE_ONLINE_MS = 3 * 60 * 1000; // online = heartbeat in the last 3 minutes
const PRESENCE_KEEP_MS = 7 * 24 * 60 * 60 * 1000;
// Website activity log + optional Components V2 webhook delivery. Only
// actions happen here (viewing a page is not an action), so it stays a
// readable "who did what" feed instead of a request spam log.
const WebLog = mongoose.model('WebLog', new mongoose.Schema({ guildId: String, actorId: String, actorName: String, action: String, targetType: String, targetId: String, meta: Object, timestamp: Date }, { strict: false }));
const WebLogConfig = mongoose.model('WebLogConfig', new mongoose.Schema({ guildId: String, webhookUrl: String, enabled: Boolean, updatedBy: String, updatedAt: Date }, { strict: false }));
const WEB_LOG_KEEP = 500;
const SECTION_LABELS = {
  '/': 'Dashboard', '/administrations': 'Administration', '/administration': 'Administration',
  '/staff': 'Staff Panel', '/my-staff': 'My Staff', '/trainings': 'Trainings', '/leaderboard': 'Leaderboards',
  '/high-ranks': 'High Ranks', '/management': 'Management', '/discord-staff': 'Discord Staff',
  '/cad': 'CAD', '/court': 'Court', '/appeals': 'Appeals & User Reports', '/suggestions': 'Suggestions',
  '/giveaways': 'Giveaways', '/changelog': 'Changelog', '/dossier': 'User Dossier', '/settings': 'Settings',
  '/licenses': 'Licenses', '/businesses': 'Businesses', '/play': 'Play', '/report': 'Report Player',
  '/map-history': 'Map History', '/bank': 'Bank', '/moderation': 'Moderation', '/department-admin': 'Department Admin',
};
function sectionLabel(path) {
  if (!path) return null;
  const clean = String(path).split('?')[0].replace(/\/+$/, '') || '/';
  if (SECTION_LABELS[clean]) return SECTION_LABELS[clean];
  const base = '/' + clean.split('/').filter(Boolean)[0];
  return SECTION_LABELS[base] || base;
}
let _presenceAt = new Map(); // discordId -> { at, section } (throttle DB writes)
async function touchWebPresence(discordId, role, sectionPath) {
  if (!discordId || !/^\d{17,20}$/.test(String(discordId))) return;
  const id = String(discordId);
  const now = Date.now();
  const label = sectionPath ? sectionLabel(sectionPath) : null;
  // At most one write per user per minute - but a page change always writes,
  // otherwise the section shown in Web Control could be a minute old (or
  // never set at all when the first requests carried no path).
  const prev = _presenceAt.get(id);
  if (prev && now - prev.at < 60 * 1000 && (!label || label === prev.section)) return;
  _presenceAt.set(id, { at: now, section: label || prev?.section || null });
  const when = new Date(now);
  const set = { guildId: GUILD_ID, lastSeen: when, role: role || null };
  if (label) set.section = label;
  // Only hit Discord for the display name when we don't know it yet.
  const known = await WebPresence.findOne({ discordId: id }).select('username').lean().catch(() => null);
  if (!known?.username) {
    const user = await fetchDiscordUserById(id).catch(() => null);
    if (user) { set.username = user.username || null; set.globalName = user.global_name || null; set.avatar = user.avatar || null; }
  }
  await WebPresence.updateOne(
    { discordId: id },
    { $set: set, $setOnInsert: { firstSeen: when, logins: 1 } },
    { upsert: true }
  ).catch(() => null);
}
const WEB_MODULES = [
  { key: 'dashboard', label: 'Dashboard', desc: 'Home page stats & leaderboards', prefixes: ['/api/stats', '/api/leaderboards'] },
  { key: 'staff', label: 'Staff Tools', desc: 'Staff tools, ER:LC players & punishments', prefixes: ['/api/staff', '/api/erlc'] },
  { key: 'trainings', label: 'Trainings', desc: 'Training logs & sessions', prefixes: ['/api/trainings', '/api/management/trainings'] },
  { key: 'discord-staff', label: 'Discord Staff', desc: 'DS infractions, promotions & watchdog', prefixes: ['/api/discord-staff', '/api/watchdog'] },
  { key: 'highranks', label: 'High Ranks', desc: 'High-rank reviews, tickets & feedback', prefixes: ['/api/highranks', '/api/management/infraction-analytics', '/api/management/infractions', '/api/management/tickets', '/api/management/feedback'] },
  { key: 'management', label: 'Management', desc: 'Management reviews, LOA, quotas & analytics', prefixes: ['/api/management'] },
  { key: 'administration', label: 'Administration', desc: 'Administration page & admin actions', prefixes: ['/api/admin'] },
  { key: 'cad', label: 'CAD', desc: 'LEO/FD/DOT/Civilian CAD boards, MDT & civilian economy', prefixes: ['/api/cad', '/api/licenses', '/api/jobs', '/api/businesses', '/api/civ-ledger'] },
  { key: 'court', label: 'Court', desc: 'Court backlog & hearings', prefixes: ['/api/cad/court'] },
  { key: 'dossier', label: 'User Dossier', desc: 'Member 360 / dossier lookups', prefixes: ['/api/management/dossier'] },
  { key: 'play', label: 'Play', desc: 'Member-facing Play pages & status data', prefixes: ['/api/member', '/api/status'] },
  { key: 'giveaways', label: 'Giveaways', desc: 'Giveaway listing & management', prefixes: ['/api/giveaways'] },
  { key: 'appeals', label: 'Appeals (public)', desc: 'Public appeals & tracking', prefixes: ['/api/appeals', '/api/track'] },
];
function webModuleForApiPath(path) {
  let best = null;
  for (const m of WEB_MODULES) for (const p of m.prefixes) {
    if (path === p || path.startsWith(p + '/')) { if (!best || p.length > best.len) best = { key: m.key, len: p.length }; }
  }
  return best?.key || null;
}
let _webControlCache = null, _webControlAt = 0;
async function getWebControlState() {
  if (_webControlCache && Date.now() - _webControlAt < 15000) return _webControlCache;
  const doc = await WebControl.findOne({ guildId: GUILD_ID }).lean().catch(() => null);
  _webControlCache = {
    siteLocked: !!doc?.siteLocked,
    lockedModules: Array.isArray(doc?.lockedModules) ? doc.lockedModules.filter((k) => WEB_MODULES.some((m) => m.key === k)) : [],
    history: Array.isArray(doc?.history) ? doc.history : [],
    updatedBy: doc?.updatedBy || null,
    updatedAt: doc?.updatedAt || null,
  };
  _webControlAt = Date.now();
  return _webControlCache;
}
async function webControlGate(req, res, next) {
  try {
    const path = (req.originalUrl || '').split('?')[0];
    if (path === '/api/me/role' || path === '/api/webcontrol/status' || path === '/api/webcontrol/emergency-unlock' || path === '/api/presence/heartbeat' || path === '/api/web-block/state' || path === '/api/web-block/appeal') return next();
    // Website blacklist: a blocked user is locked out of everything except
    // the block state + appeal routes above - regardless of their roles or
    // ownership. Only the physical Discord server owner is exempt.
    const h = req.headers.authorization;
    let sub = null;
    if (h?.startsWith('Bearer ')) {
      try { const d = jwt.verify(h.split(' ')[1], process.env.JWT_SECRET); if (d?.sub && d.type !== 'cad') sub = d.sub; } catch {}
    }
    if (sub && sub !== (await getGuildOwnerId().catch(() => null)) && (await isWebBlocked(sub).catch(() => false))) {
      return res.status(403).json({ error: 'Your access to the website has been blocked. You can appeal it from the blocked page.', webBlocked: true });
    }
    const state = await getWebControlState().catch(() => null);
    if (!state || (!state.siteLocked && !state.lockedModules.length)) return next();
    // Owner bypass. This must agree with isServerOwner in /api/me/role (both
    // come from getGuildOwnerId), otherwise the UI tells the owner the site
    // is unlocked while every request is rejected. If the owner can't be
    // resolved at all (Discord unreachable and no GUILD_OWNER_ID), a locked
    // site is not failed open - the emergency password is the way in.
    const ownerId = await getGuildOwnerId().catch(() => null);
    if (sub && ownerId && sub === ownerId) return next();
    if (sub && await isWebDeveloper(sub).catch(() => false)) return next();
    if (state.siteLocked) return res.status(403).json({ error: 'The website is locked by the server owner - only they can access it right now.', webLocked: true });
    const mod = webModuleForApiPath(path);
    if (mod && state.lockedModules.includes(mod)) return res.status(403).json({ error: 'This module is locked by the server owner.', webLocked: true, module: mod });
    return next();
  } catch (err) {
    console.error('[WebControl] gate error (failing open):', err.message);
    return next();
  }
}
async function requireServerOwner(req, res, next) {
  const h = req.headers.authorization;
  if (!h?.startsWith('Bearer ')) return res.status(401).json({ error: 'Auth required' });
  try {
    const d = jwt.verify(h.split(' ')[1], process.env.JWT_SECRET);
    if (!d?.sub || d.type === 'cad') return res.status(401).json({ error: 'Invalid token' });
    const ownerId = await getGuildOwnerId().catch(() => null);
    if (!ownerId || (d.sub !== ownerId && !(await isWebDeveloper(d.sub).catch(() => false)))) return res.status(403).json({ error: 'Server owner or Web Developer only.' });
    req.userId = d.sub;
    req.username = d.username || null;
    next();
  } catch { return res.status(401).json({ error: 'Invalid token' }); }
}
// Signed-in Discord user of any tier. Used by the owner-password gate: the
// password itself decides whether the caller may unlock Web/Bot Control, so
// a developer is not rejected by a guild-owner check before trying it.
async function requireAuthUser(req, res, next) {
  const h = req.headers.authorization;
  if (!h?.startsWith('Bearer ')) return res.status(401).json({ error: 'Auth required' });
  try {
    const d = jwt.verify(h.split(' ')[1], process.env.JWT_SECRET);
    if (!d?.sub || d.type === 'cad') return res.status(401).json({ error: 'Invalid token' });
    req.userId = d.sub;
    req.username = d.username || null;
    next();
  } catch { return res.status(401).json({ error: 'Invalid token' }); }
}
// Presence heartbeat: called by the frontend proxy (server-to-server) on
// every authenticated request, so "who's on the website" reflects real
// activity without extra client polling. Never blocks the request.
app.post('/api/presence/heartbeat', async (req, res) => {
  const h = req.headers.authorization;
  let sub = null, role = null;
  if (h?.startsWith('Bearer ')) {
    try { const d = jwt.verify(h.split(' ')[1], process.env.JWT_SECRET); if (d?.sub && d.type !== 'cad') { sub = d.sub; role = d.role || null; } } catch {}
  }
  if (sub) touchWebPresence(sub, role, req.body?.path).catch(() => null);
  res.json({ ok: true });
});
app.get('/api/webcontrol/status', async (req, res) => {
  try {
    const state = await getWebControlState();
    res.json({ siteLocked: state.siteLocked, lockedModules: state.siteLocked ? [] : state.lockedModules });
  } catch { res.json({ siteLocked: false, lockedModules: [] }); }
});
// Emergency owner unlock: if the owner ever gets locked out by their own
// Web Control lock, this password-only endpoint lifts the SITE lock from
// the lock screen. Password: the WEBCONTROL_EMERGENCY_PASSWORD env var
// wins when set; otherwise the SHA-256 hash below (chosen by the server
// owner - plaintext is never stored). Rate-limited, constant-time
// compare, and every use lands in the Web Control history + audit log.
const _wcEmergencyHash = (s) => require('crypto').createHash('sha256').update(String(s)).digest('hex');
const WC_EMERGENCY_PASSWORD_SHA256 = '857f6e61ac3a1ce309b74b5272bec553c478932bc029648fa095c7955485ae5f';
// Shared owner-password check (emergency unlock, Bot Control, Web
// Developers, developer ranks, full wipe): WEBCONTROL_EMERGENCY_PASSWORD
// wins when set, otherwise the hash above. Constant-time compare.
const ownerPasswordOk = (pw) => {
  if (typeof pw !== 'string' || !pw) return false;
  const expected = process.env.WEBCONTROL_EMERGENCY_PASSWORD ? _wcEmergencyHash(process.env.WEBCONTROL_EMERGENCY_PASSWORD) : WC_EMERGENCY_PASSWORD_SHA256;
  const got = Buffer.from(_wcEmergencyHash(pw), 'hex');
  const want = Buffer.from(expected, 'hex');
  return got.length === want.length && require('crypto').timingSafeEqual(got, want);
};
// Per-rank owner password: a developer rank can carry its own password
// (set by the physical owner) that unlocks Web / Bot Control for the
// developers who hold that rank, in addition to the global owner password.
async function rankPasswordMatches(rank, pw) {
  if (!rank?.ownerPasswordHash) return false;
  const got = Buffer.from(_wcEmergencyHash(pw), 'hex');
  const want = Buffer.from(String(rank.ownerPasswordHash), 'hex');
  return got.length === want.length && require('crypto').timingSafeEqual(got, want);
}
async function requestOwnerPasswordOk(req, pw) {
  if (ownerPasswordOk(pw)) return true;
  if (typeof pw !== 'string' || !pw) return false;
  try {
    // 1) the caller's own rank (the normal case)
    if (req?.userId) {
      const dev = await getWebDeveloper(req.userId).catch(() => null);
      if (dev?.rankId) {
        const rank = await DeveloperRank.findOne({ guildId: GUILD_ID, _id: dev.rankId }).lean().catch(() => null);
        if (await rankPasswordMatches(rank, pw)) return true;
      }
    }
    // 2) fallback: any rank password. The owner sets these, so matching one
    // still proves the caller knows an owner-chosen secret even if their
    // rank assignment/cache is stale.
    const ranks = await DeveloperRank.find({ guildId: GUILD_ID, ownerPasswordHash: { $ne: null } }).lean().catch(() => []);
    for (const rank of ranks || []) {
      if (await rankPasswordMatches(rank, pw)) return true;
    }
    return false;
  } catch { return false; }
}
app.post('/api/webcontrol/emergency-unlock', rateLimit('wc-emergency', 60000, 5), async (req, res) => {
  try {
    const pw = typeof req.body?.password === 'string' ? req.body.password.trim() : req.body?.password;
    if (typeof pw !== 'string' || !pw) return res.status(400).json({ error: 'Owner password required.' });
    const expected = process.env.WEBCONTROL_EMERGENCY_PASSWORD ? _wcEmergencyHash(process.env.WEBCONTROL_EMERGENCY_PASSWORD) : WC_EMERGENCY_PASSWORD_SHA256;
    const got = Buffer.from(_wcEmergencyHash(pw), 'hex');
    const want = Buffer.from(expected, 'hex');
    if (got.length !== want.length || !require('crypto').timingSafeEqual(got, want)) {
      return res.status(401).json({ error: 'Invalid owner password.' });
    }
    const prev = await WebControl.findOne({ guildId: GUILD_ID }).lean().catch(() => null);
    if (prev?.siteLocked) {
      const now = new Date();
      const entry = { at: now, by: 'emergency-unlock', byName: 'Emergency password', action: 'site_unlocked', detail: 'Website unlocked via emergency owner password' };
      await WebControl.findOneAndUpdate(
        { guildId: GUILD_ID },
        { $set: { siteLocked: false, updatedBy: 'emergency-unlock', updatedAt: now }, $push: { history: { $each: [entry], $slice: -200 } } },
        { upsert: true }
      );
      _webControlCache = null; _webControlAt = 0;
      // Whoever holds the emergency password is the owner by definition -
      // remember them so the owner bypass works even if Discord is down.
      const caller = (() => { try { const d = require('jsonwebtoken').verify(String(req.headers.authorization || '').split(' ')[1] || '', process.env.JWT_SECRET); return d?.sub || null; } catch { return null; } })();
      if (caller) { guildOwnerCache = { ownerId: caller, fetchedAt: Date.now() }; rememberOwnerId(caller).catch(() => null); }
      await writeAudit('emergency-unlock', 'webcontrol.update', 'webcontrol', GUILD_ID, { siteLocked: false, emergency: true }).catch(() => {});
    }
    res.json({ success: true, siteLocked: false });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// Password check without side effects, for the dashboard's owner gate: a
// wrong password must never unlock the owner-only tabs client-side.
app.post('/api/admin/verify-owner-password', rateLimit('admin-verify-owner-pw', 60000, 10), requireAuthUser, async (req, res) => {
  const pw = typeof req.body?.password === 'string' ? req.body.password : '';
  if (!(await requestOwnerPasswordOk(req, pw))) {
    return res.status(401).json({ error: 'Invalid owner password.' });
  }
  res.json({ success: true });
});
// ── Web Developers ────────────────────────────────────────────────────────
// People the PHYSICAL Discord server owner grants full website access
// (Web Control locks, Bot Control, every page - they resolve to the
// 'ownership' role). Only the guild owner may add/remove them, and every
// change requires the owner password (same one as emergency unlock).
async function requirePhysicalOwner(req, res, next) {
  const h = req.headers.authorization;
  if (!h?.startsWith('Bearer ')) return res.status(401).json({ error: 'Auth required' });
  try {
    const d = jwt.verify(h.split(' ')[1], process.env.JWT_SECRET);
    if (!d?.sub || d.type === 'cad') return res.status(401).json({ error: 'Invalid token' });
    const ownerId = await getGuildOwnerId().catch(() => null);
    if (!ownerId || d.sub !== ownerId) return res.status(403).json({ error: 'Only the Discord server owner can manage developers.' });
    req.userId = d.sub;
    req.username = d.username || null;
    next();
  } catch { return res.status(401).json({ error: 'Invalid token' }); }
}
function developerPasswordOk(pw) {
  if (typeof pw !== 'string' || !pw) return false;
  const expected = process.env.WEBCONTROL_EMERGENCY_PASSWORD ? _wcEmergencyHash(process.env.WEBCONTROL_EMERGENCY_PASSWORD) : WC_EMERGENCY_PASSWORD_SHA256;
  const got = Buffer.from(_wcEmergencyHash(pw), 'hex');
  const want = Buffer.from(expected, 'hex');
  return got.length === want.length && require('crypto').timingSafeEqual(got, want);
}
// Mirroring onto the bot WITHOUT touching bot files: the bot gates
// commands as "has role OR is guild owner" (see its utils/permissions.js),
// so granting the bot's Manager role makes manager-gated bot commands
// (e.g. /botconfig) work for developers. A few spots check the owner's
// exact user ID instead (e.g. /shutdown) and stay owner-only. Override
// with BOT_MANAGER_ROLE_ID if that role is ever recreated.
const BOT_MANAGER_ROLE_ID = process.env.BOT_MANAGER_ROLE_ID || '1482023429719724225';
async function syncDeveloperBotRole(discordId, grant) {
  try {
    if (grant) await addRole(discordId, BOT_MANAGER_ROLE_ID, 'Web Developer granted via dashboard');
    else await removeRole(discordId, BOT_MANAGER_ROLE_ID, 'Web Developer revoked via dashboard');
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}
require('./routes/developers')(app, { GUILD_ID, requirePhysicalOwner, developerPasswordOk, writeAudit, fetchDiscordUserById, getGuildOwnerId, syncDeveloperBotRole, BOT_MANAGER_ROLE_ID });
require('./routes/webBlock')(app, { GUILD_ID, WebBlock, WebBlockAppeal, getWebBlockedIds, invalidateWebBlockCache, ACTIVE_BLOCK, requireServerOwner, requireRole, fetchDiscordUserById, writeAudit, getGuildOwnerId, isWebDeveloper });
// Investigation routes (staff investigation files: history, notes,
// evidence, progress, result; ticket embed + member DM on create).
require('./routes/developerRanks')(app, { GUILD_ID, requirePhysicalOwner, developerPasswordOk, writeAudit });
app.get('/api/webcontrol/presence', requireServerOwner, async (req, res) => {
  try {
    const cutoff = new Date(Date.now() - PRESENCE_KEEP_MS);
    await WebPresence.deleteMany({ lastSeen: { $lt: cutoff } }).catch(() => null);
    const rows = await WebPresence.find({}).sort({ lastSeen: -1 }).limit(50).lean().catch(() => []);
    const now = Date.now();
    const onlineCut = now - PRESENCE_ONLINE_MS;
    const list = rows.map((r) => ({
      discordId: r.discordId,
      username: r.username || null,
      globalName: r.globalName || null,
      avatar: r.avatar || null,
      role: r.role || null,
      section: r.section || null,
      online: r.lastSeen ? new Date(r.lastSeen).getTime() >= onlineCut : false,
      lastSeen: r.lastSeen || null,
      firstSeen: r.firstSeen || null,
      logins: r.logins || 1,
    }));
    res.json({
      online: list.filter((u) => u.online),
      recent: list.filter((u) => !u.online),
      onlineWindowMinutes: PRESENCE_ONLINE_MS / 60000,
      checkedAt: new Date().toISOString(),
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// Website activity log ("who did what") + optional webhook mirror.
app.get('/api/webcontrol/weblog', requireServerOwner, async (req, res) => {
  try {
    const limit = Math.min(100, Math.max(1, parseInt(req.query.limit, 10) || 30));
    const rows = await WebLog.find({}).sort({ timestamp: -1 }).limit(limit).lean().catch(() => []);
    const cfg = await WebLogConfig.findOne({ guildId: GUILD_ID }).lean().catch(() => null);
    res.json({
      entries: rows.map((e) => ({
        id: String(e._id), actorId: e.actorId || null, actorName: e.actorName || null,
        action: e.action,
        // Bot mirrors can carry the full log text in meta.text - show it
        // instead of the generic action label so entries stay readable.
        text: (e.meta && e.meta.text) || actionText(e.action),
        source: String(e.action || '').startsWith('bot.') ? 'bot' : String(e.action || '').startsWith('cad.') ? 'cad' : String(e.action || '').startsWith('erlc.') ? 'erlc' : 'dashboard',
        targetType: e.targetType || null,
        targetId: e.targetId || null, timestamp: e.timestamp || null,
      })),
      webhook: { enabled: !!cfg?.enabled, url: cfg?.webhookUrl || null, updatedAt: cfg?.updatedAt || null, lastSentAt: cfg?.lastSentAt || null, lastError: cfg?.lastError || null, lastErrorAt: cfg?.lastErrorAt || null },
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.put('/api/webcontrol/weblog/webhook', requireServerOwner, async (req, res) => {  try {
    const raw = String(req.body?.webhookUrl || '').trim();
    const enabled = !!req.body?.enabled;
    if (raw && !/^https:\/\/(canary\.|ptb\.)?discord(app)?\.com\/api\/webhooks\/\d+\//.test(raw)) {
      return res.status(400).json({ error: 'That does not look like a Discord webhook URL.' });
    }
    if (raw) {
      const probe = await fetch(raw, { method: 'GET' }).catch(() => null);
      if (!probe || !probe.ok) return res.status(400).json({ error: 'That webhook could not be reached - check the link (it may have been deleted).' });
    }
    if (enabled && !raw) return res.status(400).json({ error: 'Enter a webhook URL first.' });
    await WebLogConfig.findOneAndUpdate(
      { guildId: GUILD_ID },
      { $set: { webhookUrl: raw || null, enabled, updatedBy: req.userId, updatedAt: new Date() } },
      { upsert: true }
    ).catch(() => null);
    await writeAudit(req.userId, 'webcontrol.weblog.webhook', 'webcontrol', GUILD_ID, { enabled, hasUrl: !!raw }).catch(() => {});
    res.json({ success: true, webhook: { enabled, url: raw || null } });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// Send a test entry through the saved webhook so the owner can confirm
// delivery works (and see Discord's exact error when it doesn't).
app.post('/api/webcontrol/weblog/webhook/test', requireServerOwner, async (req, res) => {
  try {
    const cfg = await WebLogConfig.findOne({ guildId: GUILD_ID }).lean().catch(() => null);
    if (!cfg?.webhookUrl) return res.status(400).json({ error: 'Save a webhook URL first.' });
    const entry = { actorId: req.userId, actorName: await discordUsernameFor(req.userId).catch(() => null), action: 'webcontrol.weblog.test', targetType: 'webcontrol', targetId: GUILD_ID, meta: {}, timestamp: new Date() };
    const out = await sendWebLogWebhook(entry);
    if (!out?.ok) return res.status(502).json({ error: `Discord rejected the webhook (HTTP ${out?.status || '?'}): ${out?.text || 'no details'}` });
    // A plain-message fallback is not a working V2 webhook - say so.
    if (out.fallback) return res.status(502).json({ error: 'Components V2 was rejected, so the entry was sent as a plain message. See the Web Control status line for Discord\'s exact error.' });
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/admin/webcontrol', requireServerOwner, async (req, res) => {
  try {
    const state = await getWebControlState();
    res.json({ ...state, modules: WEB_MODULES.map((m) => ({ key: m.key, label: m.label, desc: m.desc })) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/admin/webcontrol', requireServerOwner, async (req, res) => {
  try {
    const known = new Set(WEB_MODULES.map((m) => m.key));
    const hasLock = typeof req.body?.siteLocked === 'boolean';
    const hasMods = Array.isArray(req.body?.lockedModules);
    if (!hasLock && !hasMods) return res.status(400).json({ error: 'Nothing to change.' });
    if (hasMods && req.body.lockedModules.some((k) => !known.has(k))) return res.status(400).json({ error: 'Unknown module in lockedModules.' });
    const prevDoc = await WebControl.findOne({ guildId: GUILD_ID }).lean().catch(() => null);
    const prevLocked = !!prevDoc?.siteLocked;
    const prevMods = Array.isArray(prevDoc?.lockedModules) ? prevDoc.lockedModules : [];
    const now = new Date();
    const entries = [];
    const byName = req.username || 'Server Owner';
    let nextMods = null;
    if (hasLock && req.body.siteLocked !== prevLocked) {
      entries.push({ at: now, by: req.userId, byName, action: req.body.siteLocked ? 'site_locked' : 'site_unlocked', detail: req.body.siteLocked ? 'Website locked - only the server owner can access it' : 'Website unlocked - back to normal access' });
    }
    if (hasMods) {
      const wanted = [...new Set(req.body.lockedModules)];
      const prevSet = new Set(prevMods);
      const added = wanted.filter((k) => !prevSet.has(k));
      const removed = prevMods.filter((k) => !wanted.includes(k));
      if (added.length || removed.length) {
        nextMods = wanted;
        const parts = [];
        if (added.length) parts.push(`Locked: ${added.join(', ')}`);
        if (removed.length) parts.push(`Unlocked: ${removed.join(', ')}`);
        entries.push({ at: now, by: req.userId, byName, action: 'modules_changed', detail: parts.join(' · ') });
      }
    }
    if (!entries.length) return res.status(400).json({ error: 'No change.' });
    // Atomic $set/$push upsert keyed on guildId - no load-modify-save on
    // the schema-less doc, so a change can never silently fail to persist;
    // any duplicate singleton docs are collapsed afterwards.
    const update = { $set: { updatedBy: req.userId, updatedAt: now }, $push: { history: { $each: entries, $slice: -200 } } };
    if (hasLock && req.body.siteLocked !== prevLocked) update.$set.siteLocked = req.body.siteLocked;
    if (nextMods) update.$set.lockedModules = nextMods;
    const doc = await WebControl.findOneAndUpdate({ guildId: GUILD_ID }, update, { upsert: true, new: true }).lean();
    if (doc?._id) await WebControl.deleteMany({ guildId: GUILD_ID, _id: { $ne: doc._id } }).catch(() => {});
    _webControlCache = null; _webControlAt = 0;
    const state = await getWebControlState();
    await writeAudit(req.userId, 'webcontrol.update', 'webcontrol', GUILD_ID, { siteLocked: state.siteLocked, lockedModules: state.lockedModules, changes: entries.map((e) => e.detail) }).catch(() => {});
    res.json({ success: true, ...state, modules: WEB_MODULES.map((m) => ({ key: m.key, label: m.label, desc: m.desc })) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// ─── Judges sign warrants (civilian job) ───
async function cadIsJudge(req, division) {
  if (await cadIsMgmt(req)) return true;
  const heads = await cadHeadsMap().catch(() => ({}));
  if (heads[division] === req.userId) return true;
  const n = await CadCharacter.countDocuments({ guildId: GUILD_ID, discordId: req.userId, division: 'civ', job: 'judge' }).catch(() => 0);
  return n > 0;
}
app.get('/api/cad/court/backlog', requireMember(), async (req, res) => {
  try {
    const division = String(req.query.division || 'le');
    if (!CAD_DIVISIONS.includes(division) || division === 'civ') return res.status(400).json({ error: 'Pick a division court (LE, FD or DOT).' });
    if (!(await cadIsJudge(req, division))) return res.status(403).json({ error: 'Only judges (and LE heads/management) can see the court backlog.' });
    const now = new Date();
    const soon = new Date(now.getTime() + 72 * 3600 * 1000);
    const base = { guildId: GUILD_ID, division };
    const [pending, activeAll, decided] = await Promise.all([
      CadWarrant.find({ ...base, status: 'requested' }).sort({ createdAt: 1 }).limit(60).lean(),
      CadWarrant.find({ ...base, status: 'active' }).sort({ hearingAt: 1, createdAt: 1 }).limit(200).lean(),
      CadWarrant.find({ ...base, status: { $in: ['denied', 'cleared', 'expired'] } }).sort({ signedAt: -1, updatedAt: -1 }).limit(20).lean().catch(() => []),
    ]);
    const pick = (w) => ({ _id: String(w._id), subjectName: w.subjectName, reason: w.reason || '', status: w.status, issuedByName: w.issuedByName || null, signedByName: w.signedByName || null, createdAt: w.createdAt || null, hearingAt: w.hearingAt || null, expiresAt: w.expiresAt || null, signedAt: w.signedAt || null, denyReason: w.denyReason || null });
    const upcoming = activeAll.filter((w) => w.hearingAt && new Date(w.hearingAt) >= now).slice(0, 50).map(pick);
    const overdue = activeAll.filter((w) => w.hearingAt && new Date(w.hearingAt) < now).slice(0, 50).map(pick);
    const noHearing = activeAll.filter((w) => !w.hearingAt).slice(0, 50).map(pick);
    const expiring = activeAll.filter((w) => w.expiresAt && new Date(w.expiresAt) > now && new Date(w.expiresAt) <= soon).slice(0, 50).map(pick);
    res.json({ division, counts: { pending: pending.length, upcoming: upcoming.length, overdue: overdue.length, noHearing: noHearing.length, expiring: expiring.length, active: activeAll.length }, pending: pending.map(pick), upcomingHearings: upcoming, overdueHearings: overdue, activeNoHearing: noHearing, expiringSoon: expiring, decided: decided.map(pick) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/cad/warrants/pending', requireMember(), async (req, res) => {
  try {
    const division = String(req.query.division || 'le');
    if (!(await cadIsJudge(req, division))) return res.status(403).json({ error: 'Only judges (and LE heads/management) can see warrant requests.' });
    const rows = await CadWarrant.find({ guildId: GUILD_ID, division, status: 'requested' }).sort({ createdAt: 1 }).limit(100).lean();
    res.json({ warrants: rows });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/cad/warrants/:id/hearing', requireMember(), async (req, res) => {
  try {
    const w = await CadWarrant.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!w) return res.status(404).json({ error: 'Warrant not found.' });
    if (!(await cadIsJudge(req, w.division))) return res.status(403).json({ error: 'Only a judge can set hearing dates.' });
    const raw = req.body?.hearingAt;
    const hearingAt = raw ? new Date(raw) : null;
    if (raw && isNaN(hearingAt)) return res.status(400).json({ error: 'Invalid hearing date.' });
    await CadWarrant.updateOne({ _id: w._id }, { $set: { hearingAt, hearingReminded: false, updatedAt: new Date() } });
    await writeAudit(req.userId, 'cad.warrant_hearing', 'cad_warrant', String(w._id), { subjectName: w.subjectName, hearingAt: hearingAt ? hearingAt.toISOString() : null });
    if (hearingAt) {
      const ch = await CadCharacter.findOne({ guildId: GUILD_ID, $or: [{ name: w.subjectName }, { robloxUsername: w.subjectName }] }).lean().catch(() => null);
      if (ch?.discordId) await sendDM(ch.discordId, { components: [C.container(C.text(`### Court hearing scheduled\nA court hearing for **${w.subjectName}** is scheduled for **${hearingAt.toLocaleString()}**.\n\nShow up in-game or you may face failure-to-appear charges.`))] }).catch(() => null);
    }
    res.json({ success: true, hearingAt });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/cad/warrants/:id/sign', requireMember(), async (req, res) => {
  try {
    const current = await CadWarrant.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!current) return res.status(404).json({ error: 'Warrant not found.' });
    if (!(await cadIsJudge(req, current.division))) return res.status(403).json({ error: 'Only a judge can sign warrants. Apply for the Judge job from the Licenses page.' });
    const deny = String(req.body?.decision || '') === 'deny';
    const judgeChar = await CadCharacter.findOne({ guildId: GUILD_ID, discordId: req.userId, division: 'civ', job: 'judge' }).lean().catch(() => null);
    const signerName = judgeChar ? `${judgeChar.callsign} · ${judgeChar.name} (Judge)` : 'Management';
    const claimed = await CadWarrant.findOneAndUpdate({ _id: current._id, status: 'requested' }, { $set: { status: deny ? 'denied' : 'active', signedById: req.userId, signedByName: signerName, signedAt: new Date(), expiresAt: deny ? null : warrantExpiryDate(), hearingAt: (!deny && req.body?.hearingAt && !isNaN(new Date(req.body.hearingAt))) ? new Date(req.body.hearingAt) : null, hearingReminded: false, denyReason: deny ? String(req.body?.reason || '').trim().slice(0, 500) : null, updatedAt: new Date() } }, { new: true }).lean().catch(() => null);
    if (!claimed) return res.status(409).json({ error: 'This warrant was already decided.' });
    if (claimed.issuedById) {
      const text = deny
        ? `### Warrant DENIED by Judge\nThe warrant request for **${claimed.subjectName}** was denied by ${signerName}.${claimed.denyReason ? `\n\n**Reason**\n> ${claimed.denyReason}` : ''}`
        : `### Warrant SIGNED by Judge\nA warrant for **${claimed.subjectName}** has been signed by ${signerName} and is now **active** in CAD${claimed.reason ? `.\n\n**Reason**\n> ${claimed.reason}` : '.'}`;
      await sendDM(claimed.issuedById, { components: [C.container(C.text(text))] }).catch(() => null);
    }
    let sentence = null;
    const sentenceMinutes = Math.min(12, Math.max(0, Number(req.body?.sentenceMinutes || 0))); // hard cap: max 12 minutes served
    if (!deny && sentenceMinutes > 0) {
      sentence = await CadSentence.create({ guildId: GUILD_ID, division: claimed.division, subjectName: claimed.subjectName, charge: String(req.body?.charge || claimed.reason || 'Court sentence').trim().slice(0, 200), durationMin: sentenceMinutes, status: 'serving', arrestedById: claimed.issuedById || req.userId, arrestedByName: claimed.issuedByName || signerName, jailedById: req.userId, jailedByName: signerName, expiresAt: new Date(Date.now() + sentenceMinutes * 60000), createdAt: new Date() }).catch(() => null);
    }
    if (sentence) await payOpenBounties(claimed.subjectName, claimed.issuedById || req.userId, claimed.issuedByName || signerName).catch(() => []);
    if (!deny && ['le', 'fd', 'dot'].includes(claimed.division)) {
      try {
        const existingCase = await CourtCase.findOne({ guildId: GUILD_ID, warrantId: String(claimed._id) }).select('_id').lean().catch(() => null);
        if (!existingCase) {
          const resolved = await resolveDefendant(claimed.subjectName, '');
          const nc = await CourtCase.create({
            guildId: GUILD_ID, division: claimed.division, defendantName: claimed.subjectName,
            defendantRobloxId: resolved.robloxUsername || null, defendantDiscordId: resolved.discordId || null,
            charges: claimed.reason ? [String(claimed.reason).slice(0, 200)] : [], reason: String(claimed.reason || '').slice(0, 1000),
            warrantId: String(claimed._id), createdById: claimed.issuedById || req.userId, createdByName: claimed.issuedByName || signerName,
            judgeId: req.userId, judgeName: signerName, lawyerId: null, lawyerName: null,
            status: claimed.hearingAt ? 'scheduled' : 'filed', hearingAt: claimed.hearingAt || null,
            evidence: [], verdict: null, createdAt: new Date(), updatedAt: new Date(),
          });
          await CourtCase.updateOne({ _id: nc._id }, { $set: { caseNumber: courtCaseNumber(nc._id) } }).catch(() => null);
        }
      } catch (e) { console.warn('court case auto-create failed:', e.message); }
    }
    await writeAudit(req.userId, deny ? 'cad.warrant_deny' : 'cad.warrant_sign', 'cad_warrant', String(claimed._id), { subjectName: claimed.subjectName, division: claimed.division, sentenceMinutes });
    res.json({ success: true, warrant: claimed, sentence: sentence ? sentence.toObject() : null });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── Civilian jobs (apply on web, staff approve, CAD character gets the job) ───
const JobApplication = mongoose.model('JobApplication', new mongoose.Schema({}, { strict: false }));
const JOB_TYPES = ['judge', 'lawyer', 'mechanic', 'tow_operator', 'trucker', 'taxi_driver', 'reporter', 'farmer', 'business_owner', 'real_estate_agent'];
app.post('/api/jobs', requireMember(), async (req, res) => {
  try {
    const job = String(req.body?.job || '');
    if (!JOB_TYPES.includes(job)) return res.status(400).json({ error: 'Unknown job.' });
    const pending = await JobApplication.findOne({ guildId: GUILD_ID, discordId: req.userId, job, status: 'pending' }).catch(() => null);
    if (pending) return res.status(400).json({ error: 'You already have a pending application for this job.' });
    const held = await CadCharacter.findOne({ guildId: GUILD_ID, discordId: req.userId, division: 'civ', job }).catch(() => null);
    if (held) return res.status(400).json({ error: `One of your characters already works as ${job.replace(/_/g, ' ')}.` });
    const doc = await JobApplication.create({ guildId: GUILD_ID, discordId: req.userId, robloxName: String(req.body?.robloxName || '').trim().slice(0, 60), characterName: String(req.body?.characterName || '').trim().slice(0, 80), job, reason: String(req.body?.reason || '').trim().slice(0, 1000), status: 'pending', createdAt: new Date(), updatedAt: new Date() });
    res.status(201).json({ success: true, application: doc.toObject() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/jobs/mine', requireMember(), async (req, res) => {
  const rows = await JobApplication.find({ guildId: GUILD_ID, discordId: req.userId }).sort({ createdAt: -1 }).lean().catch(() => []);
  const held = await CadCharacter.find({ guildId: GUILD_ID, discordId: req.userId, division: 'civ' }).select('callsign name job').lean().catch(() => []);
  res.json({ applications: rows, characters: held });
});
app.get('/api/jobs', requireRole(STAFF_ROLES), async (req, res) => {
  const status = String(req.query.status || 'pending');
  const rows = await JobApplication.find({ guildId: GUILD_ID, ...(status !== 'all' ? { status } : {}) }).sort({ createdAt: -1 }).limit(200).lean().catch(() => []);
  res.json({ applications: rows });
});
app.patch('/api/jobs/:id', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const decision = String(req.body?.status || '');
    if (!['approved', 'denied'].includes(decision)) return res.status(400).json({ error: 'Decision must be approved or denied.' });
    const claimed = await JobApplication.findOneAndUpdate({ _id: req.params.id, guildId: GUILD_ID, status: 'pending' }, { $set: { status: decision, decidedById: req.userId, decidedAt: new Date(), denyReason: decision === 'denied' ? String(req.body?.reason || '').trim().slice(0, 500) : null, updatedAt: new Date() } }, { new: true }).lean().catch(() => null);
    if (!claimed) return res.status(404).json({ error: 'Application not found or already decided.' });
    if (decision === 'approved') {
      await CadCharacter.updateMany({ guildId: GUILD_ID, discordId: claimed.discordId, division: 'civ', isMirror: { $ne: true } }, { $set: { job: claimed.job } }).catch(() => null);
    }
    const label = claimed.job.replace(/_/g, ' ');
    const text = decision === 'approved'
      ? `### Job application approved\nYou are now a **${label}** - it shows on your civilian CAD character(s). Log your character back in to pick it up.${claimed.job === 'judge' ? '\n\nAs a judge you can sign or deny warrant requests from LEO in the civilian CAD.' : ''}`
      : `### Job application DENIED\nYour **${label}** application was denied.${claimed.denyReason ? `\n\n**Reason**\n> ${claimed.denyReason}` : ''}`;
    await sendDM(claimed.discordId, { components: [C.container(C.text(text))] }).catch(() => null);
    await writeAudit(req.userId, `job.${decision}`, 'job_application', String(claimed._id), { job: claimed.job });
    res.json({ success: true, application: claimed });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post("/api/jobs/quit", requireMember(), async (req, res) => {
  try {
    const job = String(req.body?.job || "");
    if (!JOB_TYPES.includes(job)) return res.status(400).json({ error: "Unknown job." });
    const held = await CadCharacter.findOne({ guildId: GUILD_ID, discordId: req.userId, division: "civ", job }).lean().catch(() => null);
    if (!held) return res.status(400).json({ error: "You do not currently hold that job." });
    await CadCharacter.updateMany({ guildId: GUILD_ID, discordId: req.userId, division: "civ", job }, { $set: { job: null } }).catch(() => null);
    await writeAudit(req.userId, "job.quit", "cad_character", String(held._id), { job }).catch(() => null);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});


// ─── Jail / prison sentences (CAD) ───
const CadSentence = mongoose.model('CadSentence', new mongoose.Schema({}, { strict: false }));
const CadArrest = mongoose.model('CadArrest', new mongoose.Schema({}, { strict: false }));
// ─── Civilian bounty board ───
// Civilians escrow bank money against a wanted player's Roblox name;
// whoever jails them in CAD (direct jail or court sentence) collects.
// Cancel refunds the poster. Status flips are atomic findOneAndUpdate.
const Bounty = mongoose.model('Bounty', new mongoose.Schema({}, { strict: false }));
async function payOpenBounties(subjectName, captorId, captorLabel) {
  if (!subjectName || !captorId) return [];
  const open = await Bounty.find({ guildId: GUILD_ID, status: 'open', targetName: new RegExp(`^${escapeRegExp(String(subjectName).trim())}$`, 'i') }).lean().catch(() => []);
  const paid = [];
  for (const b of open || []) {
    if (String(b.posterDiscordId) === String(captorId)) continue; // no self-bounty farming
    const claimedB = await Bounty.findOneAndUpdate(
      { _id: b._id, status: 'open' },
      { $set: { status: 'paid', claimedById: String(captorId), claimedByName: captorLabel || null, paidAt: new Date() } },
      { new: true },
    ).lean().catch(() => null);
    if (!claimedB) continue;
    await CivLedger.create({ guildId: GUILD_ID, discordId: String(captorId), robloxName: '', kind: 'income', amount: claimedB.amount, reason: `Bounty payout - ${claimedB.targetName}`, byId: String(captorId), createdAt: new Date() }).catch(() => null);
    await writeAudit(String(captorId), 'bounty.payout', 'bounty', String(claimedB._id), { amount: claimedB.amount, target: claimedB.targetName }).catch(() => null);
    await sendDM(claimedB.posterDiscordId, { components: [C.container(C.text(`### <a:checkmark:1482036290022015014> Bounty claimed\nYour $${Number(claimedB.amount).toLocaleString()} bounty on **${claimedB.targetName}** was paid out - they were jailed by ${captorLabel || 'an officer'}.`))] }).catch(() => null);
    paid.push(claimedB);
  }
  return paid;
}
app.post('/api/cad/bounties', requireMember(), async (req, res) => {
  try {
    if (!cadIsCivActor(req.cadChar)) return res.status(403).json({ error: 'Log in with a civilian character - or go off duty on your department character - to post a bounty.' });
    const targetName = String(req.body?.targetName || '').trim().slice(0, 64);
    const amount = Math.floor(Number(req.body?.amount));
    if (!targetName) return res.status(400).json({ error: 'Enter the wanted player\'s Roblox username.' });
    if (!Number.isFinite(amount) || amount < 10 || amount > 1000000) return res.status(400).json({ error: 'Bounty must be between $10 and $1,000,000.' });
    const { balance } = ledgerBalance(await civLedgerFor(req.userId));
    if (balance < amount) return res.status(400).json({ error: `Insufficient funds - your balance is $${balance.toLocaleString()}, bounty needs $${amount.toLocaleString()}.` });
    await CivLedger.create({ guildId: GUILD_ID, discordId: req.userId, robloxName: req.cadChar.robloxUsername || '', kind: 'expense', amount, reason: `Bounty escrow - ${targetName}`, byId: req.userId, createdAt: new Date() });
    const doc = await Bounty.create({ guildId: GUILD_ID, posterDiscordId: req.userId, posterCharacterId: String(req.cadChar._id), posterName: `${req.cadChar.callsign} · ${req.cadChar.name}`, targetName, amount, status: 'open', createdAt: new Date() });
    await writeAudit(req.userId, 'bounty.post', 'bounty', String(doc._id), { targetName, amount }).catch(() => null);
    res.status(201).json({ success: true, bounty: doc.toObject() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/cad/bounties', requireMember(), async (req, res) => {
  try {
    if (!req.cadChar) return res.status(403).json({ error: 'Log a CAD character in to view bounties.' });
    const docs = await Bounty.find({ guildId: GUILD_ID, status: 'open' }).sort({ amount: -1, createdAt: -1 }).limit(50).lean().catch(() => []);
    res.json({ bounties: (docs || []).map((b) => ({ _id: String(b._id), targetName: b.targetName, amount: b.amount, posterName: b.posterName || null, mine: String(b.posterDiscordId) === String(req.userId), createdAt: b.createdAt })) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/cad/bounties/:id/cancel', requireMember(), async (req, res) => {
  try {
    const doc = await Bounty.findOne({ guildId: GUILD_ID, _id: req.params.id }).lean().catch(() => null);
    if (!doc) return res.status(404).json({ error: 'Bounty not found.' });
    if (String(doc.posterDiscordId) !== String(req.userId)) return res.status(403).json({ error: 'Only the poster can cancel this bounty.' });
    const cancelled = await Bounty.findOneAndUpdate({ _id: doc._id, status: 'open' }, { $set: { status: 'cancelled', cancelledAt: new Date() } }, { new: true }).lean().catch(() => null);
    if (!cancelled) return res.status(400).json({ error: 'This bounty is no longer open (already claimed or cancelled).' });
    await CivLedger.create({ guildId: GUILD_ID, discordId: req.userId, robloxName: '', kind: 'income', amount: doc.amount, reason: `Bounty refund - ${doc.targetName}`, byId: req.userId, createdAt: new Date() }).catch(() => null);
    await writeAudit(req.userId, 'bounty.cancel', 'bounty', String(doc._id), { amount: doc.amount, target: doc.targetName }).catch(() => null);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/cad/jail', requireMember(), async (req, res) => {
  try {
    if (!(await cadBoardAuthority(req, 'le'))) return res.status(403).json({ error: 'Only LEO board members can jail.' });
    const subjectName = String(req.body?.subjectName || '').trim().slice(0, 80);
    if (!subjectName) return res.status(400).json({ error: 'Subject name is required.' });
    const requestedMin = Math.min(12, Math.max(1, Number(req.body?.durationMin || 15))); // hard cap: max 12 minutes served
    const resolvedJail = await resolveMoneyTargetId({ robloxName: subjectName }).catch(() => null);
    const jailTarget = resolvedJail?.robloxName || (!/\s/.test(subjectName) ? subjectName : null);
    const jailCalls = jailTarget ? Math.min(2, Math.ceil(requestedMin / 5)) : 0;
    const durationMin = jailTarget ? jailCalls * 5 : requestedMin;
    const doc = await CadSentence.create({ guildId: GUILD_ID, division: 'le', subjectName, charge: String(req.body?.charge || '').trim().slice(0, 200), durationMin, status: 'serving', arrestedById: req.userId, arrestedByName: req.cadChar ? `${req.cadChar.callsign} · ${req.cadChar.name}` : null, jailedById: req.userId, jailedByName: req.cadChar ? `${req.cadChar.callsign} · ${req.cadChar.name}` : null, expiresAt: new Date(Date.now() + durationMin * 60000), createdAt: new Date() });
    let jailQueued = 0;
    let jailSkippedSelf = false;
    if (jailTarget) {
      const selfVer = await Verification.findOne({ discordId: req.userId }).select('robloxUsername').lean().catch(() => null);
      const selfName = String(req.cadChar?.robloxUsername || selfVer?.robloxUsername || '').trim().toLowerCase();
      if (selfName && jailTarget.trim().toLowerCase() === selfName) jailSkippedSelf = true;
    }
    if (jailTarget && !jailSkippedSelf) { for (let i = 0; i < jailCalls; i++) { await ErlcCommandQueue.create({ guildId: GUILD_ID, command: `:jail ${jailTarget}`, source: 'dashboard', status: 'pending', createdAt: new Date(), runAt: new Date(Date.now() + i * 5 * 60000), sentenceId: String(doc._id) }).catch(() => null); jailQueued++; } }
    await writeAudit(req.userId, 'cad.jail_create', 'cad_sentence', String(doc._id), { subjectName, durationMin, requestedMin, jailQueued, jailTarget, jailSkippedSelf }).catch(() => null);
    const paidBounties = await payOpenBounties(subjectName, req.userId, req.cadChar ? `${req.cadChar.callsign} · ${req.cadChar.name}` : null).catch(() => []);
    res.status(201).json({ success: true, sentence: doc.toObject(), bountiesPaid: paidBounties.length, bountyAmount: paidBounties.reduce((s, b) => s + Number(b.amount || 0), 0), jailQueued, jailTarget, jailSkippedSelf });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// ===== Civilian vehicle registry (plate -> registered owner) =====
app.get('/api/cad/vehicles/mine', requireMember(), cadAuth, async (req, res) => {
  try {
    const ch = req.cadChar;
    if (!ch || !cadIsCivActor(ch)) return res.status(403).json({ error: 'Log in with a civilian character to view your vehicles.' });
    const vehicles = await CadVehicle.find({ guildId: GUILD_ID, ownerCharacterId: String(ch._id), status: { $ne: 'sold' } }).sort({ createdAt: -1 }).limit(25).lean().catch(() => []);
    res.json({ vehicles });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/cad/vehicles', requireMember(), cadAuth, async (req, res) => {
  try {
    const ch = req.cadChar;
    if (!ch || !cadIsCivActor(ch)) return res.status(403).json({ error: 'Log in with a civilian character to register a vehicle.' });
    const plateKey = cadPlateKey(req.body?.plate);
    if (plateKey.length < 2 || plateKey.length > 10) return res.status(400).json({ error: 'Enter a plate like ABC-123 (2-10 characters).' });
    const dupe = await CadVehicle.findOne({ guildId: GUILD_ID, plateKey, status: { $ne: 'sold' } }).lean().catch(() => null);
    if (dupe) return res.status(409).json({ error: 'That plate is already registered to another vehicle.' });
    const mine = await CadVehicle.countDocuments({ guildId: GUILD_ID, ownerCharacterId: String(ch._id), status: { $ne: 'sold' } }).catch(() => 0);
    if (mine >= 10) return res.status(400).json({ error: 'You already have 10 registered vehicles - sell one first.' });
    const v = await CadVehicle.create({
      guildId: GUILD_ID, plate: String(req.body?.plate || '').trim().toUpperCase().slice(0, 16), plateKey,
      ownerCharacterId: String(ch._id), ownerDiscordId: ch.discordId || req.userId, ownerName: ch.name,
      robloxUsername: ch.robloxUsername || null,
      year: String(req.body?.year || '').trim().slice(0, 8), make: String(req.body?.make || '').trim().slice(0, 40),
      model: String(req.body?.model || '').trim().slice(0, 40), color: String(req.body?.color || '').trim().slice(0, 30),
      insured: req.body?.insured === true, status: 'registered', createdAt: new Date(), updatedAt: new Date(),
    });
    await writeAudit(req.userId, 'cad.vehicle_register', 'cad_vehicle', String(v._id), { plate: v.plate });
    res.status(201).json({ success: true, vehicle: v.toObject() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/cad/vehicles/:id', requireMember(), cadAuth, async (req, res) => {
  try {
    const ch = req.cadChar;
    if (!ch || !cadIsCivActor(ch)) return res.status(403).json({ error: 'Log in with your civilian character first.' });
    const v = await CadVehicle.findOne({ _id: req.params.id, guildId: GUILD_ID });
    if (!v) return res.status(404).json({ error: 'Vehicle not found.' });
    if (String(v.ownerCharacterId) !== String(ch._id)) return res.status(403).json({ error: 'That is not your vehicle.' });
    const upd = { updatedAt: new Date() };
    if (req.body?.plate !== undefined) {
      const plateKey = cadPlateKey(req.body.plate);
      if (plateKey.length < 2 || plateKey.length > 10) return res.status(400).json({ error: 'Enter a plate like ABC-123 (2-10 characters).' });
      const dupe = await CadVehicle.findOne({ guildId: GUILD_ID, plateKey, status: { $ne: 'sold' }, _id: { $ne: v._id } }).lean().catch(() => null);
      if (dupe) return res.status(409).json({ error: 'That plate is already registered to another vehicle.' });
      upd.plate = String(req.body.plate).trim().toUpperCase().slice(0, 16); upd.plateKey = plateKey;
    }
    if (req.body?.year !== undefined) upd.year = String(req.body.year).trim().slice(0, 8);
    if (req.body?.make !== undefined) upd.make = String(req.body.make).trim().slice(0, 40);
    if (req.body?.model !== undefined) upd.model = String(req.body.model).trim().slice(0, 40);
    if (req.body?.color !== undefined) upd.color = String(req.body.color).trim().slice(0, 30);
    if (req.body?.insured !== undefined) upd.insured = req.body.insured === true;
    await CadVehicle.updateOne({ _id: v._id }, { $set: upd });
    res.json({ success: true, vehicle: await CadVehicle.findById(v._id).lean() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/cad/vehicles/:id/sell', requireMember(), cadAuth, async (req, res) => {
  try {
    const ch = req.cadChar;
    if (!ch || !cadIsCivActor(ch)) return res.status(403).json({ error: 'Log in with your civilian character first.' });
    const v = await CadVehicle.findOne({ _id: req.params.id, guildId: GUILD_ID });
    if (!v) return res.status(404).json({ error: 'Vehicle not found.' });
    if (String(v.ownerCharacterId) !== String(ch._id)) return res.status(403).json({ error: 'That is not your vehicle.' });
    if (v.status === 'impounded') return res.status(400).json({ error: 'Impounded vehicles cannot be sold until released.' });
    await CadVehicle.updateOne({ _id: v._id }, { $set: { status: 'sold', soldAt: new Date(), updatedAt: new Date() } });
    await writeAudit(req.userId, 'cad.vehicle_sold', 'cad_vehicle', String(v._id), { plate: v.plate });
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/cad/vehicles/lookup', requireMember(), async (req, res) => {
  try {
    const key = cadPlateKey(req.query.plate);
    if (!key) return res.status(400).json({ error: 'Enter a plate to look up.' });
    const mgmt = await cadIsMgmt(req).catch(() => false);
    if (!mgmt && !(await cadBoardAuthority(req, 'le').catch(() => false))) return res.status(403).json({ error: 'Plate lookups need LE access.' });
    const vehicle = await CadVehicle.findOne({ guildId: GUILD_ID, plateKey: key, status: { $ne: 'sold' } }).lean().catch(() => null);
    res.json({ vehicle });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/cad/vehicles/:id/impound', requireMember(), cadAuth, async (req, res) => {
  try {
    if (!(await cadBoardAuthority(req, 'le').catch(() => false)) && !(await cadIsMgmt(req).catch(() => false))) return res.status(403).json({ error: 'Only LE can impound vehicles.' });
    const v = await CadVehicle.findOne({ _id: req.params.id, guildId: GUILD_ID });
    if (!v) return res.status(404).json({ error: 'Vehicle not found.' });
    if (v.status === 'sold') return res.status(400).json({ error: 'That vehicle was sold.' });
    const by = req.cadChar ? `${req.cadChar.callsign} \u00b7 ${req.cadChar.name}` : req.userId;
    await CadVehicle.updateOne({ _id: v._id }, { $set: { status: 'impounded', impoundReason: String(req.body?.reason || 'Impounded via MDT').trim().slice(0, 300), impoundedAt: new Date(), impoundedByName: by, updatedAt: new Date() } });
    await writeAudit(req.userId, 'cad.vehicle_impound', 'cad_vehicle', String(v._id), { plate: v.plate, reason: String(req.body?.reason || '') });
    res.json({ success: true, vehicle: await CadVehicle.findById(v._id).lean() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/cad/vehicles/:id/release', requireMember(), cadAuth, async (req, res) => {
  try {
    if (!(await cadBoardAuthority(req, 'le').catch(() => false)) && !(await cadIsMgmt(req).catch(() => false))) return res.status(403).json({ error: 'Only LE can release impounded vehicles.' });
    const v = await CadVehicle.findOne({ _id: req.params.id, guildId: GUILD_ID });
    if (!v) return res.status(404).json({ error: 'Vehicle not found.' });
    const by = req.cadChar ? `${req.cadChar.callsign} \u00b7 ${req.cadChar.name}` : req.userId;
    await CadVehicle.updateOne({ _id: v._id }, { $set: { status: 'registered', releasedAt: new Date(), releasedByName: by, updatedAt: new Date() } });
    await writeAudit(req.userId, 'cad.vehicle_release', 'cad_vehicle', String(v._id), { plate: v.plate });
    res.json({ success: true, vehicle: await CadVehicle.findById(v._id).lean() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// MDT "Log arrest": records an arrest against the checked subject.
// With jail minutes > 0 the subject is jailed immediately (same
// CadSentence flow as POST /api/cad/jail, incl. bounty payout);
// with 0 minutes it's a log-only arrest (booked & released / pending
// court). Active LEO warrants for the subject are cleared. Arrest
// history shows in future record checks.
app.post('/api/cad/arrest', requireMember(), async (req, res) => {
  try {
    if (!(await cadBoardAuthority(req, 'le'))) return res.status(403).json({ error: 'Only LEO board members can log arrests.' });
    const subjectName = String(req.body?.subjectName || '').trim().slice(0, 80);
    const charge = String(req.body?.charge || '').trim().slice(0, 200);
    if (!subjectName) return res.status(400).json({ error: 'Run a record check first - the arrest uses that subject.' });
    if (!charge) return res.status(400).json({ error: 'Enter the charge for this arrest.' });
    const minutes = Math.min(12, Math.max(0, Math.round(Number(req.body?.minutes || 0)) || 0)); // hard cap: max 12 minutes served
    const officerName = req.cadChar ? `${req.cadChar.callsign} \u00b7 ${req.cadChar.name}` : null;
    const resolved = await resolveMoneyTargetId({ discordId: req.body?.targetDiscordId, robloxName: subjectName }).catch(() => null);
    const mugResolved = await resolveRobloxUsername(subjectName).catch(() => null);
    const mugshotUrl = mugResolved?.id ? ((await robloxAvatarUrls([mugResolved.id]).catch(() => null))?.get(String(mugResolved.id)) || null) : null;
    const arrest = await CadArrest.create({ guildId: GUILD_ID, division: 'le', subjectName, robloxUsername: resolved?.robloxName || '', discordId: resolved?.discordId || null, mugshotUrl, charge, minutes, sentenceId: null, arrestedById: req.userId, arrestedByName: officerName, createdAt: new Date() });
    let sentence = null;
    let paidBounties = [];
    let jailQueued = 0;
    let jailTarget = null;
    let jailSkippedSelf = false;
    if (minutes > 0) {
      // ER:LC's :jail adds 5 minutes per invocation, so jailing for the
      // requested time in-game means queueing ceil(minutes/5) :jail
      // commands for the bot to run (shared ErlcCommandQueue relay \u2014 the
      // API host is not IP-allowlisted for ER:LC). The CAD sentence is
      // aligned to the in-game total (rounded up to a multiple of 5) so
      // both release together.
      jailTarget = resolved?.robloxName || (!/\s/.test(subjectName) ? subjectName : null);
      // Hard cap: max 12 minutes served \u2014 at most two :jail calls
      // (10 in-game minutes); CAD sentence aligned to the same total.
      const jailCalls = Math.min(2, Math.ceil(minutes / 5));
      const sentenceMinutes = jailTarget ? jailCalls * 5 : minutes;
      sentence = await CadSentence.create({ guildId: GUILD_ID, division: 'le', subjectName, charge, durationMin: sentenceMinutes, status: 'serving', arrestedById: req.userId, arrestedByName: officerName, jailedById: req.userId, jailedByName: officerName, expiresAt: new Date(Date.now() + sentenceMinutes * 60000), createdAt: new Date() }).catch(() => null);
      if (sentence) await CadArrest.updateOne({ _id: arrest._id }, { $set: { sentenceId: String(sentence._id), minutes: sentenceMinutes } }).catch(() => null);
      paidBounties = await payOpenBounties(subjectName, req.userId, officerName).catch(() => []);
      if (jailTarget) {
        // Never in-game jail the acting officer themselves.
        const selfVer = await Verification.findOne({ discordId: req.userId }).select('robloxUsername').lean().catch(() => null);
        const selfName = String(req.cadChar?.robloxUsername || selfVer?.robloxUsername || '').trim().toLowerCase();
        if (selfName && jailTarget.trim().toLowerCase() === selfName) jailSkippedSelf = true;
      }
      if (jailTarget && !jailSkippedSelf) {
        // ER:LC :jail only stacks when issued after the previous 5
        // minutes elapse \u2014 schedule calls 5 minutes apart (the bot
        // consumer honours runAt); pending calls are cancelled on
        // release/expiry of the sentence.
        for (let i = 0; i < jailCalls; i++) {
          await ErlcCommandQueue.create({ guildId: GUILD_ID, command: `:jail ${jailTarget}`, source: 'dashboard', status: 'pending', createdAt: new Date(), runAt: new Date(Date.now() + i * 5 * 60000), sentenceId: sentence ? String(sentence._id) : null }).catch(() => null);
          jailQueued++;
        }
      }
    }
    let warrantsCleared = 0;
    try {
      const nameVariants = [...new Set([subjectName, resolved?.robloxName].filter(Boolean))];
      if (nameVariants.length) {
        const nameRx = new RegExp(`^(${nameVariants.map(escapeRegExp).join('|')})$`, 'i');
        const r = await CadWarrant.updateMany({ guildId: GUILD_ID, division: 'le', status: 'active', subjectName: nameRx }, { $set: { status: 'cleared', clearedById: req.userId, clearedAt: new Date() } }).catch(() => null);
        warrantsCleared = r?.modifiedCount || 0;
      }
    } catch {}
    if (resolved?.discordId) {
      await sendDM(resolved.discordId, { components: [C.container(C.text(`### Arrest logged\nYou were arrested by **${officerName || 'an officer'}**.\n\n**Charge**\n> ${charge}${minutes > 0 ? `\n\n**Jail time**\n${sentence ? sentence.durationMin : minutes} minute(s) \u2014 you are on the jail board and will be released automatically when the time is up.` : '\n\nYou were booked and released \u2014 no jail time was added.'}`))] }).catch(() => null);
    }
    await writeAudit(req.userId, 'cad.arrest', 'cad_arrest', String(arrest._id), { subjectName, charge, minutes, discordId: resolved?.discordId || null, sentenceId: sentence ? String(sentence._id) : null, warrantsCleared, jailQueued, jailTarget, jailSkippedSelf }).catch(() => null);
    res.status(201).json({ success: true, arrest: arrest.toObject(), sentence: sentence ? sentence.toObject() : null, bountiesPaid: paidBounties.length, bountyAmount: paidBounties.reduce((s, b) => s + Number(b.amount || 0), 0), warrantsCleared, jailQueued, jailTarget, jailSkippedSelf });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/cad/jail', requireMember(), async (req, res) => {
  try {
    if (!(await cadBoardAuthority(req, 'le'))) return res.status(403).json({ error: 'No access to the LEO board.' });
    // Hard cap: nobody serves more than 12 minutes \u2014 pull any longer
    // remaining time (sentences created before the cap) down to 12.
    await CadSentence.updateMany({ guildId: GUILD_ID, status: 'serving', expiresAt: { $gt: new Date(Date.now() + 12 * 60000) } }, { $set: { expiresAt: new Date(Date.now() + 12 * 60000) } }).catch(() => null);
    const expiredSentences = await CadSentence.find({ guildId: GUILD_ID, status: 'serving', expiresAt: { $lte: new Date() } }).select('_id').lean().catch(() => []);
    if (expiredSentences.length) {
      // Cancel pending scheduled :jail commands for expired sentences.
      await ErlcCommandQueue.deleteMany({ guildId: GUILD_ID, sentenceId: { $in: expiredSentences.map((e) => String(e._id)) }, status: 'pending' }).catch(() => null);
      await CadSentence.updateMany({ _id: { $in: expiredSentences.map((e) => e._id) } }, { $set: { status: 'released', releasedAt: new Date(), releaseReason: 'Sentence completed' } }).catch(() => null);
    }
    const [serving, recent] = await Promise.all([
      CadSentence.find({ guildId: GUILD_ID, status: 'serving' }).sort({ expiresAt: 1 }).limit(100).lean(),
      CadSentence.find({ guildId: GUILD_ID, status: 'released' }).sort({ releasedAt: -1 }).limit(20).lean(),
    ]);
    res.json({ serving, recent });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/cad/expungements', requireMember(), cadAuth, async (req, res) => {
  try {
    const ch = req.cadChar;
    if (!cadIsCivActor(ch)) return res.status(403).json({ error: 'Expungement requests are for civilian characters (department characters: go off duty first).' });
    const reason = String(req.body?.reason || '').trim().slice(0, 500);
    if (reason.length < 5) return res.status(400).json({ error: 'Explain why your record should be expunged (a paragraph is fine).' });
    const dup = await ExpungementRequest.findOne({ guildId: GUILD_ID, characterId: String(ch._id), status: 'pending' }).catch(() => null);
    if (dup) return res.status(400).json({ error: 'You already have a pending expungement request for this character.' });
    const doc = await ExpungementRequest.create({ guildId: GUILD_ID, characterId: String(ch._id), discordId: req.userId, characterName: ch.name, robloxUsername: ch.robloxUsername || '', reason, status: 'pending', createdAt: new Date() });
    res.status(201).json({ success: true, request: doc.toObject() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/cad/expungements/mine', requireMember(), async (req, res) => {
  try {
    const rows = await ExpungementRequest.find({ guildId: GUILD_ID, discordId: req.userId }).sort({ createdAt: -1 }).limit(20).lean().catch(() => []);
    res.json({ requests: rows });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/cad/expungements', requireMember(), async (req, res) => {
  try {
    if (!(await cadIsJudge(req, 'civ').catch(() => false))) return res.status(403).json({ error: 'Judges and management only.' });
    const rows = await ExpungementRequest.find({ guildId: GUILD_ID, status: 'pending' }).sort({ createdAt: 1 }).limit(100).lean().catch(() => []);
    res.json({ requests: rows });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/cad/expungements/:id', requireMember(), async (req, res) => {
  try {
    if (!(await cadIsJudge(req, 'civ').catch(() => false))) return res.status(403).json({ error: 'Judges and management only.' });
    const status = String(req.body?.status || '');
    if (!['approved', 'denied'].includes(status)) return res.status(400).json({ error: 'Status must be approved or denied.' });
    const denyReason = status === 'denied' ? String(req.body?.reason || '').trim().slice(0, 500) : null;
    const doc = await ExpungementRequest.findOneAndUpdate({ _id: req.params.id, guildId: GUILD_ID, status: 'pending' }, { $set: { status, decidedById: req.userId, decidedAt: new Date(), denyReason } }, { new: true }).lean().catch(() => null);
    if (!doc) return res.status(404).json({ error: 'Request not found or already decided.' });
    const removed = { warrants: 0, sentences: 0 };
    if (status === 'approved') {
      const names = [doc.characterName, doc.robloxUsername].filter(Boolean).map((n) => new RegExp(`^${escapeRegExp(n)}$`, 'i'));
      if (names.length) {
        removed.warrants = (await CadWarrant.deleteMany({ guildId: GUILD_ID, subjectName: { $in: names } }).catch(() => null))?.deletedCount || 0;
        removed.sentences = (await CadSentence.deleteMany({ guildId: GUILD_ID, subjectName: { $in: names } }).catch(() => null))?.deletedCount || 0;
      }
    }
    await writeAudit(req.userId, 'cad.expunge', 'expungement_request', String(doc._id), { status, characterName: doc.characterName, ...removed }).catch(() => null);
    await sendDM(doc.discordId, { components: [C.container(C.text(status === 'approved' ? `### <a:checkmark:1482036290022015014> Record expunged\nYour expungement request for **${doc.characterName}** was approved${removed.warrants || removed.sentences ? ` - ${removed.warrants} warrant(s) and ${removed.sentences} jail record(s) removed.` : '.'}` : `### <a:xmark:1482372774684000306> Expungement denied\nYour expungement request for **${doc.characterName}** was denied.${denyReason ? `\n\n**Reason**\n> ${denyReason}` : ''}`))] }).catch(() => null);
    res.json({ success: true, request: doc, removed });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/cad/jail/:id/release', requireMember(), async (req, res) => {
  try {
    if (!(await cadBoardAuthority(req, 'le'))) return res.status(403).json({ error: 'No access to the LEO board.' });
    const claimed = await CadSentence.findOneAndUpdate({ _id: req.params.id, guildId: GUILD_ID, status: 'serving' }, { $set: { status: 'released', releasedById: req.userId, releasedByName: req.cadChar ? `${req.cadChar.callsign} \u00b7 ${req.cadChar.name}` : null, releasedAt: new Date(), releaseReason: String(req.body?.reason || 'Released by officer').trim().slice(0, 300) } }, { new: true }).lean().catch(() => null);
    if (!claimed) return res.status(404).json({ error: 'Sentence not found or already released.' });
    // Cancel any pending scheduled :jail commands for this sentence.
    await ErlcCommandQueue.deleteMany({ guildId: GUILD_ID, sentenceId: String(claimed._id), status: 'pending' }).catch(() => null);
    await writeAudit(req.userId, 'cad.jail_release', 'cad_sentence', String(claimed._id), { subjectName: claimed.subjectName }).catch(() => null);
    res.json({ success: true, sentence: claimed });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── Court cases (arrest -> case file -> hearing -> verdict) ───
const CourtCase = mongoose.model('CourtCase', new mongoose.Schema({}, { strict: false }));
function courtCaseNumber(id) { return `C-${String(id).slice(-6).toUpperCase()}`; }
async function cadCanSeeCases(req, division) {
  if (await cadIsJudge(req, division).catch(() => false)) return true;
  return cadBoardAuthority(req, division).catch(() => false);
}
function courtPartyOrStaff(req, c) {
  return String(c.defendantDiscordId || '') === String(req.userId)
    || String(c.lawyerId || '') === String(req.userId)
    || String(c.judgeId || '') === String(req.userId)
    || String(c.createdById || '') === String(req.userId);
}
async function resolveDefendant(name, robloxId) {
  const or = [];
  if (name) or.push({ name: new RegExp(`^${escapeRegExp(name)}$`, 'i') });
  if (robloxId) or.push({ robloxUsername: new RegExp(`^${escapeRegExp(robloxId)}$`, 'i') });
  if (!or.length) return {};
  const ch = await CadCharacter.findOne({ guildId: GUILD_ID, division: 'civ', $or: or }).lean().catch(() => null);
  return ch ? { discordId: ch.discordId || null, robloxUsername: ch.robloxUsername || null } : {};
}
app.post('/api/cad/cases', requireMember(), async (req, res) => {
  try {
    const division = String(req.body?.division || 'le');
    if (!CAD_DIVISIONS.includes(division) || division === 'civ') return res.status(400).json({ error: 'Pick a division court (LE, FD or DOT).' });
    if (!(await cadCanSeeCases(req, division).catch(() => false))) return res.status(403).json({ error: 'Only division members, judges and management can file cases.' });
    const defendantName = String(req.body?.defendantName || '').trim().slice(0, 80);
    if (!defendantName) return res.status(400).json({ error: 'Defendant name is required.' });
    const rawCharges = Array.isArray(req.body?.charges) ? req.body.charges : String(req.body?.charges || '').split(',');
    const charges = rawCharges.map((ch) => String(ch).trim().slice(0, 120)).filter(Boolean).slice(0, 10);
    const resolved = await resolveDefendant(defendantName, String(req.body?.robloxId || '').trim());
    const mugResolved = await resolveRobloxUsername(String(req.body?.robloxId || '').trim() || defendantName).catch(() => null);
    const mugshotUrl = mugResolved?.id ? ((await robloxAvatarUrls([mugResolved.id]).catch(() => null))?.get(String(mugResolved.id)) || null) : null;
    const created = await CourtCase.create({
      guildId: GUILD_ID, division, defendantName,
      defendantRobloxId: String(req.body?.robloxId || '').trim().slice(0, 60) || resolved.robloxUsername || null,
      defendantDiscordId: resolved.discordId || (String(req.body?.defendantDiscordId || '').trim() || null),
      mugshotUrl, charges, reason: String(req.body?.reason || '').trim().slice(0, 1000),
      warrantId: String(req.body?.warrantId || '').trim() || null,
      createdById: req.userId, createdByName: req.cadChar ? `${req.cadChar.callsign} \u00b7 ${req.cadChar.name}` : (await cadResolveName(req.userId).catch(() => null) || req.userId),
      judgeId: null, judgeName: null, lawyerId: null, lawyerName: null,
      status: 'filed', hearingAt: null, evidence: [], verdict: null,
      createdAt: new Date(), updatedAt: new Date(),
    });
    await CourtCase.updateOne({ _id: created._id }, { $set: { caseNumber: courtCaseNumber(created._id) } }).catch(() => null);
    const doc = await CourtCase.findById(created._id).lean().catch(() => null);
    await writeAudit(req.userId, 'cad.case_create', 'cad_case', String(created._id), { defendantName, division, charges });
    res.status(201).json({ success: true, case: doc || created.toObject() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/cad/cases', requireMember(), async (req, res) => {
  try {
    const division = String(req.query.division || 'le');
    const daView = req.query.da === 'true';
    const staffView = ['le', 'fd', 'dot'].includes(division) && await cadCanSeeCases(req, division).catch(() => false);
    const where = { guildId: GUILD_ID, caseType: { $ne: 'civil' } };
    if (daView) { where.division = division; }
    else if (staffView) { where.division = division; if (req.query.status) where.status = String(req.query.status); }
    else where.$or = [{ defendantDiscordId: req.userId }, { lawyerId: req.userId }];
    const rows = await CourtCase.find(where).sort({ hearingAt: 1, createdAt: -1 }).limit(200).lean().catch(() => []);
    res.json({ cases: rows, staffView: staffView || daView });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/cad/cases/:id', requireMember(), async (req, res) => {
  try {
    const c = await CourtCase.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!c) return res.status(404).json({ error: 'Case not found.' });
    if (!courtPartyOrStaff(req, c) && !(await cadCanSeeCases(req, c.division).catch(() => false))) return res.status(404).json({ error: 'Case not found.' });
    res.json({ case: c });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/cad/court/people', requireMember(), async (req, res) => {
  try {
    const division = String(req.query.division || 'le');
    if (!(await cadIsJudge(req, division))) return res.status(403).json({ error: 'Only judges can assign case parties.' });
    const [judges, lawyers] = await Promise.all([
      CadCharacter.find({ guildId: GUILD_ID, division: 'civ', job: 'judge' }).select('discordId name callsign').lean().catch(() => []),
      CadCharacter.find({ guildId: GUILD_ID, division: 'civ', job: 'lawyer' }).select('discordId name callsign').lean().catch(() => []),
    ]);
    const heads = await cadHeadsMap().catch(() => ({}));
    const judgeList = (judges || []).map((c) => ({ discordId: c.discordId, name: `${c.callsign} \u00b7 ${c.name} (Judge)` }));
    if (heads[division] && !judgeList.some((j) => j.discordId === heads[division])) {
      judgeList.push({ discordId: heads[division], name: `${await cadResolveName(heads[division]).catch(() => null) || heads[division]} (Division head)` });
    }
    const dedupe = (list) => { const m = new Map(); for (const p of list) if (p.discordId && !m.has(p.discordId)) m.set(p.discordId, p); return [...m.values()]; };
    res.json({ judges: dedupe(judgeList), lawyers: dedupe((lawyers || []).map((c) => ({ discordId: c.discordId, name: `${c.callsign} \u00b7 ${c.name} (Lawyer)` }))) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/cad/cases/:id/assign', requireMember(), async (req, res) => {
  try {
    const c = await CourtCase.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!c) return res.status(404).json({ error: 'Case not found.' });
    if (!(await cadIsJudge(req, c.division))) return res.status(403).json({ error: 'Only judges can assign case parties.' });
    const set = { updatedAt: new Date() };
    const notes = [];
    if (req.body && 'lawyerId' in req.body) {
      const lid = String(req.body.lawyerId || '').trim();
      if (!lid) { set.lawyerId = null; set.lawyerName = null; }
      else {
        const ch = await CadCharacter.findOne({ guildId: GUILD_ID, discordId: lid, division: 'civ', job: 'lawyer' }).lean().catch(() => null);
        if (!ch) return res.status(400).json({ error: 'That user does not hold the Lawyer job.' });
        set.lawyerId = lid; set.lawyerName = `${ch.callsign} \u00b7 ${ch.name}`;
        notes.push(['lawyer', lid]);
      }
    }
    if (req.body && 'judgeId' in req.body) {
      const jid = String(req.body.judgeId || '').trim();
      if (!jid) { set.judgeId = null; set.judgeName = null; }
      else {
        const heads = await cadHeadsMap().catch(() => ({}));
        const ch = await CadCharacter.findOne({ guildId: GUILD_ID, discordId: jid, division: 'civ', job: 'judge' }).lean().catch(() => null);
        if (!ch && heads[c.division] !== jid) return res.status(400).json({ error: 'That user is not a judge for this division.' });
        set.judgeId = jid; set.judgeName = ch ? `${ch.callsign} \u00b7 ${ch.name} (Judge)` : `${await cadResolveName(jid).catch(() => null) || jid} (Division head)`;
        notes.push(['judge', jid]);
      }
    }
    const updated = await CourtCase.findOneAndUpdate({ _id: c._id }, { $set: set }, { new: true }).lean().catch(() => null);
    if (!updated) return res.status(404).json({ error: 'Case not found.' });
    for (const [role, uid] of notes) {
      await sendDM(uid, { components: [C.container(C.text(`### Court case assignment\nYou've been assigned as **${role}** on case **${updated.caseNumber || ''}** (${updated.defendantName}). Charges: ${(updated.charges || []).join(', ') || 'none listed'}.`))] }).catch(() => null);
    }
    await writeAudit(req.userId, 'cad.case_assign', 'cad_case', String(c._id), { judgeId: set.judgeId ?? undefined, lawyerId: set.lawyerId ?? undefined });
    res.json({ success: true, case: updated });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/cad/cases/:id/hearing', requireMember(), async (req, res) => {
  try {
    const c = await CourtCase.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!c) return res.status(404).json({ error: 'Case not found.' });
    if (!(await cadIsJudge(req, c.division))) return res.status(403).json({ error: 'Only a judge can schedule hearings.' });
    if (c.status === 'decided') return res.status(409).json({ error: 'This case already has a verdict.' });
    const raw = req.body?.hearingAt;
    const hearingAt = raw ? new Date(raw) : null;
    if (raw && isNaN(hearingAt)) return res.status(400).json({ error: 'Invalid hearing date.' });
    const updated = await CourtCase.findOneAndUpdate({ _id: c._id }, { $set: { hearingAt, status: hearingAt ? 'scheduled' : 'filed', updatedAt: new Date() } }, { new: true }).lean().catch(() => null);
    if (!updated) return res.status(404).json({ error: 'Case not found.' });
    if (hearingAt && updated.defendantDiscordId) {
      await sendDM(updated.defendantDiscordId, { components: [C.container(C.text(`### Court hearing scheduled\nA hearing for case **${updated.caseNumber || ''}** (${updated.defendantName}) is scheduled for **${hearingAt.toLocaleString()}**.${updated.lawyerName ? `\nYour lawyer: **${updated.lawyerName}**` : ''}\n\nShow up in-game or you may face failure-to-appear charges.`))] }).catch(() => null);
    }
    await writeAudit(req.userId, 'cad.case_hearing', 'cad_case', String(c._id), { hearingAt: hearingAt ? hearingAt.toISOString() : null });
    res.json({ success: true, case: updated });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/cad/cases/:id/evidence', requireMember(), async (req, res) => {
  try {
    const c = await CourtCase.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!c) return res.status(404).json({ error: 'Case not found.' });
    if (!courtPartyOrStaff(req, c) && !(await cadCanSeeCases(req, c.division).catch(() => false))) return res.status(403).json({ error: 'You are not part of this case.' });
    const url = String(req.body?.url || '').trim();
    if (!/^https:\/\//i.test(url)) return res.status(400).json({ error: 'Evidence must be an https link.' });
    let side = ['prosecution', 'defense', 'court'].includes(req.body?.side) ? req.body.side : null;
    if (!side) side = String(c.judgeId || '') === String(req.userId) ? 'court' : (String(c.defendantDiscordId || '') === String(req.userId) || String(c.lawyerId || '') === String(req.userId)) ? 'defense' : 'prosecution';
    const byName = req.cadChar ? `${req.cadChar.callsign} \u00b7 ${req.cadChar.name}` : (await cadResolveName(req.userId).catch(() => null) || req.userId);
    const item = { url: url.slice(0, 600), label: String(req.body?.label || '').trim().slice(0, 160), side, byId: req.userId, byName, at: new Date() };
    const updated = await CourtCase.findOneAndUpdate({ _id: c._id }, { $push: { evidence: item }, $set: { updatedAt: new Date() } }, { new: true }).lean().catch(() => null);
    if (!updated) return res.status(404).json({ error: 'Case not found.' });
    await writeAudit(req.userId, 'cad.case_evidence', 'cad_case', String(c._id), { side, label: item.label });
    res.status(201).json({ success: true, case: updated });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/cad/cases/:id/verdict', requireMember(), async (req, res) => {
  try {
    const c = await CourtCase.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!c) return res.status(404).json({ error: 'Case not found.' });
    if (!(await cadIsJudge(req, c.division))) return res.status(403).json({ error: 'Only a judge can record a verdict.' });
    const outcome = String(req.body?.outcome || '');
    if (!['guilty', 'not_guilty', 'dismissed'].includes(outcome)) return res.status(400).json({ error: 'Outcome must be guilty, not guilty, or dismissed.' });
    const clampInt = (v, max) => Math.min(max, Math.max(0, Math.round(Number(v) || 0)));
    const sentenceMinutes = outcome === 'guilty' ? clampInt(req.body?.sentenceMinutes, 12) : 0; // hard cap: max 12 minutes served
    const fineAmount = outcome === 'guilty' ? clampInt(req.body?.fineAmount, 10000000) : 0;
    const licensePoints = outcome === 'guilty' ? clampInt(req.body?.licensePoints, 100) : 0;
    const judgeChar = await CadCharacter.findOne({ guildId: GUILD_ID, discordId: req.userId, division: 'civ', job: 'judge' }).lean().catch(() => null);
    const judgeName = judgeChar ? `${judgeChar.callsign} \u00b7 ${judgeChar.name} (Judge)` : (c.judgeName || 'Management');
    const verdict = { outcome, sentenceMinutes, fineAmount, licensePoints, note: String(req.body?.note || '').trim().slice(0, 1000), byId: req.userId, byName: judgeName, at: new Date() };
    const claimed = await CourtCase.findOneAndUpdate(
      { _id: c._id, status: { $ne: 'decided' } },
      { $set: { status: 'decided', verdict, decidedAt: new Date(), updatedAt: new Date() } },
      { new: true }).lean().catch(() => null);
    if (!claimed) return res.status(409).json({ error: 'This case already has a verdict.' });
    const applied = {};
    if (outcome === 'guilty') {
      if (sentenceMinutes > 0) {
        const s = await CadSentence.create({ guildId: GUILD_ID, division: claimed.division, subjectName: claimed.defendantName, charge: (claimed.charges || []).join(', ') || 'Court sentence', durationMin: sentenceMinutes, status: 'serving', arrestedById: claimed.createdById || req.userId, arrestedByName: claimed.createdByName || judgeName, jailedById: req.userId, jailedByName: judgeName, expiresAt: new Date(Date.now() + sentenceMinutes * 60000), createdAt: new Date() }).catch(() => null);
        if (s) { applied.sentenceId = String(s._id); await CourtCase.updateOne({ _id: c._id }, { $set: { sentenceId: String(s._id) } }).catch(() => null); }
      }
      if (fineAmount > 0) {
        const fineTarget = await resolveMoneyTargetId({ discordId: claimed.defendantDiscordId, robloxName: claimed.defendantRobloxId || claimed.defendantName }).catch(() => null);
        const f = await CivLedger.create({ guildId: GUILD_ID, discordId: fineTarget?.discordId || claimed.defendantDiscordId || null, robloxName: fineTarget?.robloxName || claimed.defendantRobloxId || claimed.defendantName, kind: 'fine', amount: fineAmount, reason: `Court fine \u2014 ${(claimed.charges || []).join(', ') || 'court case'}`, byId: req.userId, status: 'unpaid', createdAt: new Date() }).catch(() => null);
        if (f) { applied.fineLedgerId = String(f._id); await CourtCase.updateOne({ _id: c._id }, { $set: { fineLedgerId: String(f._id) } }).catch(() => null); }
      }
      if (licensePoints > 0) {
        const where = claimed.defendantDiscordId ? { guildId: GUILD_ID, discordId: claimed.defendantDiscordId } : { guildId: GUILD_ID, name: claimed.defendantName };
        const r = await CadCharacter.updateMany(where, { $inc: { licensePointsDemerit: licensePoints }, $set: { licensePointsAt: new Date() } }).catch(() => null);
        applied.licensePointsApplied = licensePoints;
        applied.licenseCharacters = r?.modifiedCount || 0;
      }
    }
    const outcomeLabel = outcome === 'guilty' ? 'GUILTY' : outcome === 'not_guilty' ? 'NOT GUILTY' : 'DISMISSED';
    const detail = [
      sentenceMinutes ? `Sentence: ${sentenceMinutes} minute(s) in jail (starts now)` : '',
      fineAmount ? `Fine: $${fineAmount.toLocaleString()} (added to your ledger as unpaid)` : '',
      licensePoints ? `License points: +${licensePoints} demerit point(s)` : '',
      verdict.note ? `Note: ${verdict.note}` : '',
    ].filter(Boolean).join('\n');
    if (claimed.defendantDiscordId) await sendDM(claimed.defendantDiscordId, { components: [C.container(C.text(`### Court verdict \u2014 ${outcomeLabel}\nCase **${claimed.caseNumber || ''}** \u2014 verdict by ${judgeName}.${detail ? `\n\n${detail}` : ''}`))] }).catch(() => null);
    if (claimed.createdById && String(claimed.createdById) !== String(req.userId)) await sendDM(claimed.createdById, { components: [C.container(C.text(`### Court verdict \u2014 ${outcomeLabel}\nCase **${claimed.caseNumber || ''}** (${claimed.defendantName}) decided by ${judgeName}.${detail ? `\n\n${detail}` : ''}`))] }).catch(() => null);
    await writeAudit(req.userId, 'cad.case_verdict', 'cad_case', String(c._id), { outcome, sentenceMinutes, fineAmount, licensePoints, defendantName: claimed.defendantName, ...applied });
    const finalDoc = await CourtCase.findById(c._id).lean().catch(() => claimed);
    res.json({ success: true, case: finalDoc || claimed, applied });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── Civil court cases ───
app.post('/api/cad/civil-cases', requireMember(), async (req, res) => {
  try {
    const division = String(req.body?.division || 'le');
    if (!CAD_DIVISIONS.includes(division) || division === 'civ') return res.status(400).json({ error: 'Pick a division court (LE, FD or DOT).' });
    const plaintiffName = String(req.body?.plaintiffName || '').trim().slice(0, 80);
    const defendantName = String(req.body?.defendantName || '').trim().slice(0, 80);
    if (!plaintiffName) return res.status(400).json({ error: 'Plaintiff name is required.' });
    if (!defendantName) return res.status(400).json({ error: 'Defendant name is required.' });
    const claim = String(req.body?.claim || '').trim().slice(0, 200);
    const damages = Math.max(0, Math.round(Number(req.body?.damages) || 0));
    const resolved = await resolveDefendant(defendantName, String(req.body?.robloxId || '').trim());
    const created = await CourtCase.create({
      guildId: GUILD_ID, division, caseType: 'civil',
      plaintiffName, defendantName,
      defendantRobloxId: String(req.body?.robloxId || '').trim().slice(0, 60) || resolved.robloxUsername || null,
      defendantDiscordId: resolved.discordId || null,
      claim, damagesSought: damages,
      reason: String(req.body?.reason || '').trim().slice(0, 1000),
      createdById: req.userId, createdByName: req.cadChar ? `${req.cadChar.callsign} · ${req.cadChar.name}` : (await cadResolveName(req.userId).catch(() => null) || req.userId),
      judgeId: null, judgeName: null, lawyerId: null, lawyerName: null,
      status: 'filed', hearingAt: null, evidence: [], verdict: null,
      createdAt: new Date(), updatedAt: new Date(),
    });
    await CourtCase.updateOne({ _id: created._id }, { $set: { caseNumber: `CV-${String(created._id).slice(-6).toUpperCase()}` } }).catch(() => null);
    const doc = await CourtCase.findById(created._id).lean().catch(() => null);
    await writeAudit(req.userId, 'cad.civil_case_create', 'cad_civil_case', String(created._id), { plaintiffName, defendantName, division, damages });
    res.status(201).json({ success: true, case: doc || created.toObject() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/cad/civil-cases', requireMember(), async (req, res) => {
  try {
    const division = String(req.query.division || 'le');
    const staffView = ['le', 'fd', 'dot'].includes(division) && await cadCanSeeCases(req, division).catch(() => false);
    const where = { guildId: GUILD_ID, caseType: 'civil' };
    if (staffView) { where.division = division; }
    else where.$or = [{ defendantDiscordId: req.userId }, { createdById: req.userId }, { lawyerId: req.userId }, { judgeId: req.userId }];
    const rows = await CourtCase.find(where).sort({ hearingAt: 1, createdAt: -1 }).limit(200).lean().catch(() => []);
    res.json({ cases: rows, staffView });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/cad/civil-cases/:id/assign', requireMember(), async (req, res) => {
  try {
    const c = await CourtCase.findOne({ _id: req.params.id, guildId: GUILD_ID, caseType: 'civil' }).lean().catch(() => null);
    if (!c) return res.status(404).json({ error: 'Case not found.' });
    if (!(await cadIsJudge(req, c.division))) return res.status(403).json({ error: 'Only judges can assign case parties.' });
    const set = { updatedAt: new Date() };
    if (req.body && 'lawyerId' in req.body) {
      const lid = String(req.body.lawyerId || '').trim();
      if (!lid) { set.lawyerId = null; set.lawyerName = null; }
      else {
        const ch = await CadCharacter.findOne({ guildId: GUILD_ID, discordId: lid, division: 'civ', job: 'lawyer' }).lean().catch(() => null);
        if (!ch) return res.status(400).json({ error: 'That user does not hold the Lawyer job.' });
        set.lawyerId = lid; set.lawyerName = `${ch.callsign} · ${ch.name}`;
      }
    }
    if (req.body && 'judgeId' in req.body) {
      const jid = String(req.body.judgeId || '').trim();
      if (!jid) { set.judgeId = null; set.judgeName = null; }
      else {
        const heads = await cadHeadsMap().catch(() => ({}));
        const ch = await CadCharacter.findOne({ guildId: GUILD_ID, discordId: jid, division: 'civ', job: 'judge' }).lean().catch(() => null);
        if (!ch && heads[c.division] !== jid) return res.status(400).json({ error: 'That user is not a judge for this division.' });
        set.judgeId = jid; set.judgeName = ch ? `${ch.callsign} · ${ch.name} (Judge)` : `${await cadResolveName(jid).catch(() => null) || jid} (Division head)`;
      }
    }
    const updated = await CourtCase.findOneAndUpdate({ _id: c._id }, { $set: set }, { new: true }).lean().catch(() => null);
    if (!updated) return res.status(404).json({ error: 'Case not found.' });
    await writeAudit(req.userId, 'cad.civil_case_assign', 'cad_civil_case', String(c._id), { judgeId: set.judgeId ?? undefined, lawyerId: set.lawyerId ?? undefined });
    res.json({ success: true, case: updated });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/cad/civil-cases/:id/hearing', requireMember(), async (req, res) => {
  try {
    const c = await CourtCase.findOne({ _id: req.params.id, guildId: GUILD_ID, caseType: 'civil' }).lean().catch(() => null);
    if (!c) return res.status(404).json({ error: 'Case not found.' });
    if (!(await cadIsJudge(req, c.division))) return res.status(403).json({ error: 'Only a judge can schedule hearings.' });
    if (c.status === 'decided' || c.status === 'settled' || c.status === 'dismissed') return res.status(409).json({ error: 'This case already has a verdict.' });
    const raw = req.body?.hearingAt;
    const hearingAt = raw ? new Date(raw) : null;
    if (raw && isNaN(hearingAt)) return res.status(400).json({ error: 'Invalid hearing date.' });
    const updated = await CourtCase.findOneAndUpdate({ _id: c._id }, { $set: { hearingAt, status: hearingAt ? 'scheduled' : 'filed', updatedAt: new Date() } }, { new: true }).lean().catch(() => null);
    if (!updated) return res.status(404).json({ error: 'Case not found.' });
    if (hearingAt && updated.defendantDiscordId) {
      await sendDM(updated.defendantDiscordId, { components: [C.container(C.text(`### Civil court hearing scheduled\nA hearing for case **${updated.caseNumber || ''}** (${updated.plaintiffName} v. ${updated.defendantName}) is scheduled for **${hearingAt.toLocaleString()}**.`))] }).catch(() => null);
    }
    await writeAudit(req.userId, 'cad.civil_case_hearing', 'cad_civil_case', String(c._id), { hearingAt: hearingAt ? hearingAt.toISOString() : null });
    res.json({ success: true, case: updated });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/cad/civil-cases/:id/evidence', requireMember(), async (req, res) => {
  try {
    const c = await CourtCase.findOne({ _id: req.params.id, guildId: GUILD_ID, caseType: 'civil' }).lean().catch(() => null);
    if (!c) return res.status(404).json({ error: 'Case not found.' });
    const url = String(req.body?.url || '').trim();
    if (!/^https:\/\//i.test(url)) return res.status(400).json({ error: 'Evidence must be an https link.' });
    const byName = req.cadChar ? `${req.cadChar.callsign} · ${req.cadChar.name}` : (await cadResolveName(req.userId).catch(() => null) || req.userId);
    const item = { url: url.slice(0, 600), label: String(req.body?.label || '').trim().slice(0, 160), side: 'civil', byId: req.userId, byName, at: new Date() };
    const updated = await CourtCase.findOneAndUpdate({ _id: c._id }, { $push: { evidence: item }, $set: { updatedAt: new Date() } }, { new: true }).lean().catch(() => null);
    if (!updated) return res.status(404).json({ error: 'Case not found.' });
    await writeAudit(req.userId, 'cad.civil_case_evidence', 'cad_civil_case', String(c._id), { label: item.label });
    res.status(201).json({ success: true, case: updated });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/cad/civil-cases/:id/verdict', requireMember(), async (req, res) => {
  try {
    const c = await CourtCase.findOne({ _id: req.params.id, guildId: GUILD_ID, caseType: 'civil' }).lean().catch(() => null);
    if (!c) return res.status(404).json({ error: 'Case not found.' });
    if (!(await cadIsJudge(req, c.division))) return res.status(403).json({ error: 'Only a judge can record a verdict.' });
    const outcome = String(req.body?.outcome || '');
    if (!['plaintiff_wins', 'defendant_wins', 'settled', 'dismissed'].includes(outcome)) return res.status(400).json({ error: 'Invalid outcome.' });
    const damages = Math.max(0, Math.round(Number(req.body?.damages) || 0));
    const judgeChar = await CadCharacter.findOne({ guildId: GUILD_ID, discordId: req.userId, division: 'civ', job: 'judge' }).lean().catch(() => null);
    const judgeName = judgeChar ? `${judgeChar.callsign} · ${judgeChar.name} (Judge)` : (c.judgeName || 'Management');
    const verdict = { outcome, damages, note: String(req.body?.note || '').trim().slice(0, 1000), byId: req.userId, byName: judgeName, at: new Date() };
    const claimed = await CourtCase.findOneAndUpdate(
      { _id: c._id, status: { $nin: ['decided', 'settled', 'dismissed'] } },
      { $set: { status: outcome === 'settled' ? 'settled' : outcome === 'dismissed' ? 'dismissed' : 'decided', verdict, decidedAt: new Date(), updatedAt: new Date() } },
      { new: true }).lean().catch(() => null);
    if (!claimed) return res.status(409).json({ error: 'This case already has a verdict.' });
    if (damages > 0 && claimed.defendantDiscordId) {
      const fineTarget = await resolveMoneyTargetId({ discordId: claimed.defendantDiscordId, robloxName: claimed.defendantName }).catch(() => null);
      await CivLedger.create({ guildId: GUILD_ID, discordId: fineTarget?.discordId || claimed.defendantDiscordId || null, robloxName: fineTarget?.robloxName || claimed.defendantName, kind: 'fine', amount: damages, reason: `Civil damages — ${claimed.claim || 'court case'}`, byId: req.userId, status: 'unpaid', createdAt: new Date() }).catch(() => null);
    }
    if (claimed.defendantDiscordId) await sendDM(claimed.defendantDiscordId, { components: [C.container(C.text(`### Civil verdict — ${outcome.replace(/_/g, ' ').toUpperCase()}\nCase **${claimed.caseNumber || ''}** (${claimed.plaintiffName} v. ${claimed.defendantName}) decided by ${judgeName}.${damages ? `\n\nDamages: $${damages.toLocaleString()}` : ''}${verdict.note ? `\nNote: ${verdict.note}` : ''}`))] }).catch(() => null);
    if (claimed.createdById && String(claimed.createdById) !== String(req.userId)) await sendDM(claimed.createdById, { components: [C.container(C.text(`### Civil verdict — ${outcome.replace(/_/g, ' ').toUpperCase()}\nCase **${claimed.caseNumber || ''}** decided by ${judgeName}.${damages ? `\n\nDamages: $${damages.toLocaleString()}` : ''}`))] }).catch(() => null);
    await writeAudit(req.userId, 'cad.civil_case_verdict', 'cad_civil_case', String(c._id), { outcome, damages, defendantName: claimed.defendantName });
    const finalDoc = await CourtCase.findById(c._id).lean().catch(() => claimed);
    res.json({ success: true, case: finalDoc || claimed });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// ─── DA (District Attorney) endpoints ───
app.patch('/api/cad/cases/:id/charges', requireMember(), async (req, res) => {
  try {
    const c = await CourtCase.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!c) return res.status(404).json({ error: 'Case not found.' });
    if (!(await cadCanSeeCases(req, c.division).catch(() => false))) return res.status(403).json({ error: 'Not authorized.' });
    const charges = Array.isArray(req.body?.charges) ? req.body.charges.map((ch) => String(ch).trim().slice(0, 120)).filter(Boolean).slice(0, 10) : [];
    const updated = await CourtCase.findOneAndUpdate({ _id: c._id }, { $set: { charges, updatedAt: new Date() } }, { new: true }).lean().catch(() => null);
    if (!updated) return res.status(404).json({ error: 'Case not found.' });
    await writeAudit(req.userId, 'cad.case_charges', 'cad_case', String(c._id), { charges });
    res.json({ success: true, case: updated });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/cad/cases/:id/bail', requireMember(), async (req, res) => {
  try {
    const c = await CourtCase.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!c) return res.status(404).json({ error: 'Case not found.' });
    if (!(await cadIsJudge(req, c.division))) return res.status(403).json({ error: 'Only a judge can set bail.' });
    const bailAmount = Math.max(0, Math.round(Number(req.body?.bailAmount) || 0));
    const updated = await CourtCase.findOneAndUpdate({ _id: c._id }, { $set: { bailAmount, updatedAt: new Date() } }, { new: true }).lean().catch(() => null);
    if (!updated) return res.status(404).json({ error: 'Case not found.' });
    if (updated.defendantDiscordId) await sendDM(updated.defendantDiscordId, { components: [C.container(C.text(`### Bail set\nBail for case **${updated.caseNumber || ''}** (${updated.defendantName}) has been set at **$${bailAmount.toLocaleString()}**.`))] }).catch(() => null);
    await writeAudit(req.userId, 'cad.case_bail', 'cad_case', String(c._id), { bailAmount });
    res.json({ success: true, case: updated });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/cad/cases/:id/plea', requireMember(), async (req, res) => {
  try {
    const c = await CourtCase.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!c) return res.status(404).json({ error: 'Case not found.' });
    if (!(await cadCanSeeCases(req, c.division).catch(() => false))) return res.status(403).json({ error: 'Not authorized.' });
    const plea = { charge: String(req.body?.charge || '').trim().slice(0, 120), sentenceMinutes: Math.max(0, Math.round(Number(req.body?.sentenceMinutes) || 0)), fineAmount: Math.max(0, Math.round(Number(req.body?.fineAmount) || 0)), offeredBy: req.userId, offeredAt: new Date(), status: 'pending' };
    const updated = await CourtCase.findOneAndUpdate({ _id: c._id }, { $set: { pleaOffer: plea, updatedAt: new Date() } }, { new: true }).lean().catch(() => null);
    if (!updated) return res.status(404).json({ error: 'Case not found.' });
    if (updated.defendantDiscordId) await sendDM(updated.defendantDiscordId, { components: [C.container(C.text(`### Plea deal offered\nA plea deal has been offered for case **${updated.caseNumber || ''}** (${updated.defendantName}).\n\nCharge: ${plea.charge}\nSentence: ${plea.sentenceMinutes} minute(s)\nFine: $${plea.fineAmount.toLocaleString()}\n\nContact your lawyer or the court to accept or decline.`))] }).catch(() => null);
    await writeAudit(req.userId, 'cad.case_plea', 'cad_case', String(c._id), { plea });
    res.json({ success: true, case: updated });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── Bail posting + Plea response + Appeals ───
app.post('/api/cad/cases/:id/bail/post', requireMember(), async (req, res) => {
  try {
    const c = await CourtCase.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!c) return res.status(404).json({ error: 'Case not found.' });
    if (!c.bailAmount || c.bailAmount <= 0) return res.status(400).json({ error: 'No bail set for this case.' });
    if (c.bailPosted) return res.status(400).json({ error: 'Bail already posted.' });
    const updated = await CourtCase.findOneAndUpdate({ _id: c._id }, { $set: { bailPosted: true, bailPostedAt: new Date(), bailPostedBy: req.userId, updatedAt: new Date() } }, { new: true }).lean().catch(() => null);
    if (!updated) return res.status(404).json({ error: 'Case not found.' });
    await writeAudit(req.userId, 'cad.case_bail_post', 'cad_case', String(c._id), { bailAmount: c.bailAmount });
    res.json({ success: true, case: updated });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/cad/cases/:id/plea/respond', requireMember(), async (req, res) => {
  try {
    const c = await CourtCase.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!c) return res.status(404).json({ error: 'Case not found.' });
    if (!c.pleaOffer || c.pleaOffer.status !== 'pending') return res.status(400).json({ error: 'No pending plea offer.' });
    const accept = req.body?.accept === true;
    const updated = await CourtCase.findOneAndUpdate({ _id: c._id }, { $set: { 'pleaOffer.status': accept ? 'accepted' : 'declined', 'pleaOffer.respondedAt': new Date(), 'pleaOffer.respondedBy': req.userId, updatedAt: new Date() } }, { new: true }).lean().catch(() => null);
    if (!updated) return res.status(404).json({ error: 'Case not found.' });
    if (accept) {
      const verdict = { outcome: 'guilty', sentenceMinutes: c.pleaOffer.sentenceMinutes, fineAmount: c.pleaOffer.fineAmount, note: `Plea deal accepted: ${c.pleaOffer.charge}`, byId: req.userId, byName: 'Plea deal', at: new Date() };
      await CourtCase.updateOne({ _id: c._id }, { $set: { status: 'decided', verdict, decidedAt: new Date() } }).catch(() => null);
    }
    if (c.createdById) await sendDM(c.createdById, { components: [C.container(C.text(`### Plea deal ${accept ? 'accepted' : 'declined'}\nCase **${c.caseNumber || ''}** (${c.defendantName}) - plea deal ${accept ? 'accepted' : 'declined'} by defendant.`))] }).catch(() => null);
    await writeAudit(req.userId, 'cad.case_plea_response', 'cad_case', String(c._id), { accepted: accept });
    res.json({ success: true, case: updated, accepted: accept });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/cad/cases/:id/appeal', requireMember(), async (req, res) => {
  try {
    const c = await CourtCase.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!c) return res.status(404).json({ error: 'Case not found.' });
    if (c.status !== 'decided' && c.status !== 'settled') return res.status(400).json({ error: 'Only decided cases can be appealed.' });
    if (c.appeal) return res.status(400).json({ error: 'An appeal has already been filed.' });
    const reason = String(req.body?.reason || '').trim().slice(0, 1000);
    if (!reason) return res.status(400).json({ error: 'Appeal reason is required.' });
    const appeal = { reason, filedBy: req.userId, filedAt: new Date(), status: 'pending', reviewedBy: null, reviewedAt: null, decision: null };
    const updated = await CourtCase.findOneAndUpdate({ _id: c._id }, { $set: { appeal, updatedAt: new Date() } }, { new: true }).lean().catch(() => null);
    if (!updated) return res.status(404).json({ error: 'Case not found.' });
    await writeAudit(req.userId, 'cad.case_appeal', 'cad_case', String(c._id), { reason });
    res.json({ success: true, case: updated });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/cad/cases/:id/appeal/review', requireMember(), async (req, res) => {
  try {
    const c = await CourtCase.findOne({ _id: req.params.id, guildId: GUILD_ID }).lean().catch(() => null);
    if (!c) return res.status(404).json({ error: 'Case not found.' });
    if (!(await cadIsJudge(req, c.division))) return res.status(403).json({ error: 'Only a judge can review appeals.' });
    if (!c.appeal || c.appeal.status !== 'pending') return res.status(400).json({ error: 'No pending appeal.' });
    const decision = String(req.body?.decision || '');
    if (!['upheld', 'overturned', 'modified'].includes(decision)) return res.status(400).json({ error: 'Decision must be upheld, overturned, or modified.' });
    const updated = await CourtCase.findOneAndUpdate({ _id: c._id }, { $set: { 'appeal.status': 'reviewed', 'appeal.reviewedBy': req.userId, 'appeal.reviewedAt': new Date(), 'appeal.decision': decision, 'appeal.note': String(req.body?.note || '').trim().slice(0, 500), updatedAt: new Date() } }, { new: true }).lean().catch(() => null);
    if (!updated) return res.status(404).json({ error: 'Case not found.' });
    if (updated.defendantDiscordId) await sendDM(updated.defendantDiscordId, { components: [C.container(C.text(`### Appeal ${decision}\nYour appeal for case **${updated.caseNumber || ''}** has been ${decision}.`))] }).catch(() => null);
    await writeAudit(req.userId, 'cad.case_appeal_review', 'cad_case', String(c._id), { decision });
    res.json({ success: true, case: updated });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── Civilian economy lite (fines + business income ledger) ───
const CivLedger = mongoose.model('CivLedger', new mongoose.Schema({}, { strict: false }));
app.post('/api/civ-ledger', requireMember(), async (req, res) => {
  try {
    const kind = String(req.body?.kind || '');
    if (!['fine', 'income', 'expense'].includes(kind)) return res.status(400).json({ error: 'Kind must be fine, income or expense.' });
    const amount = Math.round(Number(req.body?.amount || 0));
    if (!(amount >= 1 && amount <= 10000000)) return res.status(400).json({ error: 'Amount must be a whole number between 1 and 10,000,000.' });
    const reason = String(req.body?.reason || '').trim().slice(0, 300);
    let robloxName = String(req.body?.robloxName || '').trim().slice(0, 60);
    const isStaff = STAFF_ROLES.includes(req.userRole || '');
    let discordId = req.userId;
    if (kind === 'fine') {
      if (!isStaff) return res.status(403).json({ error: 'Only staff can issue fines. Business owners record income/expenses instead.' });
      if (!robloxName) return res.status(400).json({ error: 'Roblox name is required for a fine.' });
      // Attach the fine to the PERSON (Discord ID, when resolvable via
      // any-division character by Roblox username or RP name, or a
      // verification record) so it shows in their Bank/Licenses
      // ledger. Previously a fine whose record check returned no
      // character was stored with a null Discord ID under the
      // officer-typed subject text only - invisible to the civilian.
      const resolvedFine = await resolveMoneyTargetId({ discordId: req.body?.targetDiscordId, robloxName });
      discordId = resolvedFine.discordId || null;
      if (resolvedFine.robloxName) robloxName = resolvedFine.robloxName;
    } else {
      const biz = await CadCharacter.countDocuments({ guildId: GUILD_ID, discordId: req.userId, division: 'civ', job: 'business_owner' }).catch(() => 0);
      if (!biz) return res.status(403).json({ error: 'Only Business Owner job holders can record income/expenses - apply on the Licenses page.' });
    }
    const entry = await CivLedger.create({ guildId: GUILD_ID, discordId, robloxName, kind, amount, reason, byId: req.userId, createdAt: new Date() });
    if (kind === 'fine' && discordId) {
      await sendDM(discordId, { components: [C.container(C.text(`### Fine issued\nA fine of **$${amount.toLocaleString()}** was issued${robloxName ? ` to **${robloxName}**` : ''}.${reason ? `\n\n**Reason**\n> ${reason}` : ''}\n\nIt shows in your ledger on the Licenses page.`))] }).catch(() => null);
    }
    await writeAudit(req.userId, `ledger.${kind}`, 'civ_ledger', String(entry._id), { amount, robloxName });
    res.status(201).json({ success: true, entry: entry.toObject() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
async function civLedgerFor(userId) {
  // Match ledger rows attached to this person: by Discord ID, or by
  // any name the row may have been filed under - their characters'
  // Roblox usernames AND RP names (fines are issued against the
  // record-check subject, often the RP name), plus their verified
  // Roblox username. Case-insensitive: rows store the name as typed
  // by whoever issued them.
  const chars = await CadCharacter.find({ guildId: GUILD_ID, discordId: userId }).select('robloxUsername name').lean().catch(() => []);
  const names = new Set();
  for (const c of chars) { if (c.robloxUsername) names.add(c.robloxUsername); if (c.name) names.add(c.name); }
  const verif = await Verification.findOne({ discordId: userId }).select('robloxUsername').lean().catch(() => null);
  if (verif?.robloxUsername) names.add(verif.robloxUsername);
  const or = [{ discordId: userId }];
  const nameList = [...names].filter(Boolean);
  if (nameList.length) or.push({ robloxName: new RegExp(`^(${nameList.map(escapeRegExp).join('|')})$`, 'i') });
  return CivLedger.find({ guildId: GUILD_ID, $or: or }).sort({ createdAt: -1 }).limit(500).lean().catch(() => []);
}
function ledgerBalance(rows) {
  let balance = 0, unpaidTotal = 0;
  for (const r of rows) {
    if (r.kind === 'income') balance += r.amount;
    else if (r.kind === 'expense') balance -= r.amount;
    else if (r.kind === 'fine') { if (r.status === 'paid') balance -= r.amount; else unpaidTotal += r.amount; }
  }
  return { balance, unpaidTotal };
}
// Resolve a money recipient (Discord ID or Roblox username) to a
// person. Ledger rows are per-person (Discord ID), so ANY of these
// routes count: a CAD character in ANY division (incl. civilian
// mirrors) with that Roblox username on file, a Discord verification
// under that Roblox username, or a verified account found by mapping
// the username to a Roblox ID first. Previously only civ-division
// characters with a non-empty robloxUsername matched - a verified
// person whose characters had no Roblox username recorded (or who
// only had a department character) could never receive money.
async function resolveMoneyTargetId({ discordId, robloxName }) {
  const id = String(discordId || '').trim();
  const name = String(robloxName || '').trim().replace(/^@+/, '');
  if (/^\d{17,20}$/.test(id)) return { discordId: id, robloxName: name };
  if (!name) return { discordId: '', robloxName: name };
  const rx = new RegExp(`^${escapeRegExp(name)}$`, 'i');
  const ch = await CadCharacter.findOne({ guildId: GUILD_ID, robloxUsername: rx }).select('discordId robloxUsername').lean().catch(() => null);
  if (ch?.discordId) return { discordId: String(ch.discordId), robloxName: ch.robloxUsername || name };
  const byCharName = await CadCharacter.findOne({ guildId: GUILD_ID, name: rx }).select('discordId robloxUsername name').lean().catch(() => null);
  if (byCharName?.discordId) return { discordId: String(byCharName.discordId), robloxName: byCharName.robloxUsername || byCharName.name || name };
  const verif = await Verification.findOne({ robloxUsername: rx }).select('discordId robloxUsername robloxId').lean().catch(() => null);
  if (verif?.discordId) return { discordId: String(verif.discordId), robloxName: verif.robloxUsername || name };
  const resolved = await resolveRobloxUsername(name).catch(() => null);
  if (resolved?.id) {
    const byId = await Verification.findOne({ robloxId: resolved.id }).select('discordId robloxUsername').lean().catch(() => null);
    if (byId?.discordId) return { discordId: String(byId.discordId), robloxName: byId.robloxUsername || resolved.name || name };
  }
  // Ledger history: covers people whose CAD character has no Roblox
  // username linked (and no Verification) but who have sent/received
  // money before - matched by the Roblox name stamped on their
  // entries, or by the display name in past transfer reasons (which
  // is the sender's Discord username, e.g. "Transfer from jeffy_1").
  const led = await CivLedger.findOne({ guildId: GUILD_ID, robloxName: rx }).sort({ createdAt: -1 }).select('discordId robloxName').lean().catch(() => null);
  if (led?.discordId) return { discordId: String(led.discordId), robloxName: led.robloxName || name };
  const ledTx = await CivLedger.findOne({ guildId: GUILD_ID, reason: new RegExp(`^Transfer (?:from|to) ${escapeRegExp(name)}(?:\\s*[-—]|$)`, 'i') }).sort({ createdAt: -1 }).select('counterpartyDiscordId robloxName').lean().catch(() => null);
  if (ledTx?.counterpartyDiscordId) return { discordId: String(ledTx.counterpartyDiscordId), robloxName: ledTx.robloxName || name };
  return { discordId: '', robloxName: name };
}
// CAD Admin: add money to a civilian's balance (income ledger entry).
// Management, Department Administration, or the Civilian department head.
app.post('/api/cad/admin/money', requireMember(), async (req, res) => {
  try {
    const heads = await cadHeadsMap().catch(() => ({}));
    const allowed = (await cadIsMgmt(req).catch(() => false)) || (await cadIsDeptAdmin(req).catch(() => false)) || heads.civ === req.userId;
    if (!allowed) return res.status(403).json({ error: 'Only management, Department Administration, or the Civilian head can adjust civilian money.' });
    const mode = String(req.body?.mode || 'add') === 'remove' ? 'remove' : 'add';
    const amount = Math.round(Number(req.body?.amount || 0));
    if (!(amount >= 1 && amount <= 10000000)) return res.status(400).json({ error: 'Amount must be a whole number between 1 and 10,000,000.' });
    const resolvedTarget = await resolveMoneyTargetId({ discordId: req.body?.discordId, robloxName: String(req.body?.robloxName || '').trim().slice(0, 60) });
    const targetId = resolvedTarget.discordId;
    let robloxName = resolvedTarget.robloxName;
    if (!targetId) return res.status(400).json({ error: 'No CAD character, verified Roblox account, or past-transfer name found for that username - check the spelling, or use their Discord ID.' });
    if (!robloxName) {
      const ch = await CadCharacter.findOne({ guildId: GUILD_ID, discordId: targetId }).lean().catch(() => null);
      robloxName = ch?.robloxUsername || '';
    }
    if (mode === 'remove') {
      const { balance: bal } = ledgerBalance(await civLedgerFor(targetId).catch(() => []));
      if (amount > bal) return res.status(400).json({ error: `They only have $${bal.toLocaleString()} - you can't remove $${amount.toLocaleString()}.` });
    }
    const reasonRaw = String(req.body?.reason || '').trim().slice(0, 200);
    const reason = reasonRaw ? `Admin ${mode === 'remove' ? 'debit' : 'credit'} - ${reasonRaw}` : `Admin ${mode === 'remove' ? 'debit' : 'credit'}`;
    const entry = await CivLedger.create({ guildId: GUILD_ID, discordId: targetId, robloxName, kind: mode === 'remove' ? 'expense' : 'income', amount, reason, byId: req.userId, createdAt: new Date() });
    await writeAudit(req.userId, mode === 'remove' ? 'cad.money_remove' : 'cad.money_add', 'civ_ledger', String(entry._id), { amount, discordId: targetId, robloxName, reason: reasonRaw || null });
    const dmText = mode === 'remove'
      ? `### Money removed\n**$${amount.toLocaleString()}** was removed from your CAD balance by an administrator.${reasonRaw ? `\n\n**Reason**\n> ${reasonRaw}` : ''}\n\nIt shows in your ledger on the Licenses page.`
      : `### Money added\nYou received **$${amount.toLocaleString()}** from a CAD administrator.${reasonRaw ? `\n\n**Reason**\n> ${reasonRaw}` : ''}\n\nIt shows in your ledger on the Licenses page.`;
    await sendDM(targetId, { components: [C.container(C.text(dmText))] }).catch(() => null);
    const { balance } = ledgerBalance(await civLedgerFor(targetId).catch(() => []));
    res.status(201).json({ success: true, mode, amount, balance, discordId: targetId, robloxName: robloxName || null });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// CAD Admin: every created character, grouped by person (Discord
// identity) so a department character + its linked civilian mirror
// show as ONE person with all their characters - never twice.
// Management/Dept Admin see all divisions; department heads only
// their own. Each person carries their ledger balance + unpaid
// fines (same rules as civLedgerFor/ledgerBalance) for money admin.
app.get('/api/cad/admin/characters', requireMember(), async (req, res) => {
  try {
    const isMgmt = await cadIsMgmt(req).catch(() => false);
    const isDeptAdmin = await cadIsDeptAdmin(req).catch(() => false);
    const heads = await cadHeadsMap().catch(() => ({}));
    const headOf = CAD_DIVISIONS.filter((d) => heads[d] === req.userId);
    if (!isMgmt && !isDeptAdmin && !headOf.length) return res.status(403).json({ error: 'CAD Admin access required.' });
    const allowedDivs = (isMgmt || isDeptAdmin) ? CAD_DIVISIONS : headOf;
    const q = String(req.query.q || '').trim().slice(0, 80);
    const divFilter = String(req.query.division || '');
    const filter = { guildId: GUILD_ID, division: { $in: allowedDivs } };
    if (divFilter && allowedDivs.includes(divFilter)) filter.division = divFilter;
    if (q) {
      const rx = new RegExp(escapeRegExp(q), 'i');
      filter.$or = [{ name: rx }, { callsign: rx }, { robloxUsername: rx }, { discordName: rx }, { discordId: rx }];
    }
    const chars = await CadCharacter.find(filter).select('name callsign division discordId discordName robloxUsername job isMirror linkedCharacterId licenses createdAt license_drivers license_firearms license_business license_watercraft license_driversExpires license_firearmsExpires license_businessExpires license_watercraftExpires license_driversConfiscatedAt license_firearmsConfiscatedAt license_businessConfiscatedAt license_watercraftConfiscatedAt license_driversConfiscatedBy license_firearmsConfiscatedBy license_businessConfiscatedBy license_watercraftConfiscatedBy license_driversConfiscationReason license_firearmsConfiscationReason license_businessConfiscationReason license_watercraftConfiscationReason').sort({ name: 1 }).limit(500).lean().catch(() => []);
    const groups = new Map();
    for (const c of chars) {
      const key = c.discordId ? `id:${c.discordId}` : `name:${String(c.robloxUsername || c.name || '').toLowerCase()}`;
      if (!groups.has(key)) groups.set(key, { discordId: c.discordId || null, characters: [] });
      groups.get(key).characters.push({
        _id: String(c._id), name: c.name, callsign: c.callsign, division: c.division,
        robloxUsername: c.robloxUsername || null, discordName: c.discordName || null, job: c.job || null,
        isMirror: !!c.isMirror, linkedCharacterId: c.linkedCharacterId ? String(c.linkedCharacterId) : null,
        licenses: { drivers: licValid(c, 'drivers'), firearms: licValid(c, 'firearms'), business: licValid(c, 'business'), watercraft: licValid(c, 'watercraft') },
        confiscatedLicenses: confiscatedLicensesOf(c),
        createdAt: c.createdAt || null,
      });
    }
    const groupList = [...groups.values()];
    const allIds = [...new Set(groupList.map((g) => g.discordId).filter(Boolean))];
    const allNames = [...new Set(groupList.flatMap((g) => g.characters.map((c) => c.robloxUsername).filter(Boolean)))];
    let ledgerRows = [];
    if (allIds.length || allNames.length) {
      const lor = [];
      if (allIds.length) lor.push({ discordId: { $in: allIds } });
      if (allNames.length) lor.push({ robloxName: { $in: allNames } });
      ledgerRows = await CivLedger.find({ guildId: GUILD_ID, $or: lor }).limit(10000).lean().catch(() => []);
    }
    for (const g of groupList) {
      const names = new Set(g.characters.map((c) => c.robloxUsername).filter(Boolean));
      const rows = ledgerRows.filter((r) => (g.discordId && String(r.discordId) === String(g.discordId)) || (r.robloxName && names.has(r.robloxName)));
      const { balance, unpaidTotal } = ledgerBalance(rows);
      g.balance = balance;
      g.unpaidTotal = unpaidTotal;
      g.displayName = g.characters.find((c) => !c.isMirror)?.name || g.characters[0]?.name || 'Unknown';
    }
    // Linked civilian mirrors are the same person as their department
    // character - don't also list the mirror as its own character row
    // (matches the CAD login list + MDT record check, which hide
    // mirrors). A mirror whose department character no longer exists
    // stays listed so the person doesn't vanish entirely.
    for (const g of groupList) {
      if (g.characters.length > 1) {
        const idsInGroup = new Set(g.characters.map((c) => c._id));
        g.characters = g.characters.filter((c) => !(c.isMirror && c.linkedCharacterId && idsInGroup.has(String(c.linkedCharacterId))));
      }
    }
    res.json({ success: true, groups: groupList });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/civ-ledger/mine', requireMember(), async (req, res) => {
  try {
    const rows = await civLedgerFor(req.userId);
    const { balance, unpaidTotal } = ledgerBalance(rows);
    res.json({ entries: rows.slice(0, 200), balance, unpaidTotal });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/civ-ledger/:id/pay', requireMember(), async (req, res) => {
  try {
    const entry = await CivLedger.findOne({ _id: req.params.id, guildId: GUILD_ID, kind: 'fine' }).lean().catch(() => null);
    if (!entry) return res.status(404).json({ error: 'Fine not found.' });
    if (entry.status === 'paid') return res.status(400).json({ error: 'This fine is already paid.' });
    const rows = await civLedgerFor(req.userId);
    if (!rows.some((r) => String(r._id) === String(entry._id))) return res.status(403).json({ error: 'This fine is not yours to pay.' });
    const { balance } = ledgerBalance(rows);
    if (balance < entry.amount) return res.status(400).json({ error: `Not enough money - balance $${balance.toLocaleString()} vs fine $${entry.amount.toLocaleString()}. Be in-game with a job to earn wages (paid every 30 min) or sell through your business first.` });
    await CivLedger.updateOne({ _id: entry._id }, { $set: { status: 'paid', paidAt: new Date(), paidById: req.userId } });
    await writeAudit(req.userId, 'ledger.fine_pay', 'civ_ledger', String(entry._id), { amount: entry.amount, robloxName: entry.robloxName }).catch(() => null);
    const after = ledgerBalance(await civLedgerFor(req.userId));
    res.json({ success: true, balance: after.balance, unpaidTotal: after.unpaidTotal });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/civ-ledger/transfer', requireMember(), async (req, res) => {
  try {
    const amount = Math.round(Number(req.body?.amount || 0));
    if (!(amount >= 1 && amount <= 10000000)) return res.status(400).json({ error: 'Amount must be a whole number between 1 and 10,000,000.' });
    const resolvedTargetTo = await resolveMoneyTargetId({ discordId: req.body?.targetDiscordId, robloxName: req.body?.robloxName });
    const targetId = resolvedTargetTo.discordId;
    const targetName = resolvedTargetTo.robloxName || String(req.body?.robloxName || '').trim();
    if (!targetId) return res.status(400).json({ error: 'No CAD character, verified Roblox account, or past-transfer name found for that username - check the spelling, or use their Discord ID.' });
    if (String(targetId) === String(req.userId)) return res.status(400).json({ error: "You can't send money to yourself." });
    const rows = await civLedgerFor(req.userId);
    const { balance } = ledgerBalance(rows);
    if (balance < amount) return res.status(400).json({ error: `Not enough money - balance $${balance.toLocaleString()} vs $${amount.toLocaleString()}.` });
    const note = String(req.body?.note || '').trim().slice(0, 200);
    const senderDisplay = (await cadResolveName(req.userId).catch(() => null)) || req.userId;
    const targetDisplay = targetName || (await cadResolveName(targetId).catch(() => null)) || targetId;
    const [outEntry, inEntry] = await Promise.all([
      CivLedger.create({ guildId: GUILD_ID, discordId: req.userId, robloxName: req.cadChar?.robloxUsername || '', kind: 'expense', amount, reason: `Transfer to ${targetDisplay}${note ? ` - ${note}` : ''}`, byId: req.userId, counterpartyDiscordId: targetId, transferNote: note || null, createdAt: new Date() }),
      CivLedger.create({ guildId: GUILD_ID, discordId: targetId, robloxName: targetName || '', kind: 'income', amount, reason: `Transfer from ${senderDisplay}${note ? ` - ${note}` : ''}`, byId: req.userId, counterpartyDiscordId: req.userId, transferNote: note || null, createdAt: new Date() }),
    ]);
    await sendDM(targetId, { components: [C.container(C.text(`### Money received\nYou received **$${amount.toLocaleString()}** from **${senderDisplay}**.${note ? `\n\n**Note**\n> ${note}` : ''}\n\nIt is in your ledger on the Bank page.`))] }).catch(() => null);
    await writeAudit(req.userId, 'ledger.transfer', 'civ_ledger', String(outEntry._id), { amount, targetId, inEntryId: String(inEntry._id) });
    const after = ledgerBalance(await civLedgerFor(req.userId).catch(() => []));
    res.status(201).json({ success: true, balance: after.balance, outEntry: outEntry.toObject(), inEntry: inEntry.toObject() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/civ-ledger', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const filter = { guildId: GUILD_ID };
    if (/^\d{17,20}$/.test(String(req.query.discordId || ''))) filter.discordId = String(req.query.discordId);
    if (req.query.robloxName) filter.robloxName = new RegExp(escapeRegExp(String(req.query.robloxName)), 'i');
    const rows = await CivLedger.find(filter).sort({ createdAt: -1 }).limit(200).lean();
    res.json({ entries: rows });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── CAD panic button + civilian businesses ───
const CadPanic = mongoose.model('CadPanic', new mongoose.Schema({}, { strict: false }));
const CadBusiness = mongoose.model('CadBusiness', new mongoose.Schema({}, { strict: false }));
const StaffTraining = mongoose.model('StaffTraining', new mongoose.Schema({}, { strict: false }), 'stafftrainings');
const StaffNote = mongoose.model('StaffNote', new mongoose.Schema({}, { strict: false }), 'staffnotes');
const StaffFeedback = mongoose.model('StaffFeedback', new mongoose.Schema({}, { strict: false }), 'stafffeedbacks');
const ExpungementRequest = mongoose.model('ExpungementRequest', new mongoose.Schema({}, { strict: false }));
const TRAINER_ROLE_ID = '1509607296421068890'; // bot utils/training.js STAFF_TRAINER_ROLE_ID
const DEPT_ADMIN_ROLE_ID = '1459609014823424075'; // Department Administration Discord role (bot utils/robloxGroup.js ROLE_MAPPING)
const TRAINEE_ROLE_ID = '1459609014852784441'; // bot utils/training.js TRAINEE_ROLE_ID
const WAGE_RATES = { judge: 1200, lawyer: 900, real_estate_agent: 750, mechanic: 600, tow_operator: 600, trucker: 550, taxi_driver: 450, reporter: 450, farmer: 450 }; // per 30 min in-game; business_owner earns via sales, no wage
const PANIC_CHANNEL_ID = process.env.CAD_PANIC_CHANNEL_ID || '1459609025783136391';
const BUSINESS_TYPES = ['shop', 'dealership', 'garage', 'restaurant', 'bar', 'pharmacy', 'clothing', 'other'];

async function cadPanicScope(req) {
  const mgmt = await cadIsMgmt(req).catch(() => false);
  const mine = await CadCharacter.find({ guildId: GUILD_ID, discordId: req.userId }).select('division').lean().catch(() => []);
  const heads = await cadHeadsMap().catch(() => ({}));
  const headDivs = Object.entries(heads).filter(([, id]) => id === req.userId).map(([d]) => d);
  const dispMap = await cadDispatchersMap().catch(() => ({}));
  const dispDivs = CAD_DIVISIONS.filter((d) => (dispMap[d] || []).includes(req.userId));
  const visible = mgmt ? ['le', 'fd', 'dot'] : [...new Set([...mine.map((c) => c.division), ...headDivs, ...dispDivs])].filter((d) => d !== 'civ');
  return { mgmt, visibleDivs: visible, canAckDivs: mgmt ? ['le', 'fd', 'dot'] : [...new Set([...headDivs, ...dispDivs])].filter((d) => d !== 'civ') };
}
app.post('/api/cad/panic', requireMember(), cadAuth, async (req, res) => {
  try {
    const ch = req.cadChar;
    if (cadServerDownConfirmed()) return res.status(503).json({ error: 'ER:LC server is offline - CAD is paused until it is back.' });
    if (ch.division === 'civ') return res.status(403).json({ error: 'The panic button is for on-duty division units only.' });
    const location = String(req.body?.location || '').trim().slice(0, 180) || 'Not provided';
    const px = Number(req.body?.x), pz = Number(req.body?.z);
    const panic = await CadPanic.create({
      guildId: GUILD_ID, characterId: String(ch._id), discordId: req.userId,
      callsign: ch.callsign, name: ch.name, division: ch.division, location,
      x: Number.isFinite(px) ? px : null, z: Number.isFinite(pz) ? pz : null,
      status: 'active', createdAt: new Date(),
    });
    // Nearest on-duty units (live ER:LC coords when the caller sent theirs,
    // else least-busy) + an auto-created P1 call on this board.
    const hasCoords = Number.isFinite(px) && Number.isFinite(pz);
    let nearestUnits = [];
    let assigned = ch;
    try {
      const mates = await CadCharacter.find({ guildId: GUILD_ID, division: ch.division, available: true, _id: { $ne: ch._id } }).select('name callsign robloxUsername').lean().catch(() => []);
      if (hasCoords && mates.length) {
        const st = await fetchErlcStatus().catch(() => null);
        const byName = new Map((st?.playerList || []).filter((p) => typeof p.x === 'number').map((p) => [String(p.username).split(':')[0].toLowerCase(), p]));
        nearestUnits = mates.map((m) => { const pl = byName.get((m.robloxUsername || '').toLowerCase()); return pl ? { characterId: String(m._id), name: m.name, callsign: m.callsign, dist: Math.round(Math.hypot(pl.x - px, pl.z - pz)) } : null; }).filter(Boolean).sort((a, b) => a.dist - b.dist).slice(0, 3);
        if (nearestUnits.length) assigned = mates.find((m) => String(m._id) === nearestUnits[0].characterId) || ch;
      }
      if (!nearestUnits.length && mates.length) {
        const counts = await CadCall.find({ guildId: GUILD_ID, division: ch.division, status: { $ne: 'closed' }, assignedCharacterId: { $exists: true, $ne: null } }).select('assignedCharacterId').lean().catch(() => []);
        const load = new Map();
        for (const c of counts) load.set(String(c.assignedCharacterId), (load.get(String(c.assignedCharacterId)) || 0) + 1);
        const sorted = [...mates].sort((a, b) => (load.get(String(a._id)) || 0) - (load.get(String(b._id)) || 0));
        if (sorted[0]) assigned = sorted[0];
      }
    } catch {}
    let call = null;
    try {
      call = await CadCall.create({
        guildId: GUILD_ID, division: ch.division, type: 'PANIC - Officer Down', priority: 'P1', status: 'dispatched',
        location, description: `Panic button pressed by ${ch.callsign} · ${ch.name}.${nearestUnits.length ? ` Nearest: ${nearestUnits.map((n) => `${n.callsign} (${n.dist}m)`).join(', ')}.` : ''}`,
        subjectName: '', assignedCharacterId: String(assigned._id), assignedCallsign: assigned.callsign || ch.callsign,
        createdById: req.userId, createdByName: `${ch.callsign} · ${ch.name}`,
        timeline: [{ at: new Date(), by: 'Panic Button', text: `Auto-created from panic by ${ch.callsign} · ${ch.name}` }],
        createdAt: new Date(), updatedAt: new Date(),
      });
    } catch {}
    await CadPanic.updateOne({ _id: panic._id }, { $set: { nearestUnits, callId: call ? String(call._id) : null } }).catch(() => null);
    // Panic alerts stay in-CAD only (dispatchers see them via the CAD
    // panic feed + sound/browser notifications) - nothing is posted to
    // Discord. The panic record, P1 call and audit entry above remain.
    await writeAudit(req.userId, 'cad.panic', 'cad_panic', String(panic._id), { callsign: ch.callsign, division: ch.division, location, nearest: nearestUnits.map((n) => n.callsign), callId: call ? String(call._id) : null }).catch(() => null);
    res.status(201).json({ success: true, panic: { ...panic.toObject(), nearestUnits, callId: call ? String(call._id) : null }, call: call ? call.toObject() : null, nearestUnits });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/cad/panics', requireMember(), async (req, res) => {
  try {
    const { visibleDivs, canAckDivs } = await cadPanicScope(req);
    const since = new Date(Date.now() - 30 * 60000);
    const panics = visibleDivs.length
      ? await CadPanic.find({ guildId: GUILD_ID, division: { $in: visibleDivs }, status: 'active', createdAt: { $gte: since } }).sort({ createdAt: 1 }).limit(20).lean()
      : [];
    res.json({ panics, canAckDivisions: canAckDivs });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/cad/panics/:id/ack', requireMember(), async (req, res) => {
  try {
    const panic = await CadPanic.findOne({ _id: req.params.id, guildId: GUILD_ID }).catch(() => null);
    if (!panic) return res.status(404).json({ error: 'Panic not found.' });
    const { canAckDivs } = await cadPanicScope(req);
    if (!canAckDivs.includes(panic.division)) return res.status(403).json({ error: 'Only dispatchers, division heads or management can acknowledge panics.' });
    const ackName = (Array.isArray(staffCache.data) ? staffCache.data.find((s) => s.discordId === req.userId)?.username : null) || req.userId;
    await persistFields(CadPanic, panic, { status: 'acknowledged', ackById: req.userId, ackByName: ackName, ackAt: new Date() });
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/businesses/apply', requireMember(), async (req, res) => {
  try {
    const businessName = String(req.body?.businessName || '').trim().slice(0, 60);
    if (businessName.length < 2) return res.status(400).json({ error: 'Business name is required.' });
    const type = BUSINESS_TYPES.includes(String(req.body?.type || '')) ? String(req.body.type) : 'other';
    const pending = await CadBusiness.findOne({ guildId: GUILD_ID, ownerDiscordId: req.userId, status: 'pending' }).catch(() => null);
    if (pending) return res.status(400).json({ error: 'You already have a pending business application.' });
    const doc = await CadBusiness.create({
      guildId: GUILD_ID, ownerDiscordId: req.userId, status: 'pending',
      ownerRobloxName: String(req.body?.robloxName || '').trim().slice(0, 60),
      ownerCharacterName: String(req.body?.characterName || '').trim().slice(0, 80),
      businessName, type,
      description: String(req.body?.description || '').trim().slice(0, 600),
      location: String(req.body?.location || '').trim().slice(0, 120),
      open: true, inventory: [], createdAt: new Date(), updatedAt: new Date(),
    });
    res.status(201).json({ success: true, business: doc.toObject() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/businesses', requireMember(), async (req, res) => {
  try {
    const status = String(req.query.status || 'active');
    if (status === 'pending' && !STAFF_ROLES.includes(req.userRole || '')) return res.status(403).json({ error: 'Staff only.' });
    const rows = await CadBusiness.find({ guildId: GUILD_ID, status }).sort({ businessName: 1 }).limit(200).lean().catch(() => []);
    res.json({ businesses: rows });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/businesses/mine', requireMember(), async (req, res) => {
  try {
    const rows = await CadBusiness.find({ guildId: GUILD_ID, ownerDiscordId: req.userId }).sort({ createdAt: -1 }).lean().catch(() => []);
    res.json({ businesses: rows });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/businesses/:id/review', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const decision = String(req.body?.status || '');
    if (!['approved', 'denied'].includes(decision)) return res.status(400).json({ error: 'Decision must be approved or denied.' });
    const claimed = await CadBusiness.findOneAndUpdate({ _id: req.params.id, guildId: GUILD_ID, status: 'pending' }, { $set: { status: decision, decidedById: req.userId, decidedAt: new Date(), denyReason: decision === 'denied' ? String(req.body?.reason || '').trim().slice(0, 500) : null, updatedAt: new Date() } }, { new: true }).lean().catch(() => null);
    if (!claimed) return res.status(404).json({ error: 'Application not found or already decided.' });
    if (decision === 'approved') {
      await CadCharacter.updateMany({ guildId: GUILD_ID, discordId: claimed.ownerDiscordId, division: 'civ', isMirror: { $ne: true } }, { $set: { job: 'business_owner' } }).catch(() => null);
    }
    const text = decision === 'approved'
      ? `### Business approved\nYour business **${claimed.businessName}** was approved and is now listed on the Businesses page. Your civilian character(s) now hold the Business Owner job - manage stock and shop info there.`
      : `### Business application DENIED\nYour application for **${claimed.businessName}** was denied.${claimed.denyReason ? `\n\n**Reason**\n> ${claimed.denyReason}` : ''}`;
    await sendDM(claimed.ownerDiscordId, { components: [C.container(C.text(text))] }).catch(() => null);
    await writeAudit(req.userId, `business.${decision}`, 'business', String(claimed._id), { name: claimed.businessName });
    res.json({ success: true, business: claimed });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/businesses/:id', requireMember(), async (req, res) => {
  try {
    const doc = await CadBusiness.findOne({ _id: req.params.id, guildId: GUILD_ID }).catch(() => null);
    if (!doc) return res.status(404).json({ error: 'Business not found.' });
    if (String(doc.ownerDiscordId) !== String(req.userId)) return res.status(403).json({ error: 'You do not own this business.' });
    if (doc.status !== 'approved') return res.status(400).json({ error: 'Only approved businesses can be edited.' });
    const updates = {};
    const inv = Array.isArray(doc.inventory) ? doc.inventory.map((i) => ({ ...i })) : [];
    const invName = String(req.body?.itemName || '').trim().slice(0, 60);
    const findItem = () => inv.find((i) => String(i.name || '').toLowerCase() === invName.toLowerCase());
    const action = String(req.body?.invAction || '');
    if (action) {
      if (!invName) return res.status(400).json({ error: 'Item name is required.' });
      if (action === 'add') {
        if (findItem()) return res.status(400).json({ error: 'That item is already stocked - restock it instead.' });
        inv.push({ name: invName, price: Math.max(0, Math.round(Number(req.body?.price || 0))), stock: Math.max(0, Math.round(Number(req.body?.stock || 0))) });
      } else if (action === 'remove') {
        const idx = inv.findIndex((i) => String(i.name || '').toLowerCase() === invName.toLowerCase());
        if (idx < 0) return res.status(404).json({ error: 'Item not found.' });
        inv.splice(idx, 1);
      } else if (action === 'restock' || action === 'setPrice' || action === 'sell') {
        const item = findItem();
        if (!item) return res.status(404).json({ error: 'Item not found.' });
        if (action === 'restock') item.stock = Math.max(0, Math.round(Number(req.body?.stock ?? item.stock)));
        if (action === 'setPrice') item.price = Math.max(0, Math.round(Number(req.body?.price ?? item.price)));
        if (action === 'sell') {
          const qty = Math.max(1, Math.round(Number(req.body?.qty || 1)));
          if ((item.stock || 0) < qty) return res.status(400).json({ error: `Only ${item.stock || 0} in stock.` });
          item.stock -= qty;
          const total = (item.price || 0) * qty;
          if (total > 0) {
            await CivLedger.create({ guildId: GUILD_ID, discordId: req.userId, robloxName: doc.ownerRobloxName || '', kind: 'income', amount: total, reason: `Sale: ${qty}x ${item.name} @ ${doc.businessName}`, byId: req.userId, businessId: String(doc._id), createdAt: new Date() }).catch(() => null);
          }
        }
      } else {
        return res.status(400).json({ error: 'Unknown inventory action.' });
      }
      updates.inventory = inv;
    }
    if (typeof req.body?.description === 'string') updates.description = req.body.description.trim().slice(0, 600);
    if (typeof req.body?.location === 'string') updates.location = req.body.location.trim().slice(0, 120);
    if (typeof req.body?.businessName === 'string' && req.body.businessName.trim().length >= 2) updates.businessName = req.body.businessName.trim().slice(0, 60);
    if (BUSINESS_TYPES.includes(String(req.body?.type || ''))) updates.type = String(req.body.type);
    if (typeof req.body?.open === 'boolean') updates.open = req.body.open;
    updates.updatedAt = new Date();
    await persistFields(CadBusiness, doc, updates);
    const fresh = await CadBusiness.findById(doc._id).lean().catch(() => null);
    res.json({ success: true, business: fresh });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── Live map history (position sampling + playback/heatmap data) ───
const MapSample = mongoose.model('MapSample', new mongoose.Schema({}, { strict: false }));
// (MapSample indexes live in ensureApiIndexes.)
let mapSampling = false;
async function sampleMapPositions() {
  if (mapSampling || mongoose.connection.readyState !== 1) return;
  mapSampling = true;
  try {
    const live = await _fetchErlcStatusLive().catch(() => null);
    if (!live || !live.isOnline) return;
    const points = (live.playerList || [])
      .filter((p) => p && p.x != null && p.z != null)
      .slice(0, 120)
      .map((p) => ({ n: String(p.username || '').slice(0, 40), x: Math.round(Number(p.x)), z: Math.round(Number(p.z)), t: String(p.team || '').slice(0, 20) }));
    if (points.length) await MapSample.create({ guildId: GUILD_ID, at: new Date(), points }).catch(() => null);
  } catch { /* sampler is best-effort */ } finally { mapSampling = false; }
}
setInterval(() => { sampleMapPositions().catch(() => null); }, 60000);
async function cadMapAccess(req) {
  if (await cadIsMgmt(req).catch(() => false)) return true;
  // Whitelist role for any division (map is shared across boards).
  for (const d of CAD_DIVISIONS) if (await cadHasDivisionRole(req.userId, d).catch(() => false)) return true;
  return false;
}
app.get('/api/cad/map/history', requireMember(), async (req, res) => {
  try {
    if (!(await cadMapAccess(req))) return res.status(403).json({ error: 'CAD members only.' });
    const hours = Math.min(168, Math.max(1, Number(req.query.hours || 24)));
    const to = new Date();
    const from = new Date(to.getTime() - hours * 3600000);
    const rows = await MapSample.find({ guildId: GUILD_ID, at: { $gte: from, $lte: to } }).sort({ at: 1 }).limit(1500).lean().catch(() => []);
    const gaps = [];
    for (let i = 1; i < (rows || []).length; i++) {
      const prev = new Date(rows[i - 1].at).getTime();
      const cur = new Date(rows[i].at).getTime();
      if (cur - prev > 5 * 60000) gaps.push({ from: rows[i - 1].at, to: rows[i].at, minutes: Math.round((cur - prev) / 60000) });
    }
    res.json({ samples: rows, gaps, from, to, hours });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/cad/map/heatmap', requireMember(), async (req, res) => {
  try {
    if (!(await cadMapAccess(req))) return res.status(403).json({ error: 'CAD members only.' });
    const hours = Math.min(168, Math.max(1, Number(req.query.hours || 72)));
    const cell = Math.min(500, Math.max(50, Math.round(Number(req.query.cell || 150))));
    const since = new Date(Date.now() - hours * 3600000);
    const rows = await MapSample.find({ guildId: GUILD_ID, at: { $gte: since } }).select('points').limit(3000).lean().catch(() => []);
    const grid = new Map();
    let max = 0;
    for (const s of rows || []) {
      for (const p of s.points || []) {
        const key = `${Math.floor(Number(p.x) / cell)},${Math.floor(Number(p.z) / cell)}`;
        const cur = (grid.get(key) || 0) + 1;
        grid.set(key, cur);
        if (cur > max) max = cur;
      }
    }
    const cells = [...grid.entries()].map(([key, count]) => {
      const [cx, cz] = key.split(',').map(Number);
      return { x: cx * cell + cell / 2, z: cz * cell + cell / 2, count };
    }).sort((a, b) => b.count - a.count).slice(0, 1200);
    res.json({ cells, max, cell, hours, samplesUsed: (rows || []).length });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── Uptime history sampler (status graph) ───
const StatusSample = mongoose.model('StatusSample', new mongoose.Schema({}, { strict: false }));
let sampleTick = 0;
let lastQueueAlertAt = 0;
async function checkQueueBacklog() {
  const oldest = await ErlcCommandQueue.findOne({ guildId: GUILD_ID, status: 'pending' }).sort({ createdAt: 1 }).lean().catch(() => null);
  if (!oldest) return;
  const ageMin = (Date.now() - new Date(oldest.createdAt).getTime()) / 60000;
  if (ageMin >= 5 && Date.now() - lastQueueAlertAt > 3600000) {
    lastQueueAlertAt = Date.now();
    await sendChannelMessage(PANIC_CHANNEL_ID, { components: [C.container(C.text(`## <:hazard:1516053028258451456> ER:LC relay backlog\nThe bot command queue has a command waiting over **${Math.round(ageMin)} minutes**: \`${String(oldest.command || '').slice(0, 120)}\`. The bot may be offline or stuck - ER:LC commands (hints, bans, permissions) will fail until it recovers.`))] }).catch(() => null);
  }
}
let _botDownAlerted = false;
async function checkBotHeartbeat() {
  const bc = await BotControl.findOne({ guildId: GUILD_ID }).select('botHeartbeatAt botVersion').lean().catch(() => null);
  const hb = bc?.botHeartbeatAt ? new Date(bc.botHeartbeatAt).getTime() : 0;
  const fresh = hb > 0 && Date.now() - hb < 4 * 60000;
  if (fresh) { _botDownAlerted = false; return; }
  if (_botDownAlerted) return;
  _botDownAlerted = true;
  const mins = hb ? Math.round((Date.now() - hb) / 60000) : null;
  await sendChannelMessage(PANIC_CHANNEL_ID, { components: [C.container(C.text(`## <:hazard:1516053028258451456> Bot heartbeat lost
The Discord bot has not checked in for ${mins == null ? 'a while (no heartbeat recorded yet)' : `**${mins} minutes**`}. Bot commands, watchdog and queues will fail until it restarts. Last version: \`${bc?.botVersion || 'unknown'}\`.`))] }).catch(() => null);
}
let _lastSweepAt = 0;
async function runCadSweeps() {
  if (Date.now() - _lastSweepAt < 300000) return;
  _lastSweepAt = Date.now();
  // Stale bodycam sessions: closing the tab without ending the stream
  // leaves a "live" doc behind - end anything silent for 5 minutes, then
  // delete ended sessions (and their signal blobs) after 48 hours.
  await CadLiveSession.updateMany({ guildId: GUILD_ID, status: 'live', updatedAt: { $lt: new Date(Date.now() - 5 * 60000) } }, { $set: { status: 'ended' } }).catch(() => null);
  await CadLiveSession.deleteMany({ guildId: GUILD_ID, status: 'ended', updatedAt: { $lt: new Date(Date.now() - 48 * 3600000) } }).catch(() => null);
  await CadPanic.deleteMany({ guildId: GUILD_ID, createdAt: { $lt: new Date(Date.now() - 30 * 86400000) } }).catch(() => null);
  await CadWarrant.updateMany({ guildId: GUILD_ID, status: 'active', expiresAt: { $lt: new Date(), $ne: null } }, { $set: { status: 'expired', expiredAt: new Date() } }).catch(() => null);
  const soon = new Date(Date.now() + 65 * 60000);
  const hearings = await CadWarrant.find({ guildId: GUILD_ID, status: 'active', hearingAt: { $gte: new Date(), $lte: soon }, hearingReminded: { $ne: true } }).limit(20).lean().catch(() => []);
  for (const w of hearings) {
    await CadWarrant.updateOne({ _id: w._id }, { $set: { hearingReminded: true } }).catch(() => null);
    const ch = await CadCharacter.findOne({ guildId: GUILD_ID, $or: [{ name: w.subjectName }, { robloxUsername: w.subjectName }] }).lean().catch(() => null);
    if (ch?.discordId) await sendDM(ch.discordId, { components: [C.container(C.text(`### Court hearing soon\nYour court hearing (${w.subjectName}) is at **${new Date(w.hearingAt).toLocaleString()}** - less than an hour away. Head in-game and be ready.`))] }).catch(() => null);
  }
  const licSoon = new Date(Date.now() + 72 * 3600000);
  const licChars = await CadCharacter.find({ guildId: GUILD_ID, $or: LICENSE_TYPES.map((t) => ({ [`license_${t}Expires`]: { $gte: new Date(), $lte: licSoon } })) }).lean().catch(() => []);
  for (const c of licChars) {
    const expiring = LICENSE_TYPES.filter((t) => c[`license_${t}Expires`] && new Date(c[`license_${t}Expires`]) >= new Date() && new Date(c[`license_${t}Expires`]) <= licSoon && String(c[`licenseRemind_${t}`] || '') !== new Date(c[`license_${t}Expires`]).toISOString());
    if (!expiring.length || !c.discordId) continue;
    const set = {};
    for (const t of expiring) set[`licenseRemind_${t}`] = new Date(c[`license_${t}Expires`]).toISOString();
    await CadCharacter.updateOne({ _id: c._id }, { $set: set }).catch(() => null);
    await sendDM(c.discordId, { components: [C.container(C.text(`### License expiring soon\nYour **${expiring.join(', ')}** license${expiring.length > 1 ? 's expire' : ' expires'} within 72 hours (${expiring.map((t) => `${t}: ${new Date(c[`license_${t}Expires`]).toLocaleDateString()}`).join(' · ')}).\n\nRenew instantly from the Licenses page before it lapses.`))] }).catch(() => null);
  }
}
let _lastWageAt = 0;
let _lastErlcPlayers = null; // previous player count, for the realtime pulse
async function sampleStatus() {
  try {
    const s = await fetchErlcStatus();
    await StatusSample.create({ at: new Date(), isOnline: !!s.isOnline, players: s.players || 0, queue: s.queue || 0 });
    // Realtime: the status topic carries a player-count component, so a new
    // player joining/leaving the ER:LC server pings open dashboards (which
    // then refetch) while an unchanged count stays silent.
    const players = s.players || 0;
    if (_lastErlcPlayers !== null && players !== _lastErlcPlayers) await StatusSample.create({ at: new Date(), isOnline: !!s.isOnline, players, queue: s.queue || 0, playerChange: players - _lastErlcPlayers }).catch(() => null);
    _lastErlcPlayers = players;
  } catch {
    await StatusSample.create({ at: new Date(), isOnline: false, players: 0, queue: 0 }).catch(() => null);
  }
  // Wages: every 30 minutes, employed civilian characters in-game earn
  // a job wage, and on-duty (10-8) LEO/FD/DOT units in-game earn a duty wage.
  try {
    if (Date.now() - _lastWageAt >= 1800000) {
      _lastWageAt = Date.now();
      const [workers, onDuty] = await Promise.all([
        CadCharacter.find({ guildId: GUILD_ID, division: 'civ', isMirror: { $ne: true }, job: { $exists: true, $nin: ['', 'none', 'unemployed', 'business_owner'] } }).select('robloxUsername discordId job').lean().catch(() => []),
        CadCharacter.find({ guildId: GUILD_ID, division: { $in: ['le', 'fd', 'dot'] }, available: true, robloxUsername: { $exists: true, $nin: ['', null] } }).select('robloxUsername discordId division').lean().catch(() => []),
      ]);
      if (workers.length || onDuty.length) {
        const st = await fetchErlcStatus().catch(() => null);
        const online = new Set((st?.playerList || []).map((p) => String(p.username).split(':')[0].toLowerCase()));
        const isOn = (w) => w.robloxUsername && online.has(String(w.robloxUsername).toLowerCase());
        const docs = [
          ...workers.filter(isOn).map((w) => ({ guildId: GUILD_ID, discordId: w.discordId, robloxName: w.robloxUsername, kind: 'income', amount: WAGE_RATES[w.job] || 450, reason: `Wage - ${String(w.job).replace(/_/g, ' ')} (30 min in-game)`, byId: 'system', createdAt: new Date() })),
          ...onDuty.filter(isOn).map((w) => ({ guildId: GUILD_ID, discordId: w.discordId, robloxName: w.robloxUsername, kind: 'income', amount: 750, reason: `Duty wage - ${CAD_DIVISION_LABELS[w.division] || w.division} (30 min on duty)`, byId: 'system', createdAt: new Date() })),
        ];
        if (docs.length) await CivLedger.insertMany(docs).catch(() => null);
      }
    }
  } catch {}
  try { await runCadSweeps(); } catch {}
  // Hourly hygiene (deterministic, not random): prune uptime samples
  // past the 7-day history window + finished relay docs, and watch
  // for a stuck bot relay queue.
  sampleTick = (sampleTick + 1) % 60;
  if (sampleTick === 0) {
    StatusSample.deleteMany({ at: { $lt: new Date(Date.now() - 7 * 86400000) } }).catch(() => null);
    ErlcCommandQueue.deleteMany({ createdAt: { $lt: new Date(Date.now() - 3600000) }, status: { $in: ['done', 'failed'] } }).catch(() => null);
  }
  checkQueueBacklog().catch(() => null);
  checkBotHeartbeat().catch(() => null);
}
setTimeout(sampleStatus, 5000);
setInterval(sampleStatus, 60000);

// ─── LOA reminders (hourly): DM staff the day before their LOA ends, and
// ping LOA reviewers once when an approved LOA is 24h+ past its end date
// with no recorded return (overstay check). Dedupe fields persist on the
// (schemaless) LOA doc, so restarts never re-send.
let _loaReminderRunning = false;
async function loaReminderTick() {
  if (_loaReminderRunning) return;
  _loaReminderRunning = true;
  try {
    const now = new Date();
    // NOTE: the "LOA ending soon" DM is sent by the BOT (utils/loa.js
    // remindEndingSoonLOAs) - the API used to send a duplicate DM minutes
    // later. The API keeps only the staff-channel overstay alerts below.
    const overdueSince = new Date(now.getTime() - 24 * 3600000);
    const overdue = await LeaveOfAbsence.find({
      guildId: GUILD_ID, status: 'approved',
      endsAt: { $lt: overdueSince },
      overstayNotifiedAt: { $exists: false },
      earlyReturnedAt: { $exists: false }, forceEndedAt: { $exists: false },
    }).sort({ endsAt: 1 }).limit(10).lean().catch(() => []);
    for (const loa of overdue) {
      const daysOver = Math.max(1, Math.floor((now - new Date(loa.endsAt)) / 86400000));
      await sendChannelMessage(CH.LOA_REQUEST, {
        components: [C.container(C.text('# <:hazard:1516053028258451456> LOA Overstay Check\n<@' + loa.discordId + '>\'s Leave of Absence ended ' + daysOver + ' day' + (daysOver === 1 ? '' : 's') + ' ago (' + fmtDiscordTs(loa.endsAt) + ') but is still marked approved.\n\nPlease confirm they have returned - if not, follow up or force-end it from Management → LOA.'))],
        mentionRoles: [ROLES.LOA_REVIEWER],
      }).catch((e) => console.warn('[loa] overstay alert send failed:', e.message));
      await persistFields(LeaveOfAbsence, loa, { overstayNotifiedAt: new Date() }).catch(() => null);
    }
  } catch (err) {
    console.error('[LOA reminders]', err.message);
  } finally {
    _loaReminderRunning = false;
  }
}
setTimeout(() => loaReminderTick().catch(() => null), 30000);
setInterval(() => loaReminderTick().catch(() => null), 3600000);
app.get('/api/leaderboards', async (req, res) => {
  try {
    const since7 = new Date(Date.now() - 7 * 86400000), since30 = new Date(Date.now() - 30 * 86400000);
    const [units, earners, compliant, richest] = await Promise.all([
      CadCall.aggregate([{ $match: { guildId: GUILD_ID, createdAt: { $gte: since7 }, assignedCallsign: { $ne: null } } }, { $group: { _id: '$assignedCallsign', n: { $sum: 1 } } }, { $sort: { n: -1 } }, { $limit: 5 }]).catch(() => []),
      CivLedger.aggregate([{ $match: { guildId: GUILD_ID, kind: 'income', createdAt: { $gte: since30 }, robloxName: { $nin: ['', null] } } }, { $group: { _id: '$robloxName', total: { $sum: '$amount' } } }, { $sort: { total: -1 } }, { $limit: 5 }]).catch(() => []),
      CivLedger.aggregate([{ $match: { guildId: GUILD_ID, kind: 'fine', status: 'paid', createdAt: { $gte: since30 }, robloxName: { $nin: ['', null] } } }, { $group: { _id: '$robloxName', n: { $sum: 1 }, total: { $sum: '$amount' } } }, { $sort: { n: -1 } }, { $limit: 5 }]).catch(() => []),
      (async () => {
        const rows = await CivLedger.find({ guildId: GUILD_ID, robloxName: { $nin: ['', null] } }).select('robloxName kind amount status').lean().catch(() => []);
        const m = new Map();
        for (const r of rows) { let d = 0; if (r.kind === 'income') d = r.amount || 0; else if (r.kind === 'expense') d = -(r.amount || 0); else if (r.kind === 'fine' && r.status === 'paid') d = -(r.amount || 0); m.set(r.robloxName, (m.get(r.robloxName) || 0) + d); }
        return [...m.entries()].map(([_id, bal]) => ({ _id, bal })).sort((a, b) => b.bal - a.bal).slice(0, 5);
      })(),
    ]);
    res.json({ units: units.map((u) => ({ name: u._id, count: u.n })), earners: earners.map((e) => ({ name: e._id, total: e.total })), compliant: compliant.map((c) => ({ name: c._id, count: c.n, total: c.total })), richest: richest.map((b) => ({ name: b._id, balance: b.bal })) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.get('/api/status/history', requireMember(), async (req, res) => {
  try {
    const hours = Math.min(168, Math.max(1, Number(req.query.hours || 24)));
    const since = new Date(Date.now() - hours * 3600000);
    const samples = await StatusSample.find({ at: { $gte: since } }).sort({ at: 1 }).limit(2000).lean();
    const online = samples.filter((s) => s.isOnline).length;
    const avgPlayers = samples.length ? Math.round((samples.reduce((a, s) => a + (s.players || 0), 0) / samples.length) * 10) / 10 : 0;
    res.json({ hours, samples: samples.map((s) => ({ at: s.at, isOnline: !!s.isOnline, players: s.players || 0, queue: s.queue || 0 })), onlinePct: samples.length ? Math.round((online / samples.length) * 100) : 0, avgPlayers });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── Application funnel analytics ───
app.get('/api/management/funnel', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const funnelFor = async (model, groupField) => {
      const rows = await model.find({ guildId: GUILD_ID }).select(`${groupField} status createdAt decidedAt`).lean().catch(() => []);
      const groups = new Map();
      for (const r of rows) {
        const key = String(r[groupField] || 'unknown');
        if (!groups.has(key)) groups.set(key, { key, total: 0, approved: 0, denied: 0, pending: 0, decisionHours: [] });
        const g = groups.get(key);
        g.total += 1;
        if (r.status === 'approved') g.approved += 1; else if (r.status === 'denied') g.denied += 1; else g.pending += 1;
        if ((r.status === 'approved' || r.status === 'denied') && r.decidedAt && r.createdAt) g.decisionHours.push((new Date(r.decidedAt) - new Date(r.createdAt)) / 3600000);
      }
      return [...groups.values()].map((g) => {
        const hs = g.decisionHours.sort((a, b) => a - b);
        const decided = g.approved + g.denied;
        return { key: g.key, total: g.total, approved: g.approved, denied: g.denied, pending: g.pending, approvalRate: decided ? Math.round((g.approved / decided) * 100) : 0, medianDecisionHours: hs.length ? Math.round(hs[Math.floor(hs.length / 2)] * 10) / 10 : null };
      }).sort((a, b) => b.total - a.total);
    };
    res.json({ licenses: await funnelFor(LicenseApplication, 'type'), jobs: await funnelFor(JobApplication, 'job') });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// JSON 404 for anything unmatched (keeps the frontend proxy from surfacing raw Express HTML).
// Investigation routes are mounted last: they need models declared
// later in this file (StaffTraining, ApplicationSubmission, ...).
registerInvestigationRoutes(app, {
  GUILD_ID, Investigation, StaffInfraction, DiscordStaffInfraction, Promotion,
  StaffTraining, Shift, ModCase, ApplicationSubmission, Ticket,
  requireRole, requireMember, getUserRole, fetchDiscordUserById, getGuildOwnerId,
  writeAudit, discordRest, endInfractionCore, investigationNotify: require('./utils/investigationNotify'),
});

app.use((req, res) => res.status(404).json({ error: 'Not found.' }));

const _httpServer = app.listen(PORT, '0.0.0.0', () => console.log(`API running on port ${PORT}`));
// Cleanup sweep (runs each boot, deliberately narrow): delete any
// leftover standalone "Evidence upload by..." hosting posts from the
// evidence channels - evidence must only ever appear inside its
// owning card/embed. Only this bot's own messages matching the exact
// hosting prefix are touched (newest 100 messages per channel).
(async () => {
  try {
    const botId = await botDiscordId().catch(() => null);
    if (!botId) return;
    const channels = [...new Set([REPORT_LOG_CHANNEL_ID_API, USER_REPORTS_CHANNEL_ID, APPEAL_LOG_CHANNEL_ID, CH.INFRACTION_LOG].filter(Boolean))];
    for (const chId of channels) {
      const msgs = await discordRest('GET', `/channels/${chId}/messages?limit=100`).catch(() => null);
      if (!Array.isArray(msgs)) continue;
      for (const m of msgs) {
        if (m?.author?.id === botId && String(m.content || '').startsWith('Evidence upload by')) {
          await discordRest('DELETE', `/channels/${chId}/messages/${m.id}`).catch(() => null);
        }
      }
    }
    console.log('[Evidence] hosting-post sweep complete.');
  } catch (e) { console.error('[Evidence] hosting-post sweep failed:', e.message); }
})();
async function _fp(Model, where) {
  const [count, latest] = await Promise.all([
    Model.countDocuments(where).catch(() => null),
    Model.findOne(where).sort({ updatedAt: -1, createdAt: -1 }).select('updatedAt createdAt').lean().catch(() => null),
  ]);
  if (count == null) return null;
  const ts = latest?.updatedAt || latest?.createdAt;
  return `${count}:${ts ? new Date(ts).getTime() : 0}`;
}
// Join several _fp fingerprints into one topic fingerprint.
async function _topicFp(promises) {
  const vals = await Promise.all((promises || []).map((p) => Promise.resolve(p).catch(() => null)));
  if (vals.every((v) => v == null)) return null;
  return vals.map((v) => (v == null ? 'x' : String(v))).join('|');
}
attachRealtime(_httpServer, {
  cadFingerprint: async (div) => {
    const base = await _fp(CadCall, { guildId: GUILD_ID, division: div }).catch(() => null);
    if (div !== 'le' || base == null) return base;
    // Jail board (LEO): include serving sentences so jail create /
    // release / expiry / clamp changes push a cad:le invalidate and
    // every open CAD board refetches its jail list immediately.
    const [jailFp, rel, mx] = await Promise.all([
      _fp(CadSentence, { guildId: GUILD_ID, status: 'serving' }).catch(() => null),
      CadSentence.findOne({ guildId: GUILD_ID, status: 'released' }).sort({ releasedAt: -1, createdAt: -1 }).select('releasedAt createdAt').lean().catch(() => null),
      CadSentence.findOne({ guildId: GUILD_ID, status: 'serving' }).sort({ expiresAt: -1 }).select('expiresAt').lean().catch(() => null),
    ]);
    const relTs = rel?.releasedAt || rel?.createdAt;
    return `${base}|jail:${jailFp || '0:0'}:${relTs ? new Date(relTs).getTime() : 0}:${mx?.expiresAt ? new Date(mx.expiresAt).getTime() : 0}`;
  },
  ticketFingerprint: () => _fp(Ticket, { guildId: GUILD_ID }),
  statusFingerprint: async () => { const s = await StatusSample.findOne({}).sort({ at: -1 }).select('isOnline players queue').lean().catch(() => null); return s ? `${s.isOnline ? 1 : 0}:${s.players || 0}:${s.queue || 0}` : null; },
  // Staff + Discord Staff infractions and both appeal queues in one
  // topic: any create/review/status change invalidates every open
  // infraction/appeal page (management lists, Discord Staff lists and
  // review queues, staff appeal modals) within one watcher tick.
  infractionFingerprint: async () => {
    const reviewedMax = async (Model) => {
      const d = await Model.findOne({ guildId: GUILD_ID }).sort({ reviewedAt: -1 }).select('reviewedAt').lean().catch(() => null);
      return d?.reviewedAt ? new Date(d.reviewedAt).getTime() : 0;
    };
    const parts = await Promise.all([
      _fp(StaffInfraction, { guildId: GUILD_ID }).catch(() => null),
      _fp(DiscordStaffInfraction, { guildId: GUILD_ID }).catch(() => null),
      _fp(StaffInfractionAppeal, { guildId: GUILD_ID }).catch(() => null),
      _fp(DiscordStaffInfractionAppeal, { guildId: GUILD_ID }).catch(() => null),
      reviewedMax(StaffInfractionAppeal).catch(() => 0),
      reviewedMax(DiscordStaffInfractionAppeal).catch(() => 0),
    ]);
    if (parts.slice(0, 4).every((p) => p == null)) return null;
    return parts.map((p) => (p == null ? '0:0' : String(p))).join('|');
  },
  // Staff page ops sections in one topic: watchdog alerts, pending
  // BOLOs (ErlcPunishment type=bolo), player reports, the punishment
  // log (Recent Logs) and the live player list (MapSample cadence).
  // Any create/status change in these invalidates the staff page
  // sections within one watcher tick (~3s).
  staffOpsFingerprint: async () => {
    const latestTs = async (Model, where, field) => {
      const d = await Model.findOne(where).sort({ [field]: -1 }).select(field).lean().catch(() => null);
      return d?.[field] ? new Date(d[field]).getTime() : 0;
    };
    const parts = await Promise.all([
      _fp(WatchdogAlert, {}).catch(() => null),
      WatchdogAlert.countDocuments({ status: 'pending' }).catch(() => null),
      _fp(ErlcPunishment, { guildId: GUILD_ID, type: 'bolo', status: 'pending' }).catch(() => null),
      _fp(ErlcPunishment, { guildId: GUILD_ID }).catch(() => null),
      latestTs(ErlcPunishment, { guildId: GUILD_ID }, 'timestamp').catch(() => 0),
      _fp(PlayerReport, { guildId: GUILD_ID }).catch(() => null),
      PlayerReport.countDocuments({ guildId: GUILD_ID, status: 'pending' }).catch(() => null),
      latestTs(MapSample, { guildId: GUILD_ID }, 'at').catch(() => 0),
    ]);
    if (parts.every((p) => p == null)) return null;
    return parts.map((p) => (p == null ? 'x' : String(p))).join('|');
  },
  // Data-list topics for the remaining dashboard pages: each page
  // subscribes to the topics matching its lists and refetches its
  // normal endpoints on ping (see api/realtime.js).
  economyFingerprint: () => _topicFp([
    _fp(CivLedger, { guildId: GUILD_ID }),
    _fp(CadBusiness, { guildId: GUILD_ID }),
    _fp(LicenseApplication, { guildId: GUILD_ID }),
    _fp(JobApplication, { guildId: GUILD_ID }),
    _fp(CadCharacter, { guildId: GUILD_ID }),
  ]),
  courtFingerprint: () => _topicFp([
    _fp(CourtCase, { guildId: GUILD_ID }),
    _fp(CadWarrant, { guildId: GUILD_ID }),
  ]),
  loaFingerprint: () => _fp(LeaveOfAbsence, { guildId: GUILD_ID }),
  suggestionsFingerprint: () => _fp(Suggestion, { guildId: GUILD_ID }),
  giveawaysFingerprint: () => _fp(Giveaway, { guildId: GUILD_ID }),
  trainingsFingerprint: () => _topicFp([
    _fp(StaffTraining, { guildId: GUILD_ID }),
    _fp(QuizAttempt, { guildId: GUILD_ID }),
  ]),
  appealsFingerprint: () => _fp(Appeal, {}),
  leaderboardFingerprint: () => _topicFp([
    _fp(Shift, { guildId: GUILD_ID }),
    _fp(StaffFeedback, {}),
    _fp(CadCall, { guildId: GUILD_ID }),
  ]),
  activityFingerprint: () => _topicFp([
    _fp(Shift, { guildId: GUILD_ID }),
    _fp(CadDutySpan, { guildId: GUILD_ID }),
  ]),
  highranksFingerprint: () => _topicFp([
    _fp(ApplicationSubmission, { guildId: GUILD_ID }),
    _fp(StaffFeedback, {}),
  ]),
  promotionsFingerprint: () => _fp(Promotion, { guildId: GUILD_ID }),
  auditFingerprint: () => _fp(AuditLog, { guildId: GUILD_ID }),
  marketplaceFingerprint: () => _fp(MarketplaceAd, { guildId: GUILD_ID }),
  partnershipsFingerprint: () => _topicFp([
    _fp(Partnership, { guildId: GUILD_ID }),
    _fp(Partnership, { guildId: null }),
  ]),
});

