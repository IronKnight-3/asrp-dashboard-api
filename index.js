const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const crypto = require('crypto');
const { requireRole, requireMember, getIsMember, getUserRole, getRoleFromMember } = require('./middleware/auth');
const { sendChannelMessage, editChannelMessage, sendDM, addRole, removeRole } = require('./utils/discord');
const C = require('./utils/components');
require('dotenv').config();

const app = express();
app.use(cors({ origin: process.env.FRONTEND_ORIGIN || '*' }));
app.use(express.json());

async function connectMongoWithRetry(uri, attempts = 10) {
  for (let i = 1; i <= attempts; i++) {
    try {
      await mongoose.connect(uri, { serverSelectionTimeoutMS: 15000 });
      console.log('✅ Connected to MongoDB');
      return;
    } catch (err) {
      console.error(`MongoDB attempt ${i}/${attempts}: ${err.message}`);
      if (i < attempts) await new Promise(r => setTimeout(r, 5000 * i));
    }
  }
  throw new Error('MongoDB unreachable');
}
connectMongoWithRetry(process.env.MONGO_URI).catch(err => {
  console.error('❌ API cannot start:', err.message);
  process.exit(1);
});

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
  // Staff infractions + promotions — same channels the Discord bot posts to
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
  SESSION_NOTIF: '1459609014827487417',
};
const JOIN_URL = 'https://www.roblox.com/games/start?placeId=2534724415&launchData=%7B%22psCode%22%3A%22WxBCy%22%7D';

// Escape user input before using it in a RegExp (search boxes, usernames) —
// a stray `[` or `(` would otherwise throw / hang the query.
function escapeRegExp(s) { return String(s ?? '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

function fmtDiscordTs(d) {
  const t = new Date(d).getTime();
  return Number.isFinite(t) ? `<t:${Math.floor(t / 1000)}:F>` : '—';
}

// Single ER:LC status fetch used by session status, overview, player list.
async function fetchErlcStatus() {
  const r = await fetch('https://api.erlc.gg/v2/server?Players=true&Queue=true&Staff=true', {
    headers: { 'server-key': ERLC_API_KEY },
  });
  const rawText = await r.text();
  if (!r.ok) throw new Error(`ERLC ${r.status}: ${rawText.slice(0, 200)}`);
  const d = JSON.parse(rawText);
  const parse = (arr) => (arr || []).map((p) => { const [u, i] = (p || '').split(':'); return { username: u, robloxId: i }; });
  return {
    players: (d.Players || []).length,
    queue: (d.Queue || []).length,
    staff: (d.Staff || []).length,
    maxPlayers: d.MaxPlayers || 40,
    joinCode: d.JoinKey || 'N/A',
    // A live-but-empty server still responds with a JoinKey — don't report
    // it Offline just because nobody is in-game right now.
    isOnline: (d.Players || []).length > 0 || !!d.JoinKey,
    playerList: parse(d.Players),
    queueList: parse(d.Queue),
    staffList: parse(d.Staff),
  };
}

// ─── MODELS ───
const ErlcPunishment = mongoose.model('ErlcPunishment', new mongoose.Schema({}, { strict: false }));
const Shift = mongoose.model('Shift', new mongoose.Schema({}, { strict: false }));
const LeaveOfAbsence = mongoose.model('LeaveOfAbsence', new mongoose.Schema({}, { strict: false }));
const StaffRequest = mongoose.model('StaffRequest', new mongoose.Schema({}, { strict: false }));
const Verification = mongoose.model('Verification', new mongoose.Schema({}, { strict: false }));
const SessionPanel = mongoose.model('SessionPanel', new mongoose.Schema({}, { strict: false }));
const WatchdogAlert = mongoose.model('WatchdogAlert', new mongoose.Schema({}, { strict: false }));
// Staff infractions/promotions use the SAME collections + document shape as
// the Discord bot (models/StaffInfraction.js, models/Promotion.js there) so
// records issued here show up in the bot's /infractions list and vice versa.
// There is no "severity" anywhere in the bot system — type + typeNumber +
// status are the model.
const StaffInfraction = mongoose.model('StaffInfraction', new mongoose.Schema({}, { strict: false }));
const InfractionCounter = mongoose.model('InfractionCounter', new mongoose.Schema({}, { strict: false }));
const Promotion = mongoose.model('Promotion', new mongoose.Schema({}, { strict: false }));
const Quota = mongoose.model('Quota', new mongoose.Schema({}, { strict: false }));
const AuditLog = mongoose.model('AuditLog', new mongoose.Schema({}, { strict: false }));
const Ticket = mongoose.model('Ticket', new mongoose.Schema({}, { strict: false }));
// Personal settings (dashboard Settings page). Same collection name the bot
// uses (models/UserPreference.js there) so /afk can read afkDefault.
const UserPreference = mongoose.model('UserPreference', new mongoose.Schema({}, { strict: false }));
// The bot's modules-packages/sessionManagement.js store when it runs in
// Mongo mode (SESSION_STORAGE_MODE=mongo). Empty/absent in JSON mode —
// all reads below degrade gracefully.
const BotSessionStore = mongoose.model('BotSessionStore', new mongoose.Schema({}, { strict: false }), 'session_management');
// Administration panel systems (BotControl doc is shared with the bot:
// models/BotControl.js there — maintenance mode, disabled commands/
// systems/ticket types and the raid flag all live in one document).
const BotControl = mongoose.model('BotControl', new mongoose.Schema({}, { strict: false }));
const MarketplaceAd = mongoose.model('MarketplaceAd', new mongoose.Schema({}, { strict: false }));
const DailyStats = mongoose.model('DailyStats', new mongoose.Schema({}, { strict: false }));
const UserDailyActivity = mongoose.model('UserDailyActivity', new mongoose.Schema({}, { strict: false }));
const MessageLog = mongoose.model('MessageLog', new mongoose.Schema({}, { strict: false }));
const LockdownSnapshot = mongoose.model('Lockdown', new mongoose.Schema({}, { strict: false }));
const ShiftAutoInfractionConfig = mongoose.model('ShiftAutoInfractionConfig', new mongoose.Schema({}, { strict: false }));
const TicketBlacklist = mongoose.model('TicketBlacklist', new mongoose.Schema({}, { strict: false }));

// The Discord server owner (guild.owner_id) — the only account allowed to
// manage the bot itself from the dashboard. Cached for 10 minutes.
let guildOwnerCache = { ownerId: null, fetchedAt: 0 };
async function getGuildOwnerId() {
  if (guildOwnerCache.ownerId && Date.now() - guildOwnerCache.fetchedAt < 10 * 60 * 1000) return guildOwnerCache.ownerId;
  try {
    const r = await fetch(`${DISCORD_API}/guilds/${GUILD_ID}`, {
      headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` },
    });
    if (r.ok) {
      const g = await r.json();
      guildOwnerCache = { ownerId: g.owner_id || null, fetchedAt: Date.now() };
      return guildOwnerCache.ownerId;
    }
  } catch (e) { console.error('[owner] fetch failed:', e.message); }
  return guildOwnerCache.ownerId;
}
async function requireServerOwner(req, res, next) {
  const ownerId = await getGuildOwnerId().catch(() => null);
  if (!ownerId || req.userId !== ownerId) return res.status(403).json({ error: 'Only the Discord server owner can do this.' });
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

async function sendErlcCommand(command) {
  if (!ERLC_API_KEY) return false;
  try {
    const res = await fetch('https://api.erlc.gg/v2/server/command', {
      method: 'POST', headers: { 'server-key': ERLC_API_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({ command }),
    });
    return res.ok;
  } catch { return false; }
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
}

// ─── AUTH ───
app.get('/api/me/role', async (req, res) => {
  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith('Bearer ')) return res.status(401).json({ error: 'No token' });
  const meRes = await fetch(`${DISCORD_API}/users/@me`, { headers: { Authorization: `Bearer ${authHeader.split(' ')[1]}` } });
  if (!meRes.ok) return res.status(401).json({ error: 'Invalid token' });
  const me = await meRes.json();
  const role = await getUserRole(me.id);
  const isServerOwner = (await getGuildOwnerId().catch(() => null)) === me.id;
  if (role) return res.json({ role, isMember: true, isServerOwner, discordId: me.id, username: me.username });
  // Community member (in the guild — and holding the member role when one is
  // configured) but not staff: they get the member-facing site only.
  const isMember = await getIsMember(me.id);
  if (isMember) return res.json({ role: 'member', isMember: true, isServerOwner, discordId: me.id, username: me.username });
  return res.status(403).json({ error: 'Not a member', isMember: false, discordId: me.id });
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
  const me = await getBearerDiscordUser(req);
  if (!me) return res.status(401).json({ error: 'No token' });
  const role = await getUserRole(me.id);
  if (!role && !(await getIsMember(me.id))) return res.status(403).json({ error: 'Not a member' });
  const pref = await UserPreference.findOne({ discordId: me.id }).lean().catch(() => null);
  res.json(pref || { discordId: me.id, timezone: null, preferredName: '', afkDefault: '', activeStart: 10, activeEnd: 22 });
});

app.put('/api/me/preferences', async (req, res) => {
  const me = await getBearerDiscordUser(req);
  if (!me) return res.status(401).json({ error: 'No token' });
  const role = await getUserRole(me.id);
  if (!role && !(await getIsMember(me.id))) return res.status(403).json({ error: 'Not a member' });
  const { timezone, preferredName, afkDefault, activeStart, activeEnd } = req.body || {};
  const update = { discordUsername: me.username, updatedAt: new Date() };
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
  const pref = await UserPreference.findOneAndUpdate({ discordId: me.id }, { $set: update }, { upsert: true, new: true }).lean();
  res.json(pref);
});

app.post('/api/auth/exchange', async (req, res) => {
  const auth = req.headers.authorization;
  if (!auth?.startsWith('Bearer ')) return res.status(401).json({ error: 'No token' });
  const accessToken = auth.split(' ')[1];
  try {
    const meRes = await fetch(`${DISCORD_API}/users/@me`, { headers: { Authorization: `Bearer ${accessToken}` } });
    if (!meRes.ok) return res.status(401).json({ error: 'Invalid Discord token' });
    const me = await meRes.json();
    let role = await getUserRole(me.id);
    if (!role && (await getIsMember(me.id))) role = 'member';
    if (!role) return res.status(403).json({ error: 'Not a member' });
    const token = require('jsonwebtoken').sign({ sub: me.id, role }, process.env.JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, role, discordId: me.id });
  } catch (err) { res.status(500).json({ error: err.message }); }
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
      staffInGame: erlc.staff ?? 0,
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
app.get('/api/staff/shift/me', requireRole(STAFF_ROLES), async (req, res) => {
  const shift = await Shift.findOne({ guildId: GUILD_ID, discordId: req.userId, status: { $in: ['active', 'break'] } });
  res.json({ shift });
});

app.post('/api/staff/shift/start', requireRole(STAFF_ROLES), async (req, res) => {
  if (await isOnApprovedLOA(req.userId)) return res.status(400).json({ error: 'You are on an approved LOA.' });
  const active = await Shift.findOne({ guildId: GUILD_ID, discordId: req.userId, status: { $in: ['active', 'break'] } });
  if (active) return res.status(400).json({ error: 'Already on shift' });
  const verif = await Verification.findOne({ discordId: req.userId }).catch(() => null);
  const shift = await Shift.create({
    guildId: GUILD_ID, discordId: req.userId, status: 'active', startedAt: new Date(),
    source: 'dashboard', robloxUsername: verif?.robloxUsername || null, robloxId: verif?.robloxId || null,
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
  const shift = await Shift.findOne({ guildId: GUILD_ID, discordId: req.userId, status: 'active' });
  if (!shift) return res.status(400).json({ error: 'No active shift' });
  shift.status = 'break'; shift.breakStartedAt = new Date(); await shift.save();
  try {
    await addRole(req.userId, ROLES.ON_BREAK, 'Shift break via Dashboard');
    await removeRole(req.userId, ROLES.ON_DUTY, 'Shift break via Dashboard');
    await sendChannelMessage(CH.SHIFT_LOG, { components: [C.shiftLogContainer(req.userId, 'break')] });
    res.json({ success: true, shift });
  } catch (error) { res.status(500).json({ error: error.message }); }
});

app.post('/api/staff/shift/resume', requireRole(STAFF_ROLES), async (req, res) => {
  const shift = await Shift.findOne({ guildId: GUILD_ID, discordId: req.userId, status: 'break' });
  if (!shift) return res.status(400).json({ error: 'Not on break' });
  // breakStartedAt can be missing on shifts created by the bot — guard it.
  shift.totalBreakMs = (shift.totalBreakMs || 0) + (shift.breakStartedAt ? (Date.now() - new Date(shift.breakStartedAt).getTime()) : 0);
  shift.breakStartedAt = null; shift.status = 'active'; await shift.save();
  try {
    await addRole(req.userId, ROLES.ON_DUTY, 'Shift resumed via Dashboard');
    await removeRole(req.userId, ROLES.ON_BREAK, 'Shift resumed via Dashboard');
    await sendChannelMessage(CH.SHIFT_LOG, { components: [C.shiftLogContainer(req.userId, 'resume')] });
    res.json({ success: true, shift });
  } catch (error) { res.status(500).json({ error: error.message }); }
});

app.post('/api/staff/shift/end', requireRole(STAFF_ROLES), async (req, res) => {
  const shift = await Shift.findOne({ guildId: GUILD_ID, discordId: req.userId, status: { $in: ['active', 'break'] } });
  if (!shift) return res.status(400).json({ error: 'No active shift' });
  const now = new Date();
  if (shift.status === 'break' && shift.breakStartedAt) shift.totalBreakMs = (shift.totalBreakMs || 0) + (now.getTime() - new Date(shift.breakStartedAt).getTime());
  shift.status = 'ended'; shift.endedAt = now;
  shift.durationMs = Math.max(0, (shift.startedAt ? (now.getTime() - new Date(shift.startedAt).getTime()) : 0) - (shift.totalBreakMs || 0));
  await shift.save();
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
  res.json({ success: true, shift });
});

// ─── LOA ───
const VAGUE = new Set(['school','work','busy','personal','personal reasons','family','sick','vacation','stuff','reasons','tired','none','n/a','na','idk','other','things','life','busy irl','irl','irl stuff','no reason','because','just because','family stuff','family issues']);
function checkReasonQuality(reason) {
  const t = (reason || '').trim();
  const n = t.toLowerCase().replace(/[.,!?;:'"]+$/g, '').trim();
  const words = t.split(/\s+/).filter(Boolean).length;
  if (VAGUE.has(n)) return `"${t}" isn't specific enough — give a bit more detail.`;
  if (t.length < 20 || words < 4) return `Your reason is too short (${words} word${words === 1 ? '' : 's'}) — please explain a bit further.`;
  return null;
}

app.get('/api/staff/loa/me', requireRole(STAFF_ROLES), async (req, res) => {
  const loas = await LeaveOfAbsence.find({ guildId: GUILD_ID, discordId: req.userId }).sort({ requestedAt: -1 });
  res.json(loas);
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
  if (sent) { loa.requestChannelId = sent.channel_id; loa.requestMessageId = sent.id; await loa.save(); }
  await sendDM(req.userId, { components: [C.container(C.text(`# <:clock_var_2:1515840425628270653> LOA Request Submitted\nYour LOA request is pending review.\n\n> **Duration:** ${days} day${days === 1 ? '' : 's'}\n> **Reason:** ${reason.trim()}`))] });
  res.status(201).json({ success: true, loa });
});

app.get('/api/management/loa/pending', requireRole(MGMT_ROLES), async (req, res) => {
  const loas = await LeaveOfAbsence.find({ guildId: GUILD_ID, status: 'pending' }).sort({ requestedAt: -1 });
  res.json(loas);
});

app.post('/api/management/loa/:id/approve', requireRole(MGMT_ROLES), async (req, res) => {
  const loa = await LeaveOfAbsence.findById(req.params.id).catch(() => null);
  if (!loa) return res.status(404).json({ error: 'LOA not found' });
  if (loa.status !== 'pending') return res.status(400).json({ error: `Already ${loa.status}` });
  loa.status = 'approved'; loa.reviewerId = req.userId; loa.reviewedAt = new Date(); await loa.save();

  if (loa.requestChannelId && loa.requestMessageId) {
    await editChannelMessage(loa.requestChannelId, loa.requestMessageId, {
      components: [C.loaResolvedContainer(loa, { action: 'approved', reviewerId: req.userId })],
    });
  }

  await addRole(loa.discordId, ROLES.LOA, 'Approved LOA via Dashboard').catch(err => console.error('addRole LOA:', err.message));
  await sendDM(loa.discordId, { components: [C.container(C.text(`# <a:checkmark:1482036290022015014> LOA Approved\nApproved by <@${req.userId}>.\n\n> **Starts:** ${fmtDiscordTs(loa.startsAt)}\n> **Ends:** ${fmtDiscordTs(loa.endsAt)}`))] });
  await writeAudit(req.userId, 'loa.approve', 'loa', loa._id.toString(), { staffId: loa.discordId });
  res.json({ success: true, loa });
});

app.post('/api/management/loa/:id/deny', requireRole(MGMT_ROLES), async (req, res) => {
  const loa = await LeaveOfAbsence.findById(req.params.id).catch(() => null);
  if (!loa) return res.status(404).json({ error: 'LOA not found' });
  if (loa.status !== 'pending') return res.status(400).json({ error: `Already ${loa.status}` });
  loa.status = 'denied'; loa.reviewerId = req.userId; loa.reviewedAt = new Date(); loa.denyReason = req.body.denyReason || null; await loa.save();

  if (loa.requestChannelId && loa.requestMessageId) {
    await editChannelMessage(loa.requestChannelId, loa.requestMessageId, {
      components: [C.loaResolvedContainer(loa, { action: 'denied', reviewerId: req.userId, denyReason: loa.denyReason })],
    });
  }

  await sendDM(loa.discordId, { components: [C.container(C.text(`# <a:xmark:1482372774684000306> LOA Denied\nDenied by <@${req.userId}>.${loa.denyReason ? `\n\n> **Reason:** ${loa.denyReason}` : ''}`))] });
  await writeAudit(req.userId, 'loa.deny', 'loa', loa._id.toString(), { staffId: loa.discordId, denyReason: loa.denyReason });
  res.json({ success: true, loa });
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
    await sendChannelMessage(CH.BOLO_LOG, { components: [C.boloApprovalContainer(doc, ROLES.BOLO_APPROVER)] });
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
  const ok = await sendErlcCommand(`:ban ${doc.robloxUsername}`);
  if (!ok) {
    await ErlcPunishment.updateOne({ punishmentId: doc.punishmentId }, { $set: { status: 'pending', discordApproverId: null } });
    return res.status(500).json({ error: 'ER:LC ban failed; BOLO remains pending' });
  }
  doc.status = 'approved'; await doc.save();
  const banDoc = await ErlcPunishment.create({
    punishmentId: genPunishmentId('ban'), guildId: GUILD_ID, type: 'ban', robloxUsername: doc.robloxUsername,
    robloxId: doc.robloxId, reason: `BOLO approved: ${doc.reason}`, loggedByUsername: doc.loggedByUsername,
    loggedById: doc.loggedById, status: 'active', timestamp: new Date(),
  });
  await sendChannelMessage(CH.ERLC_MOD_LOG, { components: [C.punishmentLogContainer(banDoc)] });
  res.json({ success: true, doc, banDoc });
});

app.post('/api/management/bolo/:id/deny', requireRole(BAN_ROLES), async (req, res) => {
  const doc = await ErlcPunishment.findOneAndUpdate(
    { punishmentId: req.params.id, guildId: GUILD_ID, type: 'bolo', status: 'pending' },
    { $set: { status: 'denied', discordApproverId: req.userId } }, { new: true },
  );
  if (!doc) return res.status(404).json({ error: 'BOLO not found' });
  res.json({ success: true, doc });
});

// ─── PUNISHMENTS ───
app.get('/api/erlc/punishments', requireRole(STAFF_ROLES), async (req, res) => {
  const logs = await ErlcPunishment.find({ guildId: GUILD_ID }).sort({ timestamp: -1 }).limit(100);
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
    // Only allow status changes to known states — editing a reason must never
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
    const doc = await ErlcPunishment.findByIdAndUpdate(
      req.params.id,
      { $set: { status: 'voided', voidedBy: req.userId, voidedAt: new Date() } },
      { new: true }
    );
    if (!doc) return res.status(404).json({ error: 'Punishment not found' });
    
    await writeAudit(req.userId, 'punishment.void', 'punishment', req.params.id);
    res.json({ success: true, doc });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/erlc/punish', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const { targetUsername, action, reason } = req.body;
    const type = action === 'warn' ? 'warning' : action;
    if (type === 'ban' && !BAN_ROLES.includes(req.userRole)) {
      return res.status(403).json({ error: 'Only Administration+ can log bans' });
    }
    const resolved = await resolveRobloxUsername(targetUsername);
    const robloxUsername = resolved?.name || targetUsername;
    const robloxId = resolved?.id || null;
    if (type === 'kick' || type === 'ban') {
      const ok = await sendErlcCommand(`:${type} ${robloxUsername} ${reason}`);
      if (!ok) return res.status(500).json({ error: `ER:LC rejected the ${type}. Check your ERLC API key.` });
    }
    const doc = await ErlcPunishment.create({
      punishmentId: genPunishmentId(type), guildId: GUILD_ID, type, robloxUsername, robloxId, reason,
      loggedByUsername: 'Dashboard', loggedById: req.userId, status: 'active', timestamp: new Date(),
    });
    await sendChannelMessage(CH.ERLC_MOD_LOG, { components: [C.punishmentLogContainer(doc)] });
    if (type === 'warning') {
      await sendInGamePm(robloxUsername, `You have been warned. Reason: ${reason}. Case ID: ${doc.punishmentId}.`);
    }
    res.json({ success: true, doc });
  } catch (err) {
    console.error('Punish Error:', err);
    res.status(500).json({ error: err.message });
  }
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

// Live player list (used by the Moderation page — this route didn't exist,
// so that page always showed "No players found")
app.get('/api/erlc/players', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const s = await fetchErlcStatus();
    res.json({ players: s.playerList, queue: s.queueList, staff: s.staffList, isOnline: s.isOnline, joinCode: s.joinCode, maxPlayers: s.maxPlayers });
  } catch (err) { res.status(502).json({ error: err.message }); }
});

app.post('/api/admin/session/start', requireRole(MGMT_ROLES), async (req, res) => {
  await sendErlcCommand(':hint Session Starting! Join now!');
  await SessionPanel.findOneAndUpdate({ guildId: GUILD_ID }, { statusOverride: 'online', updatedAt: new Date() }, { upsert: true });
  await sendChannelMessage(CH.SESSION, {
    content: `<@&${ROLES.SESSION_NOTIF}> @here\n\nA server start-up has been initiated! Please ensure you have read and understood our regulations prior to joining.\n\n**Game Information**\n> **Server Name**: Arkansas State Roleplay\n> **Server Owner**: Mxvrstan1\n> **Join Code**: WxBCy`,
    components: [C.container(C.actionRow(C.button({ label: 'Quick Join', style: C.BTN_STYLE.LINK, url: JOIN_URL })))],
    mentionRoles: [ROLES.SESSION_NOTIF],
  });
  res.json({ success: true });
});

app.post('/api/admin/session/shutdown', requireRole(MGMT_ROLES), async (req, res) => {
  await sendErlcCommand(':shutdown');
  await SessionPanel.findOneAndUpdate({ guildId: GUILD_ID }, { statusOverride: 'offline', updatedAt: new Date() }, { upsert: true });
  await sendChannelMessage(CH.SESSION, {
    components: [C.container(C.text('## Session Shutdown\n> The in-game server is currently on shutdown. Please refrain from attempting to join during this time.'))],
  });
  setTimeout(async () => {
    const open = await Shift.find({ guildId: GUILD_ID, status: { $in: ['active', 'break'] } });
    for (const s of open) {
      s.status = 'ended'; s.endedAt = new Date(); s.source = 'admin_force_end'; s.adjustedBy = 'dashboard';
      s.adjustedReason = 'Auto-ended: Session shutdown'; await s.save();
      await removeRole(s.discordId, ROLES.ON_DUTY, 'Auto-end shift');
      await removeRole(s.discordId, ROLES.ON_BREAK, 'Auto-end shift');
    }
  }, 15 * 60 * 1000);
  res.json({ success: true });
});

app.post('/api/admin/session/boost', requireRole(MGMT_ROLES), async (req, res) => {
  await sendErlcCommand(':hint Low player count! Join to skip queue!');
  await sendChannelMessage(CH.SESSION, {
    content: `<@&${ROLES.SESSION_NOTIF}> @here\n\nThe in-game server count is currently **low**. Join up to skip the queue!`,
    components: [C.container(C.actionRow(C.button({ label: 'Quick Join', style: C.BTN_STYLE.LINK, url: JOIN_URL })))],
    mentionRoles: [ROLES.SESSION_NOTIF],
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
  catch { return '—'; }
}
function withinActiveWindow(hour, start, end) {
  if (hour === null) return false;
  if (start === end) return true;
  return end > start ? (hour >= start && hour < end) : (hour >= start || hour < end);
}

app.get('/api/management/session-insights', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const fourteenDaysAgo = new Date(Date.now() - 14 * 864e5);
    const [erlc, panel, botPanel, activeVote, prefs, recentShifts, onDutyNow, recentVoteCount] = await Promise.all([
      fetchErlcStatus().catch((e) => ({ isOnline: false, error: e.message })),
      SessionPanel.findOne({ guildId: GUILD_ID }).lean().catch(() => null),
      BotSessionStore.findOne({ _id: `panel:${GUILD_ID}` }).lean().catch(() => null),
      BotSessionStore.findOne({ guildId: GUILD_ID, type: 'vote', active: true }).lean().catch(() => null),
      UserPreference.find({ timezone: { $ne: null } }).lean().catch(() => []),
      Shift.find({ guildId: GUILD_ID, startedAt: { $gte: fourteenDaysAgo } }).lean().catch(() => []),
      Shift.countDocuments({ guildId: GUILD_ID, status: { $in: ['active', 'break'] } }).catch(() => 0),
      BotSessionStore.countDocuments({ guildId: GUILD_ID, type: 'vote', createdAt: { $gte: Date.now() - 30 * 864e5 } }).catch(() => 0),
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
      activeVote: activeVote ? { voters: activeVote.voters || [], requiredVotes: activeVote.requiredVotes || null, createdAt: activeVote.createdAt || null } : null,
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

app.post('/api/management/shifts/:id/force-end', requireRole(MGMT_ROLES), async (req, res) => {
  const shift = await Shift.findById(req.params.id);
  if (!shift || !['active', 'break'].includes(shift.status)) return res.status(404).json({ error: 'Shift not found or ended' });
  const now = new Date();
  if (shift.status === 'break' && shift.breakStartedAt) shift.totalBreakMs = (shift.totalBreakMs || 0) + (now.getTime() - new Date(shift.breakStartedAt).getTime());
  shift.status = 'ended'; shift.endedAt = now;
  shift.durationMs = Math.max(0, (shift.startedAt ? (now.getTime() - new Date(shift.startedAt).getTime()) : 0) - (shift.totalBreakMs || 0));
  shift.source = 'admin_force_end'; shift.adjustedBy = req.userId; shift.adjustedReason = req.body.reason || 'Force ended via Dashboard';
  await shift.save();
  await removeRole(shift.discordId, ROLES.ON_DUTY, 'Force end');
  await removeRole(shift.discordId, ROLES.ON_BREAK, 'Force end');
  await sendChannelMessage(CH.SHIFT_LOG, { components: [C.shiftLogContainer(shift.discordId, 'end', [`> **Duration:** ${Math.floor(shift.durationMs / 60000)}m`, `> (force-ended by <@${req.userId}>)`])] });
  await writeAudit(req.userId, 'shift.force_end', 'shift', shift._id.toString(), { reason: shift.adjustedReason });
  res.json({ success: true, shift });
});

app.patch('/api/management/shifts/:id', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const { startedAt, endedAt, status, reason } = req.body;
    const shift = await Shift.findById(req.params.id);
    if (!shift) return res.status(404).json({ error: 'Not found' });
    if (startedAt) shift.startedAt = new Date(startedAt);
    if (endedAt) shift.endedAt = new Date(endedAt);
    if (status) shift.status = status;
    if (shift.endedAt && shift.startedAt) {
      shift.durationMs = Math.max(0, shift.endedAt.getTime() - shift.startedAt.getTime() - (shift.totalBreakMs || 0));
    }
    shift.adjustedBy = req.userId;
    shift.adjustedReason = reason || 'Edited via Dashboard';
    await shift.save();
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
      shift.adjustedReason = 'Ended all shifts via Administration panel';
      await shift.save();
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
  announcements: { label: 'Announcements', commands: ['announcement'], prefixes: ['ann_'] },
};
const BOT_COMMAND_NAMES = ['about','activity-check','activity-graph','activity-report','ad','afk','ai','announcement','ask','autoinfractions','backup','backup-load','ban','ban-request','botconfig','clearcase','config','debug','embed','erlc-command','erlc-info','feedback','giveaway','help','history','hr-approval','infract','infraction','infraction-wipe','kick','loa','lockdown','marketplace','mod-stats','nick','partner','ping','promote','promotion','punishment','purge','quarantine','ranksync','reload','report-panel','reset-modstats','roblox-info','role','roleall','rolemembers','roleplay','say','serverinfo','setup-metrics','shift','shutdown','slowmode','staff-request','sticky','suggestion','ticket','timeout','timeout-remove','topic','training','unban','userinfo','vc','verification','warn'];
const TICKET_TYPE_KEYS = ['general', 'highrank', 'partnership', 'management', 'directive', 'ingamereports'];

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
  };
}
app.get('/api/admin/bot-control', requireRole(['ownership']), requireServerOwner, async (req, res) => {
  try {
    const doc = await getBotControlDoc();
    res.json({
      control: {
        disabledCommands: doc?.disabledCommands || [],
        disabledSystems: doc?.disabledSystems || [],
        disabledTicketTypes: doc?.disabledTicketTypes || [],
        maintenance: doc?.maintenance || { enabled: false, eta: '', message: '' },
        raidMode: doc?.raidMode || { active: false },
      },
      systems: BOT_CONTROL_SYSTEMS,
      commands: BOT_COMMAND_NAMES,
      ticketTypes: TICKET_TYPE_KEYS,
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.put('/api/admin/bot-control', requireRole(['ownership']), requireServerOwner, async (req, res) => {
  try {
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

// ─── ADMINISTRATION: DISCORD MANAGEMENT ───
const LOCKDOWN_EXCLUDED_CATEGORY_ID = '1459609025783136392';
const SEND_MESSAGES_BIT = (1 << 11).toString();
async function fetchGuildChannels() {
  const channels = await discordRest('GET', `/guilds/${GUILD_ID}/channels`);
  return (Array.isArray(channels) ? channels : []).filter(c => c.type === 0 && c.parent_id !== LOCKDOWN_EXCLUDED_CATEGORY_ID);
}
async function performRestLockdown(action) {
  const everyoneRoleId = GUILD_ID; // @everyone role id equals the guild id
  const channels = await fetchGuildChannels();
  let modified = 0;
  if (action === 'lock') {
    for (const ch of channels) {
      const overwrites = (ch.permission_overwrites || []).map(o => ({ id: o.id, type: o.type, allow: String(o.allow), deny: String(o.deny) }));
      await LockdownSnapshot.findOneAndUpdate({ channelId: ch.id }, { $set: { channelId: ch.id, overwrites } }, { upsert: true }).catch(() => {});
      const cur = (ch.permission_overwrites || []).find(o => o.id === everyoneRoleId);
      const allow = cur ? String(cur.allow) : '0';
      const deny = (BigInt(cur?.deny || '0') | BigInt(SEND_MESSAGES_BIT)).toString();
      await discordRest('PUT', `/channels/${ch.id}/permissions/${everyoneRoleId}`, { allow, deny, type: 0 }).catch(e => console.error('[lockdown]', e.message));
      modified++;
    }
    return modified;
  }
  for (const ch of channels) {
    const saved = await LockdownSnapshot.findOne({ channelId: ch.id }).lean().catch(() => null);
    if (saved && Array.isArray(saved.overwrites) && saved.overwrites.length) {
      for (const o of saved.overwrites) {
        await discordRest('PUT', `/channels/${ch.id}/permissions/${o.id}`, { allow: String(o.allow), deny: String(o.deny), type: o.type }).catch(() => {});
      }
      await LockdownSnapshot.deleteOne({ channelId: ch.id }).catch(() => {});
    } else if (saved) {
      await discordRest('DELETE', `/channels/${ch.id}/permissions/${everyoneRoleId}`).catch(() => {});
      await LockdownSnapshot.deleteOne({ channelId: ch.id }).catch(() => {});
    } else {
      await discordRest('DELETE', `/channels/${ch.id}/permissions/${everyoneRoleId}`).catch(() => {});
    }
    modified++;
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
app.get('/api/admin/discord/channels', requireRole(['ownership']), async (req, res) => {
  try {
    const channels = await discordRest('GET', `/guilds/${GUILD_ID}/channels`);
    const list = (Array.isArray(channels) ? channels : []).filter(c => c.type === 0).map(c => ({ id: c.id, name: c.name, parentId: c.parent_id })).sort((a, b) => a.name.localeCompare(b.name));
    res.json({ channels: list });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
const AUDIT_ACTION_LABELS = { 1: 'Server Update', 5: 'Bot Added', 6: 'Role Created', 7: 'Role Deleted', 8: 'Role Updated', 10: 'Channel Created', 11: 'Channel Updated', 12: 'Channel Deleted', 13: 'Member Updated', 14: 'Members Removed', 20: 'Member Banned', 21: 'Members Unbanned', 22: 'Member Kicked', 23: 'Messages Deleted', 24: 'Messages Bulk Deleted', 25: 'Message Pinned', 26: 'Message Unpinned', 27: 'Member Timeout', 28: 'Server Timeout', 30: 'Webhook Created', 32: 'Audit Log Viewed', 33: 'Emoji Created', 34: 'Emoji Deleted', 40: 'Thread Created', 42: 'Thread Updated', 50: 'Message Sent', 62: 'Invite Created', 72: 'Stage Instance Created', 80: 'AutoMod Rule Created', 84: 'AutoMod Action', 90: 'Server Subscription', 100: 'AutoMod Blocked Message' };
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
app.post('/api/admin/marketplace/ads', requireRole(['ownership']), async (req, res) => {
  try {
    const { discordId, robloxId, gamepassId, adContent, giveawayPrize, priority } = req.body || {};
    const tier = MARKETPLACE_TIERS[String(gamepassId)];
    if (!tier || tier.type === 'role') return res.status(400).json({ error: 'Pick an ad/giveaway item (role items are granted below).' });
    if (!/^\d{17,20}$/.test(String(discordId || ''))) return res.status(400).json({ error: 'A valid Discord user ID is required.' });
    if (!/^\d+$/.test(String(robloxId || ''))) return res.status(400).json({ error: 'A numeric Roblox ID the item was purchased on is required.' });
    if (tier.type === 'ad' && !String(adContent || '').trim()) return res.status(400).json({ error: 'Advertisement text is required.' });
    if (tier.type === 'giveaway' && !String(giveawayPrize || '').trim()) return res.status(400).json({ error: 'Giveaway prize is required.' });
    const ad = await MarketplaceAd.create({
      guildId: GUILD_ID, userId: String(discordId), robloxId: String(robloxId), gamepassId: String(gamepassId),
      adContent: String(adContent || ''), giveawayPrize: giveawayPrize ? String(giveawayPrize) : null,
      priority: !!priority, status: 'queued', queuedAt: new Date(),
    });
    await writeAudit(req.userId, 'marketplace.ad_create', 'marketplace_ad', ad._id.toString(), { discordId, gamepassId });
    res.status(201).json({ success: true, ad: enrichAd(ad.toObject(), staffNameMap()) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.patch('/api/admin/marketplace/ads/:id', requireRole(['ownership']), async (req, res) => {
  try {
    const ad = await MarketplaceAd.findOne({ _id: req.params.id, guildId: GUILD_ID });
    if (!ad) return res.status(404).json({ error: 'Advertisement not found' });
    const { priority, status, denyReason } = req.body || {};
    if (typeof priority === 'boolean') ad.priority = priority;
    if (status) {
      if (!['queued', 'revoked', 'denied', 'posted'].includes(status)) return res.status(400).json({ error: 'Invalid status.' });
      if (status === 'queued' && ad.status === 'pending_review') ad.queuedAt = new Date();
      ad.status = status;
      if (status === 'posted') ad.postedAt = new Date();
    }
    if (typeof denyReason === 'string') ad.denyReason = denyReason.slice(0, 500);
    await ad.save();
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
    await a.save(); await b.save();
    await writeAudit(req.userId, 'marketplace.ad_move', 'marketplace_ad', a._id.toString(), { direction });
    const names = staffNameMap();
    res.json({ success: true, ads: queued.map(x => enrichAd(x.toObject(), names)) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/admin/marketplace/grant-role', requireRole(['ownership']), async (req, res) => {
  try {
    const { discordId, gamepassId } = req.body || {};
    const tier = MARKETPLACE_TIERS[String(gamepassId)];
    if (!tier || tier.type !== 'role') return res.status(400).json({ error: 'Pick a role item (AKSRP Plus / Premium).' });
    if (!/^\d{17,20}$/.test(String(discordId || ''))) return res.status(400).json({ error: 'A valid Discord user ID is required.' });
    await addRole(String(discordId), tier.roleId, `Marketplace ${tier.name} granted via dashboard by ${req.userId}`);
    await writeAudit(req.userId, 'marketplace.role_grant', 'marketplace', String(discordId), { gamepassId: String(gamepassId), roleId: tier.roleId });
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/admin/marketplace/revoke-role', requireRole(['ownership']), async (req, res) => {
  try {
    const { discordId, gamepassId } = req.body || {};
    const tier = MARKETPLACE_TIERS[String(gamepassId)];
    if (!tier || tier.type !== 'role') return res.status(400).json({ error: 'Pick a role item (AKSRP Plus / Premium).' });
    if (!/^\d{17,20}$/.test(String(discordId || ''))) return res.status(400).json({ error: 'A valid Discord user ID is required.' });
    await removeRole(String(discordId), tier.roleId, `Marketplace ${tier.name} revoked via dashboard by ${req.userId}`);
    await writeAudit(req.userId, 'marketplace.role_revoke', 'marketplace', String(discordId), { gamepassId: String(gamepassId), roleId: tier.roleId });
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
    const claimsThisWeek = Object.entries(claimsById).map(([discordId, count]) => ({ discordId, username: names[discordId] || discordId, count })).sort((a, b) => b.count - a.count).slice(0, 10);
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
    const tickets = await Ticket.find({ 
      guildId: GUILD_ID, 
      status: { $in: ['open', 'claimed', 'pending'] } 
    }).sort({ createdAt: -1 }).limit(100);
    res.json(tickets);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── STAFF LOOKUP ───
let staffCache = { data: null, fetchedAt: 0 };
app.get('/api/management/staff', requireRole(MGMT_ROLES), async (req, res) => {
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
// channels, and a DM to the staff member. Demotions/terminations stay in
// Discord because the bot gates them behind rank changes and a Management
// approval flow the dashboard can't replicate.
const INFRACTION_TYPES = {
  verbal_warning: 'Verbal Warning',
  warning: 'Warning',
  strike: 'Strike',
  suspension: 'Suspension',
  investigation: 'Investigation',
};
const INFRACTION_END_STATUSES = ['completed', 'lifted', 'voided'];

function ordinalLabel(n) {
  const v = Number(n) || 0;
  if (!v) return '';
  const s = ['th', 'st', 'nd', 'rd'];
  const mod100 = v % 100;
  return v + (s[(mod100 >= 11 && mod100 <= 13) ? 0 : (v % 10 > 3 ? 0 : v % 10)] || 'th');
}

function infractionContainer(doc, variant) {
  const label = INFRACTION_TYPES[doc.type] || doc.type;
  const title = variant === 'log' ? 'Staff Infraction Log' : 'Staff Infraction';
  const lines = [
    `**Case**\n#${doc.caseNumber}`,
    `**Staff Member**\n<@${doc.userId}>`,
    `**Issued By**\n<@${doc.issuedById}>`,
    `**Type**\n${label}${doc.typeNumber ? ` (${ordinalLabel(doc.typeNumber)})` : ''}`,
  ];
  if (doc.type === 'suspension' && doc.endsAt) {
    const ts = Math.floor(new Date(doc.endsAt).getTime() / 1000);
    lines.push(`**Suspended Until**\n<t:${ts}:F> (<t:${ts}:R>)`);
  }
  lines.push(`**Reason**\n> ${doc.reason || 'No reason provided'}`);
  if (Array.isArray(doc.evidenceUrls) && doc.evidenceUrls.length) {
    lines.push(`**Evidence**\n${doc.evidenceUrls.join('\n')}`);
  }
  return C.container(
    C.text(`### <:document:1515840428996562946> ${title}\n-# ${label} · Case #${doc.caseNumber}`),
    C.separator(),
    C.text(lines.join('\n\n')),
  );
}

async function nextInfractionCaseNumber() {
  const counter = await InfractionCounter.findOneAndUpdate(
    { guildId: GUILD_ID }, { $inc: { seq: 1 } }, { upsert: true, new: true },
  );
  return counter.seq;
}

function enrichStaffNames(rows) {
  // Best effort: only when the staff-list cache is already warm.
  const list = staffCache.data;
  if (!Array.isArray(list)) return rows;
  const byId = new Map(list.map(s => [s.discordId, s.username]));
  return rows.map(r => ({
    ...r,
    staffName: byId.get(r.userId) || null,
    issuerName: byId.get(r.issuedById) || null,
  }));
}

app.get('/api/management/infractions', requireRole(MGMT_ROLES), async (req, res) => {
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
    res.json(enrichStaffNames(rows));
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/management/infractions', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const { staffId, type, reason, durationDays, evidenceUrls } = req.body || {};
    if (!/^\d{17,20}$/.test(String(staffId || ''))) return res.status(400).json({ error: 'Select a staff member first.' });
    if (!INFRACTION_TYPES[type]) return res.status(400).json({ error: 'Invalid infraction type.' });
    if (!String(reason || '').trim()) return res.status(400).json({ error: 'A reason is required.' });

    let durationMs = null;
    let endsAt = null;
    if (type === 'suspension') {
      const days = Math.min(30, Math.max(1, parseInt(durationDays, 10) || 3));
      durationMs = days * 24 * 60 * 60 * 1000;
      endsAt = new Date(Date.now() + durationMs);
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
      blacklisted: false,
      evidenceUrls: Array.isArray(evidenceUrls) ? evidenceUrls.filter(u => typeof u === 'string' && u.trim()).slice(0, 5) : [],
      source: 'dashboard',
      timestamp: now,
      createdAt: now,
    });

    // Post through the same Discord channels + DM the bot uses. Best
    // effort: a failed Discord call must not lose the infraction record.
    const delivered = { announcement: false, log: false, dm: false };
    const updates = {};
    try {
      const ann = await sendChannelMessage(CH.INFRACTION, { components: [infractionContainer(doc, 'announcement')], mentionUsers: [doc.userId, doc.issuedById] });
      if (ann) { delivered.announcement = true; updates.announcementChannelId = CH.INFRACTION; updates.announcementMessageId = ann.id; }
    } catch (e) { console.error('[Infractions] announcement failed:', e.message); }
    try {
      const logMsg = await sendChannelMessage(CH.INFRACTION_LOG, { components: [infractionContainer(doc, 'log')], mentionUsers: [doc.userId, doc.issuedById] });
      if (logMsg) { delivered.log = true; updates.logChannelId = CH.INFRACTION_LOG; updates.logMessageId = logMsg.id; }
    } catch (e) { console.error('[Infractions] log failed:', e.message); }
    try {
      const dm = await sendDM(doc.userId, { components: [infractionContainer(doc, 'announcement')] });
      if (dm) { delivered.dm = true; updates.dmDelivered = true; }
    } catch (e) { console.error('[Infractions] DM failed:', e.message); }
    if (Object.keys(updates).length) {
      doc = await StaffInfraction.findByIdAndUpdate(doc._id, { $set: updates }, { new: true });
    }

    await writeAudit(req.userId, 'infraction.create', 'infraction', doc._id.toString(), { staffId, type, caseNumber, typeNumber });
    res.status(201).json({ success: true, infraction: doc, delivered });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

async function endInfraction(req, res, status) {
  try {
    if (!INFRACTION_END_STATUSES.includes(status)) return res.status(400).json({ error: 'Invalid status.' });
    const doc = await StaffInfraction.findOne({ _id: req.params.id, guildId: GUILD_ID });
    if (!doc) return res.status(404).json({ error: 'Not found' });
    if (doc.status === 'voided') return res.status(400).json({ error: 'This infraction is already voided.' });
    const from = doc.status;
    doc.status = status;
    doc.endedAt = new Date();
    doc.endedById = req.userId;
    doc.endReason = String((req.body || {}).endReason || 'Updated via Dashboard').slice(0, 500);
    await doc.save();
    // If the bot stripped roles for this suspension/investigation, give
    // them back now that the case is ended (same restore the bot does).
    if (Array.isArray(doc.savedRoleIds) && doc.savedRoleIds.length) {
      for (const roleId of doc.savedRoleIds) {
        await addRole(doc.userId, roleId, `Infraction #${doc.caseNumber} ended via Dashboard`).catch(() => {});
      }
    }
    await writeAudit(req.userId, 'infraction.end', 'infraction', doc._id.toString(), { from, to: status, caseNumber: doc.caseNumber });
    // Mirror the bot: note the end in the infraction log + DM the member.
    // Best effort — the record is already saved.
    const endLabel = { lifted: 'lifted', completed: 'completed', voided: 'voided', expired: 'expired' }[status] || status;
    const typeLabel = INFRACTION_TYPES[doc.type] || doc.type;
    const noteText = `Case **#${doc.caseNumber}** (${typeLabel}) ${endLabel} by <@${req.userId}> — ${doc.endReason}`;
    try { await sendChannelMessage(CH.INFRACTION_LOG, { components: [C.container(C.text(noteText))], mentionUsers: [doc.userId, req.userId] }); } catch (e) { console.error('[Infractions] end log note failed:', e.message); }
    try { await sendDM(doc.userId, { components: [C.container(C.text(`Your staff infraction **#${doc.caseNumber}** (${typeLabel}) has been ${endLabel}.\n\n${doc.endReason}`))] }); } catch (e) { console.error('[Infractions] end DM failed:', e.message); }
    res.json({ success: true, infraction: doc });
  } catch (err) { res.status(500).json({ error: err.message }); }
}

app.patch('/api/management/infractions/:id', requireRole(MGMT_ROLES), (req, res) => {
  endInfraction(req, res, (req.body || {}).status);
});

app.delete('/api/management/infractions/:id', requireRole(MGMT_ROLES), (req, res) => {
  endInfraction(req, res, 'voided');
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

function promotionContainer(doc) {
  const lines = [
    `**Staff Member**\n<@${doc.discordId}>`,
    `**Promoted By**\n<@${doc.promotedById}>`,
    `**New Rank**\n${doc.newRankName || doc.newRankId}`,
  ];
  if (doc.oldRankName) lines.push(`**Previous Rank**\n${doc.oldRankName}`);
  lines.push(`**Reason**\n> ${doc.reason || 'No reason provided'}`);
  if (doc.cooldownOverridden) lines.push('**Cooldown**\n7-day cooldown overridden by Ownership');
  return C.container(
    C.text(`### <:staff:1535976101682090005> Staff Promotion\n-# ${doc.oldRankName ? `${doc.oldRankName} → ` : ''}${doc.newRankName || 'New rank'}`),
    C.separator(),
    C.text(lines.join('\n\n')),
  );
}

app.get('/api/management/rank-roles', requireRole(MGMT_ROLES), async (req, res) => {
  try { res.json(await fetchGuildRoles()); }
  catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/management/promotions', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const rows = await Promotion.find({ guildId: GUILD_ID }).sort({ timestamp: -1 }).limit(50).lean();
    const list = staffCache.data;
    const byId = Array.isArray(list) ? new Map(list.map(s => [s.discordId, s.username])) : null;
    res.json(byId ? rows.map(r => ({ ...r, staffName: byId.get(r.discordId) || null })) : rows);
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
      else return res.status(400).json({ error: 'This member was promoted less than 7 days ago — the promotion cooldown is still active. Ownership can override it.' });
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

    const container = promotionContainer(doc);
    let announced = false;
    try {
      const msg = await sendChannelMessage(CH.PROMOTION, { components: [container], mentionUsers: [doc.discordId, doc.promotedById] });
      if (msg) {
        announced = true;
        doc = await Promotion.findByIdAndUpdate(doc._id, { $set: { announcementMessageId: msg.id } }, { new: true });
      }
    } catch (e) { console.error('[Promotions] announcement failed:', e.message); }
    await sendDM(doc.discordId, { components: [container] }).catch(() => null);

    await writeAudit(req.userId, 'promotion.create', 'infraction', doc._id.toString(), { discordId: doc.discordId, from: doc.oldRankName, to: doc.newRankName });
    res.status(201).json({ success: true, promotion: doc, announced });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── QUOTAS ───
app.get('/api/management/quotas', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const period = req.query.period || 'weekly';
    const now = new Date();
    const periodStart = new Date(now);
    if (period === 'weekly') {
      periodStart.setDate(now.getDate() - now.getDay());
      periodStart.setHours(0, 0, 0, 0);
    } else if (period === 'monthly') {
      periodStart.setDate(1); periodStart.setHours(0, 0, 0, 0);
    } else {
      periodStart.setHours(0, 0, 0, 0);
    }
    const agg = await Shift.aggregate([
      { $match: { guildId: GUILD_ID, status: 'ended', startedAt: { $gte: periodStart } } },
      { $group: { _id: '$discordId', totalMs: { $sum: '$durationMs' }, shifts: { $sum: 1 } } },
    ]);
    const overrides = await Quota.find({ guildId: GUILD_ID }).catch(() => []);
    const byId = Object.fromEntries(overrides.map(q => [q.discordId, q]));
    const result = agg.map(s => {
      const q = byId[s._id];
      const target = q?.targetMinutes ?? 120;
      const completed = Math.floor((s.totalMs || 0) / 60000);
      return {
        discordId: s._id, shifts: s.shifts, completedMinutes: completed, targetMinutes: target,
        percent: target > 0 ? Math.min(100, Math.round((completed / target) * 100)) : 0,
      };
    }).sort((a, b) => b.completedMinutes - a.completedMinutes);
    res.json({ period, periodStart, quotas: result });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.patch('/api/management/quotas/:discordId', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const { targetMinutes } = req.body;
    if (typeof targetMinutes !== 'number' || targetMinutes < 0) return res.status(400).json({ error: 'targetMinutes required' });
    const doc = await Quota.findOneAndUpdate(
      { guildId: GUILD_ID, discordId: req.params.discordId },
      { $set: { targetMinutes, updatedAt: new Date(), updatedBy: req.userId } },
      { upsert: true, new: true }
    );
    await writeAudit(req.userId, 'quota.update', 'quota', req.params.discordId, { targetMinutes });
    res.json({ success: true, quota: doc });
  } catch (err) { res.status(500).json({ error: err.message }); }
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

// ─── STAFF REQUEST (dashboard "Request Staff Help" button — route was missing, always 404) ───
app.post('/api/staff/request', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const staffOnDuty = await Shift.countDocuments({ guildId: GUILD_ID, status: 'active' });
    let playerCount = null;
    try { playerCount = (await fetchErlcStatus()).players; } catch {}
    const doc = await StaffRequest.create({
      guildId: GUILD_ID, discordId: req.userId, type: 'manual', playerCount, staffOnDuty, createdAt: new Date(),
    }).catch(() => null);
    const sent = await sendChannelMessage(CH.STAFF_REQUEST, {
      components: [C.staffRequestContainer({
        type: 'manual', initiatorId: req.userId, playerCount: playerCount ?? '—',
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
  const alerts = await WatchdogAlert.find({ status: 'pending' }).sort({ createdAt: -1 }).limit(10);
  res.json(alerts);
});

// Kick / Ban / Dismiss a watchdog alert (route was missing — buttons always failed)
app.post('/api/watchdog/:id/action', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const action = req.body?.action;
    if (!['kick', 'ban', 'dismiss'].includes(action)) return res.status(400).json({ error: 'Invalid action' });
    const alert = await WatchdogAlert.findById(req.params.id).catch(() => null);
    if (!alert) return res.status(404).json({ error: 'Alert not found' });
    if (alert.status && !['pending', 'open'].includes(alert.status)) return res.status(400).json({ error: `Alert already ${alert.status}` });
    if (action === 'kick' || action === 'ban') {
      const ok = await sendErlcCommand(`:${action} ${alert.targetUsername}`);
      if (!ok) return res.status(502).json({ error: `ER:LC rejected the ${action}; alert left pending` });
    }
    alert.status = action === 'dismiss' ? 'dismissed' : 'actioned';
    alert.actionTaken = action;
    alert.actionBy = req.userId;
    alert.actedAt = new Date();
    await alert.save();
    await writeAudit(req.userId, 'watchdog.action', 'watchdog', alert._id.toString(), { action, targetUsername: alert.targetUsername });
    res.json({ success: true, alert });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/', (req, res) => res.json({ message: 'ASRP API Live' }));

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => console.log(`🚀 API running on port ${PORT}`));