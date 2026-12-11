const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const crypto = require('crypto');
const { requireRole, getUserRole, getRoleFromMember } = require('./middleware/auth');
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
const Infraction = mongoose.model('Infraction', new mongoose.Schema({}, { strict: false }));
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
  if (!role) return res.status(403).json({ error: 'Not staff', discordId: me.id });
  res.json({ role, discordId: me.id, username: me.username });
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
  if (!role) return res.status(403).json({ error: 'Not staff' });
  const pref = await UserPreference.findOne({ discordId: me.id }).lean().catch(() => null);
  res.json(pref || { discordId: me.id, timezone: null, preferredName: '', afkDefault: '', activeStart: 10, activeEnd: 22 });
});

app.put('/api/me/preferences', async (req, res) => {
  const me = await getBearerDiscordUser(req);
  if (!me) return res.status(401).json({ error: 'No token' });
  const role = await getUserRole(me.id);
  if (!role) return res.status(403).json({ error: 'Not staff' });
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
    const role = await getUserRole(me.id);
    if (!role) return res.status(403).json({ error: 'Not staff' });
    const token = require('jsonwebtoken').sign({ sub: me.id, role }, process.env.JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, role, discordId: me.id });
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
      timezone: { total: staffRows.length, hourlyCounts, bestWindow, byTimezone, staff: staffRows },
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

// ─── MANAGEMENT OVERVIEW ───
app.get('/api/management/overview', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const [openTickets, onDuty, onBreak, pendingLOA, pendingBOLO, activeInfractions] = await Promise.all([
      Ticket.countDocuments({ guildId: GUILD_ID, status: { $in: ['open', 'claimed', 'pending'] } }),
      Shift.countDocuments({ guildId: GUILD_ID, status: 'active' }),
      Shift.countDocuments({ guildId: GUILD_ID, status: 'break' }),
      LeaveOfAbsence.countDocuments({ guildId: GUILD_ID, status: 'pending' }),
      ErlcPunishment.countDocuments({ guildId: GUILD_ID, type: 'bolo', status: 'pending' }),
      Infraction.countDocuments({ guildId: GUILD_ID, status: 'open' }),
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

// ─── INFRACTIONS ───
app.get('/api/management/infractions', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const { type, staffId, status, q } = req.query;
    const filter = { guildId: GUILD_ID };
    if (type) filter.type = type;
    if (staffId) filter.staffId = staffId;
    if (status) filter.status = status;
    if (q) filter.$or = [{ staffName: new RegExp(escapeRegExp(q), 'i') }, { reason: new RegExp(escapeRegExp(q), 'i') }];
    const rows = await Infraction.find(filter).sort({ createdAt: -1 }).limit(200);
    res.json(rows);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/management/infractions', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const { staffId, staffName, type, reason, evidenceUrls, severity } = req.body;
    if (!staffId || !type || !reason) return res.status(400).json({ error: 'staffId, type, reason required' });
    const doc = await Infraction.create({
      guildId: GUILD_ID, staffId, staffName: staffName || null, type, reason,
      evidenceUrls: Array.isArray(evidenceUrls) ? evidenceUrls : [],
      severity: severity || 'low', status: 'open', issuedBy: req.userId, createdAt: new Date(),
    });
    await writeAudit(req.userId, 'infraction.create', 'infraction', doc._id.toString(), { staffId, type, severity: doc.severity });
    res.status(201).json({ success: true, infraction: doc });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.patch('/api/management/infractions/:id', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    // Whitelist editable fields — spreading req.body let callers overwrite
    // guildId / staffId / arbitrary fields (mass assignment).
    const ALLOWED = ['type', 'reason', 'severity', 'status', 'evidenceUrls', 'staffName'];
    const updates = { updatedAt: new Date() };
    for (const k of ALLOWED) if (req.body[k] !== undefined) updates[k] = req.body[k];
    const doc = await Infraction.findByIdAndUpdate(req.params.id, { $set: updates }, { new: true });
    if (!doc) return res.status(404).json({ error: 'Not found' });
    await writeAudit(req.userId, 'infraction.update', 'infraction', doc._id.toString(), req.body);
    res.json({ success: true, infraction: doc });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.delete('/api/management/infractions/:id', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    await Infraction.findByIdAndUpdate(req.params.id, { $set: { status: 'archived', deletedAt: new Date(), deletedBy: req.userId } });
    await writeAudit(req.userId, 'infraction.archive', 'infraction', req.params.id);
    res.json({ success: true });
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