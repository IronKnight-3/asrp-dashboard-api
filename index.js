const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const crypto = require('crypto');
const { requireRole, getUserRole } = require('./middleware/auth');
const { sendChannelMessage, sendDM, addRole, removeRole } = require('./utils/discord');
const C = require('./utils/components');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json());

mongoose.connect(process.env.MONGO_URI)
  .then(() => console.log('✅ Connected to MongoDB'))
  .catch((err) => console.error('❌ MongoDB error:', err));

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

// Models
const ErlcPunishment = mongoose.model('ErlcPunishment', new mongoose.Schema({}, { strict: false }));
const Shift = mongoose.model('Shift', new mongoose.Schema({}, { strict: false }));
const LeaveOfAbsence = mongoose.model('LeaveOfAbsence', new mongoose.Schema({}, { strict: false }));
const StaffRequest = mongoose.model('StaffRequest', new mongoose.Schema({}, { strict: false }));
const Verification = mongoose.model('Verification', new mongoose.Schema({}, { strict: false }));
const SessionPanel = mongoose.model('SessionPanel', new mongoose.Schema({}, { strict: false }));
const WatchdogAlert = mongoose.model('WatchdogAlert', new mongoose.Schema({}, { strict: false }));

// ── Helpers ──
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

// ─── ROLE CHECK (frontend) ───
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

// ─── TOKEN EXCHANGE ───
app.post('/api/auth/exchange', async (req, res) => {
  const auth = req.headers.authorization;
  if (!auth?.startsWith('Bearer ')) return res.status(401).json({ error: 'No token' });
  const accessToken = auth.split(' ')[1];
  try {
    const meRes = await fetch(`${DISCORD_API}/users/@me`, {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    if (!meRes.ok) return res.status(401).json({ error: 'Invalid Discord token' });
    const me = await meRes.json();
    const role = await getUserRole(me.id);
    if (!role) return res.status(403).json({ error: 'Not staff' });
    const token = require('jsonwebtoken').sign({ sub: me.id, role }, process.env.JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, role, discordId: me.id });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── DASHBOARD STATS ───
app.get('/api/stats/dashboard', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    const discordRes = await fetch(`${DISCORD_API}/guilds/${GUILD_ID}`, {
      headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` },
    });
    const guild = await discordRes.json();
    const activeShifts = await Shift.countDocuments({ guildId: GUILD_ID, status: { $in: ['active', 'break'] } });
    const today = new Date(); today.setHours(0, 0, 0, 0);
    const todayPunishments = await ErlcPunishment.countDocuments({ guildId: GUILD_ID, timestamp: { $gte: today } });
    const onlineStaff = await Shift.countDocuments({ guildId: GUILD_ID, status: 'active' });
    res.json({ memberCount: guild.member_count || 0, activeShifts, todayPunishments, onlineStaff, serverName: guild.name });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ─── SHIFT ───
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
  await addRole(req.userId, ROLES.ON_DUTY, 'Shift started via Dashboard');
  await removeRole(req.userId, ROLES.ON_BREAK, 'Shift started via Dashboard');
  await sendChannelMessage(CH.SHIFT_LOG, {
    components: [C.shiftLogContainer(req.userId, 'start', ['> **Source:** Dashboard'])],
  });
  res.status(201).json({ success: true, shift });
});

app.post('/api/staff/shift/pause', requireRole(STAFF_ROLES), async (req, res) => {
  const shift = await Shift.findOne({ guildId: GUILD_ID, discordId: req.userId, status: 'active' });
  if (!shift) return res.status(400).json({ error: 'No active shift' });
  shift.status = 'break'; shift.breakStartedAt = new Date(); await shift.save();
  await addRole(req.userId, ROLES.ON_BREAK, 'Shift break via Dashboard');
  await removeRole(req.userId, ROLES.ON_DUTY, 'Shift break via Dashboard');
  await sendChannelMessage(CH.SHIFT_LOG, { components: [C.shiftLogContainer(req.userId, 'break')] });
  res.json({ success: true, shift });
});

app.post('/api/staff/shift/resume', requireRole(STAFF_ROLES), async (req, res) => {
  const shift = await Shift.findOne({ guildId: GUILD_ID, discordId: req.userId, status: 'break' });
  if (!shift) return res.status(400).json({ error: 'Not on break' });
  shift.totalBreakMs = (shift.totalBreakMs || 0) + (Date.now() - shift.breakStartedAt.getTime());
  shift.breakStartedAt = null; shift.status = 'active'; await shift.save();
  await addRole(req.userId, ROLES.ON_DUTY, 'Shift resumed via Dashboard');
  await removeRole(req.userId, ROLES.ON_BREAK, 'Shift resumed via Dashboard');
  await sendChannelMessage(CH.SHIFT_LOG, { components: [C.shiftLogContainer(req.userId, 'resume')] });
  res.json({ success: true, shift });
});

app.post('/api/staff/shift/end', requireRole(STAFF_ROLES), async (req, res) => {
  const shift = await Shift.findOne({ guildId: GUILD_ID, discordId: req.userId, status: { $in: ['active', 'break'] } });
  if (!shift) return res.status(400).json({ error: 'No active shift' });
  const now = new Date();
  if (shift.status === 'break') shift.totalBreakMs = (shift.totalBreakMs || 0) + (now.getTime() - shift.breakStartedAt.getTime());
  shift.status = 'ended'; shift.endedAt = now;
  shift.durationMs = Math.max(0, (now.getTime() - shift.startedAt.getTime()) - (shift.totalBreakMs || 0));
  await shift.save();
  await removeRole(req.userId, ROLES.ON_DUTY, 'Shift ended via Dashboard');
  await removeRole(req.userId, ROLES.ON_BREAK, 'Shift ended via Dashboard');
  const mins = Math.floor(shift.durationMs / 60000);
  const dur = mins >= 60 ? `${Math.floor(mins / 60)}h ${mins % 60}m` : `${mins}m`;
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

// ─── LOA REVIEW (Management+) ───
app.get('/api/management/loa/pending', requireRole(MGMT_ROLES), async (req, res) => {
  const loas = await LeaveOfAbsence.find({ guildId: GUILD_ID, status: 'pending' }).sort({ requestedAt: -1 });
  res.json(loas);
});

app.post('/api/management/loa/:id/approve', requireRole(MGMT_ROLES), async (req, res) => {
  const loa = await LeaveOfAbsence.findById(req.params.id).catch(() => null);
  if (!loa) return res.status(404).json({ error: 'LOA not found' });
  if (loa.status !== 'pending') return res.status(400).json({ error: `Already ${loa.status}` });
  loa.status = 'approved'; loa.reviewerId = req.userId; loa.reviewedAt = new Date(); await loa.save();
  await addRole(loa.discordId, ROLES.LOA, 'Approved LOA via Dashboard');
  await sendDM(loa.discordId, { components: [C.container(C.text(`# <a:checkmark:1482036290022015014> LOA Approved\nApproved by <@${req.userId}>.\n\n> **Starts:** <t:${Math.floor(loa.startsAt.getTime()/1000)}:F>\n> **Ends:** <t:${Math.floor(loa.endsAt.getTime()/1000)}:F>`))] });
  res.json({ success: true, loa });
});

app.post('/api/management/loa/:id/deny', requireRole(MGMT_ROLES), async (req, res) => {
  const loa = await LeaveOfAbsence.findById(req.params.id).catch(() => null);
  if (!loa) return res.status(404).json({ error: 'LOA not found' });
  if (loa.status !== 'pending') return res.status(400).json({ error: `Already ${loa.status}` });
  loa.status = 'denied'; loa.reviewerId = req.userId; loa.reviewedAt = new Date(); loa.denyReason = req.body.denyReason || null; await loa.save();
  await sendDM(loa.discordId, { components: [C.container(C.text(`# <a:xmark:1482372774684000306> LOA Denied\nDenied by <@${req.userId}>.${loa.denyReason ? `\n\n> **Reason:** ${loa.denyReason}` : ''}`))] });
  res.json({ success: true, loa });
});

// ─── STAFF REQUEST ───
app.post('/api/staff/request', requireRole(STAFF_ROLES), async (req, res) => {
  const last = await StaffRequest.findOne({ guildId: GUILD_ID }).sort({ timestamp: -1 });
  if (last && Date.now() - last.timestamp.getTime() < 15 * 60 * 1000) {
    return res.status(429).json({ error: 'cooldown', retryAt: new Date(last.timestamp.getTime() + 15 * 60 * 1000) });
  }
  let playerCount = 'Unknown';
  try {
    const info = await (await fetch('https://api.erlc.gg/v2/server', { headers: { 'server-key': ERLC_API_KEY } })).json();
    playerCount = info?.CurrentPlayers ?? 'Unknown';
  } catch {}
  const staffOnDuty = await Shift.countDocuments({ guildId: GUILD_ID, status: 'active' });
  const sent = await sendChannelMessage(CH.STAFF_REQUEST, {
    components: [C.staffRequestContainer({ type: 'manual', initiatorId: req.userId, playerCount, staffOnDuty, joinUrl: JOIN_URL, eligibleRoleId: ROLES.STAFF_ELIGIBLE })],
    mentionRoles: [ROLES.STAFF_ELIGIBLE], mentionUsers: [req.userId],
  });
  await StaffRequest.create({
    guildId: GUILD_ID, type: 'manual', initiatedById: req.userId, playerCount, staffOnDuty,
    messageId: sent?.id || null, channelId: sent?.channel_id || null, timestamp: new Date(),
  });
  res.json({ success: true });
});

// ─── ER:LC PUNISHMENTS ───
app.get('/api/erlc/punishments', requireRole(STAFF_ROLES), async (req, res) => {
  const logs = await ErlcPunishment.find({ guildId: GUILD_ID }).sort({ timestamp: -1 }).limit(100);
  res.json(logs);
});

app.post('/api/erlc/punish', requireRole(STAFF_ROLES), async (req, res) => {
  const { targetUsername, action, reason } = req.body;
  const type = action === 'warn' ? 'warning' : action;
  if (type === 'ban' && !BAN_ROLES.includes(req.userRole)) return res.status(403).json({ error: 'Only Administration+ can log bans' });
  const resolved = await resolveRobloxUsername(targetUsername);
  const robloxUsername = resolved?.name || targetUsername;
  const robloxId = resolved?.id || null;
  if (type === 'kick' || type === 'ban') {
    const ok = await sendErlcCommand(`:${type} ${robloxUsername} ${reason}`);
    if (!ok) return res.status(500).json({ error: `ER:LC rejected the ${type}` });
  }
  const doc = await ErlcPunishment.create({
    punishmentId: genPunishmentId(type), guildId: GUILD_ID, type, robloxUsername, robloxId, reason,
    loggedByUsername: 'Dashboard', loggedById: req.userId, status: 'active', timestamp: new Date(),
  });
  await sendChannelMessage(CH.ERLC_MOD_LOG, { components: [C.punishmentLogContainer(doc)] });
  if (type === 'warning') await sendInGamePm(robloxUsername, `You have been warned. Reason: ${reason}. Case ID: ${doc.punishmentId}.`);
  res.json({ success: true, doc });
});

app.post('/api/erlc/bolo', requireRole(STAFF_ROLES), async (req, res) => {
  const { targetUsername, reason } = req.body;
  const resolved = await resolveRobloxUsername(targetUsername);
  const robloxUsername = resolved?.name || targetUsername;
  const robloxId = resolved?.id || null;
  const existing = await ErlcPunishment.findOne({ guildId: GUILD_ID, type: 'bolo', status: 'pending', robloxUsername: new RegExp(`^${robloxUsername}$`, 'i') });
  if (existing) return res.status(400).json({ error: `A BOLO for ${robloxUsername} is already pending (${existing.punishmentId}).` });
  const doc = await ErlcPunishment.create({
    punishmentId: genPunishmentId('bolo'), guildId: GUILD_ID, type: 'bolo', robloxUsername, robloxId, reason,
    loggedByUsername: 'Dashboard', loggedById: req.userId, status: 'pending', timestamp: new Date(),
  });
  await sendChannelMessage(CH.ERLC_MOD_LOG, { components: [C.punishmentLogContainer(doc)] });
  await sendChannelMessage(CH.BOLO_LOG, { components: [C.boloApprovalContainer(doc, ROLES.BOLO_APPROVER)] });
  res.status(201).json({ success: true, doc });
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

// ─── SESSION (Management+) ───
app.get('/api/admin/session/status', requireRole(MGMT_ROLES), async (req, res) => {
  try {
    const d = await (await fetch('https://api.erlc.gg/v2/server?Players=true&Queue=true&Staff=true', { headers: { 'server-key': ERLC_API_KEY } })).json();
    const parse = (arr) => (arr || []).map((p) => { const [u, i] = (p || '').split(':'); return { username: u, robloxId: i }; });
    res.json({
      players: (d.Players || []).length, queue: (d.Queue || []).length, staff: (d.Staff || []).length,
      maxPlayers: d.MaxPlayers || 40, joinCode: d.JoinKey || 'N/A', isOnline: (d.Players || []).length > 0,
      playerList: parse(d.Players), queueList: parse(d.Queue),
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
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
      await removeRole(s.discordId, ROLES.ON_DUTY, 'Auto-end shift'); await removeRole(s.discordId, ROLES.ON_BREAK, 'Auto-end shift');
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

// ─── STAFF OVERVIEW (Management+) ───
app.get('/api/management/shifts/active', requireRole(MGMT_ROLES), async (req, res) => {
  const shifts = await Shift.find({ guildId: GUILD_ID, status: { $in: ['active', 'break'] } }).sort({ startedAt: -1 });
  res.json(shifts);
});

app.post('/api/management/shifts/:id/force-end', requireRole(MGMT_ROLES), async (req, res) => {
  const shift = await Shift.findById(req.params.id);
  if (!shift || !['active', 'break'].includes(shift.status)) return res.status(404).json({ error: 'Shift not found or ended' });
  const now = new Date();
  if (shift.status === 'break') shift.totalBreakMs = (shift.totalBreakMs || 0) + (now.getTime() - shift.breakStartedAt.getTime());
  shift.status = 'ended'; shift.endedAt = now;
  shift.durationMs = Math.max(0, (now.getTime() - shift.startedAt.getTime()) - (shift.totalBreakMs || 0));
  shift.source = 'admin_force_end'; shift.adjustedBy = req.userId; shift.adjustedReason = req.body.reason || 'Force ended via Dashboard';
  await shift.save();
  await removeRole(shift.discordId, ROLES.ON_DUTY, 'Force end'); await removeRole(shift.discordId, ROLES.ON_BREAK, 'Force end');
  await sendChannelMessage(CH.SHIFT_LOG, { components: [C.shiftLogContainer(shift.discordId, 'end', [`> **Duration:** ${Math.floor(shift.durationMs / 60000)}m`, `> (force-ended by <@${req.userId}>)`])] });
  res.json({ success: true, shift });
});

// ─── EXISTING ───
app.get('/', (req, res) => res.json({ message: 'ASRP API Live' }));
app.get('/api/watchdog', requireRole(STAFF_ROLES), async (req, res) => {
  const alerts = await WatchdogAlert.find({ status: 'pending' }).sort({ createdAt: -1 }).limit(10);
  res.json(alerts);
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => console.log(`🚀 API running on port ${PORT}`));