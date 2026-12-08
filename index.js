const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const crypto = require('crypto');
const { requireRole, getUserRole } = require('./middleware/auth');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json());

mongoose.connect(process.env.MONGO_URI)
  .then(() => console.log('✅ Connected to MongoDB'))
  .catch(err => console.error('❌ MongoDB error:', err));

const DISCORD_API = 'https://discord.com/api/v10';
const GUILD_ID = process.env.DISCORD_GUILD_ID;
const BOT_TOKEN = process.env.DISCORD_BOT_TOKEN;
const ERLC_API_KEY = process.env.ERLC_API_KEY;

const STAFF_ROLES = ['moderation', 'administration', 'internal_affairs', 'management', 'ownership'];
const MGMT_ROLES = ['management', 'ownership'];
const ON_DUTY_ROLE_ID = '1459609014873620795';
const ON_BREAK_ROLE_ID = '1459609014873620794';

// Models
const WatchdogAlert = mongoose.model('WatchdogAlert', new mongoose.Schema({}, { strict: false }));
const Shift = mongoose.model('Shift', new mongoose.Schema({}, { strict: false }));
const DailyStats = mongoose.model('DailyStats', new mongoose.Schema({}, { strict: false }));
const ModCase = mongoose.model('ModCase', new mongoose.Schema({}, { strict: false }));
const StaffRequest = mongoose.model('StaffRequest', new mongoose.Schema({}, { strict: false }));
const ApplicationSubmission = mongoose.model('ApplicationSubmission', new mongoose.Schema({}, { strict: false }));
const LeaveOfAbsence = mongoose.model('LeaveOfAbsence', new mongoose.Schema({}, { strict: false }));
const Verification = mongoose.model('Verification', new mongoose.Schema({}, { strict: false }));
const SessionVote = mongoose.model('SessionVote', new mongoose.Schema({}, { strict: false }));
const SessionPanel = mongoose.model('SessionPanel', new mongoose.Schema({}, { strict: false }));

async function setGuildRole(discordId, roleId, add) {
  const method = add ? 'PUT' : 'DELETE';
  await fetch(`${DISCORD_API}/guilds/${GUILD_ID}/members/${discordId}/roles/${roleId}`, {
    method, headers: { Authorization: `Bot ${BOT_TOKEN}` }
  }).catch(() => null);
}

// ─── ROLE CHECK ───
app.get('/api/me/role', async (req, res) => {
  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith('Bearer ')) return res.status(401).json({ error: 'No token' });
  const accessToken = authHeader.split(' ')[1];
  const meRes = await fetch(`${DISCORD_API}/users/@me`, { headers: { Authorization: `Bearer ${accessToken}` } });
  if (!meRes.ok) return res.status(401).json({ error: 'Invalid token' });
  const me = await meRes.json();
  const role = await getUserRole(me.id);
  if (!role) return res.status(403).json({ error: 'Not staff', discordId: me.id });
  res.json({ role, discordId: me.id, username: me.username });
});

// ─── STAFF: SHIFT ───
app.get('/api/staff/shift/me', requireRole(STAFF_ROLES), async (req, res) => {
  const shift = await Shift.findOne({ guildId: GUILD_ID, discordId: req.userId, status: { $in: ['active', 'break'] } });
  res.json({ shift });
});

app.post('/api/staff/shift/start', requireRole(STAFF_ROLES), async (req, res) => {
  const active = await Shift.findOne({ guildId: GUILD_ID, discordId: req.userId, status: { $in: ['active', 'break'] } });
  if (active) return res.status(400).json({ error: 'Already on shift' });
  const verif = await Verification.findOne({ discordId: req.userId }).catch(() => null);
  const shift = await Shift.create({
    guildId: GUILD_ID, discordId: req.userId, status: 'active',
    startedAt: new Date(), source: 'dashboard', robloxId: verif?.robloxId || null
  });
  await setGuildRole(req.userId, ON_DUTY_ROLE_ID, true);
  await setGuildRole(req.userId, ON_BREAK_ROLE_ID, false);
  res.status(201).json({ success: true, shift });
});

app.post('/api/staff/shift/pause', requireRole(STAFF_ROLES), async (req, res) => {
  const shift = await Shift.findOne({ guildId: GUILD_ID, discordId: req.userId, status: 'active' });
  if (!shift) return res.status(400).json({ error: 'No active shift' });
  shift.status = 'break'; shift.breakStartedAt = new Date(); await shift.save();
  await setGuildRole(req.userId, ON_BREAK_ROLE_ID, true);
  await setGuildRole(req.userId, ON_DUTY_ROLE_ID, false);
  res.json({ success: true, shift });
});

app.post('/api/staff/shift/resume', requireRole(STAFF_ROLES), async (req, res) => {
  const shift = await Shift.findOne({ guildId: GUILD_ID, discordId: req.userId, status: 'break' });
  if (!shift) return res.status(400).json({ error: 'Not on break' });
  shift.totalBreakMs = (shift.totalBreakMs || 0) + (Date.now() - shift.breakStartedAt.getTime());
  shift.breakStartedAt = null; shift.status = 'active'; await shift.save();
  await setGuildRole(req.userId, ON_DUTY_ROLE_ID, true);
  await setGuildRole(req.userId, ON_BREAK_ROLE_ID, false);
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
  await setGuildRole(req.userId, ON_DUTY_ROLE_ID, false);
  await setGuildRole(req.userId, ON_BREAK_ROLE_ID, false);
  res.json({ success: true, shift });
});

// ─── STAFF: LOA ───
app.get('/api/staff/loa/me', requireRole(STAFF_ROLES), async (req, res) => {
  const loas = await LeaveOfAbsence.find({ guildId: GUILD_ID, discordId: req.userId }).sort({ createdAt: -1 });
  res.json(loas);
});
app.post('/api/staff/loa', requireRole(STAFF_ROLES), async (req, res) => {
  const { startDate, endDate, reason } = req.body;
  const loa = await LeaveOfAbsence.create({
    guildId: GUILD_ID, discordId: req.userId, startDate, endDate, reason,
    status: 'pending', createdAt: new Date()
  });
  res.status(201).json({ success: true, loa });
});

// ─── STAFF: REQUEST HELP ───
app.post('/api/staff/request', requireRole(STAFF_ROLES), async (req, res) => {
  const { reason, robloxUsername } = req.body;
  const r = await StaffRequest.create({
    guildId: GUILD_ID, discordId: req.userId, reason, robloxUsername,
    status: 'pending', timestamp: new Date()
  });
  res.status(201).json({ success: true, request: r });
});

// ─── ER:LC PUNISHMENTS ───
app.get('/api/erlc/punishments', requireRole(STAFF_ROLES), async (req, res) => {
  const logs = await mongoose.model('ErlcPunishment').find().sort({ timestamp: -1 }).limit(100);
  res.json(logs);
});
app.post('/api/erlc/punish', requireRole(STAFF_ROLES), async (req, res) => {
  const { targetUsername, action, reason } = req.body;
  const command = action === 'ban' ? `:ban ${targetUsername} ${reason}` : action === 'kick' ? `:kick ${targetUsername} ${reason}` : `:warn ${targetUsername} ${reason}`;
  const apiRes = await fetch('https://api.erlc.gg/v2/server/command', {
    method: 'POST', headers: { 'server-key': ERLC_API_KEY, 'Content-Type': 'application/json' }, body: JSON.stringify({ command })
  });
  if (!apiRes.ok) { const e = await apiRes.json().catch(() => ({})); return res.status(500).json({ error: e.message || 'ER:LC failed' }); }
  await mongoose.model('ErlcPunishment').create({
    punishmentId: crypto.randomUUID(), guildId: GUILD_ID, type: action === 'warn' ? 'warning' : action,
    robloxUsername: targetUsername, reason, loggedByUsername: 'Dashboard', loggedById: req.userId,
    status: 'active', timestamp: new Date()
  });
  res.json({ success: true });
});

// ─── SESSION (Management+) ───
app.get('/api/admin/session/status', requireRole(MGMT_ROLES), async (req, res) => {
  const r = await fetch('https://api.erlc.gg/v2/server?Players=true&Queue=true&Staff=true', { headers: { 'server-key': ERLC_API_KEY } });
  const d = await r.json();
  const parse = (arr) => (arr || []).map(p => { const [u, i] = (p || '').split(':'); return { username: u, robloxId: i }; });
  res.json({ players: (d.Players||[]).length, queue: (d.Queue||[]).length, staff: (d.Staff||[]).length,
    maxPlayers: d.MaxPlayers || 40, joinCode: d.JoinKey || 'N/A', isOnline: (d.Players||[]).length > 0,
    playerList: parse(d.Players), queueList: parse(d.Queue) });
});
app.post('/api/admin/session/start', requireRole(MGMT_ROLES), async (req, res) => {
  await fetch('https://api.erlc.gg/v2/server/command', { method:'POST', headers:{'server-key':ERLC_API_KEY,'Content-Type':'application/json'}, body: JSON.stringify({ command: ':hint Session Starting! Join now!' }) });
  await SessionPanel.findOneAndUpdate({ guildId: GUILD_ID }, { statusOverride: 'online', updatedAt: new Date() }, { upsert: true });
  res.json({ success: true });
});
app.post('/api/admin/session/shutdown', requireRole(MGMT_ROLES), async (req, res) => {
  await fetch('https://api.erlc.gg/v2/server/command', { method:'POST', headers:{'server-key':ERLC_API_KEY,'Content-Type':'application/json'}, body: JSON.stringify({ command: ':shutdown' }) });
  await SessionPanel.findOneAndUpdate({ guildId: GUILD_ID }, { statusOverride: 'offline', updatedAt: new Date() }, { upsert: true });
  res.json({ success: true });
});
app.post('/api/admin/session/boost', requireRole(MGMT_ROLES), async (req, res) => {
  await fetch('https://api.erlc.gg/v2/server/command', { method:'POST', headers:{'server-key':ERLC_API_KEY,'Content-Type':'application/json'}, body: JSON.stringify({ command: ':hint Low player count! Join to skip queue!' }) });
  res.json({ success: true });
});

// ─── EXISTING ROUTES ───
app.get('/', (req, res) => res.json({ message: 'ASRP API Live' }));
app.get('/api/stats', async (req, res) => {
  const stats = await DailyStats.findOne().sort({ dateString: -1 });
  const activeShifts = await Shift.countDocuments({ status: { $in: ['active', 'break'] } });
  const pendingAlerts = await WatchdogAlert.countDocuments({ status: 'pending' });
  res.json({ members: 27, activeShifts, pendingAlerts, messagesToday: stats ? stats.messages : 0 });
});
app.get('/api/watchdog', async (req, res) => {
  const alerts = await WatchdogAlert.find({ status: 'pending' }).sort({ createdAt: -1 }).limit(10);
  res.json(alerts);
});
app.get('/api/erlc/stats', async (req, res) => {
  const r = await fetch('https://api.erlc.gg/v2/server?Players=true&Queue=true&Staff=true', { headers: { 'server-key': ERLC_API_KEY } });
  const data = await r.json();
  res.json({ players: data.Players?.length || 0, queue: data.Queue?.length || 0, staff: data.Staff?.length || 0, maxPlayers: data.MaxPlayers || 40, joinKey: data.JoinKey || 'N/A' });
});

const PORT = process.env.PORT || 3000;
// ─── DASHBOARD STATS ───
app.get('/api/stats/dashboard', requireRole(STAFF_ROLES), async (req, res) => {
  try {
    // Discord Member Count
    const discordRes = await fetch(`${DISCORD_API}/guilds/${GUILD_ID}`, {
      headers: { Authorization: `Bot ${BOT_TOKEN}` }
    });
    const guildData = await discordRes.json();
    const memberCount = guildData.member_count || 0;

    // Active Shifts
    const activeShifts = await Shift.countDocuments({
      guildId: GUILD_ID,
      status: { $in: ['active', 'break'] }
    });

    // Pending Punishments (today)
    const today = new Date();
    today.setHours(0, 0, 0, 0);
    const todayPunishments = await mongoose.model('ErlcPunishment').countDocuments({
      guildId: GUILD_ID,
      timestamp: { $gte: today }
    });

    // Online Staff (approximate - check who has shift active)
    const onlineStaff = await Shift.countDocuments({
      guildId: GUILD_ID,
      status: 'active'
    });

    res.json({
      memberCount,
      activeShifts,
      todayPunishments,
      onlineStaff,
      serverName: guildData.name || 'ASRP'
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});app.listen(PORT, '0.0.0.0', () => console.log(`🚀 API running on port ${PORT}`));