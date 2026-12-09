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

const ErlcPunishment = mongoose.model('ErlcPunishment', new mongoose.Schema({}, { strict: false }));
const Shift = mongoose.model('Shift', new mongoose.Schema({}, { strict: false }));
const LeaveOfAbsence = mongoose.model('LeaveOfAbsence', new mongoose.Schema({}, { strict: false }));
const StaffRequest = mongoose.model('StaffRequest', new mongoose.Schema({}, { strict: false }));
const Verification = mongoose.model('Verification', new mongoose.Schema({}, { strict: false }));
const SessionPanel = mongoose.model('SessionPanel', new mongoose.Schema({}, { strict: false }));
const WatchdogAlert = mongoose.model('WatchdogAlert', new mongoose.Schema({}, { strict: false }));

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

// ─── API ROUTES ───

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
  shift.totalBreakMs = (shift.totalBreakMs || 0) + (Date.now() - shift.breakStartedAt.getTime());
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
  if (shift.status === 'break') shift.totalBreakMs = (shift.totalBreakMs || 0) + (now.getTime() - shift.breakStartedAt.getTime());
  shift.status = 'ended'; shift.endedAt = now;
  shift.durationMs = Math.max(0, (now.getTime() - shift.startedAt.getTime()) - (shift.totalBreakMs || 0));
  await shift.save();
  
  await removeRole(req.userId, ROLES.ON_DUTY, 'Shift ended via Dashboard');
  await removeRole(req.userId, ROLES.ON_BREAK, 'Shift ended via Dashboard');
  
  // FIXED: Added seconds for shifts under 1 minute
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
      punishmentId: genPunishmentId(type), 
      guildId: GUILD_ID, 
      type, 
      robloxUsername, 
      robloxId, 
      reason,
      loggedByUsername: 'Dashboard', 
      loggedById: req.userId, 
      status: 'active', 
      timestamp: new Date(),
    });

    await sendChannelMessage(CH.ERLC_MOD_LOG, { components: [C.punishmentLogContainer(doc)] });
    
    if (type === 'warning') {
      await sendInGamePm(robloxUsername, `You have been warned. Reason: ${reason}. Case ID: ${doc.punishmentId}.`);
    }

    res.json({ success: true, doc });
  } catch (err) {
    console.error("Punish Error:", err);
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/erlc/punishments', requireRole(STAFF_ROLES), async (req, res) => {
  const logs = await ErlcPunishment.find({ guildId: GUILD_ID }).sort({ timestamp: -1 }).limit(100);
  res.json(logs);
});

// (Add the rest of your routes here: LOA, BOLO, Sessions, etc. I am leaving them out to save space, but they go here)

app.get('/api/watchdog', requireRole(STAFF_ROLES), async (req, res) => {
  const alerts = await WatchdogAlert.find({ status: 'pending' }).sort({ createdAt: -1 }).limit(10);
  res.json(alerts);
});

app.get('/', (req, res) => res.json({ message: 'ASRP API Live' }));

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => console.log(`🚀 API running on port ${PORT}`));