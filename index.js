const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const { requireRole } = require('./middleware/auth');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json());

mongoose.connect(process.env.MONGO_URI)
  .then(() => console.log('✅ Connected to MongoDB'))
  .catch(err => console.error('❌ MongoDB error:', err));

const WatchdogAlert = mongoose.model('WatchdogAlert', new mongoose.Schema({}, { strict: false }));
const Shift = mongoose.model('Shift', new mongoose.Schema({}, { strict: false }));
const DailyStats = mongoose.model('DailyStats', new mongoose.Schema({}, { strict: false }));
const ModCase = mongoose.model('ModCase', new mongoose.Schema({}, { strict: false }));
const StaffRequest = mongoose.model('StaffRequest', new mongoose.Schema({}, { strict: false }));
const ApplicationSubmission = mongoose.model('ApplicationSubmission', new mongoose.Schema({}, { strict: false }));

const ERLC_API_KEY = process.env.ERLC_API_KEY;

async function sendErlcCommand(command) {
  if (!ERLC_API_KEY) return false;
  try {
    const res = await fetch('https://api.erlc.gg/v2/server/command', {
      method: 'POST',
      headers: { 'server-key': ERLC_API_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({ command })
    });
    return res.ok;
  } catch (e) { return false; }
}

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

app.post('/api/watchdog/:id/action', async (req, res) => {
  const alert = await WatchdogAlert.findById(req.params.id);
  if (!alert) return res.status(404).json({ error: 'Alert not found' });
  if (req.body.action === 'dismiss') {
    alert.status = 'dismissed'; await alert.save(); return res.json({ success: true });
  }
  const success = await sendErlcCommand(`:${req.body.action} ${alert.targetUsername} ${alert.aiReason}`);
  if (success) { alert.status = 'actioned'; await alert.save(); return res.json({ success: true }); }
  res.status(500).json({ error: 'Failed' });
});

app.get('/api/erlc/stats', async (req, res) => {
  const r = await fetch('https://api.erlc.gg/v2/server?Players=true&Queue=true&Staff=true', { headers: { 'server-key': ERLC_API_KEY } });
  const data = await r.json();
  res.json({ players: data.Players?.length || 0, queue: data.Queue?.length || 0, staff: data.Staff?.length || 0, maxPlayers: data.MaxPlayers || 40, joinKey: data.JoinKey || 'N/A' });
});

app.post('/api/admin/session/start', requireRole(['ownership', 'management']), async (req, res) => {
  res.json({ success: await sendErlcCommand(':hint Session Starting! Join now!') });
});

app.post('/api/admin/session/shutdown', requireRole(['ownership', 'management']), async (req, res) => {
  res.json({ success: await sendErlcCommand(':shutdown') });
});

app.get('/api/admin/stats', requireRole(['ownership', 'management']), async (req, res) => {
  const activeShifts = await Shift.countDocuments({ status: { $in: ['active', 'break'] } });
  const pendingApps = await ApplicationSubmission.countDocuments({ status: 'pending' });
  res.json({ activeShifts, pendingApps, members: 27 });
});

app.post('/api/moderation/ban', requireRole(['ownership', 'management', 'internal_affairs', 'administration']), async (req, res) => {
  await ModCase.create({ userId: req.body.targetId, moderatorId: req.userId, action: 'ban', reason: req.body.reason, timestamp: new Date() });
  res.json({ success: true });
});

app.post('/api/moderation/light', requireRole(['ownership', 'management', 'internal_affairs', 'administration', 'moderation']), async (req, res) => {
  await ModCase.create({ userId: req.body.targetId, moderatorId: req.userId, action: req.body.action, reason: req.body.reason, timestamp: new Date() });
  res.json({ success: true });
});

app.post('/api/staff/shift/start', requireRole(['ownership', 'management', 'internal_affairs', 'administration', 'moderation']), async (req, res) => {
  const active = await Shift.findOne({ userId: req.userId, status: { $in: ['active', 'break'] } });
  if (active) return res.status(400).json({ error: 'Schicht läuft bereits' });
  const shift = await Shift.create({ userId: req.userId, startTime: new Date(), status: 'active' });
  res.status(201).json(shift);
});

app.post('/api/staff/shift/end', requireRole(['ownership', 'management', 'internal_affairs', 'administration', 'moderation']), async (req, res) => {
  const shift = await Shift.findOne({ userId: req.userId, status: { $in: ['active', 'break'] } });
  if (!shift) return res.status(400).json({ error: 'Keine aktive Schicht' });
  shift.status = 'ended'; shift.endTime = new Date(); await shift.save();
  res.json({ success: true });
});

app.post('/api/staff/request', requireRole(['ownership', 'management', 'internal_affairs', 'administration', 'moderation']), async (req, res) => {
  await StaffRequest.create({ userId: req.userId, reason: req.body.reason, robloxUsername: req.body.robloxUsername, status: 'pending', timestamp: new Date() });
  res.json({ success: true });
});

const PORT = process.env.PORT || 3000;
const crypto = require('crypto');

// ER:LC API Helper (nutzt dieselbe Logik wie utils/erlc.js vom Bot)
async function getErlcPlayers() {
  try {
    const res = await fetch('https://api.erlc.gg/v2/server?Players=true', {
      headers: { 'server-key': process.env.ERLC_API_KEY }
    });
    if (!res.ok) throw new Error('ER:LC API error');
    const data = await res.json();
    return data.Players || []; // Format: ["Username:RobloxId", ...]
  } catch (err) {
    throw err;
  }
}

// ─── ER:LC PLAYERS LIST ───
app.get('/api/erlc/players', requireRole(['ownership', 'management', 'internal_affairs', 'administration', 'moderation']), async (req, res) => {
  try {
    const players = await getErlcPlayers();
    const parsed = players.map(p => {
      const [username, robloxId] = (p || '').split(':');
      return { username: username || p, robloxId: robloxId || null };
    });
    res.json({ players: parsed, total: parsed.length });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch ER:LC players' });
  }
});

// ─── ER:LC PUNISHMENT EXECUTE ───
app.post('/api/erlc/punish', requireRole(['ownership', 'management', 'internal_affairs', 'administration', 'moderation']), async (req, res) => {
  try {
    const { targetUsername, action, reason } = req.body;
    const command = action === 'ban' ? `:ban ${targetUsername} ${reason}` :
                    action === 'kick' ? `:kick ${targetUsername} ${reason}` :
                    `:warn ${targetUsername} ${reason}`;
    
    const apiRes = await fetch('https://api.erlc.gg/v2/server/command', {
      method: 'POST',
      headers: { 'server-key': process.env.ERLC_API_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({ command })
    });
    
    if (!apiRes.ok) {
      const errData = await apiRes.json().catch(() => ({}));
      return res.status(500).json({ error: errData.message || 'ER:LC command failed' });
    }

    // Log in DB (exakt wie ErlcPunishment Schema vom Bot)
    const punishment = await mongoose.model('ErlcPunishment').create({
      punishmentId: crypto.randomUUID(),
      guildId: process.env.DISCORD_GUILD_ID,
      type: action === 'warn' ? 'warning' : action,
      robloxUsername: targetUsername,
      robloxId: null,
      reason,
      loggedByUsername: 'Dashboard',
      loggedById: req.userId,
      status: 'active',
      timestamp: new Date()
    });

    res.json({ success: true, punishment });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── ER:LC PUNISHMENT LOGS ───
app.get('/api/erlc/punishments', requireRole(['ownership', 'management', 'internal_affairs', 'administration', 'moderation']), async (req, res) => {
  try {
    const logs = await mongoose.model('ErlcPunishment')
      .find()
      .sort({ timestamp: -1 })
      .limit(100);
    res.json(logs);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── ER:LC PUNISHMENT EDIT (wie Melonly) ───
app.patch('/api/erlc/punishments/:id', requireRole(['ownership', 'management', 'internal_affairs', 'administration']), async (req, res) => {
  try {
    const { reason, status, type } = req.body;
    const update = {};
    if (reason !== undefined) update.reason = reason;
    if (status !== undefined) update.status = status;
    if (type !== undefined) update.type = type;
    if (status === 'cleared') {
      update.clearedBy = req.userId;
      update.clearedAt = new Date();
    }

    const punishment = await mongoose.model('ErlcPunishment')
      .findByIdAndUpdate(req.params.id, update, { new: true });
    
    if (!punishment) return res.status(404).json({ error: 'Not found' });
    res.json({ success: true, punishment });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── ER:LC BOLO CREATE ───
app.post('/api/erlc/bolo', requireRole(['ownership', 'management', 'internal_affairs', 'administration', 'moderation']), async (req, res) => {
  try {
    const { targetUsername, reason } = req.body;
    const bolo = await mongoose.model('ErlcPunishment').create({
      punishmentId: crypto.randomUUID(),
      guildId: process.env.DISCORD_GUILD_ID,
      type: 'bolo',
      robloxUsername: targetUsername,
      reason,
      loggedByUsername: 'Dashboard',
      loggedById: req.userId,
      status: 'pending',
      timestamp: new Date()
    });
    res.status(201).json({ success: true, bolo });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── ER:LC BOLO APPROVE/DENY ───
app.patch('/api/erlc/bolo/:id/decision', requireRole(['ownership', 'management', 'internal_affairs', 'administration']), async (req, res) => {
  try {
    const { decision } = req.body; // 'approved' oder 'denied'
    if (!['approved', 'denied'].includes(decision)) {
      return res.status(400).json({ error: 'Invalid decision' });
    }

    const bolo = await mongoose.model('ErlcPunishment').findById(req.params.id);
    if (!bolo || bolo.type !== 'bolo') return res.status(404).json({ error: 'BOLO not found' });

    bolo.status = decision;
    bolo.discordApproverId = req.userId;
    await bolo.save();

    // Wenn genehmigt → Ban ausführen
    if (decision === 'approved') {
      await fetch('https://api.erlc.gg/v2/server/command', {
        method: 'POST',
        headers: { 'server-key': process.env.ERLC_API_KEY, 'Content-Type': 'application/json' },
        body: JSON.stringify({ command: `:ban ${bolo.robloxUsername} BOLO Approved: ${bolo.reason}` })
      });
    }

    res.json({ success: true, bolo });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── SHIFT: GET OWN SHIFT ───
app.get('/api/staff/shift/me', requireRole(['ownership', 'management', 'internal_affairs', 'administration', 'moderation']), async (req, res) => {
  try {
    const shift = await mongoose.model('Shift').findOne({
      guildId: process.env.DISCORD_GUILD_ID,
      discordId: req.userId,
      status: { $in: ['active', 'break'] }
    });
    res.json({ shift });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── SHIFT: START ───
app.post('/api/staff/shift/start', requireRole(['ownership', 'management', 'internal_affairs', 'administration', 'moderation']), async (req, res) => {
  try {
    const active = await mongoose.model('Shift').findOne({
      guildId: process.env.DISCORD_GUILD_ID,
      discordId: req.userId,
      status: { $in: ['active', 'break'] }
    });
    if (active) return res.status(400).json({ error: 'Already on shift' });

    const shift = await mongoose.model('Shift').create({
      guildId: process.env.DISCORD_GUILD_ID,
      discordId: req.userId,
      status: 'active',
      startedAt: new Date(),
      source: 'dashboard'
    });
    res.status(201).json({ success: true, shift });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── SHIFT: PAUSE ───
app.post('/api/staff/shift/pause', requireRole(['ownership', 'management', 'internal_affairs', 'administration', 'moderation']), async (req, res) => {
  try {
    const shift = await mongoose.model('Shift').findOne({
      guildId: process.env.DISCORD_GUILD_ID,
      discordId: req.userId,
      status: 'active'
    });
    if (!shift) return res.status(400).json({ error: 'No active shift' });

    shift.status = 'break';
    shift.breakStartedAt = new Date();
    await shift.save();
    res.json({ success: true, shift });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── SHIFT: RESUME ───
app.post('/api/staff/shift/resume', requireRole(['ownership', 'management', 'internal_affairs', 'administration', 'moderation']), async (req, res) => {
  try {
    const shift = await mongoose.model('Shift').findOne({
      guildId: process.env.DISCORD_GUILD_ID,
      discordId: req.userId,
      status: 'break'
    });
    if (!shift) return res.status(400).json({ error: 'Not on break' });

    const now = new Date();
    shift.totalBreakMs = (shift.totalBreakMs || 0) + (now.getTime() - shift.breakStartedAt.getTime());
    shift.breakStartedAt = null;
    shift.status = 'active';
    await shift.save();
    res.json({ success: true, shift });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── SHIFT: END (eigene) ───
app.post('/api/staff/shift/end', requireRole(['ownership', 'management', 'internal_affairs', 'administration', 'moderation']), async (req, res) => {
  try {
    const shift = await mongoose.model('Shift').findOne({
      guildId: process.env.DISCORD_GUILD_ID,
      discordId: req.userId,
      status: { $in: ['active', 'break'] }
    });
    if (!shift) return res.status(400).json({ error: 'No active shift' });

    const now = new Date();
    if (shift.status === 'break') {
      shift.totalBreakMs = (shift.totalBreakMs || 0) + (now.getTime() - shift.breakStartedAt.getTime());
    }
    shift.status = 'ended';
    shift.endedAt = now;
    shift.durationMs = Math.max(0, (now.getTime() - shift.startedAt.getTime()) - (shift.totalBreakMs || 0));
    await shift.save();
    res.json({ success: true, shift });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── SHIFT: ADMIN FORCE END ───
app.post('/api/admin/shifts/:id/force-end', requireRole(['ownership', 'management']), async (req, res) => {
  try {
    const shift = await mongoose.model('Shift').findById(req.params.id);
    if (!shift || !['active', 'break'].includes(shift.status)) {
      return res.status(404).json({ error: 'Shift not found or already ended' });
    }

    const now = new Date();
    if (shift.status === 'break') {
      shift.totalBreakMs = (shift.totalBreakMs || 0) + (now.getTime() - shift.breakStartedAt.getTime());
    }
    shift.status = 'ended';
    shift.endedAt = now;
    shift.durationMs = Math.max(0, (now.getTime() - shift.startedAt.getTime()) - (shift.totalBreakMs || 0));
    shift.source = 'admin_force_end';
    shift.adjustedBy = req.userId;
    shift.adjustedReason = req.body.reason || 'Force ended via Dashboard';
    await shift.save();
    res.json({ success: true, shift });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── SHIFT: WEEKLY STATS ───
app.get('/api/staff/shift/weekly', requireRole(['ownership', 'management', 'internal_affairs', 'administration', 'moderation']), async (req, res) => {
  try {
    const now = new Date();
    const day = now.getUTCDay();
    const diff = (day === 0 ? -6 : 1) - day;
    const weekStart = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + diff));
    const weekEnd = new Date(weekStart);
    weekEnd.setUTCDate(weekEnd.getUTCDate() + 7);

    const shifts = await mongoose.model('Shift').find({
      guildId: process.env.DISCORD_GUILD_ID,
      discordId: req.userId,
      startedAt: { $gte: weekStart, $lt: weekEnd }
    });

    let totalMs = 0;
    for (const s of shifts) {
      if (s.status === 'ended') {
        totalMs += s.durationMs || 0;
      } else {
        const elapsed = (Date.now() - s.startedAt.getTime()) - (s.totalBreakMs || 0);
        totalMs += Math.max(0, elapsed);
      }
    }

    const quotaMs = 2 * 60 * 60 * 1000; // 2 Stunden
    res.json({
      totalMs,
      quotaMs,
      percentage: Math.min(100, Math.round((totalMs / quotaMs) * 100)),
      shiftCount: shifts.length
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});app.listen(PORT, '0.0.0.0', () => console.log(`🚀 API running on port ${PORT}`));