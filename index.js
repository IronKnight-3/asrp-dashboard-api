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
app.listen(PORT, '0.0.0.0', () => console.log(`🚀 API running on port ${PORT}`));