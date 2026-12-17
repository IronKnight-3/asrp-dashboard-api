// Website blacklist: block users from the dashboard and let them appeal.
// - Public (signed-in) state/appeal routes power the blocked page.
// - The management routes are for the server owner and developers; the
//   appeals are listed in Web Control for whoever has action:webcontrol.
module.exports = function registerWebBlock(app, deps) {
  const { GUILD_ID, WebBlock, WebBlockAppeal, getWebBlockedIds, requireServerOwner, requireRole, fetchDiscordUserById, writeAudit } = deps;

  // Public: is the signed-in user blocked? (drives the blocked page)
  app.get('/api/web-block/state', async (req, res) => {
    const h = req.headers.authorization;
    let sub = null;
    if (h?.startsWith('Bearer ')) {
      try { const d = require('jsonwebtoken').verify(h.split(' ')[1], process.env.JWT_SECRET); if (d?.sub && d.type !== 'cad') sub = d.sub; } catch {}
    }
    if (!sub) return res.json({ blocked: false });
    const row = await WebBlock.findOne({ guildId: GUILD_ID, discordId: sub, removedAt: null }).select('reason blockedAt').lean().catch(() => null);
    if (!row) return res.json({ blocked: false });
    const appeal = await WebBlockAppeal.findOne({ guildId: GUILD_ID, discordId: sub, status: 'pending' }).sort({ createdAt: -1 }).lean().catch(() => null);
    res.json({ blocked: true, reason: row.reason || null, blockedAt: row.blockedAt || null, pendingAppeal: !!appeal, appealId: appeal ? String(appeal._id) : null });
  });

  // Public: file an appeal (one pending at a time).
  app.post('/api/web-block/appeal', async (req, res) => {
    try {
      const h = req.headers.authorization;
      let sub = null;
      if (h?.startsWith('Bearer ')) {
        try { const d = require('jsonwebtoken').verify(h.split(' ')[1], process.env.JWT_SECRET); if (d?.sub && d.type !== 'cad') sub = d.sub; } catch {}
      }
      if (!sub) return res.status(401).json({ error: 'Sign in with Discord to appeal.' });
      const reason = String(req.body?.reason || '').trim();
      if (reason.length < 10) return res.status(400).json({ error: 'Please explain why you should be unblocked (at least 10 characters).' });
      if (reason.length > 2000) return res.status(400).json({ error: 'Your appeal is too long (max 2000 characters).' });
      const block = await WebBlock.findOne({ guildId: GUILD_ID, discordId: sub, removedAt: null }).lean().catch(() => null);
      if (!block) return res.status(400).json({ error: 'You are not blocked from the website.' });
      if (await WebBlockAppeal.findOne({ guildId: GUILD_ID, discordId: sub, status: 'pending' }).lean().catch(() => null)) return res.status(409).json({ error: 'You already have an appeal waiting for review - wait for the decision first.' });
      const u = await fetchDiscordUserById(sub).catch(() => null);
      const doc = await WebBlockAppeal.create({ guildId: GUILD_ID, discordId: sub, discordUsername: u?.username || null, reason, status: 'pending', createdAt: new Date() });
      res.json({ success: true, appealId: String(doc._id) });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });

  // Management: list blocked users + appeals (owner or developer with webcontrol access).
  app.get('/api/webcontrol/blocked', requireRole(['ownership']), async (req, res) => {
    const blocks = await WebBlock.find({ guildId: GUILD_ID, removedAt: null }).sort({ blockedAt: -1 }).limit(100).lean().catch(() => []);
    const appeals = await WebBlockAppeal.find({ guildId: GUILD_ID }).sort({ createdAt: -1 }).limit(50).lean().catch(() => []);
    const nameOf = async (id) => { const u = await fetchDiscordUserById(id).catch(() => null); return u ? { username: u.username, globalName: u.global_name || null } : { username: null, globalName: null }; };
    res.json({
      blocked: await Promise.all(blocks.map(async (b) => ({ discordId: b.discordId, reason: b.reason || null, blockedAt: b.blockedAt || null, blockedBy: b.blockedBy || null, ...(await nameOf(b.discordId)) }))),
      appeals: await Promise.all(appeals.map(async (a) => ({ id: String(a._id), discordId: a.discordId, username: a.discordUsername || (await nameOf(a.discordId)).username, reason: a.reason, status: a.status, createdAt: a.createdAt, decidedAt: a.decidedAt || null, decisionReason: a.decisionReason || null }))),
      pendingAppeals: appeals.filter((a) => a.status === 'pending').length,
    });
  });

  // Management: block / unblock.
  app.post('/api/webcontrol/blocked', requireRole(['ownership']), async (req, res) => {
    try {
      const discordId = String(req.body?.discordId || '').trim();
      if (!/^\d{17,20}$/.test(discordId)) return res.status(400).json({ error: 'Enter a valid Discord user ID.' });
      const ownerId = await deps.getGuildOwnerId().catch(() => null);
      if (ownerId && discordId === ownerId) return res.status(400).json({ error: 'The server owner cannot be blocked.' });
      const dev = await deps.isWebDeveloper(discordId).catch(() => false);
      if (dev) return res.status(400).json({ error: 'That user is a web developer - remove their developer access first in the developers list.' });
      const reason = String(req.body?.reason || '').trim().slice(0, 500) || null;
      await WebBlock.updateOne({ guildId: GUILD_ID, discordId }, { $set: { guildId: GUILD_ID, discordId, reason, blockedBy: req.userId, blockedAt: new Date(), removedAt: null } }, { upsert: true });
      await writeAudit(req.userId, 'webcontrol.block.add', 'web_user', discordId, { reason }).catch(() => {});
      res.json({ success: true });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });
  app.delete('/api/webcontrol/blocked/:discordId', requireRole(['ownership']), async (req, res) => {
    try {
      const discordId = String(req.params.discordId || '').trim();
      await WebBlock.updateOne({ guildId: GUILD_ID, discordId, removedAt: null }, { $set: { removedAt: new Date(), removedBy: req.userId } });
      await writeAudit(req.userId, 'webcontrol.block.remove', 'web_user', discordId, {}).catch(() => {});
      res.json({ success: true });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });

  // Management: decide an appeal. Approving unblocks the user.
  app.post('/api/webcontrol/blocked-appeals/:id/decide', requireRole(['ownership']), async (req, res) => {
    try {
      const decision = req.body?.decision === 'approve' ? 'approved' : req.body?.decision === 'deny' ? 'denied' : null;
      if (!decision) return res.status(400).json({ error: 'Decision must be approve or deny.' });
      const appeal = await WebBlockAppeal.findById(req.params.id).catch(() => null);
      if (!appeal) return res.status(404).json({ error: 'That appeal no longer exists.' });
      if (appeal.status !== 'pending') return res.status(400).json({ error: 'That appeal was already decided.' });
      appeal.status = decision; appeal.decidedBy = req.userId; appeal.decidedAt = new Date();
      appeal.decisionReason = String(req.body?.reason || '').trim().slice(0, 500) || null;
      await appeal.save();
      if (decision === 'approved') await WebBlock.updateOne({ guildId: GUILD_ID, discordId: appeal.discordId, removedAt: null }, { $set: { removedAt: new Date(), removedBy: req.userId } });
      await writeAudit(req.userId, `webcontrol.block.appeal.${decision}`, 'web_user', appeal.discordId, {}).catch(() => {});
      res.json({ success: true });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });
};
