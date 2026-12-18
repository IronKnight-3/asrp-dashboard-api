// Website blacklist: block users from the dashboard and let them appeal.
// - Public (signed-in) state/appeal routes power the blocked page.
// - The management routes are for the server owner and developers; the
//   appeals are listed in Web Control for whoever has action:webcontrol.
//
// A block applies regardless of the user's roles (even Ownership) - only the
// physical Discord server owner is exempt, and that is enforced in the
// webControlGate in index.js.
module.exports = function registerWebBlock(app, deps) {
  const { GUILD_ID, WebBlock, WebBlockAppeal, invalidateWebBlockCache, ACTIVE_BLOCK, requireRole, fetchDiscordUserById, writeAudit, getGuildOwnerId } = deps;

  const subFromToken = (req) => {
    const h = req.headers.authorization;
    if (!h?.startsWith('Bearer ')) return null;
    try { const d = require('jsonwebtoken').verify(h.split(' ')[1], process.env.JWT_SECRET); return d?.sub && d.type !== 'cad' ? d.sub : null; } catch { return null; }
  };

  // Public: is the signed-in user blocked? (drives the blocked page)
  app.get('/api/web-block/state', async (req, res) => {
    const sub = subFromToken(req);
    if (!sub) return res.json({ blocked: false });
    const row = await WebBlock.findOne({ guildId: GUILD_ID, discordId: sub, ...ACTIVE_BLOCK }).select('reason blockedAt').lean().catch(() => null);
    if (!row) return res.json({ blocked: false });
    const appeal = await WebBlockAppeal.findOne({ guildId: GUILD_ID, discordId: sub, status: 'pending' }).sort({ createdAt: -1 }).lean().catch(() => null);
    // Tell the blocked user once per block (not on every page load), in
    // Components V2 like the rest of the bot's DMs.
    try {
      const lastAt = row.dmSentAt ? new Date(row.dmSentAt).getTime() : 0;
      const blockedAt = row.blockedAt ? new Date(row.blockedAt).getTime() : 0;
      if (blockedAt && lastAt < blockedAt) {
        const C = require('../utils/components');
        const { sendDM } = require('../utils/discord');
        const lines = [
          'You have been blocked from the AKSRP website.',
          row.reason ? `**Reason:** ${row.reason}` : null,
          `**Case ID:** \`${row._id ? String(row._id).slice(0, 8) : 'N/A'}\``,
          appeal ? '**Pending appeal:** yes - the staff team is reviewing it.' : 'You can submit an appeal from the blocked page on the website.',
        ].filter(Boolean);
        const sent = await sendDM(sub, {
          components: [C.container(C.text('# Website Access Blocked'), C.separator(), C.text(lines.join('\n').slice(0, 3800)))],
        }).catch(() => null);
        if (sent) await WebBlock.updateOne({ _id: row._id }, { $set: { dmSentAt: new Date() } }).catch(() => null);
      }
    } catch (e) {
      console.error('[WebBlock] DM send failed:', e.message);
    }
    res.json({ blocked: true, reason: row.reason || null, blockedAt: row.blockedAt || null, pendingAppeal: !!appeal, appealId: appeal ? String(appeal._id) : null });
  });

  // Public: file an appeal (one pending at a time).
  app.post('/api/web-block/appeal', async (req, res) => {
    try {
      const sub = subFromToken(req);
      if (!sub) return res.status(401).json({ error: 'Sign in with Discord to appeal.' });
      const reason = String(req.body?.reason || '').trim();
      if (reason.length < 10) return res.status(400).json({ error: 'Please explain why you should be unblocked (at least 10 characters).' });
      if (reason.length > 2000) return res.status(400).json({ error: 'Your appeal is too long (max 2000 characters).' });
      if (!(await WebBlock.findOne({ guildId: GUILD_ID, discordId: sub, ...ACTIVE_BLOCK }).lean().catch(() => null))) return res.status(400).json({ error: 'You are not blocked from the website.' });
      if (await WebBlockAppeal.findOne({ guildId: GUILD_ID, discordId: sub, status: 'pending' }).lean().catch(() => null)) return res.status(409).json({ error: 'You already have an appeal waiting for review - wait for the decision first.' });
      const u = await fetchDiscordUserById(sub).catch(() => null);
      const doc = await WebBlockAppeal.create({ guildId: GUILD_ID, discordId: sub, discordUsername: u?.username || null, reason, status: 'pending', createdAt: new Date() });
      res.json({ success: true, appealId: String(doc._id) });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });

  // Management: list blocked users + appeals.
  app.get('/api/webcontrol/blocked', requireRole(['ownership']), async (req, res) => {
    const blocks = await WebBlock.find({ guildId: GUILD_ID, ...ACTIVE_BLOCK }).sort({ blockedAt: -1 }).limit(100).lean().catch(() => []);
    const appeals = await WebBlockAppeal.find({ guildId: GUILD_ID }).sort({ createdAt: -1 }).limit(50).lean().catch(() => []);
    const nameOf = async (id) => { const u = await fetchDiscordUserById(id).catch(() => null); return u ? { username: u.username, globalName: u.global_name || null } : { username: null, globalName: null }; };
    res.json({
      blocked: await Promise.all(blocks.map(async (b) => ({ discordId: b.discordId, reason: b.reason || null, blockedAt: b.blockedAt || null, blockedBy: b.blockedBy || null, ...(await nameOf(b.discordId)) }))),
      appeals: await Promise.all(appeals.map(async (a) => ({ id: String(a._id), discordId: a.discordId, username: a.discordUsername || (await nameOf(a.discordId)).username, reason: a.reason, status: a.status, createdAt: a.createdAt, decidedAt: a.decidedAt || null, decisionReason: a.decisionReason || null }))),
      pendingAppeals: appeals.filter((a) => a.status === 'pending').length,
    });
  });

  // Management: block / unblock. Anyone except the server owner can be
  // blocked - roles (including Ownership) do not exempt a user.
  app.post('/api/webcontrol/blocked', requireRole(['ownership']), async (req, res) => {
    try {
      const discordId = String(req.body?.discordId || '').trim();
      if (!/^\d{17,20}$/.test(discordId)) return res.status(400).json({ error: 'Enter a valid Discord user ID.' });
      const ownerId = await getGuildOwnerId().catch(() => null);
      if (ownerId && discordId === ownerId) return res.status(400).json({ error: 'The Discord server owner cannot be blocked - they always have access.' });
      if (discordId === String(req.userId)) return res.status(400).json({ error: 'You cannot block yourself.' });
      const reason = String(req.body?.reason || '').trim().slice(0, 500) || null;
      await WebBlock.updateOne(
        { guildId: GUILD_ID, discordId },
        { $set: { guildId: GUILD_ID, discordId, reason, blockedBy: req.userId, blockedAt: new Date() }, $unset: { removedAt: '', removedBy: '' } },
        { upsert: true },
      );
      invalidateWebBlockCache();
      await writeAudit(req.userId, 'webcontrol.block.add', 'web_user', discordId, { reason }).catch(() => {});
      res.json({ success: true });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });
  app.delete('/api/webcontrol/blocked/:discordId', requireRole(['ownership']), async (req, res) => {
    try {
      const discordId = String(req.params.discordId || '').trim();
      await WebBlock.updateOne({ guildId: GUILD_ID, discordId, ...ACTIVE_BLOCK }, { $set: { removedAt: new Date(), removedBy: req.userId } });
      invalidateWebBlockCache();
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
      if (decision === 'approved') {
        await WebBlock.updateOne({ guildId: GUILD_ID, discordId: appeal.discordId, ...ACTIVE_BLOCK }, { $set: { removedAt: new Date(), removedBy: req.userId } });
        invalidateWebBlockCache();
      }
      await writeAudit(req.userId, `webcontrol.block.appeal.${decision}`, 'web_user', appeal.discordId, {}).catch(() => {});
      res.json({ success: true });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });
};
