// Developer ranks: named permission sets for web developers.
// Only the physical guild owner can manage them (owner password required
// for every change, same as adding a developer).
const crypto = require('crypto');
const { PERMISSIONS, PERMISSION_KEYS, RANK_PRESETS, DeveloperRank, WebDeveloper, invalidateWebDeveloperCache } = require('../middleware/auth');

// SHA-256 hex of a rank's owner-only password. Only the hash is stored.
const hashRankPassword = (pw) => crypto.createHash('sha256').update(String(pw)).digest('hex');

module.exports = function registerDeveloperRanks(app, deps) {
  const { GUILD_ID, requirePhysicalOwner, developerPasswordOk, writeAudit } = deps;

  app.get('/api/webcontrol/developer-ranks', requirePhysicalOwner, async (req, res) => {
    const ranks = await DeveloperRank.find({ guildId: GUILD_ID }).sort({ createdAt: 1 }).lean().catch(() => []);
    res.json({
      ranks: ranks.map((r) => ({ id: String(r._id), name: r.name, color: r.color || null, permissions: Array.isArray(r.permissions) ? r.permissions : [], ownerPasswordSet: !!r.ownerPasswordHash, createdAt: r.createdAt || null })),
      permissions: PERMISSIONS,
      presets: RANK_PRESETS,
    });
  });

  app.post('/api/webcontrol/developer-ranks', requirePhysicalOwner, async (req, res) => {
    try {
      if (!developerPasswordOk(req.body?.password)) return res.status(401).json({ error: 'Invalid owner password.' });
      const name = String(req.body?.name || '').trim().slice(0, 40);
      if (name.length < 2) return res.status(400).json({ error: 'Give the rank a name (at least 2 characters).' });
      if (await DeveloperRank.findOne({ guildId: GUILD_ID, name }).lean().catch(() => null)) return res.status(400).json({ error: 'A rank with that name already exists.' });
      const permissions = [...new Set((Array.isArray(req.body?.permissions) ? req.body.permissions : []).filter((p) => PERMISSION_KEYS.has(p)))];
      const rankPw = typeof req.body?.ownerPassword === 'string' ? req.body.ownerPassword : '';
      if (rankPw && rankPw.length < 4) return res.status(400).json({ error: 'The rank owner password needs at least 4 characters.' });
      const doc = await DeveloperRank.create({ guildId: GUILD_ID, name, color: String(req.body?.color || '').slice(0, 20) || null, permissions, ownerPasswordHash: rankPw ? hashRankPassword(rankPw) : null, createdBy: req.userId, createdAt: new Date() });
      await writeAudit(req.userId, 'webcontrol.rank.create', 'developer_rank', String(doc._id), { name, permissions, ownerPasswordSet: !!rankPw }).catch(() => {});
      res.json({ success: true, id: String(doc._id) });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });

  app.patch('/api/webcontrol/developer-ranks/:id', requirePhysicalOwner, async (req, res) => {
    try {
      if (!developerPasswordOk(req.body?.password)) return res.status(401).json({ error: 'Invalid owner password.' });
      const set = {};
      if (typeof req.body?.name === 'string') { const name = req.body.name.trim().slice(0, 40); if (name.length < 2) return res.status(400).json({ error: 'The rank name needs at least 2 characters.' }); set.name = name; }
      if (typeof req.body?.color === 'string') set.color = req.body.color.slice(0, 20) || null;
      if (Array.isArray(req.body?.permissions)) set.permissions = [...new Set(req.body.permissions.filter((p) => PERMISSION_KEYS.has(p)))];
      if (req.body?.clearOwnerPassword === true) set.ownerPasswordHash = null;
      else if (typeof req.body?.ownerPassword === 'string' && req.body.ownerPassword) {
        if (req.body.ownerPassword.length < 4) return res.status(400).json({ error: 'The rank owner password needs at least 4 characters.' });
        set.ownerPasswordHash = hashRankPassword(req.body.ownerPassword);
      }
      if (!Object.keys(set).length) return res.status(400).json({ error: 'Nothing to change.' });
      const doc = await DeveloperRank.findOneAndUpdate({ guildId: GUILD_ID, _id: req.params.id }, { $set: set }, { new: true }).lean().catch(() => null);
      if (!doc) return res.status(404).json({ error: 'That rank no longer exists.' });
      invalidateWebDeveloperCache();
      await writeAudit(req.userId, 'webcontrol.rank.update', 'developer_rank', String(doc._id), { ...set, ownerPasswordHash: set.ownerPasswordHash ? '[changed]' : undefined }).catch(() => {});
      res.json({ success: true });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });

  app.delete('/api/webcontrol/developer-ranks/:id', requirePhysicalOwner, async (req, res) => {
    try {
      if (!developerPasswordOk(req.body?.password)) return res.status(401).json({ error: 'Invalid owner password.' });
      const users = await WebDeveloper.countDocuments({ guildId: GUILD_ID, rankId: req.params.id }).catch(() => 0);
      if (users > 0) return res.status(400).json({ error: `${users} developer(s) still use this rank - move them to another rank first.` });
      await DeveloperRank.deleteOne({ guildId: GUILD_ID, _id: req.params.id });
      await writeAudit(req.userId, 'webcontrol.rank.delete', 'developer_rank', req.params.id, {}).catch(() => {});
      res.json({ success: true });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });
};
