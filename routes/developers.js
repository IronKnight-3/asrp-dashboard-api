// Web developers: who has dashboard access and with which rank.
// Adding/changing/removing requires the physical guild owner + owner password.
const { DeveloperRank, WebDeveloper, invalidateWebDeveloperCache, PERMISSIONS } = require('../middleware/auth');
const { sendDeveloperDM } = require('../utils/developerNotify');

// GitHub repository access for developers with action:github.
// Uses a personal access token (GITHUB_REPO_TOKEN) of the repo owner -
// GITHUB_REPO defaults to the management bot repo. Never logs the token.
const GITHUB_API = 'https://api.github.com';
async function githubSync(repo, githubUsername, grant) {
  const token = process.env.GITHUB_REPO_TOKEN;
  if (!token) return { ok: false, error: 'GITHUB_REPO_TOKEN is not configured on the API server.' };
  const user = String(githubUsername || '').trim();
  if (!/^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$/.test(user)) return { ok: false, error: 'That is not a valid GitHub username.' };
  const headers = { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'aksrp-dashboard' };
  const base = `${GITHUB_API}/repos/${repo}/collaborators/${encodeURIComponent(user)}`;
  try {
    if (grant) {
      let r = await fetch(base, { method: 'PUT', headers: { ...headers, 'Content-Type': 'application/json' }, body: JSON.stringify({ permission: 'push' }) });
      if (r.status === 404) {
        // Not a collaborator yet - send a repository invitation instead.
        r = await fetch(`${GITHUB_API}/repos/${repo}/collaborators/${encodeURIComponent(user)}`, { method: 'PUT', headers: { ...headers, 'Content-Type': 'application/json' }, body: JSON.stringify({ permission: 'push' }) });
      }
      if (r.ok) return { ok: true, invited: true };
      const t = await r.text().catch(() => '');
      return { ok: false, error: `GitHub ${r.status}: ${t.slice(0, 200)}` };
    }
    const r = await fetch(base, { method: 'DELETE', headers });
    if (r.ok || r.status === 404) return { ok: true, revoked: true };
    return { ok: false, error: `GitHub ${r.status}` };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

module.exports = function registerDevelopers(app, deps) {
  const { GUILD_ID, requirePhysicalOwner, developerPasswordOk, writeAudit, fetchDiscordUserById, getGuildOwnerId, syncDeveloperBotRole, BOT_MANAGER_ROLE_ID } = deps;

  app.get('/api/webcontrol/developers', requirePhysicalOwner, async (req, res) => {
    const list = await WebDeveloper.find({ guildId: GUILD_ID }).sort({ createdAt: 1 }).lean().catch(() => []);
    const ranks = await DeveloperRank.find({ guildId: GUILD_ID }).sort({ createdAt: 1 }).lean().catch(() => []);
    const rankById = new Map(ranks.map((r) => [String(r._id), r]));
    const developers = await Promise.all((list || []).map(async (d) => {
      const u = await fetchDiscordUserById(d.discordId).catch(() => null);
      const rank = d.rankId ? rankById.get(String(d.rankId)) : null;
      return {
        discordId: String(d.discordId), username: u?.username || null, globalName: u?.global_name || null,
        addedBy: d.addedBy || null, createdAt: d.createdAt || null,
        rankId: d.rankId ? String(d.rankId) : null, rankName: rank?.name || null, rankColor: rank?.color || null,
        githubUsername: d.githubUsername || null,
        permissions: rank ? (Array.isArray(rank.permissions) ? rank.permissions : []) : ['*'],
      };
    }));
    res.json({ developers, botManagerRoleId: BOT_MANAGER_ROLE_ID });
  });

  app.post('/api/webcontrol/developers', requirePhysicalOwner, async (req, res) => {
    try {
      if (!developerPasswordOk(req.body?.password)) return res.status(401).json({ error: 'Invalid owner password.' });
      const discordId = String(req.body?.discordId || '').trim();
      if (!/^\d{17,20}$/.test(discordId)) return res.status(400).json({ error: 'Enter a valid Discord user ID.' });
      const ownerId = await getGuildOwnerId().catch(() => null);
      if (ownerId && discordId === ownerId) return res.status(400).json({ error: 'You are already the server owner.' });
      const rankId = req.body?.rankId ? String(req.body.rankId) : null;
      if (rankId && !(await DeveloperRank.findOne({ guildId: GUILD_ID, _id: rankId }).lean().catch(() => null))) return res.status(400).json({ error: 'That developer rank no longer exists.' });
      await WebDeveloper.updateOne(
        { guildId: GUILD_ID, discordId },
        { $set: { guildId: GUILD_ID, discordId, rankId, githubUsername: String(req.body?.githubUsername || '').trim() || null, addedBy: req.userId, updatedAt: new Date() }, $setOnInsert: { createdAt: new Date() } },
        { upsert: true }
      );
      invalidateWebDeveloperCache();
      // GitHub repo access follows action:github on the assigned rank.
      const perms = rankId ? ((await DeveloperRank.findOne({ guildId: GUILD_ID, _id: rankId }).lean().catch(() => null))?.permissions || []) : ['*'];
      const wantsGithub = perms.includes('*') || perms.includes('action:github');
      const github = await githubSync(process.env.GITHUB_REPO || 'IronKnight-3/aksrp-management', req.body?.githubUsername, wantsGithub).catch(() => ({ ok: false, error: 'GitHub sync failed' }));
      // No Discord role is granted: the bot recognizes developers by their
      // WebDeveloper record (utils/developerAccess.js) and applies every
      // permission except owner-only ones. Any old Manager role is removed.
      const botRoleSync = await syncDeveloperBotRole(discordId, false).catch(() => ({ ok: true }));
      const rankDoc = rankId ? await DeveloperRank.findOne({ guildId: GUILD_ID, _id: rankId }).lean().catch(() => null) : null;
      await writeAudit(req.userId, 'webcontrol.developer.add', 'web_developer', discordId, { rankId, rankName: rankDoc?.name || null }).catch(() => {});
      const dm = await sendDeveloperDM(discordId, { rankName: rankDoc?.name || null, permissions: perms, catalog: PERMISSIONS, isNew: true, dashboardUrl: process.env.DASHBOARD_URL }).catch(() => null);
      res.json({ success: true, botRoleSync, github, dmSent: !!dm });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });

  // Change a developer's rank without removing them.
  app.patch('/api/webcontrol/developers/:discordId', requirePhysicalOwner, async (req, res) => {
    try {
      if (!developerPasswordOk(req.body?.password)) return res.status(401).json({ error: 'Invalid owner password.' });
      const discordId = String(req.params.discordId || '').trim();
      const rankId = req.body?.rankId ? String(req.body.rankId) : null;
      if (rankId && !(await DeveloperRank.findOne({ guildId: GUILD_ID, _id: rankId }).lean().catch(() => null))) return res.status(400).json({ error: 'That developer rank no longer exists.' });
      const r = await WebDeveloper.updateOne({ guildId: GUILD_ID, discordId }, { $set: { rankId, updatedAt: new Date() } });
      if (!r.matchedCount) return res.status(404).json({ error: 'That developer no longer exists.' });
      invalidateWebDeveloperCache();
      await syncDeveloperBotRole(discordId, false).catch(() => null);
      // Re-sync GitHub access for the new rank.
      const dev = await WebDeveloper.findOne({ guildId: GUILD_ID, discordId }).lean().catch(() => null);
      const perms = rankId ? ((await DeveloperRank.findOne({ guildId: GUILD_ID, _id: rankId }).lean().catch(() => null))?.permissions || []) : ['*'];
      const wantsGithub = perms.includes('*') || perms.includes('action:github');
      const github = await githubSync(process.env.GITHUB_REPO || 'IronKnight-3/aksrp-management', dev?.githubUsername, wantsGithub).catch(() => ({ ok: false, error: 'GitHub sync failed' }));
      const rankDoc = rankId ? await DeveloperRank.findOne({ guildId: GUILD_ID, _id: rankId }).lean().catch(() => null) : null;
      await writeAudit(req.userId, 'webcontrol.developer.rank', 'web_developer', discordId, { rankId, rankName: rankDoc?.name || null }).catch(() => {});
      const dm = await sendDeveloperDM(discordId, { rankName: rankDoc?.name || null, permissions: perms, catalog: PERMISSIONS, isNew: false, dashboardUrl: process.env.DASHBOARD_URL }).catch(() => null);
      res.json({ success: true, github, dmSent: !!dm });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });

  app.delete('/api/webcontrol/developers/:discordId', requirePhysicalOwner, async (req, res) => {
    try {
      if (!developerPasswordOk(req.body?.password)) return res.status(401).json({ error: 'Invalid owner password.' });
      const discordId = String(req.params.discordId || '').trim();
      if (!/^\d{17,20}$/.test(discordId)) return res.status(400).json({ error: 'Invalid Discord user ID.' });
      // Read the record BEFORE deleting: it holds the GitHub username that
      // must be revoked, and the removal UI never sends that username.
      const dev = await WebDeveloper.findOne({ guildId: GUILD_ID, discordId }).lean().catch(() => null);
      await WebDeveloper.deleteOne({ guildId: GUILD_ID, discordId });
      invalidateWebDeveloperCache();
      const botRoleSync = await syncDeveloperBotRole(discordId, false);
      const github = dev?.githubUsername
        ? await githubSync(process.env.GITHUB_REPO || 'IronKnight-3/aksrp-management', dev.githubUsername, false).catch(() => ({ ok: false, error: 'GitHub sync failed' }))
        : { ok: true, skipped: true };
      await writeAudit(req.userId, 'webcontrol.developer.remove', 'web_developer', discordId, { botRoleSync: botRoleSync.ok ? 'revoked' : `failed: ${botRoleSync.error}`, github: github.ok ? (github.skipped ? 'no github username' : 'revoked') : `failed: ${github.error}` }).catch(() => {});
      res.json({ success: true, botRoleSync, github });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });
};
