// Investigation routes
// ---------------------------------------------------------------------------
// Investigation files for staff members: history (promotions, infractions,
// trainings, shifts, hire date), investigator notes/evidence, a progress
// state, and a result chosen when the file is closed.
//
// Access:
//   - The investigated member can always read their OWN file (progress bar).
//   - Staff tiers (ownership, management, high rank / administration /
//     internal affairs / moderation) can read and work files while open.
//   - Files are only created by an "Investigation" staff infraction.
//   - Closed files keep their result for staff; archiving to Ownership
//     hides them from everyone else. Enforced per request in canRead().
module.exports = function registerInvestigationRoutes(app, deps) {
  const {
    GUILD_ID, Investigation, StaffInfraction, DiscordStaffInfraction, Promotion,
    StaffTraining, Shift, ModCase, ApplicationSubmission, Ticket,
    requireRole, requireMember, getUserRole, fetchDiscordUserById, getGuildOwnerId,
    writeAudit, endInfractionCore, investigationNotify,
  } = deps;

  const jwt = require('jsonwebtoken');
  const subFromToken = (req) => {
    const h = req.headers.authorization;
    if (!h?.startsWith('Bearer ')) return null;
    try { const d = jwt.verify(h.split(' ')[1], process.env.JWT_SECRET); return d?.sub && d.type !== 'cad' ? d.sub : null; } catch { return null; }
  };

  const WORKER_TIERS = ['ownership', 'management', 'administration', 'internal_affairs', 'moderation'];
  const ARCHIVE_VIEW_TIERS = ['ownership', 'management'];

  // Who may read this file right now?
  async function canRead(req, inv) {
    const sub = subFromToken(req);
    if (!sub) return false;
    if (String(inv.userId) === String(sub)) return true; // own file - progress view
    const role = req.userRole || await getUserRole(sub).catch(() => null);
    if (!WORKER_TIERS.includes(role)) return false;
    // Moderation only sees files it opened; the tiers above see all.
    if (role === 'moderation') return String(inv.startedBy || '') === String(sub);
    if (inv.status === 'open') return true;
    // Closed files keep their result on record for staff. Explicitly
    // archived files (visibleTo 'ownership') are Ownership-only.
    if (inv.visibleTo === 'ownership') return ARCHIVE_VIEW_TIERS.includes(role);
    return WORKER_TIERS.includes(role);
  }

  // ==============================================================
  // Search members (staff only) - reused from the old dossier search.
  // ==============================================================
  app.get('/api/investigations/search', requireMember(), async (req, res) => {
    try {
      const q = String(req.query.q || '').trim().slice(0, 64);
      if (!q) return res.json({ results: [] });
      const { discordRest } = deps;
      if (/^\d{17,20}$/.test(q)) {
        const u = await fetchDiscordUserById(q).catch(() => null);
        return res.json({ results: u ? [{ id: u.id, username: u.username, globalName: u.global_name || null }] : [] });
      }
      const found = await discordRest('GET', `/guilds/${GUILD_ID}/members/search?query=${encodeURIComponent(q)}&limit=10`).catch(() => []);
      const results = (Array.isArray(found) ? found : [])
        .map((m) => ({ id: m.user?.id, username: m.user?.username, globalName: m.user?.global_name || null, nick: m.nick || null }))
        .filter((r) => r.id);
      res.json({ results });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });

  // ==============================================================
  // The member's own investigations (progress bar on their end).
  // ==============================================================
  app.get('/api/investigations/mine', requireMember(), async (req, res) => {
    try {
      const rows = await Investigation.find({ guildId: GUILD_ID, userId: req.userId })
        .sort({ startedAt: -1 }).limit(20)
        .select('status progress type title startedAt closedAt result').lean().catch(() => []);
      res.json({ investigations: rows.map((r) => ({
        _id: String(r._id), status: r.status, progress: r.progress, type: r.type,
        title: r.title || null, startedAt: r.startedAt, closedAt: r.closedAt || null,
        // The result is only shown once the file is closed.
        result: r.status === 'closed' ? (r.result || null) : null,
      })) });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });

  // ==============================================================
  // Recent files (staff) - so a freshly opened investigation is visible
  // without searching for the member first.
  // ==============================================================
  app.get('/api/investigations/recent', requireRole(WORKER_TIERS), async (req, res) => {
    try {
      const role = req.userRole || await getUserRole(req.userId).catch(() => null);
      const canSeeArchived = role === 'ownership' || role === 'management';
      const filter = {
        guildId: GUILD_ID,
        $or: canSeeArchived
          ? [{ status: 'open' }, { visibleTo: { $ne: 'ownership' } }, { visibleTo: 'ownership' }]
          : [{ status: 'open' }, { visibleTo: { $ne: 'ownership' } }],
      };
      if (role === 'moderation') filter.startedBy = String(req.userId);
      const rows = await Investigation.find(filter).sort({ status: 1, startedAt: -1 }).limit(40)
        .select('userId startedBy status progress type title reason caseNumber startedAt closedAt result resultNotes notes evidence visibleTo').lean().catch(() => []);
      res.json({ investigations: rows.map((r) => ({ ...r, _id: String(r._id) })) });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });

  // ==============================================================
  // Investigation file for a user (history + investigation records).
  // Path is /file so it never collides with /mine, /search or an id.
  // ==============================================================
  app.get('/api/investigations/:userId/file', requireMember(), async (req, res) => {
    try {
      const id = String(req.params.userId || '');
      if (!/^\d{17,20}$/.test(id)) return res.status(400).json({ error: 'Invalid Discord ID.' });

      const invs = await Investigation.find({ guildId: GUILD_ID, userId: id }).sort({ startedAt: -1 }).lean().catch(() => []);
      // Visibility: newest first; a reader sees an archived file only if allowed.
      const visible = [];
      for (const inv of invs) if (await canRead(req, inv)) visible.push(inv);
      if (!visible.length && id !== req.userId) {
        const role = req.userRole || await getUserRole(req.userId).catch(() => null);
        if (!WORKER_TIERS.includes(role)) return res.status(403).json({ error: 'No access to this investigation file.' });
      }

      const [user, role, staffInfr, dsInfr, modCases, promotions, trainings, shifts, apps] = await Promise.all([
        fetchDiscordUserById(id).catch(() => null),
        getUserRole(id).catch(() => null),
        StaffInfraction.find({ guildId: GUILD_ID, userId: id }).sort({ timestamp: -1 }).limit(50).lean().catch(() => []),
        DiscordStaffInfraction.find({ guildId: GUILD_ID, userId: id }).sort({ timestamp: -1 }).limit(50).lean().catch(() => []),
        ModCase.find({ guildId: GUILD_ID, $or: [{ userId: id }, { discordId: id }] }).sort({ timestamp: -1 }).limit(50).lean().catch(() => []),
        Promotion.find({ guildId: GUILD_ID, $or: [{ userId: id }, { discordId: id }] }).sort({ timestamp: -1, createdAt: -1 }).limit(50).lean().catch(() => []),
        StaffTraining.find({ guildId: GUILD_ID, $or: [{ userId: id }, { discordId: id }] }).sort({ createdAt: -1 }).limit(50).lean().catch(() => []),
        Shift.find({ guildId: GUILD_ID, discordId: id }).sort({ startedAt: -1 }).limit(50).lean().catch(() => []),
        ApplicationSubmission.find({ guildId: GUILD_ID, applicantId: id, status: { $in: ['approved', 'accepted', 'passed'] } }).sort({ reviewedAt: 1, submittedAt: 1 }).lean().catch(() => []),
      ]);

      // Hire date = the first accepted application.
      const hireDate = apps.length ? (apps[0].reviewedAt || apps[0].submittedAt || apps[0].createdAt || null) : null;

      res.json({
        user: user ? { id: user.id, username: user.username, globalName: user.global_name || null } : { id },
        role,
        hireDate,
        investigations: visible.map((v) => ({ ...v, _id: String(v._id) })),
        history: {
          promotions: promotions.map((p) => ({ _id: String(p._id), type: p.type || p.action || 'Promotion', from: p.fromRank || null, to: p.toRank || p.rank || null, reason: String(p.reason || '').slice(0, 200) || null, at: p.timestamp || p.createdAt || null })),
          staffInfractions: staffInfr.map((i) => ({ _id: String(i._id), type: i.type || i.infractionType || 'Infraction', caseNumber: i.caseNumber || null, reason: String(i.reason || i.description || '').slice(0, 200) || null, at: i.timestamp || i.createdAt || null })),
          discordInfractions: dsInfr.map((i) => ({ _id: String(i._id), type: i.type || i.infractionType || 'Infraction', caseNumber: i.caseNumber || null, reason: String(i.reason || i.description || '').slice(0, 200) || null, at: i.timestamp || i.createdAt || null })),
          modCases: modCases.map((c) => ({ _id: String(c._id), action: c.action || c.type || 'case', caseId: c.caseId || null, reason: String(c.reason || '').slice(0, 200) || null, at: c.timestamp || c.createdAt || null })),
          trainings: trainings.map((t) => ({ _id: String(t._id), type: t.type || t.trainingType || 'Training', result: t.result || t.status || null, at: t.createdAt || t.timestamp || null })),
          shifts: shifts.map((s) => ({ _id: String(s._id), startedAt: s.startedAt, durationMs: s.durationMs || (s.endedAt ? new Date(s.endedAt) - new Date(s.startedAt) : null), status: s.status || null })),
        },
      });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });

  // ==============================================================
  // Update a file: progress, notes, evidence, result text (staff only).
  // ==============================================================
  app.patch('/api/investigations/:id', requireRole(WORKER_TIERS), async (req, res) => {
    try {
      const inv = await Investigation.findOne({ guildId: GUILD_ID, _id: req.params.id }).lean().catch(() => null);
      if (!inv) return res.status(404).json({ error: 'Investigation not found.' });
      const set = {};
      if (req.body?.progress) {
        if (!['investigating', 'choosing-result', 'on-break', 'resolved'].includes(req.body.progress)) return res.status(400).json({ error: 'Invalid progress.' });
        set.progress = req.body.progress;
      }
      if (typeof req.body?.resultNotes === 'string') set.resultNotes = req.body.resultNotes.slice(0, 4000);

      const push = {};
      if (typeof req.body?.note === 'string' && req.body.note.trim()) push.notes = { author: req.userId, text: req.body.note.trim().slice(0, 4000), createdAt: new Date() };
      if (req.body?.evidence && typeof req.body.evidence === 'object') {
        const ev = { name: String(req.body.evidence.name || 'Evidence').slice(0, 200), url: String(req.body.evidence.url || '').slice(0, 1000), addedBy: req.userId, addedAt: new Date() };
        if (ev.url) push.evidence = ev;
      }

      const update = {};
      if (Object.keys(set).length) update.$set = set;
      if (Object.keys(push).length) update.$push = push;
      if (!Object.keys(update).length) return res.status(400).json({ error: 'Nothing to update.' });

      await Investigation.updateOne({ guildId: GUILD_ID, _id: inv._id }, update);
      const fresh = await Investigation.findById(inv._id).lean();
       // Sync Discord ticket embed progress when it changes.
       if (set.progress && fresh && fresh.ticketChannelId && fresh.ticketMessageId) {
         try {
           const nt = require('../utils/investigationNotify');
           const container = nt.investigationTicketContainer(fresh, fresh.userId, nt.dashboardBase());
           const discord = require("../utils/discord");
           await discord.editChannelMessage(fresh.ticketChannelId, fresh.ticketMessageId, { components: [container], flags: 1 << 15 }).catch(() => null);
         } catch (e) { console.warn('[Investigations] ticket embed sync failed:', e && e.message); }
       }
      await writeAudit(req.userId, 'investigation.update', 'investigation', String(inv._id), { keys: Object.keys(update) }).catch(() => null);
      res.json({ success: true, investigation: fresh });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });

  // ==============================================================
  // Close with a result (ownership / management).
  // ==============================================================
  app.patch('/api/investigations/:id/close', requireRole(['ownership', 'management']), async (req, res) => {
    try {
      const result = String(req.body?.result || 'none');
      const allowed = ['none', 'warning', 'suspension', 'demotion', 'termination', 'unban'];
      if (!allowed.includes(result)) return res.status(400).json({ error: 'Invalid result.' });
      const resultNotes = String(req.body?.resultNotes || '').trim().slice(0, 4000);
      // Anything but "close with no action" must be justified on the record.
      if (result !== 'none' && !resultNotes) return res.status(400).json({ error: 'Result notes are required for this result.' });
      const inv = await Investigation.findOne({ guildId: GUILD_ID, _id: req.params.id }).lean().catch(() => null);
      if (!inv) return res.status(404).json({ error: 'Investigation not found.' });
      if (inv.status !== 'open') return res.status(400).json({ error: 'This investigation is already closed.' });
      // Restore the stripped staff roles: end the underlying investigation
      // infraction so endInfractionCore runs the role-restore flow.
      try {
        if (inv.infractionId) {
          const doc = await StaffInfraction.findById(inv.infractionId).catch(() => null);
          if (doc && doc.status === 'active') {
            await endInfractionCore(doc, { status: 'lifted', actorId: req.userId, reason: 'Investigation concluded' }).catch(() => null);
          }
        }
      } catch (e) { console.error('[Investigations] role restore failed:', e.message); }
      await Investigation.updateOne({ _id: inv._id }, { $set: {
        status: 'closed', progress: 'resolved', closedAt: new Date(), closedBy: req.userId, result,
        resultNotes: resultNotes || null,
        appliedInfractionId: String(req.body?.infractionId || '') || null,
      } });
      await writeAudit(req.userId, 'investigation.close', 'investigation', String(inv._id), { result, infractionId: req.body?.infractionId || null }).catch(() => null);
      res.json({ success: true });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });

  // ==============================================================
  // Archive / unarchive visibility (ownership only).
  // ==============================================================
  app.patch('/api/investigations/:id/archive', requireRole(['ownership']), async (req, res) => {
    try {
      const inv = await Investigation.findOne({ guildId: GUILD_ID, _id: req.params.id }).lean().catch(() => null);
      if (!inv) return res.status(404).json({ error: 'Investigation not found.' });
      const next = inv.visibleTo === 'ownership' ? 'highrank' : 'ownership';
      await Investigation.updateOne({ _id: inv._id }, { $set: { visibleTo: next } });
      await writeAudit(req.userId, 'investigation.archive', 'investigation', String(inv._id), { visibleTo: next }).catch(() => null);
      res.json({ success: true, visibleTo: next });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });
};
