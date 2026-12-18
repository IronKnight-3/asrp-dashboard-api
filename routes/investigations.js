// Investigation routes
// ---------------------------------------------------------------------------
// Investigations are internal staff review files for users. They contain
// promotion/infraction/shift/training history, investigator notes, evidence,
// and a progress state. Only ownership + management can archive;
// high ranks can view and add notes/evidence during open investigations.
//
// Public routes (no auth beyond basic validation):
//   GET   /api/investigations           - list investigations (filtered by query)
//   GET   /api/investigations/:userId   - get investigations for a user
//   POST  /api/investigations           - create a new investigation
//
// Protected routes (require appropriate tier):
//   GET   /api/admin/investigations     - admin list (ownership/management)
//   PATCH /api/investigations/:id       - update investigation (notes, evidence, progress)
//   PATCH /api/investigations/:id/close - close investigation
//   DELETE/ PATCH ... /archive          - archive/unarchive (ownership only)
module.exports = function registerInvestigationRoutes(app, deps) {
  const {
    GUILD_ID,
    Investigation,  // Mongoose model
    StaffInfraction,   // For related infraction lookups
    Promotion,         // For related promotion lookups
    Ticket,            // For ticket creation
    InfractionCounter, // For counter access
    getGuildOwnerId,   // For owner checks
    requireRole,       // For tier checks
    requireMember,     // For member checks
    fetchDiscordUserById, // For user lookup
    writeAudit,        // For audit logging
  } = deps;

  // --- Helper: validate investigation type ---
  function validType(t) {
    const allowed = ['general', 'promotion-review', 'disciplinary', 'training-review', 'leave-review'];
    return allowed.includes(t);
  }

  // --- Helper: check if user can modify this investigation ---
  async function canModify(Investigation, investigation, userId, requiredTier) {
    if (!userId) return false;
    // Owner always can
    const ownerId = await getGuildOwnerId().catch(() => null);
    if (ownerId && userId === ownerId) return true;
    // Check tier
    const tier = await requireRole(userId); // This needs the full req/res
    // ... we'll handle this in each route
    return true; // placeholder - actual check in routes
  }

  // ==============================================================
  // PUBLIC: List investigations (filtered)
  // ==============================================================
  app.get('/api/investigations', async (req, res) => {
    try {
      const { status, userId, type, progress } = req.query;
      let query = { guildId: GUILD_ID };
      if (status) query.status = status;
      if (type) query.type = type;
      if (progress) query.progress = progress;
      if (userId) query.userId = userId; // filter by specific user

      const investigations = await Investigation.find(query)
        .sort({ startedAt: -1 })
        .lean()
        .exec();

      res.json({ success: true, investigations });
    } catch (err) {
      console.error('[Investigations] list error:', err.message);
      res.status(500).json({ error: err.message });
    }
  });

  // ==============================================================
  // PUBLIC: Get investigations for a specific user
  // ==============================================================
  app.get('/api/investigations/:userId', async (req, res) => {
    try {
      const userId = req.params.userId;
      // Validate userId format
      if (!/^\d{17,20}$/.test(userId)) {
        return res.status(400).json({ error: 'Invalid Discord user ID format.' });
      }

      const investigations = await Investigation.find({ guildId: GUILD_ID, userId })
        .sort({ startedAt: -1 })
        .lean()
        .exec();

      res.json({ success: true, investigations });
    } catch (err) {
      console.error('[Investigations] user error:', err.message);
      res.status(500).json({ error: err.message });
    }
  });

  // ==============================================================
  // PUBLIC: Create a new investigation
  // ==============================================================
  app.post('/api/investigations', async (req, res) => {
    try {
      const {
        userId,
        title,
        type = 'general',
        reason,
        startedBy,
        relatedPromotions = [],
        relatedInfractions = [],
        relatedShifts = [],
        relatedTrainings = [],
      } = req.body || {};

      if (!userId || !/^\d{17,20}$/.test(userId)) {
        return res.status(400).json({ error: 'Invalid or missing userId.' });
      }
      if (!validType(type)) {
        return res.status(400).json({ error: 'Invalid investigation type.' });
      }

      // Check if user already has an open investigation
      const existing = await Investigation.findOne({ guildId: GUILD_ID, userId, status: 'open' }).lean().exec();
      if (existing) {
        return res.status(409).json({ error: 'User already has an open investigation.' });
      }

      const investigation = new Investigation({
        guildId: GUILD_ID,
        userId,
        title: title || `Investigation - <@${userId}>`,
        type,
        reason,
        startedBy: startedBy || 'system',
        status: 'open',
        progress: 'investigating',
        relatedPromotions: Array.isArray(relatedPromotions) ? relatedPromotions : [],
        relatedInfractions: Array.isArray(relatedInfractions) ? relatedInfractions : [],
        relatedShifts: Array.isArray(relatedShifts) ? relatedShifts : [],
        relatedTrainings: Array.isArray(relatedTrainings) ? relatedTrainings : [],
      });

      await investigation.save();

      // Optionally create a management ticket for the investigation
      // (This is optional - the bot can choose to create a ticket separately)
      // await Ticket.create({...});

      res.json({ 
        success: true, 
        investigation,
        message: 'Investigation created successfully.' 
      });
    } catch (err) {
      console.error('[Investigations] create error:', err.message);
      res.status(500).json({ error: err.message });
    }
  });

  // ==============================================================
  // PROTECTED: Update investigation (notes, evidence, progress)
  // ==============================================================
  app.patch('/api/investigations/:id', requireRole(['ownership', 'management', 'administration', 'moderation']), async (req, res) => {
    try {
      const invId = req.params.id;
      const updates = { ...req.body };

      // Validate progress status if being updated
      if (updates.progress && !['investigating', 'choosing-result', 'on-break', 'resolved'].includes(updates.progress)) {
        return res.status(400).json({ error: 'Invalid progress status.' });
      }

      // Remove fields we don't want users to edit freely
      delete updates._id;
      delete updates.guildId;
      delete updates.userId;
      delete updates.startedAt;
      delete updates.startedBy;

      const investigation = await Investigation.findOneAndUpdate(
        { guildId: GUILD_ID, _id: invId },
        { $set: updates },
        { new: true, runValidators: true }
      ).lean().exec();

      if (!investigation) {
        return res.status(404).json({ error: 'Investigation not found.' });
      }

      res.json({ success: true, investigation });
    } catch (err) {
      console.error('[Investigations] update error:', err.message);
      res.status(500).json({ error: err.message });
    }
  });

  // ==============================================================
  // PROTECTED: Close investigation
  // ==============================================================
  app.patch('/api/investigations/:id/close', requireRole(['ownership', 'management', 'administration']), async (req, res) => {
    try {
      const invId = req.params.id;
      const { result, resultNotes } = req.body; // result: 'none' | 'warning' | 'kick' | 'ba
