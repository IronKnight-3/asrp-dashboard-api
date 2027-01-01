const jwt = require('jsonwebtoken');
const mongoose = require('mongoose');

const GUILD_ID = process.env.DISCORD_GUILD_ID;
const BOT_TOKEN = process.env.DISCORD_BOT_TOKEN;
const OWNER_ID = process.env.DISCORD_OWNER_ID || '1173697225914859642';

// Web Developers: people the Discord server owner granted website access
// via Administration → Web Control → "Add another developer". Each
// developer has a DeveloperRank (or none = full access, the legacy
// behaviour) whose permissions decide what they may see and change.
// Only the physical guild owner can add/remove them (password-gated).
const WebDeveloper = mongoose.models.WebDeveloper || mongoose.model('WebDeveloper', new mongoose.Schema({}, { strict: false }));
const DeveloperRank = mongoose.models.DeveloperRank || mongoose.model('DeveloperRank', new mongoose.Schema({}, { strict: false }));

// Permission catalog - the single source of truth for what a developer
// rank can be allowed to do. `section:*` covers one sidebar area,
// `action:*` covers a sensitive change, and `*` is everything.
const PERMISSIONS = [
  { key: 'section:dashboard', label: 'View Dashboard', desc: 'Home stats, ER:LC status and leaderboards', group: 'Sections' },
  { key: 'section:staff', label: 'View Staff Tools', desc: 'Staff panel, ER:LC players and punishment logs', group: 'Sections' },
  { key: 'section:trainings', label: 'View Trainings', desc: 'Training logs and sessions', group: 'Sections' },
  { key: 'section:highranks', label: 'View High Ranks', desc: 'Application review, infractions, tickets, feedback, handbook', group: 'Sections' },
  { key: 'section:management', label: 'View Management', desc: 'Reviews, LOA, quotas, promotions, analytics', group: 'Sections' },
  { key: 'section:discord-staff', label: 'View Discord Staff', desc: 'DS infractions, promotions and watchdog', group: 'Sections' },
  { key: 'section:administration', label: 'View Administration', desc: 'All Administration tabs (Web Control included)', group: 'Sections' },
  { key: 'section:cad', label: 'View CAD', desc: 'LEO/FD/DOT/Civilian CAD, MDT and economy', group: 'Sections' },
  { key: 'section:court', label: 'View Court', desc: 'Court backlog and hearings', group: 'Sections' },
  { key: 'section:dossier', label: 'View User Dossier', desc: 'Member 360 / dossier lookups', group: 'Sections' },
  { key: 'section:play', label: 'View Play', desc: 'Member-facing Play pages', group: 'Sections' },
  { key: 'section:giveaways', label: 'View Giveaways', desc: 'Giveaway listing and management', group: 'Sections' },
  { key: 'section:appeals', label: 'View Appeals', desc: 'Public appeals and tracking', group: 'Sections' },
  { key: 'action:botcontrol', label: 'Bot Control', desc: 'Maintenance mode, disabling systems, wipe and export', group: 'Actions' },
  { key: 'action:webcontrol', label: 'Manage Web Control', desc: 'Lock the site/modules, manage developer ranks and developers', group: 'Actions' },
  { key: 'action:settings', label: 'Change Core Settings', desc: 'Server settings, rank roles and bot configuration', group: 'Actions' },
  { key: 'action:infractions', label: 'Issue & Void Infractions', desc: 'Create, void and resync staff infractions', group: 'Actions' },
  { key: 'action:promotions', label: 'Promote & Void Promotions', desc: 'Record or void staff promotions', group: 'Actions' },
  { key: 'action:loa', label: 'Approve LOA', desc: 'Approve or deny leave of absence requests', group: 'Actions' },
  { key: 'action:applications', label: 'Decide Applications', desc: 'Approve or deny staff applications', group: 'Actions' },
  { key: 'action:marketplace', label: 'Review Marketplace', desc: 'Approve or deny marketplace ads', group: 'Actions' },
  { key: 'action:giveaways', label: 'Run Giveaways', desc: 'Create and end giveaways', group: 'Actions' },
  { key: 'action:discord', label: 'Discord Actions', desc: 'Lockdown, announcements and Discord management', group: 'Actions' },
  { key: 'action:blacklist', label: 'Manage Blacklists', desc: 'Add or remove ticket blacklists', group: 'Actions' },
  // Bot-side permissions - these decide what the developer may do with the
  // Discord bot itself (they never get a Discord role for it).
  { key: 'bot:commands', label: 'Bot: Commands', desc: 'Use the bot\'s slash commands', group: 'Bot' },
  { key: 'bot:moderation', label: 'Bot: Moderation', desc: 'Bans, kicks, warnings, blacklists', group: 'Bot' },
  { key: 'bot:staff', label: 'Bot: Staff Management', desc: 'Staff infractions, promotions, LOA and staff requests', group: 'Bot' },
  { key: 'bot:applications', label: 'Bot: Applications', desc: 'Review staff applications', group: 'Bot' },
  { key: 'bot:trainings', label: 'Bot: Trainings', desc: 'Run trainings and log sessions', group: 'Bot' },
  { key: 'bot:giveaways', label: 'Bot: Giveaways', desc: 'Create and end giveaways', group: 'Bot' },
  { key: 'bot:appeals', label: 'Bot: Appeals', desc: 'Handle appeals in the bot', group: 'Bot' },
  { key: 'bot:marketplace', label: 'Bot: Marketplace', desc: 'Review marketplace ads', group: 'Bot' },
  { key: 'bot:discord', label: 'Bot: Discord Actions', desc: 'Lockdown, announcements and Discord management', group: 'Bot' },
  { key: 'bot:settings', label: 'Bot: Settings', desc: 'Change bot configuration and rank roles', group: 'Bot' },
  { key: 'bot:botcontrol', label: 'Bot: Bot Control', desc: 'Survive maintenance mode and disabled systems', group: 'Bot' },
  { key: 'action:github', label: 'GitHub Repository Access', desc: 'Automatically invites the developer as a collaborator on the bot GitHub repo (needs their GitHub username and GITHUB_REPO_TOKEN)', group: 'Actions' },
  { key: '*', label: 'Everything', desc: 'Full access - every section and action (like Ownership)', group: 'Special' },
];
const PERMISSION_KEYS = new Set(PERMISSIONS.map((p) => p.key));
// Sensible starting points for a new rank.
const RANK_PRESETS = {
  view: ['section:dashboard', 'section:staff', 'section:highranks', 'section:management', 'section:discord-staff', 'section:cad', 'section:court', 'section:dossier', 'section:play', 'section:giveaways', 'section:appeals'],
  manage: ['section:dashboard', 'section:staff', 'section:highranks', 'section:management', 'section:discord-staff', 'section:administration', 'section:cad', 'section:court', 'section:dossier', 'section:play', 'section:giveaways', 'section:appeals', 'action:infractions', 'action:promotions', 'action:loa', 'action:applications', 'action:marketplace', 'action:giveaways'],
};

let _devCache = { at: 0, ids: null };
async function getWebDeveloper(discordId) {
  const id = String(discordId || '');
  if (!/^\d{17,20}$/.test(id)) return null;
  if (!_devCache.ids || Date.now() - _devCache.at > 60000) {
    const rows = await WebDeveloper.find({ guildId: GUILD_ID }).select('discordId rankId').lean().catch(() => []);
    _devCache = { at: Date.now(), ids: new Map((rows || []).map((r) => [String(r.discordId), r])) };
  }
  return _devCache.ids.get(id) || null;
}
async function isWebDeveloper(discordId) {
  return !!(await getWebDeveloper(discordId));
}
// Effective permissions: no rank = everything (legacy developers keep
// their old full access); a rank = exactly the permissions it lists.
async function getDeveloperPermissions(discordId) {
  const dev = await getWebDeveloper(discordId);
  if (!dev) return null;
  if (!dev.rankId) return ['*'];
  const rank = await DeveloperRank.findOne({ guildId: GUILD_ID, _id: dev.rankId }).lean().catch(() => null);
  if (!rank) return ['*'];
  return Array.isArray(rank.permissions) ? rank.permissions.filter((p) => PERMISSION_KEYS.has(p)) : [];
}
function hasPermission(perms, key) {
  if (!Array.isArray(perms)) return false;
  return perms.includes('*') || perms.includes(key);
}
// Map a protected route + its allowed tiers to the permission it needs.
// The path decides the area; the first allowed tier decides how strong
// (ownership-tier routes are the sensitive ones).
function permissionForRoute(req, allowedTeams) {
  const path = String(req.originalUrl || req.url || '').split('?')[0];
  const ownerOnly = Array.isArray(allowedTeams) && allowedTeams.length === 1 && allowedTeams[0] === 'ownership';
  if (path.startsWith('/api/admin/bot-control') || path.startsWith('/api/admin/wipe') || path.startsWith('/api/admin/export') || path.startsWith('/api/admin/cache')) return 'action:botcontrol';
  if (path.startsWith('/api/admin/webcontrol') || path.startsWith('/api/webcontrol') || path.startsWith('/api/admin/rank-roles') || path.startsWith('/api/admin/settings')) return 'action:webcontrol';
  if (path.startsWith('/api/admin/discord')) return 'action:discord';
  if (path.startsWith('/api/management/infractions') || path.startsWith('/api/discord-staff/infractions')) return 'action:infractions';
  if (path.startsWith('/api/management/promotions') || path.startsWith('/api/discord-staff/promotions')) return 'action:promotions';
  if (path.startsWith('/api/management/loa')) return 'action:loa';
  if (path.startsWith('/api/highranks/applications') || path.startsWith('/api/management/applications')) return 'action:applications';
  if (path.startsWith('/api/management/marketplace')) return 'action:marketplace';
  if (path.startsWith('/api/giveaways')) return 'action:giveaways';
  if (path.startsWith('/api/management/blacklist') || path.startsWith('/api/tickets/blacklist')) return 'action:blacklist';
  // Read routes: only ownership-tier ones are sensitive enough to check.
  if (ownerOnly) return 'section:administration';
  return null;
}
function invalidateWebDeveloperCache() { _devCache = { at: 0, ids: null }; }

const TEAM_ROLES = {
  ownership: ['1482145804440305785', '1482023429719724225', '1459609014886338682', '1459609014873620799', '1459609014873620800'],
  management: ['1482035269480747250', '1482128498716966972', '1482128426579132536', '1482128358811631656', '1482128299479142492', '1482128227760869397'],
  internal_affairs: ['1482033864108150935', '1482127770359169045', '1482127446110109788', '1482045796483469444', '1482127069281521815'],
  administration: ['1482029595703378031', '1482030104774184990', '1482030032187818126', '1482029919318970570', '1482029777165619401'],
  moderation: ['1459609014475166025', '1482029423518552095', '1482029280077676595', '1482028849582706769', '1482028541037252692'],
};

const ROLE_TO_TEAM = (() => {
  const map = new Map();
  for (const [team, ids] of Object.entries(TEAM_ROLES)) {
    for (const id of ids) if (!map.has(id)) map.set(id, team);
  }
  return map;
})();

const CACHE_TTL_MS = 5 * 60 * 1000;
const roleCache = new Map();

function cacheGet(id) {
  const e = roleCache.get(id);
  if (!e) return undefined;
  if (e.expiresAt < Date.now()) { roleCache.delete(id); return undefined; }
  return e.role;
}
function cacheSet(id, role) {
  roleCache.set(id, { role, expiresAt: Date.now() + CACHE_TTL_MS });
}

async function getUserRole(discordId) {
  if (discordId === OWNER_ID) return 'ownership';
  // Developers keep the ownership tier (so the dashboard opens) - their
  // DeveloperRank permissions are enforced separately by requireRole and
  // the per-action checks, never by the tier alone.
  if (await isWebDeveloper(discordId).catch(() => false)) return 'ownership';
  const cached = cacheGet(discordId);
  if (cached !== undefined) return cached;
  try {
    const res = await fetch(`https://discord.com/api/v10/guilds/${GUILD_ID}/members/${discordId}`, {
      headers: { Authorization: `Bot ${BOT_TOKEN}` },
    });
    if (!res.ok) {
      if (res.status === 404) { cacheSet(discordId, null); return null; }
      console.error(`[Auth] Discord ${res.status} for ${discordId}`);
      return undefined; // transient failure - caller may fall back to the JWT role
    }
    const member = await res.json();
    const role = roleFromRoles(member.roles || []);
    cacheSet(discordId, role);
    return role;
  } catch (err) {
    console.error('[Auth] Fetch error:', err.message);
    return undefined; // transient failure - caller may fall back to the JWT role
  }
}

function roleFromRoles(roles) {
  for (const [team, ids] of Object.entries(TEAM_ROLES)) {
    if (ids.some(id => roles.includes(id))) return team;
  }
  return null;
}

function getRoleFromMember(member) {
  if (!member) return null;
  if (member.user?.id === OWNER_ID) return 'ownership';
  return roleFromRoles(member.roles || []);
}

function requireRole(allowedTeams) {
  return async (req, res, next) => {
    const authHeader = req.headers.authorization;
    if (!authHeader?.startsWith('Bearer ')) return res.status(401).json({ error: 'Auth required' });
    try {
      const decoded = jwt.verify(authHeader.split(' ')[1], process.env.JWT_SECRET);
      if (decoded.type === 'cad') return res.status(401).json({ error: 'Invalid token' });
      // Always re-resolve the role (cached 5 min) so promotions/demotions apply
      // immediately instead of trusting the 7-day JWT claim. Only fall back to
      // the JWT role when Discord itself was unreachable (undefined).
      const fresh = await getUserRole(decoded.sub);
      const role = fresh === undefined ? decoded.role : fresh;
      if (decoded.sub === OWNER_ID) { req.userRole = 'ownership'; req.role = 'ownership'; req.userId = decoded.sub; return next(); }
      if (!role || !allowedTeams.includes(role)) return res.status(403).json({ error: 'Insufficient permissions' });
      // Web developers are limited to their DeveloperRank's permissions.
      // The first route in an allowedTeams list is the required one (e.g.
      // requireRole(['ownership']) on Web Control means section:administration
      // + action:webcontrol), so map it to a permission key.
      const perms = await getDeveloperPermissions(decoded.sub).catch(() => null);
      if (perms) {
        const needed = permissionForRoute(req, allowedTeams);
        if (needed && !hasPermission(perms, needed)) return res.status(403).json({ error: `Your developer rank does not allow this (missing: ${needed}). Ask the server owner to grant it in Web Control \u2192 Developer ranks.`, developerDenied: true, missing: needed });
      }
      req.userRole = role;
      req.role = role; // alias - several handlers read req.role (transcript gate, directive visibility, pending counts); leaving it unset denied even the owner
      req.userId = decoded.sub;
      next();
    } catch {
      res.status(401).json({ error: 'Invalid token' });
    }
  };
}

// ── Community-member access (the public /play page) ──
// A "member" is a Discord guild member who isn't staff. If the deployment
// sets DISCORD_MEMBER_ROLE_ID, membership additionally requires that exact
// role; without it, simply being in the guild qualifies. Staff always
// qualify either way.
const MEMBER_ROLE_ID = process.env.DISCORD_MEMBER_ROLE_ID || null;
const memberCache = new Map();

async function getIsMember(discordId) {
  if (discordId === OWNER_ID) return true;
  const cached = memberCache.get(discordId);
  if (cached && cached.expiresAt >= Date.now()) return cached.value;
  try {
    const res = await fetch(`https://discord.com/api/v10/guilds/${GUILD_ID}/members/${discordId}`, {
      headers: { Authorization: `Bot ${BOT_TOKEN}` },
    });
    if (!res.ok) {
      if (res.status === 404) {
        memberCache.set(discordId, { value: false, expiresAt: Date.now() + CACHE_TTL_MS });
        return false;
      }
      console.error(`[Auth] member check Discord ${res.status} for ${discordId}`);
      return undefined; // transient - callers decide fallback
    }
    const member = await res.json();
    const roles = member.roles || [];
    const isMember = !MEMBER_ROLE_ID || roles.includes(MEMBER_ROLE_ID);
    memberCache.set(discordId, { value: isMember, expiresAt: Date.now() + CACHE_TTL_MS });
    return isMember;
  } catch (err) {
    console.error('[Auth] member fetch error:', err.message);
    return undefined;
  }
}

// Like requireRole, but also admits community members (role 'member').
// Used by the member-facing endpoints (server status, timezone submission).
// Staff tiers keep their real tier in req.userRole.
function requireMember() {
  return async (req, res, next) => {
    const authHeader = req.headers.authorization;
    if (!authHeader?.startsWith('Bearer ')) return res.status(401).json({ error: 'Auth required' });
    try {
      const decoded = jwt.verify(authHeader.split(' ')[1], process.env.JWT_SECRET);
      if (decoded.type === 'cad') return res.status(401).json({ error: 'Invalid token' });
      const fresh = await getUserRole(decoded.sub);
      if (fresh) {
        req.userRole = fresh;
        req.role = fresh;
        req.userId = decoded.sub;
        return next();
      }
      if (fresh === undefined && decoded.role && decoded.role !== 'member') {
        // Discord unreachable - fall back to the staff claim in the JWT
        // (same behaviour as requireRole).
        req.userRole = decoded.role;
        req.role = decoded.role;
        req.userId = decoded.sub;
        return next();
      }
      let isMember = await getIsMember(decoded.sub);
      if (isMember === undefined) {
        // Transient Discord failure - retry once, then fall back to member.
        await new Promise(r => setTimeout(r, 500));
        isMember = await getIsMember(decoded.sub);
      }
      if (isMember === undefined) {
        console.error('[Auth] getIsMember returned undefined for', decoded.sub, '- treating as member.');
        isMember = true;
      }
      if (isMember) {
        req.userRole = 'member';
        req.role = 'member';
        req.userId = decoded.sub;
        return next();
      }
      return res.status(403).json({ error: 'Members only' });
    } catch {
      return res.status(401).json({ error: 'Invalid token' });
    }
  };
}

module.exports = { requireRole, requireMember, getIsMember, MEMBER_ROLE_ID, TEAM_ROLES, ROLE_TO_TEAM, getUserRole, getRoleFromMember, WebDeveloper, isWebDeveloper, getWebDeveloper, getDeveloperPermissions, hasPermission, PERMISSIONS, PERMISSION_KEYS, RANK_PRESETS, DeveloperRank, invalidateWebDeveloperCache };