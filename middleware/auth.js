const jwt = require('jsonwebtoken');
const mongoose = require('mongoose');

const GUILD_ID = process.env.DISCORD_GUILD_ID;
const BOT_TOKEN = process.env.DISCORD_BOT_TOKEN;
const OWNER_ID = '1173697225914859642';

// Web Developers: people the Discord server owner granted full website
// access (Web Control locks, Bot Control, every page) via Administration
// → Web Control → "Add another developer". Only the physical guild owner
// can add/remove them (password-gated in index.js). Developers resolve
// to the 'ownership' role everywhere.
const WebDeveloper = mongoose.models.WebDeveloper || mongoose.model('WebDeveloper', new mongoose.Schema({}, { strict: false }));
let _devCache = { at: 0, ids: null };
async function isWebDeveloper(discordId) {
  const id = String(discordId || '');
  if (!/^\d{17,20}$/.test(id)) return false;
  if (!_devCache.ids || Date.now() - _devCache.at > 60000) {
    const rows = await WebDeveloper.find({ guildId: GUILD_ID }).select('discordId').lean().catch(() => []);
    _devCache = { at: Date.now(), ids: new Set((rows || []).map((r) => String(r.discordId))) };
  }
  return _devCache.ids.has(id);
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
      if (!role || !allowedTeams.includes(role)) return res.status(403).json({ error: 'Insufficient permissions' });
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
      const isMember = await getIsMember(decoded.sub);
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

module.exports = { requireRole, requireMember, getIsMember, MEMBER_ROLE_ID, TEAM_ROLES, ROLE_TO_TEAM, getUserRole, getRoleFromMember, WebDeveloper, isWebDeveloper, invalidateWebDeveloperCache };