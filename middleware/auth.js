const jwt = require('jsonwebtoken');

const GUILD_ID = process.env.DISCORD_GUILD_ID;
const BOT_TOKEN = process.env.DISCORD_BOT_TOKEN;
const OWNER_ID = '1173697225914859642';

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
  const cached = cacheGet(discordId);
  if (cached !== undefined) return cached;
  try {
    const res = await fetch(`https://discord.com/api/v10/guilds/${GUILD_ID}/members/${discordId}`, {
      headers: { Authorization: `Bot ${BOT_TOKEN}` },
    });
    if (!res.ok) {
      if (res.status === 404) { cacheSet(discordId, null); return null; }
      console.error(`[Auth] Discord ${res.status} for ${discordId}`);
      return undefined; // transient failure — caller may fall back to the JWT role
    }
    const member = await res.json();
    const role = roleFromRoles(member.roles || []);
    cacheSet(discordId, role);
    return role;
  } catch (err) {
    console.error('[Auth] Fetch error:', err.message);
    return undefined; // transient failure — caller may fall back to the JWT role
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
      // Always re-resolve the role (cached 5 min) so promotions/demotions apply
      // immediately instead of trusting the 7-day JWT claim. Only fall back to
      // the JWT role when Discord itself was unreachable (undefined).
      const fresh = await getUserRole(decoded.sub);
      const role = fresh === undefined ? decoded.role : fresh;
      if (!role || !allowedTeams.includes(role)) return res.status(403).json({ error: 'Insufficient permissions' });
      req.userRole = role;
      req.userId = decoded.sub;
      next();
    } catch {
      res.status(401).json({ error: 'Invalid token' });
    }
  };
}

module.exports = { requireRole, TEAM_ROLES, ROLE_TO_TEAM, getUserRole, getRoleFromMember };