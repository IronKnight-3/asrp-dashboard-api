const jwt = require('jsonwebtoken');

const GUILD_ID = process.env.DISCORD_GUILD_ID;
const BOT_TOKEN = process.env.DISCORD_BOT_TOKEN;

// ⚠️ IMPORTANT: PUT YOUR DISCORD USER ID HERE (Right-click yourself in Discord -> Copy User ID)
// Do NOT put the Bot's Application ID here. Put YOUR personal user ID.
const OWNER_ID = '1173697225914859642'; 

const TEAM_ROLES = {
  ownership: ['1482145804440305785', '1482023429719724225', '1459609014886338682', '1459609014873620799', '1459609014873620800'],
  management: ['1482035269480747250', '1482128498716966972', '1482128426579132536', '1482128358811631656', '1482128299479142492', '1482128227760869397'],
  internal_affairs: ['1482033864108150935', '1482127770359169045', '1482127446110109788', '1482045796483469444', '1482127069281521815'],
  administration: ['1482029595703378031', '1482030104774184990', '1482030032187818126', '1482029919318970570', '1482029777165619401'],
  moderation: ['1459609014475166025', '1482029423518552095', '1482029280077676595', '1482028849582706769', '1482028541037252692']
};

async function getUserRole(discordId) {
  // If you are the owner, grant ownership instantly (bypasses Discord API)
  if (discordId === OWNER_ID) return 'ownership';

  try {
    const res = await fetch(`https://discord.com/api/v10/guilds/${GUILD_ID}/members/${discordId}`, {
      headers: { 'Authorization': `Bot ${BOT_TOKEN}` }
    });
    
    if (!res.ok) {
      const errText = await res.text();
      console.error(`[Auth] Discord API Error ${res.status}:`, errText);
      return null;
    }
    
    const member = await res.json();
    const roles = member.roles || [];

    for (const [team, ids] of Object.entries(TEAM_ROLES)) {
      if (ids.some(id => roles.includes(id))) return team;
    }
    return null;
  } catch (err) {
    console.error('[Auth] Fetch error:', err.message);
    return null;
  }
}

function requireRole(allowedTeams) {
  return async (req, res, next) => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Auth required' });
    }

    try {
      const decoded = jwt.verify(authHeader.split(' ')[1], process.env.JWT_SECRET);
      const role = decoded.role || await getUserRole(decoded.sub);
      
      if (!role || !allowedTeams.includes(role)) {
        return res.status(403).json({ error: 'Insufficient permissions' });
      }
      
      req.userRole = role;
      req.userId = decoded.sub;
      next();
    } catch (err) {
      res.status(401).json({ error: 'Invalid token' });
    }
  };
}

module.exports = { requireRole, TEAM_ROLES, getUserRole };