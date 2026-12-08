// Minimal Discord REST client for the dashboard backend.
// Mirrors what discord.js does internally, but as plain fetch calls.
const { FLAGS_COMPONENTS_V2 } = require('./components');

const API = 'https://discord.com/api/v10';

function headers() {
  return {
    Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}`,
    'Content-Type': 'application/json',
  };
}

async function sendChannelMessage(channelId, { components, content = '', mentionRoles = [], mentionUsers = [] }) {
  const body = {
    content,
    components,
    flags: FLAGS_COMPONENTS_V2,
    allowed_mentions: { roles: mentionRoles, users: mentionUsers },
  };
  const res = await fetch(`${API}/channels/${channelId}/messages`, {
    method: 'POST', headers: headers(), body: JSON.stringify(body),
  });
  if (!res.ok) {
    const err = await res.text().catch(() => '');
    console.error(`[Discord] sendChannelMessage ${channelId} failed (${res.status}):`, err);
    return null;
  }
  return res.json();
}

async function sendDM(discordId, { components, content = '' }) {
  const res = await fetch(`${API}/users/@me/channels`, {
    method: 'POST', headers: headers(), body: JSON.stringify({ recipient_id: discordId }),
  });
  if (!res.ok) { console.error('[Discord] DM channel create failed'); return null; }
  const dm = await res.json();
  return sendChannelMessage(dm.id, { components, content });
}

async function addRole(discordId, roleId, reason = 'Dashboard action') {
  await fetch(`${API}/guilds/${process.env.DISCORD_GUILD_ID}/members/${discordId}/roles/${roleId}`, {
    method: 'PUT', headers: { ...headers(), 'X-Audit-Log-Reason': encodeURIComponent(reason) },
  }).catch((e) => console.error('[Discord] addRole failed:', e.message));
}

async function removeRole(discordId, roleId, reason = 'Dashboard action') {
  await fetch(`${API}/guilds/${process.env.DISCORD_GUILD_ID}/members/${discordId}/roles/${roleId}`, {
    method: 'DELETE', headers: { ...headers(), 'X-Audit-Log-Reason': encodeURIComponent(reason) },
  }).catch((e) => console.error('[Discord] removeRole failed:', e.message));
}

async function hasRole(discordId, roleId) {
  const res = await fetch(`${API}/guilds/${process.env.DISCORD_GUILD_ID}/members/${discordId}`, { headers: headers() });
  if (!res.ok) return false;
  const member = await res.json();
  return (member.roles || []).includes(roleId);
}

module.exports = { sendChannelMessage, sendDM, addRole, removeRole, hasRole };