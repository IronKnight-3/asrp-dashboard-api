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
  const res = await fetch(`${API}/guilds/${process.env.DISCORD_GUILD_ID}/members/${discordId}/roles/${roleId}`, {
    method: 'PUT', headers: { ...headers(), 'X-Audit-Log-Reason': encodeURIComponent(reason) },
  });
  if (!res.ok) {
    const err = await res.text().catch(() => '');
    console.error(`[Discord] Failed to add role ${roleId} to ${discordId} (${res.status}):`, err);
    throw new Error(`Discord rejected the role change.`);
  }
}

async function removeRole(discordId, roleId, reason = 'Dashboard action') {
  const res = await fetch(`${API}/guilds/${process.env.DISCORD_GUILD_ID}/members/${discordId}/roles/${roleId}`, {
    method: 'DELETE', headers: { ...headers(), 'X-Audit-Log-Reason': encodeURIComponent(reason) },
  });
  if (!res.ok) {
    const err = await res.text().catch(() => '');
    console.error(`[Discord] Failed to remove role ${roleId} from ${discordId} (${res.status}):`, err);
    // Do not throw an error here; just log it so the shift can still end.
  }
}

module.exports = { sendChannelMessage, sendDM, addRole, removeRole };