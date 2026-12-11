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

// Edit an existing message. Do NOT pass flags — the message already carries
// FLAGS_COMPONENTS_V2 from creation; re-setting it on PATCH is rejected by Discord.
async function editChannelMessage(channelId, messageId, { components, content = '', mentionRoles = [], mentionUsers = [] }) {
  const body = {
    content,
    components,
    allowed_mentions: { roles: mentionRoles, users: mentionUsers },
  };
  const res = await fetch(`${API}/channels/${channelId}/messages/${messageId}`, {
    method: 'PATCH', headers: headers(), body: JSON.stringify(body),
  });
  if (!res.ok) {
    const err = await res.text().catch(() => '');
    console.error(`[Discord] editChannelMessage ${channelId}/${messageId} failed (${res.status}):`, err);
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
    console.error(`[Discord] addRole ${roleId} → ${discordId} (${res.status}):`, err);
    throw new Error('Discord rejected the role change.');
  }
}

async function removeRole(discordId, roleId, reason = 'Dashboard action') {
  const res = await fetch(`${API}/guilds/${process.env.DISCORD_GUILD_ID}/members/${discordId}/roles/${roleId}`, {
    method: 'DELETE', headers: { ...headers(), 'X-Audit-Log-Reason': encodeURIComponent(reason) },
  });
  if (!res.ok) {
    const err = await res.text().catch(() => '');
    console.error(`[Discord] removeRole ${roleId} from ${discordId} (${res.status}):`, err);
  }
}

// Recent channel messages (newest first) — used to locate a review
// message (e.g. a BOLO approval card) when its id wasn't stored.
async function fetchChannelMessages(channelId, limit = 100) {
  const res = await fetch(`${API}/channels/${channelId}/messages?limit=${Math.min(100, Math.max(1, limit))}`, { headers: headers() });
  if (!res.ok) {
    const err = await res.text().catch(() => '');
    console.error(`[Discord] fetchChannelMessages ${channelId} failed (${res.status}):`, err);
    return []; 
  }
  return res.json();
}

module.exports = { sendChannelMessage, editChannelMessage, sendDM, addRole, removeRole, fetchChannelMessages };