const { FLAGS_COMPONENTS_V2, text: textDisplay } = require('./components');

const API = 'https://discord.com/api/v10';

function headers() {
  return {
    Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}`,
    'Content-Type': 'application/json',
  };
}

// Last Discord error (status + body) from sendChannelMessage - surfaced in
// API deliveryErrors so the dashboard toast can say WHY posting failed
// (403 Missing Access, 404 Unknown Channel, 400 invalid payload...).
let _lastDiscordError = null;
function getLastDiscordError() { return _lastDiscordError; }

async function sendChannelMessage(channelId, { components, content = '', mentionRoles = [], mentionUsers = [], files = [], mentionEveryone = false }) {
  // Components V2 forbids legacy fields (content/embeds) - Discord 50035.
  // Any plain content becomes a top-level TextDisplay above the components
  // (role/user pings in it still work via allowed_mentions).
  const comps = [...(components || [])];
  if (content) comps.unshift(textDisplay(content));
  const body = {
    components: comps,
    flags: FLAGS_COMPONENTS_V2,
    // Once allowed_mentions is sent at all, Discord only pings the
    // mention types listed in `parse` (plus ids in roles/users). Without
    // parse:['everyone'] an @here in the text silently does not ping -
    // that is what killed session-vote @here pings. Opt in explicitly.
    allowed_mentions: { ...(mentionEveryone ? { parse: ['everyone'] } : {}), roles: mentionRoles, users: mentionUsers },
  };
  // With files (banner uploads), Discord needs multipart/form-data:
  // payload_json + files[i] parts, and media items reference them as
  // attachment://<filename>. Attached banners never expire and Discord
  // never has to fetch an external image URL for them.
  let res;
  if (files && files.length) {
    const fd = new FormData();
    fd.append('payload_json', JSON.stringify(body));
    files.forEach((f, i) => fd.append(`files[${i}]`, new Blob([f.buffer], { type: f.contentType || 'image/png' }), f.name));
    res = await fetch(`${API}/channels/${channelId}/messages`, {
      method: 'POST', headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` }, body: fd,
    });
  } else {
    res = await fetch(`${API}/channels/${channelId}/messages`, {
      method: 'POST', headers: headers(), body: JSON.stringify(body),
    });
  }
  if (!res.ok) {
    const err = await res.text().catch(() => '');
    _lastDiscordError = `${res.status}: ${String(err).slice(0, 220)}`;
    console.error(`[Discord] sendChannelMessage ${channelId} failed (${res.status}):`, err);
    return null;
  }
  try { return await res.json(); } catch (e) { return { id: null }; }
}

// Edit an existing message. Do NOT pass flags - the message already carries
// FLAGS_COMPONENTS_V2 from creation; re-setting it on PATCH is rejected by Discord.
async function editChannelMessage(channelId, messageId, { components, content = '', mentionRoles = [], mentionUsers = [], flags = null }) {
  const comps = [...(components || [])];
  if (content) comps.unshift(textDisplay(content));
  const body = {
    components: comps,
    allowed_mentions: { roles: mentionRoles, users: mentionUsers },
  };
  if (flags) body.flags = flags;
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

async function sendDM(discordId, { components, content = '', files = [] }) {
  const res = await fetch(`${API}/users/@me/channels`, {
    method: 'POST', headers: headers(), body: JSON.stringify({ recipient_id: discordId }),
  });
  if (!res.ok) { console.error('[Discord] DM channel create failed'); return null; }
  const dm = await res.json();
  return sendChannelMessage(dm.id, { components, content, files });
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

// Recent channel messages (newest first) - used to locate a review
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

module.exports = { sendChannelMessage, editChannelMessage, sendDM, addRole, removeRole, fetchChannelMessages, getLastDiscordError };