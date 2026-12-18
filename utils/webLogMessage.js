// Builds the Components V2 message posted to the Website logs webhook.
//
// Goal: one glance tells you WHO did WHAT to WHOM and WHEN - no repeated
// heading, no raw collection names or 18-digit IDs where a username can be
// resolved instead.
const SOURCE_STYLE = {
  dashboard: { label: 'Dashboard', color: 0xf43f5e },
  cad: { label: 'CAD', color: 0x3b82f6 },
  bot: { label: 'Bot', color: 0x8b5cf6 },
  erlc: { label: 'ER:LC', color: 0xf59e0b },
};

function sourceOf(action) {
  const a = String(action || '');
  if (a.startsWith('bot.')) return 'bot';
  if (a.startsWith('cad.')) return 'cad';
  if (a.startsWith('erlc.')) return 'erlc';
  return 'dashboard';
}

// Human labels for the target types the log uses, so nobody reads
// "developer_rank" or "web_developer" again.
const TARGET_LABELS = {
  web_developer: 'developer',
  developer_rank: 'developer rank',
  web_user: 'website user',
  webcontrol: 'Web Control',
  log_channel: 'log channel',
  erlc_record: 'ER:LC record',
  cad_call: 'CAD call',
  cad_roster: 'CAD roster',
  cad_config: 'CAD config',
};

const short = (v, n = 60) => {
  const s = String(v ?? '').trim();
  return s.length > n ? s.slice(0, n - 1) + '\u2026' : s;
};

// Resolve the target of an entry to a name where the log's ID is a Discord
// user (developers, blocked users) - never show a bare snowflake.
async function describeTarget(entry, ctx) {
  const type = entry.targetType || null;
  const id = entry.targetId || null;
  if (!type) return null;
  const label = TARGET_LABELS[type] || type.replace(/[_-]/g, ' ');
  if (!id) return label;
  if (['web_developer', 'web_user'].includes(type) && /^\d{17,20}$/.test(String(id))) {
    const name = await ctx.discordUsernameFor(id).catch(() => null);
    return `${label} ${name ? `**${name}**` : `\`${id}\``}`;
  }
  if (type === 'developer_rank') {
    const rank = await ctx.DeveloperRank.findById(id).select('name').lean().catch(() => null);
    return `${label} ${rank?.name ? `**${rank.name}**` : `\`${id}\``}`;
  }
  // Log-channel mirror entries carry the full text in meta - use it.
  if (type === 'log_channel' && entry.meta?.text) return null;
  return `${label} \`${short(id, 32)}\``;
}

async function buildWebLogMessage(entry, ctx) {
  const source = sourceOf(entry.action);
  const style = SOURCE_STYLE[source];
  const who = entry.actorName || (entry.actorId ? await ctx.discordUsernameFor(entry.actorId).catch(() => null) : null);
  const what = ctx.actionText(entry.action);
  const target = await describeTarget(entry, ctx);
  const ts = entry.timestamp ? Math.floor(new Date(entry.timestamp).getTime() / 1000) : null;
  const detail = entry.meta?.text ? short(entry.meta.text, 160) : null;

  const lines = [`**${who ? `@${who}` : 'Someone'}** ${what}`];
  if (target) lines.push(`-# ${target}`);
  if (detail) lines.push(`-# ${detail}`);
  if (ts) lines.push(`-# <t:${ts}:f> · <t:${ts}:R>`);

  return {
    type: 17,
    accent_color: style.color,
    components: [
      // Plain text + divider only. Discord rejects the whole container
      // (400 {"components":["0"]}) for children it cannot validate, and a
      // disabled button in an ActionRow is one of those - the source label
      // is not worth losing the log over.
      { type: 10, content: lines.join('\n') },
      { type: 14, divider: true, spacing: 1 },
      { type: 10, content: `-# Source: **${style.label}**` },
    ],
  };
}

module.exports = { buildWebLogMessage, sourceOf, SOURCE_STYLE };
