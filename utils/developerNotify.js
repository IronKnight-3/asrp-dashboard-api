// Direct message sent when the server owner adds someone as a web developer
// (or changes their rank). Components V2, same layout as the bot's notices.
const C = require('./components');
const { sendDM } = require('./discord');

const GROUP_TITLES = { Sections: 'Website sections', Actions: 'Actions', Bot: 'Discord bot', Special: 'Special' };

// Turn permission keys into readable lines grouped the way the rank editor
// shows them, using the shared catalog so labels never drift.
function describePermissions(permissions, catalog) {
  const keys = Array.isArray(permissions) && permissions.length ? permissions : ['*'];
  if (keys.includes('*')) return ['**Everything** - full access like the server owner (except owner-only settings).'];
  const byKey = new Map((catalog || []).map((p) => [p.key, p]));
  const groups = new Map();
  for (const key of keys) {
    const p = byKey.get(key);
    const label = p?.label || key.replace(/^(section|action|bot):/, '').replace(/[_-]/g, ' ');
    const group = p?.group || 'Actions';
    if (!groups.has(group)) groups.set(group, []);
    groups.get(group).push(label);
  }
  const lines = [];
  for (const [group, labels] of groups) {
    lines.push(`### ${GROUP_TITLES[group] || group}`);
    lines.push(labels.map((l) => `- ${l}`).join('\n'));
  }
  return lines;
}

async function sendDeveloperDM(discordId, { rankName, permissions, catalog, isNew, dashboardUrl }) {
  const title = isNew ? 'You are now a web developer' : 'Your developer rank changed';
  const rankLine = rankName ? `**Rank:** ${rankName}` : '**Rank:** Full access (no rank)';
  const lines = describePermissions(permissions, catalog);
  const parts = [
    C.text(`# <:shield:1515840428996562946> ${title}\n-# <t:${Math.floor(Date.now() / 1000)}:F> · AKSRP dashboard`),
    C.separator(),
    C.text(`${rankLine}\n\nThe server owner gave you access to the AKSRP dashboard and the Discord bot - **no Discord role is needed**, the bot recognizes your account directly. Here is what you can do:`),
    C.separator(),
    C.text(lines.join('\n\n')),
    C.separator(),
    C.text('-# Access is checked live: if the owner changes your rank it applies within a minute. Use `/help` in Discord, or ask the owner if something is missing.'),
  ];
  const url = String(dashboardUrl || '').replace(/\/+$/, '');
  if (url) parts.push(C.actionRow(C.button({ label: 'Open the dashboard', style: C.BTN_STYLE.LINK, url })));
  return sendDM(discordId, { components: [C.container(...parts)] }).catch(() => null);
}

module.exports = { sendDeveloperDM, describePermissions };
