const FLAGS_COMPONENTS_V2 = 1 << 15;

const T = {
  ACTION_ROW: 1,
  BUTTON: 2,
  TEXT_DISPLAY: 10,
  SECTION: 9,
  THUMBNAIL: 11,
  MEDIA_GALLERY: 12,
  FILE: 13,
  SEPARATOR: 14,
  CONTAINER: 17,
};

const BTN_STYLE = { PRIMARY: 1, SECONDARY: 2, SUCCESS: 3, DANGER: 4, LINK: 5 };

function text(content) { return { type: T.TEXT_DISPLAY, content }; }
function separator(divider = true) { return { type: T.SEPARATOR, spacing: 1, divider }; }
function button({ customId, label, style = BTN_STYLE.SECONDARY, url = null, disabled = false, emoji = null }) {
  const b = { type: T.BUTTON, style, label };
  if (customId) b.custom_id = customId;
  if (url) b.url = url;
  if (disabled) b.disabled = true;
  if (emoji) b.emoji = emoji;
  return b;
}
function actionRow(...buttons) { return { type: T.ACTION_ROW, components: buttons }; }
function container(...components) { return { type: T.CONTAINER, components }; }
function thumbnail(url, { description = null, spoiler = false } = {}) {
  const t = { type: T.THUMBNAIL, media: { url } };
  if (description) t.description = description;
  if (spoiler) t.spoiler = true;
  return t;
}
function mediaGallery(items) {
  return {
    type: T.MEDIA_GALLERY,
    items: items.map((it) => {
      const item = { media: { url: typeof it === 'string' ? it : it.url } };
      if (it && typeof it === 'object' && it.spoiler) item.spoiler = true;
      if (it && typeof it === 'object' && it.description) item.description = it.description;
      return item;
    }),
  };
}
function section(texts, accessory) {
  // Accept raw strings OR pre-built TextDisplay components. (Previously
  // every input was re-wrapped with text(), so passing C.text(...) made
  // content an object and Discord rejected the whole message with 400.)
  const s = { type: T.SECTION, components: (Array.isArray(texts) ? texts : [texts]).map((t) => (typeof t === 'string' ? text(t) : t)) };
  if (accessory) s.accessory = accessory;
  return s;
}

function punishmentLogContainer(doc) {
  const label = { warning: 'Warning', kick: 'Kick', ban: 'Ban', bolo: 'BOLO' }[doc.type] || 'Punishment';
  const status = doc.type === 'bolo' ? 'Pending management approval' : 'Active record';
  const ts = Math.floor(new Date(doc.timestamp || Date.now()).getTime() / 1000);
  const profileLink = doc.robloxId ? `https://www.roblox.com/users/${doc.robloxId}/profile` : null;
  const playerStr = profileLink ? `[${doc.robloxUsername}](${profileLink})` : `\`${doc.robloxUsername}\` (Roblox ID unresolved)`;

  return container(
    text(`### <:document:1515840428996562946> ER:LC Moderation Record\n-# ${label} · ${status}`),
    separator(),
    text(
      `**Case ID**\n\`${doc.punishmentId}\`\n\n` +
      `**Player**\n${playerStr}${doc.robloxId ? ` · ID \`${doc.robloxId}\`` : ''}\n\n` +
      `**Issued by**\n\`${doc.loggedByUsername}\`${doc.loggedById ? ` · Roblox ID \`${doc.loggedById}\`` : ''}\n\n` +
      `**Reason**\n> ${doc.reason || 'No reason provided'}\n\n` +
      `**Logged**\n<t:${ts}:F> · <t:${ts}:R>`
    )
  );
}

function boloApprovalContainer(doc, approverRoleId) {
  const profileLink = doc.robloxId ? `https://www.roblox.com/users/${doc.robloxId}/profile` : null;
  const playerStr = profileLink ? `[${doc.robloxUsername}](${profileLink})` : `\`${doc.robloxUsername}\` (Roblox ID unresolved)`;

  return container(
    text(`### <:hazard:1516053028258451456> BOLO Review Required\n-# ER:LC · Management approval`),
    separator(),
    text(
      `**Case ID**\n\`${doc.punishmentId}\`\n\n` +
      `**Player**\n${playerStr}${doc.robloxId ? ` · ID \`${doc.robloxId}\`` : ''}\n\n` +
      `**Submitted by**\n\`${doc.loggedByUsername}\`\n\n` +
      `**Reason**\n> ${doc.reason || 'No reason provided'}\n\n` +
      `Only <@&${approverRoleId}> may approve or deny this case.`
    ),
    actionRow(
      button({ customId: `erlc_bolo_approve_${doc.punishmentId}`, label: 'Approve BOLO', style: BTN_STYLE.SUCCESS }),
      button({ customId: `erlc_bolo_deny_${doc.punishmentId}`, label: 'Deny BOLO', style: BTN_STYLE.DANGER })
    )
  );
}

// Resolved BOLO review card (no buttons) — replaces the approval card in
// Discord once the web dashboard (or a bot button) decides the case, so
// nobody can press Approve/Deny again. Mirrors the bot's result container.
function boloResolvedContainer(doc, approverId, approved) {
  const profileLink = doc.robloxId ? `https://www.roblox.com/users/${doc.robloxId}/profile` : null;
  const playerStr = profileLink ? `[${doc.robloxUsername}](${profileLink})` : `\`${doc.robloxUsername}\` (Roblox ID unresolved)`;
  return container(
    text(
      `### ${approved ? '<a:checkmark:1482036290022015014>' : '<a:xmark:1482372774684000306>'} BOLO ${approved ? 'Approved' : 'Denied'}\n` +
      `**Case ID**\n\`${doc.punishmentId}\`\n\n` +
      `**Player**\n${playerStr}${doc.robloxId ? ` · ID \`${doc.robloxId}\`` : ''}\n\n` +
      `**${approved ? 'Approved' : 'Denied'} By:** <@${approverId}>\n` +
      `**Submitted by**\n\`${doc.loggedByUsername || 'Dashboard'}\`\n\n` +
      `**Reason**\n> ${doc.reason || 'No reason provided'}` +
      (approved ? `\n\nThe player has been banned in-game based on this BOLO.` : '')
    )
  );
}

function shiftLogContainer(discordId, action, extraLines = []) {
  const labels = {
    start: { title: 'Shift Started', emoji: '<a:checkmark:1482036290022015014>' },
    break: { title: 'Shift Paused (On Break)', emoji: '<:clock_var_2:1515840425628270653>' },
    resume: { title: 'Shift Resumed', emoji: '<a:checkmark:1482036290022015014>' },
    end: { title: 'Shift Ended', emoji: '<a:xmark:1482372774684000306>' },
  };
  const info = labels[action];
  const parts = [text(`### ${info.emoji} ${info.title}\n> **Staff Member:** <@${discordId}>`)];
  if (extraLines.length) parts.push(text(extraLines.join('\n')));
  return container(...parts);
}

function loaRequestContainer(loa) {
  const fmt = (d) => `<t:${Math.floor(new Date(d).getTime() / 1000)}:F> (<t:${Math.floor(new Date(d).getTime() / 1000)}:R>)`;
  return container(
    text(`### <:clock_var_2:1515840425628270653> Leave of Absence Request`),
    text(
      `> **Staff Member:** <@${loa.discordId}>\n` +
      `> **Duration:** ${loa.days} day${loa.days === 1 ? '' : 's'}\n` +
      `> **Starts:** ${fmt(loa.startsAt)}\n` +
      `> **Ends:** ${fmt(loa.endsAt)}\n` +
      `> **Reason:** ${loa.reason}`
    ),
    actionRow(
      button({ customId: `loa_approve_${loa._id}`, label: 'Approve', style: BTN_STYLE.SUCCESS }),
      button({ customId: `loa_deny_${loa._id}`, label: 'Deny', style: BTN_STYLE.DANGER })
    )
  );
}

// Rendered after approve/deny — no action row, buttons are removed.
function loaResolvedContainer(loa, { action, reviewerId, denyReason }) {
  const fmt = (d) => `<t:${Math.floor(new Date(d).getTime() / 1000)}:F> (<t:${Math.floor(new Date(d).getTime() / 1000)}:R>)`;
  const approved = action === 'approved';
  const emoji = approved ? '<a:checkmark:1482036290022015014>' : '<a:xmark:1482372774684000306>';
  const title = approved ? 'Leave of Absence Approved' : 'Leave of Absence Denied';
  let body =
    `> **Staff Member:** <@${loa.discordId}>\n` +
    `> **Duration:** ${loa.days} day${loa.days === 1 ? '' : 's'}\n` +
    `> **Starts:** ${fmt(loa.startsAt)}\n` +
    `> **Ends:** ${fmt(loa.endsAt)}\n` +
    `> **Reason:** ${loa.reason}\n\n` +
    `**${approved ? 'Approved' : 'Denied'} by:** <@${reviewerId}>`;
  if (!approved && denyReason) body += `\n**Denial reason:** ${denyReason}`;
  return container(
    text(`### ${emoji} ${title}`),
    text(body)
  );
}

function staffRequestContainer({ type, initiatorId, playerCount, staffOnDuty, joinUrl, eligibleRoleId }) {
  const header = type === 'manual'
    ? `##  <:hazard:1516053028258451456> Staff Request \n-# CC: <@&${eligibleRoleId}> | <@${initiatorId}>\n <@${initiatorId}> has requested Staff to join the <:roblox:1509564878560690356> **ER:LC** server and go on Duty to help with Modcalls and Staff duties. If you are already in-game you are required to go on-duty otherwise this may lead to infractions.`
    : `##  <:hazard:1516053028258451456>  Automatic Staff Request \n-# CC: <@&${eligibleRoleId}> \nOur bot has mentioned that Modcalls are stacking up, so we request you to join in-game and go on duty. If you are already in-game you are required to go on-duty otherwise this may lead to infractions.`;
  const ts = Math.floor(Date.now() / 1000);
  return container(
    text(`${header}\n\n> ### ERLC Info:\n**ER:LC Playercount** \`${playerCount}\`\n**Staff On-Duty:** \`${staffOnDuty}\`\n\n-# Initiated <t:${ts}:R>`),
    separator(),
    actionRow(button({ label: 'Quick Join', style: BTN_STYLE.LINK, url: joinUrl }))
  );
}

module.exports = {
  FLAGS_COMPONENTS_V2, T, BTN_STYLE,
  text, separator, button, actionRow, container, thumbnail, mediaGallery, section,
  punishmentLogContainer, boloApprovalContainer, boloResolvedContainer, shiftLogContainer,
  loaRequestContainer, loaResolvedContainer, staffRequestContainer,
};