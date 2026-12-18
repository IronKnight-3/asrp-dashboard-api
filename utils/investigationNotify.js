// Investigation notifications: the management-ticket embed and the DM the
// investigated member receives. Components V2, same look as the bot's other
// notices (utils/components.js).
const C = require('./components');
const { sendChannelMessage, sendDM } = require('./discord');

const PROGRESS_LABELS = {
  investigating: 'Investigating',
  'choosing-result': 'Choosing result',
  'on-break': 'Taking a break',
  resolved: 'Resolved',
};

// DASHBOARD_URL wins; otherwise the caller passes the base it resolved,
// and the deployed frontend is the last resort so links always render.
function dashboardBase(explicit) {
  const base = explicit || process.env.DASHBOARD_URL || 'https://aksrp-dashboard-frontend.vercel.app';
  return String(base).replace(/\/+$/, '');
}

// The ticket embed for a freshly opened investigation file.
function investigationTicketContainer(inv, userId, baseUrl) {
  const fileUrl = `${dashboardBase(baseUrl)}/investigations?id=${userId}`;
  const progress = PROGRESS_LABELS[inv.progress] || inv.progress || 'Investigating';
  const parts = [
    C.text(`# <:hazard:1516053028258451456> Investigation opened\n-# <t:${Math.floor(Date.now() / 1000)}:F> · AKSRP staff management`),
    C.separator(),
    C.text(
      `* **Subject:** <@${userId}> (\`${userId}\`)\n` +
      `* **Type:** \`${String(inv.type || 'general')}\`\n` +
      `* **Progress:** \`${progress}\`\n` +
      (inv.reason ? `* **Reason:** ${inv.reason}` : '')
    ),
    C.separator(),
    C.text('-# Open the investigation file below to review promotions, infractions, training/shift history, and to add notes or evidence.'),
  ];
  // Link buttons sit directly in the container for Components V2.
  parts.push(C.actionRow(C.button({ label: 'Open investigation file', style: C.BTN_STYLE.LINK, url: fileUrl })));
  return C.container(...parts);
}

// DM to the investigated member - they see the progress bar and file link.
function investigationMemberContainer(inv, baseUrl) {
  const fileUrl = `${dashboardBase(baseUrl)}/investigations?id=${inv.userId}`;
  const progress = PROGRESS_LABELS[inv.progress] || inv.progress || 'Investigating';
  const parts = [
    C.text(`# <:hazard:1516053028258451456> You are under investigation\n-# <t:${Math.floor(Date.now() / 1000)}:F> · AKSRP staff management`),
    C.separator(),
    C.text(`An investigation has been opened regarding your staff conduct.\n\n* **Current status:** \`${progress}\`\n\n-# You will be contacted with the result. You can follow progress on the website.`),
  ];
  parts.push(C.actionRow(C.button({ label: 'View investigation progress', style: C.BTN_STYLE.LINK, url: fileUrl })));
  return C.container(...parts);
}

async function postInvestigationTicket(inv, userId, ticketChannelId, baseUrl) {
  if (!ticketChannelId) return null;
  return sendChannelMessage(ticketChannelId, { components: [investigationTicketContainer(inv, userId, baseUrl)] }).catch(() => null);
}

async function dmInvestigatedMember(inv, baseUrl) {
  return sendDM(inv.userId, { components: [investigationMemberContainer(inv, baseUrl)] }).catch(() => null);
}

module.exports = { investigationTicketContainer, investigationMemberContainer, postInvestigationTicket, dmInvestigatedMember, PROGRESS_LABELS, dashboardBase };
