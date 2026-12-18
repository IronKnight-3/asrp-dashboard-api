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

function dashboardBase() {
  return String(process.env.DASHBOARD_URL || '').replace(/\/+$/, '');
}

// The ticket embed for a freshly opened investigation file.
function investigationTicketContainer(inv, userId) {
  const fileUrl = dashboardBase() ? `${dashboardBase()}/investigations?id=${userId}` : null;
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
  if (fileUrl) parts.push(C.actionRow(C.button({ label: 'Open investigation file', style: C.BTN_STYLE.LINK, url: fileUrl })));
  return C.container(...parts);
}

// DM to the investigated member - they see the progress bar and file link.
function investigationMemberContainer(inv) {
  const fileUrl = dashboardBase() ? `${dashboardBase()}/investigations?id=${inv.userId}` : null;
  const progress = PROGRESS_LABELS[inv.progress] || inv.progress || 'Investigating';
  const parts = [
    C.text(`# <:hazard:1516053028258451456> You are under investigation\n-# <t:${Math.floor(Date.now() / 1000)}:F> · AKSRP staff management`),
    C.separator(),
    C.text(`An investigation has been opened regarding your staff conduct.\n\n* **Current status:** \`${progress}\`\n\n-# You will be contacted with the result. You can follow progress on the website.`),
  ];
  if (fileUrl) parts.push(C.actionRow(C.button({ label: 'View investigation progress', style: C.BTN_STYLE.LINK, url: fileUrl })));
  return C.container(...parts);
}

async function postInvestigationTicket(inv, userId, ticketChannelId) {
  if (!ticketChannelId) return null;
  return sendChannelMessage(ticketChannelId, { components: [investigationTicketContainer(inv, userId)] }).catch(() => null);
}

async function dmInvestigatedMember(inv) {
  return sendDM(inv.userId, { components: [investigationMemberContainer(inv)] }).catch(() => null);
}

module.exports = { investigationTicketContainer, investigationMemberContainer, postInvestigationTicket, dmInvestigatedMember, PROGRESS_LABELS };
