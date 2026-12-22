'use strict';
// Reads a Vinted "You sold an item on Vinted" email (as forwarded from Hotmail)
// and pulls out the buyer, item, price and the Vinted conversation id.

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', rsquo: '’', lsquo: '‘', ldquo: '“', rdquo: '”' };

function decodeEntities(s) {
  return s
    .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n)))
    .replace(/&#x([0-9a-f]+);/gi, (_, n) => String.fromCodePoint(parseInt(n, 16)))
    .replace(/&([a-z]+);/gi, (m, n) => (ENTITIES[n.toLowerCase()] !== undefined ? ENTITIES[n.toLowerCase()] : m));
}

function htmlToText(html) {
  return decodeEntities(
    String(html)
      .replace(/<(script|style)[\s\S]*?<\/\1>/gi, ' ')
      .replace(/<br\s*\/?>/gi, '\n')
      .replace(/<\/(p|div|tr|td|li|h\d|table|ol|ul)>/gi, '\n')
      .replace(/<[^>]+>/g, ' ')
  )
    .replace(/[ \t\u00a0]+/g, ' ')
    .replace(/ *\n */g, '\n')
    .replace(/\n{2,}/g, '\n')
    .trim();
}

// Vinted wraps links as links.vinted.com/t/<base64 of "https://www.vinted.com/inbox/<id>?...|...">.
function findConversationId(...sources) {
  for (const src of sources) {
    if (!src) continue;
    const direct = String(src).match(/vinted\.com\/inbox\/([0-9a-f-]{8,})/i);
    if (direct) return direct[1].toLowerCase();
    for (const m of String(src).matchAll(/links\.vinted\.com\/(?:e\/)?t\/([A-Za-z0-9_\-+/=]+)/g)) {
      let decoded = '';
      try { decoded = Buffer.from(m[1].replace(/=+$/, ''), 'base64url').toString('utf8'); } catch { continue; }
      const hit = decoded.match(/vinted\.com\/inbox\/([0-9a-f-]{8,})/i);
      if (hit) return hit[1].toLowerCase();
    }
  }
  return null;
}

// Balls in a listing title: "4 x 3 pack" / "4x 3-pack" = 12, "3-pack" / "12 balls" = that number, "dozen" = 12.
function ballCount(item) {
  const multi = item.match(/(\d{1,2})\s*x\s*(\d{1,3})\s*-?\s*(?:pack|pk)\b/i);
  if (multi) return Number(multi[1]) * Number(multi[2]);
  const pack = item.match(/(\d{1,3})\s*-?\s*(?:pack|pk|balls?)\b/i);
  if (pack) return Number(pack[1]);
  const dozens = item.match(/(\d{1,2})\s*dozen\b/i);
  if (dozens) return Number(dozens[1]) * 12;
  return /\bdozen\b/i.test(item) ? 12 : null;
}

function parseSale({ html, text, subject }) {
  const body = html ? htmlToText(html) : String(text || '');
  const all = `${subject || ''}\n${body}`;
  if (!/vinted/i.test(all) || !/sold an item on Vinted/i.test(all)) return null;

  const m = body.match(/(\S+)\s+has bought\s+([\s\S]+?)\s*\n?\s*(?:US)?\$\s?([\d,]+(?:\.\d{2})?)/);
  if (!m) return null;
  const buyer = m[1].trim().slice(0, 120);
  const item = m[2].replace(/\s+/g, ' ').trim().slice(0, 300);
  const cents = Math.round(Number(m[3].replace(/,/g, '')) * 100);
  if (!buyer || !item || !Number.isFinite(cents)) return null;

  const conversationId = findConversationId(html, text);
  return { buyer, item, cents, conversationId, quantity: ballCount(item) };
}

// Vinted's "<item> shipping label – use by <date>" email (PDF label attached).
function parseLabel({ html, text, subject }) {
  const body = html ? htmlToText(html) : String(text || '');
  const all = `${subject || ''}\n${body}`;
  if (!/vinted/i.test(all) || !/shipping label/i.test(all)) return null;
  const grab = (label) => {
    const m = body.match(new RegExp(`${label}:\\s*\\n?\\s*([^\\n]+)`, 'i'));
    return m ? m[1].trim() : '';
  };
  const item = grab('Item').replace(/\s+/g, ' ').slice(0, 300);
  const tracking = grab('Tracking code').replace(/[^A-Za-z0-9]/g, '').slice(0, 60);
  const transactionId = grab('Transaction ID').replace(/[^0-9A-Za-z-]/g, '').slice(0, 60);
  if (!item || !tracking) return null;
  return { item, tracking, transactionId: transactionId || null, quantity: ballCount(item) };
}

module.exports = { parseSale, parseLabel, ballCount, htmlToText, findConversationId };
