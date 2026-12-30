'use strict';
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const { pool, migrate, STATUSES } = require('./db');

const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const SESSION_SECRET = process.env.SESSION_SECRET || '';
const IS_PROD = process.env.NODE_ENV === 'production' || !!process.env.RENDER;
const SESSION_HOURS = 12;

if (ADMIN_PASSWORD.length < 10 || SESSION_SECRET.length < 32) {
  console.error('Set ADMIN_PASSWORD (10+ characters) and SESSION_SECRET (32+ characters) in Render > Environment.');
  process.exit(1);
}

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

// ---------- security headers ----------
app.use((req, res, next) => {
  res.set('X-Content-Type-Options', 'nosniff');
  res.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.set('X-Frame-Options', 'DENY');
  if (IS_PROD) res.set('Strict-Transport-Security', 'max-age=31536000');
  next();
});

// ---------- tiny in-memory rate limiter ----------
function limiter({ windowMs, max, message }) {
  const hits = new Map();
  setInterval(() => {
    const now = Date.now();
    for (const [k, v] of hits) if (v.reset < now) hits.delete(k);
  }, windowMs).unref();
  return (req, res, next) => {
    const now = Date.now();
    const key = req.ip;
    let h = hits.get(key);
    if (!h || h.reset < now) { h = { n: 0, reset: now + windowMs }; hits.set(key, h); }
    h.n += 1;
    if (h.n > max) return res.status(429).json({ error: message });
    next();
  };
}

// ---------- helpers ----------
// Express 4 does not catch errors thrown in async handlers; route them to the error handler.
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const clean = (v, max = 500) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
const intOrNull = (v) => {
  const n = Number.parseInt(v, 10);
  return Number.isFinite(n) ? n : null;
};
const moneyToCents = (v) => {
  if (v === null || v === undefined || v === '') return null;
  const n = Number(String(v).replace(/[$,\s]/g, ''));
  return Number.isFinite(n) && n >= 0 && n < 10_000_000 ? Math.round(n * 100) : undefined;
};
const dateOrNull = (v) => (typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v) ? v : null);
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const IMG_RE = /^data:image\/(png|jpeg|webp|gif|svg\+xml);base64,[A-Za-z0-9+/=]+$/;
const orderNo = (id) => `STG-${1000 + id}`;

function validImage(dataUrl, maxBytes) {
  if (!dataUrl) return null;
  if (typeof dataUrl !== 'string' || !IMG_RE.test(dataUrl)) return undefined;
  const b64 = dataUrl.slice(dataUrl.indexOf(',') + 1);
  if (b64.length * 0.75 > maxBytes) return undefined;
  return dataUrl;
}

async function logEvent(client, orderId, kind, text) {
  await client.query('INSERT INTO order_events (order_id, kind, text) VALUES ($1, $2, $3)', [orderId, kind, text]);
}

// ---------- optional email notification ----------
let mailer = null;
if (process.env.SMTP_USER && process.env.SMTP_PASS) {
  const nodemailer = require('nodemailer');
  mailer = nodemailer.createTransport({
    host: process.env.SMTP_HOST || 'smtp.gmail.com',
    port: Number(process.env.SMTP_PORT || 465),
    secure: Number(process.env.SMTP_PORT || 465) === 465,
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
  });
}
async function notifyNewOrder(o) {
  if (!mailer) return;
  const to = process.env.NOTIFY_EMAIL || process.env.SMTP_USER;
  const site = process.env.SITE_URL || '';
  const lines = [
    `New order ${orderNo(o.id)} from ${o.customer_name}`,
    '',
    `Email: ${o.email || '-'}`,
    `Phone: ${o.phone || '-'}`,
    `Team / business / event: ${o.organization || '-'}`,
    `For: ${o.occasion || '-'}`,
    `Quantity: ${o.quantity ?? '-'}`,
    `Ball color: ${o.ball_color || '-'}`,
    `Need by: ${o.need_by || 'Flexible'}`,
    `Logo: ${o.logo_choice || '-'}${o.logo_filename ? ` (${o.logo_filename} uploaded)` : ''}`,
    '',
    'Design details:',
    o.design_notes || '(none)',
    '',
    site ? `Open it in your sales portal: ${site}/admin#order-${o.id}` : 'Open your sales portal at /admin',
  ];
  try {
    await mailer.sendMail({
      from: `"Small Town Golf Co. website" <${process.env.SMTP_USER}>`,
      to,
      replyTo: o.email || undefined,
      subject: `New order ${orderNo(o.id)} — ${o.organization || o.customer_name} (${o.quantity ?? '?'} balls)`,
      text: lines.join('\n'),
    });
  } catch (err) {
    console.error('Order notification email failed:', err.message);
  }
}

// ---------- admin session (signed cookie) ----------
const COOKIE = 'stg_admin';
function sign(value) {
  return crypto.createHmac('sha256', SESSION_SECRET).update(value).digest('base64url');
}
function makeToken() {
  const exp = Date.now() + SESSION_HOURS * 3600 * 1000;
  const payload = `admin.${exp}`;
  return `${payload}.${sign(payload)}`;
}
function readCookie(req, name) {
  const header = req.headers.cookie || '';
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > -1 && part.slice(0, i).trim() === name) return decodeURIComponent(part.slice(i + 1).trim());
  }
  return null;
}
function isAuthed(req) {
  const tok = readCookie(req, COOKIE);
  if (!tok) return false;
  const parts = tok.split('.');
  if (parts.length !== 3) return false;
  const payload = `${parts[0]}.${parts[1]}`;
  const expected = sign(payload);
  const a = Buffer.from(parts[2]);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
  return Number(parts[1]) > Date.now();
}
function setSession(res, token, maxAgeSec) {
  const attrs = [`${COOKIE}=${token}`, 'Path=/', 'HttpOnly', 'SameSite=Strict', `Max-Age=${maxAgeSec}`];
  if (IS_PROD) attrs.push('Secure');
  res.set('Set-Cookie', attrs.join('; '));
}
function requireAdmin(req, res, next) {
  if (!isAuthed(req)) return res.status(401).json({ error: 'Please sign in again.' });
  // Every admin write must come from our own page (SameSite cookie + custom header).
  if (req.method !== 'GET' && req.get('X-Requested-With') !== 'stg-admin') {
    return res.status(403).json({ error: 'Request blocked.' });
  }
  res.set('Cache-Control', 'no-store');
  next();
}
function passwordMatches(input) {
  const a = crypto.createHash('sha256').update(String(input)).digest();
  const b = crypto.createHash('sha256').update(ADMIN_PASSWORD).digest();
  return crypto.timingSafeEqual(a, b);
}

// ---------- public: place an order ----------
app.post(
  '/api/orders',
  limiter({ windowMs: 60 * 60 * 1000, max: 20, message: 'Too many orders from this connection. Please email us instead.' }),
  express.json({ limit: '9mb' }),
  wrap(async (req, res) => {
    const b = req.body || {};
    if (clean(b.company_website)) return res.json({ ok: true, orderNo: 'STG-0000' }); // honeypot: bots fill hidden field

    const name = clean(b.name, 120);
    const email = clean(b.email, 200);
    const quantity = intOrNull(b.quantity);
    const problems = [];
    if (!name) problems.push('your name');
    if (!EMAIL_RE.test(email)) problems.push('a valid email');
    if (!(quantity > 0 && quantity <= 100000)) problems.push('how many balls');
    const logo = validImage(b.logoImage, 6 * 1024 * 1024);
    const preview = validImage(b.previewImage, 2 * 1024 * 1024);
    if (logo === undefined) problems.push('a logo image under 6 MB (PNG, JPG, SVG or WebP)');
    if (preview === undefined) problems.push('a smaller preview image');
    if (problems.length) return res.status(400).json({ error: `Please add ${problems.join(', ')}.` });

    let design = null;
    if (b.design && typeof b.design === 'object') {
      const s = JSON.stringify(b.design);
      if (s.length < 4000) design = b.design;
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const { rows } = await client.query(
        `INSERT INTO orders (source, customer_name, email, phone, organization, occasion, quantity, ball_color,
           need_by, logo_choice, design_notes, design, logo_image, logo_filename, preview_image)
         VALUES ('website',$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
         RETURNING *`,
        [name, email, clean(b.phone, 40), clean(b.organization, 200), clean(b.occasion, 80), quantity,
          clean(b.ballColor, 60), dateOrNull(b.needBy), clean(b.logoChoice, 80), clean(b.notes, 4000), design,
          logo, logo ? clean(b.logoFilename, 200) : null, preview]
      );
      await logEvent(client, rows[0].id, 'created', 'Order placed on the website');
      await client.query('COMMIT');
      res.status(201).json({ ok: true, orderNo: orderNo(rows[0].id) });
      notifyNewOrder(rows[0]);
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      console.error('Order save failed:', err);
      res.status(500).json({ error: 'We could not save your order. Please email us instead.' });
    } finally {
      client.release();
    }
  })
);

// ---------- Vinted sales imported from email ----------
// Hotmail forwards Vinted's "You sold an item" emails to CloudMailin, which posts them here as JSON.
// The secret token in the URL is the only way in, so the address stays private.
const { parseSale, parseLabel } = require('./vinted');
const VINTED_TOKEN = process.env.VINTED_INBOUND_TOKEN || '';
function tokenMatches(input) {
  const a = crypto.createHash('sha256').update(String(input)).digest();
  const b = crypto.createHash('sha256').update(VINTED_TOKEN).digest();
  return crypto.timingSafeEqual(a, b);
}
app.post(
  '/api/inbound/vinted/:token',
  limiter({ windowMs: 60 * 60 * 1000, max: 200, message: 'Too many requests.' }),
  (req, res, next) => {
    if (VINTED_TOKEN.length < 24 || !tokenMatches(req.params.token)) return res.status(404).json({ error: 'Not found.' });
    next();
  },
  express.json({ limit: '15mb' }),
  wrap(async (req, res) => {
    const b = req.body || {};
    const h = b.headers || {};
    const subject = h.subject || h.Subject || b.subject || '';
    const mail = { html: b.html || '', text: b.plain || b.text || '', subject };
    console.log(`Vinted inbound email: "${String(subject).slice(0, 120)}"`);
    const label = parseLabel(mail);
    if (label) return applyLabel(label, res);
    const sale = parseSale(mail);
    // Answer 200 even when we skip, so the mail service does not keep retrying other Vinted emails.
    if (!sale) return res.json({ ok: true, skipped: 'Not a Vinted sale or shipping label email' });

    const externalId = sale.conversationId
      ? `vinted:${sale.conversationId}`
      : `vinted:h:${crypto.createHash('sha256').update(`${sale.buyer}|${sale.item}|${sale.cents}|${h.date || h.Date || ''}`).digest('hex').slice(0, 32)}`;

    const product = matchProduct(await getProducts(), sale.item);
    const cost = costsFor(product, sale.quantity);
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      // The shipping label may have arrived first and created a placeholder order; complete it instead.
      const { rows: dupe } = await client.query(`SELECT id FROM orders WHERE external_id = $1`, [externalId]);
      const { rows: shell } = dupe.length ? { rows: [] } : await client.query(
        `SELECT id FROM orders WHERE source = 'vinted' AND customer_name = 'Vinted buyer' AND price_cents IS NULL
           AND lower(design_notes) = lower($1) ORDER BY created_at LIMIT 1 FOR UPDATE`, [sale.item]);
      if (shell.length) {
        const id = shell[0].id;
        await client.query(`UPDATE orders SET customer_name = $1, price_cents = $2, external_id = $3,
            internal_notes = $4, updated_at = now() WHERE id = $5`,
          [sale.buyer, sale.cents, externalId,
            `Vinted buyer: ${sale.buyer}\nItem: ${sale.item}`, id]);
        await logEvent(client, id, 'edit', `Buyer and price added from the Vinted sale email (${sale.buyer}, $${(sale.cents / 100).toFixed(2)})`);
        await client.query('COMMIT');
        return res.json({ ok: true, orderNo: orderNo(id), merged: true });
      }
      const { rows } = await client.query(
        `INSERT INTO orders (source, status, customer_name, organization, design_notes, price_cents, payment_method, internal_notes, external_id, quantity, need_by,
           unit_cost_cents, material_cost_cents)
         VALUES ('vinted', 'new', $1, 'Vinted', $2, $3, 'Vinted', $4, $5, $6, (now() AT TIME ZONE 'America/New_York')::date + 5, $7, $8)
         ON CONFLICT (external_id) WHERE external_id IS NOT NULL DO NOTHING
         RETURNING id`,
        [sale.buyer, sale.item, sale.cents,
          `Vinted buyer: ${sale.buyer}\nItem: ${sale.item}\nShip within 5 days. Make the label in the Vinted message thread with the buyer.`,
          externalId, sale.quantity, cost.unit, cost.material]
      );
      if (!rows.length) { await client.query('ROLLBACK'); console.log('Vinted sale already imported, skipped'); return res.json({ ok: true, skipped: 'Already imported' }); }
      await logEvent(client, rows[0].id, 'created', `Imported from a Vinted sale email (${sale.item}, $${(sale.cents / 100).toFixed(2)})`);
      if (product) await logEvent(client, rows[0].id, 'edit', `Cost filled from standard product "${product.name}" (${fmtMoney(product.cost_cents)} per ball)`);
      await client.query('COMMIT');
      console.log(`Vinted sale imported as ${orderNo(rows[0].id)}: ${sale.buyer}, ${sale.item}`);
      res.status(201).json({ ok: true, orderNo: orderNo(rows[0].id) });
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      console.error('Vinted import failed:', err);
      res.status(500).json({ error: 'Could not save the Vinted order.' });
    } finally {
      client.release();
    }
  })
);

// A shipping label email: mark the matching Vinted order Shipped and save the tracking number.
// Matching: same Vinted transaction id (repeat email), else the oldest open Vinted order for the
// same item that has no tracking yet. If no order matches (sale email never came in), one is created.
async function applyLabel(label, res) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    if (label.transactionId) {
      const { rows: done } = await client.query(`SELECT id FROM orders WHERE vinted_transaction_id = $1`, [label.transactionId]);
      if (done.length) { await client.query('ROLLBACK'); return res.json({ ok: true, skipped: 'Label already applied', orderNo: orderNo(done[0].id) }); }
    }
    const { rows: match } = await client.query(
      `SELECT id, status FROM orders WHERE source = 'vinted' AND tracking_code IS NULL
         AND status NOT IN ('shipped','delivered','cancelled') AND lower(design_notes) = lower($1)
       ORDER BY created_at LIMIT 1 FOR UPDATE`, [label.item]);
    let id;
    if (match.length) {
      id = match[0].id;
      await client.query(`UPDATE orders SET status = 'shipped', tracking_code = $1, vinted_transaction_id = $2, updated_at = now() WHERE id = $3`,
        [label.tracking, label.transactionId, id]);
      await logEvent(client, id, 'status', `Status: ${STATUS_NAMES[match[0].status] || match[0].status} → Shipped (Vinted shipping label)`);
    } else {
      const product = matchProduct(await getProducts(client), label.item);
      const cost = costsFor(product, label.quantity);
      const { rows } = await client.query(
        `INSERT INTO orders (source, status, customer_name, organization, design_notes, quantity, payment_method, internal_notes,
           external_id, tracking_code, vinted_transaction_id, unit_cost_cents, material_cost_cents)
         VALUES ('vinted', 'shipped', 'Vinted buyer', 'Vinted', $1, $2, 'Vinted', $3, $4, $5, $6, $7, $8)
         ON CONFLICT (external_id) WHERE external_id IS NOT NULL DO NOTHING RETURNING id`,
        [label.item, label.quantity,
          'The sale email for this order never came in, so the buyer and price are missing. Look them up in Vinted and add them here.',
          label.transactionId ? `vinted:tx:${label.transactionId}` : null, label.tracking, label.transactionId, cost.unit, cost.material]);
      if (!rows.length) { await client.query('ROLLBACK'); return res.json({ ok: true, skipped: 'Label already applied' }); }
      id = rows[0].id;
      await logEvent(client, id, 'created', 'Created from a Vinted shipping label email (no matching sale found)');
      if (product) await logEvent(client, id, 'edit', `Cost filled from standard product "${product.name}" (${fmtMoney(product.cost_cents)} per ball)`);
    }
    await logEvent(client, id, 'edit', `Tracking: ${label.tracking}${label.transactionId ? ` · Vinted transaction ${label.transactionId}` : ''}`);
    await client.query('COMMIT');
    console.log(`Vinted label applied to ${orderNo(id)}: ${label.item}, tracking ${label.tracking}`);
    res.json({ ok: true, orderNo: orderNo(id), status: 'shipped' });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Vinted label failed:', err);
    res.status(500).json({ error: 'Could not apply the Vinted shipping label.' });
  } finally { client.release(); }
}

// ---------- admin auth ----------
const adminJson = express.json({ limit: '9mb' });
app.post(
  '/api/admin/login',
  limiter({ windowMs: 15 * 60 * 1000, max: 10, message: 'Too many sign-in attempts. Try again in 15 minutes.' }),
  express.json({ limit: '10kb' }),
  (req, res) => {
    if (!passwordMatches((req.body || {}).password || '')) {
      return res.status(401).json({ error: 'That password is not right.' });
    }
    setSession(res, makeToken(), SESSION_HOURS * 3600);
    res.json({ ok: true });
  }
);
app.post('/api/admin/logout', (req, res) => {
  setSession(res, '', 0);
  res.json({ ok: true });
});
app.get('/api/admin/me', (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({ authed: isAuthed(req) });
});

// ---------- admin: orders ----------
const LIST_COLS = `id, created_at, updated_at, source, status, customer_name, email, phone, organization, occasion,
  quantity, ball_color, need_by, logo_choice, unit_cost_cents, material_cost_cents, price_cents, paid_cents, payment_method,
  (logo_image IS NOT NULL) AS has_logo, (preview_image IS NOT NULL) AS has_preview`;

function shapeOrder(r) {
  return { ...r, order_no: orderNo(r.id), need_by: r.need_by ? toISODate(r.need_by) : null };
}
function toISODate(d) {
  if (typeof d === 'string') return d.slice(0, 10);
  const y = d.getFullYear(), m = String(d.getMonth() + 1).padStart(2, '0'), day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}
// Return DATE columns as plain strings so time zones never shift them.
require('pg').types.setTypeParser(1082, (v) => v);

app.get('/api/admin/orders', requireAdmin, wrap(async (req, res) => {
  const where = [];
  const args = [];
  const status = clean(req.query.status, 40);
  if (status && status !== 'all') {
    if (status === 'open') where.push(`status NOT IN ('delivered','cancelled')`);
    else if (STATUSES.includes(status)) { args.push(status); where.push(`status = $${args.length}`); }
  }
  const q = clean(req.query.q, 100);
  if (q) {
    args.push(`%${q}%`);
    const p = `$${args.length}`;
    const num = q.replace(/^stg-?/i, '');
    const idCond = /^\d+$/.test(num) ? ` OR id = ${Number(num) - 1000}` : '';
    where.push(`(customer_name ILIKE ${p} OR email ILIKE ${p} OR organization ILIKE ${p} OR phone ILIKE ${p} OR design_notes ILIKE ${p}${idCond})`);
  }
  const sql = `SELECT ${LIST_COLS} FROM orders ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY created_at DESC LIMIT 500`;
  const { rows } = await pool.query(sql, args);
  res.json({ orders: rows.map(shapeOrder) });
}));

app.get('/api/admin/stats', requireAdmin, wrap(async (req, res) => {
  const { rows: [s] } = await pool.query(`
    SELECT
      count(*) FILTER (WHERE status NOT IN ('delivered','cancelled'))                       AS open_orders,
      count(*) FILTER (WHERE status = 'new')                                                AS new_orders,
      count(*) FILTER (WHERE status NOT IN ('shipped','delivered','cancelled') AND need_by IS NOT NULL
                         AND need_by <= current_date + 7)                                   AS due_soon,
      COALESCE(sum(GREATEST(COALESCE(price_cents,0) - paid_cents, 0)) FILTER (WHERE status <> 'cancelled'), 0) AS outstanding,
      COALESCE(sum(price_cents) FILTER (WHERE status <> 'cancelled'), 0)                     AS booked_total,
      COALESCE(sum(paid_cents), 0)                                                           AS collected_total,
      COALESCE(sum(quantity) FILTER (WHERE status NOT IN ('cancelled')), 0)                  AS balls_total,
      COALESCE(sum(price_cents - material_cost_cents) FILTER (WHERE status <> 'cancelled'
                 AND price_cents IS NOT NULL AND material_cost_cents IS NOT NULL), 0)           AS profit_total,
      COALESCE(sum(price_cents) FILTER (WHERE status <> 'cancelled'
                 AND price_cents IS NOT NULL AND material_cost_cents IS NOT NULL), 0)           AS profit_revenue,
      count(*) FILTER (WHERE status <> 'cancelled'
                 AND price_cents IS NOT NULL AND material_cost_cents IS NOT NULL)               AS costed_orders,
      count(*)                                                                               AS all_orders
    FROM orders`);
  const { rows: byStatus } = await pool.query(`SELECT status, count(*)::int AS n FROM orders GROUP BY status`);
  const { rows: [month] } = await pool.query(`
    SELECT COALESCE(sum(amount_cents), 0) AS collected_this_month FROM (
      SELECT (regexp_match(text, 'amount_cents=([0-9]+)'))[1]::int AS amount_cents
      FROM order_events
      WHERE kind = 'payment' AND date_trunc('month', at) = date_trunc('month', now())
    ) t`);
  const counts = Object.fromEntries(STATUSES.map((st) => [st, 0]));
  for (const r of byStatus) counts[r.status] = r.n;
  res.json({
    openOrders: Number(s.open_orders),
    newOrders: Number(s.new_orders),
    dueSoon: Number(s.due_soon),
    outstandingCents: Number(s.outstanding),
    bookedCents: Number(s.booked_total),
    collectedCents: Number(s.collected_total),
    collectedThisMonthCents: Number(month.collected_this_month),
    ballsTotal: Number(s.balls_total),
    profitCents: Number(s.profit_total),
    profitRevenueCents: Number(s.profit_revenue),
    costedOrders: Number(s.costed_orders),
    allOrders: Number(s.all_orders),
    counts,
  });
}));

app.get('/api/admin/orders/:id', requireAdmin, wrap(async (req, res) => {
  const id = intOrNull(req.params.id);
  const { rows } = await pool.query(`SELECT ${LIST_COLS}, design_notes, design, logo_filename, internal_notes, tracking_code, vinted_transaction_id FROM orders WHERE id = $1`, [id]);
  if (!rows.length) return res.status(404).json({ error: 'That order no longer exists.' });
  const { rows: events } = await pool.query(
    `SELECT id, at, kind, regexp_replace(text, ' ?\\[amount_cents=[0-9]+\\]', '') AS text FROM order_events WHERE order_id = $1 ORDER BY at DESC, id DESC`, [id]);
  res.json({ order: shapeOrder(rows[0]), events });
}));

function sendImage(column) {
  return wrap(async (req, res) => {
    const id = intOrNull(req.params.id);
    const { rows } = await pool.query(`SELECT ${column} AS img, logo_filename FROM orders WHERE id = $1`, [id]);
    const img = rows[0] && rows[0].img;
    if (!img) return res.status(404).end();
    const m = /^data:(image\/[a-z+]+);base64,(.*)$/.exec(img);
    if (!m) return res.status(404).end();
    res.set('Content-Type', m[1]);
    res.set('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; sandbox");
    res.set('Cache-Control', 'private, no-store');
    if (req.query.download) {
      const ext = { 'image/png': 'png', 'image/jpeg': 'jpg', 'image/webp': 'webp', 'image/gif': 'gif', 'image/svg+xml': 'svg' }[m[1]] || 'img';
      const base = column === 'logo_image' && rows[0].logo_filename ? rows[0].logo_filename.replace(/[^\w.-]+/g, '_') : `${orderNo(id)}-${column === 'logo_image' ? 'logo' : 'preview'}.${ext}`;
      res.set('Content-Disposition', `attachment; filename="${base}"`);
    }
    res.send(Buffer.from(m[2], 'base64'));
  });
}
app.get('/api/admin/orders/:id/logo', requireAdmin, sendImage('logo_image'));
app.get('/api/admin/orders/:id/preview', requireAdmin, sendImage('preview_image'));

const EDITABLE = {
  status: (v) => (STATUSES.includes(v) ? v : undefined),
  customer_name: (v) => clean(v, 120) || undefined,
  email: (v) => { const e = clean(v, 200); return e === '' || EMAIL_RE.test(e) ? e : undefined; },
  phone: (v) => clean(v, 40),
  organization: (v) => clean(v, 200),
  occasion: (v) => clean(v, 80),
  quantity: (v) => (v === '' || v === null ? null : (intOrNull(v) >= 0 ? intOrNull(v) : undefined)),
  ball_color: (v) => clean(v, 60),
  need_by: (v) => (v === '' || v === null ? null : dateOrNull(v) || undefined),
  logo_choice: (v) => clean(v, 80),
  design_notes: (v) => clean(v, 4000),
  unit_cost_cents: (v) => moneyToCents(v),
  material_cost_cents: (v) => moneyToCents(v),
  price_cents: (v) => moneyToCents(v),
  payment_method: (v) => clean(v, 60),
  internal_notes: (v) => clean(v, 8000),
};
const LABELS = {
  status: 'Status', customer_name: 'Name', email: 'Email', phone: 'Phone', organization: 'Team / business',
  occasion: 'Occasion', quantity: 'Quantity', ball_color: 'Ball color', need_by: 'Need by', logo_choice: 'Logo',
  design_notes: 'Design details', unit_cost_cents: 'Your cost per ball', material_cost_cents: 'Material cost', price_cents: 'Total quote', payment_method: 'Payment method', internal_notes: 'Internal notes',
};
const STATUS_NAMES = {
  new: 'New', quoted: 'Quoted', approved: 'Approved', in_production: 'In production', ready: 'Ready', shipped: 'Shipped',
  delivered: 'Delivered', cancelled: 'Cancelled',
};
const fmtMoney = (c) => (c === null || c === undefined ? '—' : `$${(c / 100).toFixed(2)}`);

function readEdits(body) {
  const out = {};
  const bad = [];
  for (const [k, fn] of Object.entries(EDITABLE)) {
    if (Object.prototype.hasOwnProperty.call(body, k)) {
      const v = fn(body[k]);
      if (v === undefined) bad.push(LABELS[k]);
      else out[k] = v;
    }
  }
  return { out, bad };
}

app.post('/api/admin/orders', requireAdmin, adminJson, wrap(async (req, res) => {
  const { out, bad } = readEdits(req.body || {});
  if (bad.length) return res.status(400).json({ error: `Check these fields: ${bad.join(', ')}.` });
  if (!out.customer_name) return res.status(400).json({ error: 'Add the customer’s name.' });
  const logo = validImage((req.body || {}).logoImage, 6 * 1024 * 1024);
  if (logo === undefined) return res.status(400).json({ error: 'The logo must be a PNG, JPG, SVG or WebP under 6 MB.' });
  const cols = Object.keys(out);
  const vals = Object.values(out);
  cols.push('source'); vals.push('manual');
  if (logo) { cols.push('logo_image', 'logo_filename'); vals.push(logo, clean(req.body.logoFilename, 200)); }
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      `INSERT INTO orders (${cols.join(',')}) VALUES (${cols.map((_, i) => `$${i + 1}`).join(',')}) RETURNING id`, vals);
    await logEvent(client, rows[0].id, 'created', 'Order added by hand in the sales portal');
    await client.query('COMMIT');
    res.status(201).json({ ok: true, id: rows[0].id, orderNo: orderNo(rows[0].id) });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error(err);
    res.status(500).json({ error: 'Could not save the order. Try again.' });
  } finally { client.release(); }
}));

app.patch('/api/admin/orders/:id', requireAdmin, adminJson, wrap(async (req, res) => {
  const id = intOrNull(req.params.id);
  const body = req.body || {};
  const { out, bad } = readEdits(body);
  if (bad.length) return res.status(400).json({ error: `Check these fields: ${bad.join(', ')}.` });
  const logo = body.logoImage === null ? null : validImage(body.logoImage, 6 * 1024 * 1024);
  if (body.logoImage !== undefined && logo === undefined) return res.status(400).json({ error: 'The logo must be a PNG, JPG, SVG or WebP under 6 MB.' });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows: cur } = await client.query('SELECT * FROM orders WHERE id = $1 FOR UPDATE', [id]);
    if (!cur.length) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'That order no longer exists.' }); }
    const before = cur[0];
    const sets = [];
    const vals = [];
    const changes = [];
    for (const [k, v] of Object.entries(out)) {
      const old = k === 'need_by' ? (before.need_by || null) : before[k];
      if ((old ?? '') === (v ?? '')) continue;
      vals.push(v); sets.push(`${k} = $${vals.length}`);
      if (k === 'status') changes.push(`Status: ${STATUS_NAMES[before.status] || before.status} → ${STATUS_NAMES[v]}`);
      else if (k === 'price_cents' || k === 'unit_cost_cents' || k === 'material_cost_cents') changes.push(`${LABELS[k]}: ${fmtMoney(before[k])} → ${fmtMoney(v)}`);
      else if (k === 'internal_notes' || k === 'design_notes') changes.push(`${LABELS[k]} updated`);
      else changes.push(`${LABELS[k]}: ${old || '—'} → ${v || '—'}`);
    }
    if (body.logoImage !== undefined) {
      vals.push(logo); sets.push(`logo_image = $${vals.length}`);
      vals.push(logo ? clean(body.logoFilename, 200) : null); sets.push(`logo_filename = $${vals.length}`);
      changes.push(logo ? 'Logo file replaced' : 'Logo file removed');
    }
    // Payments are recorded as additions, so the history shows each one.
    const pay = moneyToCents(body.addPaymentDollars);
    if (body.addPaymentDollars !== undefined && body.addPaymentDollars !== '') {
      if (pay === undefined || pay === null || pay === 0) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'Enter the payment amount in dollars, like 45 or 45.50.' }); }
      vals.push(before.paid_cents + pay); sets.push(`paid_cents = $${vals.length}`);
      const method = clean(body.paymentMethodForPayment, 60);
      await logEvent(client, id, 'payment', `Payment recorded: ${fmtMoney(pay)}${method ? ` (${method})` : ''} [amount_cents=${pay}]`);
    }
    // One-click "Mark paid": records a payment for whatever is still owed.
    let markedPaid = null;
    if (body.markPaid === true) {
      if (before.price_cents === null) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'Set the order total first, then mark it paid.' }); }
      const due = before.price_cents - (before.paid_cents || 0);
      if (due > 0) {
        vals.push(before.price_cents); sets.push(`paid_cents = $${vals.length}`);
        const method = clean(body.paymentMethodForPayment, 60) || before.payment_method || '';
        const { rows: ev } = await client.query('INSERT INTO order_events (order_id, kind, text) VALUES ($1, $2, $3) RETURNING id',
          [id, 'payment', `Marked paid in full: ${fmtMoney(due)}${method ? ` (${method})` : ''} [amount_cents=${due}]`]);
        markedPaid = { eventId: ev[0].id, amountCents: due };
      }
    }
    // Undo a "Mark paid" made a moment ago (removes that payment and its history line).
    if (body.undoMarkPaid !== undefined) {
      const evId = intOrNull(body.undoMarkPaid);
      const { rows: ev } = await client.query(
        `SELECT id, (regexp_match(text, 'amount_cents=([0-9]+)'))[1]::int AS cents FROM order_events
         WHERE id = $1 AND order_id = $2 AND kind = 'payment' AND text LIKE 'Marked paid in full:%' AND at > now() - interval '30 minutes'`, [evId, id]);
      if (!ev.length) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'That can no longer be undone. Record a refund instead.' }); }
      vals.push(Math.max(0, (before.paid_cents || 0) - (ev[0].cents || 0))); sets.push(`paid_cents = $${vals.length}`);
      await client.query('DELETE FROM order_events WHERE id = $1', [ev[0].id]);
    }
    if (body.refundDollars !== undefined && body.refundDollars !== '') {
      const ref = moneyToCents(body.refundDollars);
      if (!ref) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'Enter the refund amount in dollars.' }); }
      vals.push(Math.max(0, before.paid_cents - ref)); sets.push(`paid_cents = $${vals.length}`);
      await logEvent(client, id, 'payment', `Refund recorded: ${fmtMoney(ref)} [amount_cents=0]`);
    }
    if (sets.length) {
      vals.push(id);
      await client.query(`UPDATE orders SET ${sets.join(', ')}, updated_at = now() WHERE id = $${vals.length}`, vals);
    }
    for (const c of changes) await logEvent(client, id, c.startsWith('Status') ? 'status' : 'edit', c);
    const note = clean(body.addNote, 2000);
    if (note) await logEvent(client, id, 'note', note);
    await client.query('COMMIT');
    res.json({ ok: true, markedPaid });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error(err);
    res.status(500).json({ error: 'Could not save the changes. Try again.' });
  } finally { client.release(); }
}));

app.delete('/api/admin/orders/:id', requireAdmin, wrap(async (req, res) => {
  const id = intOrNull(req.params.id);
  const { rowCount } = await pool.query('DELETE FROM orders WHERE id = $1', [id]);
  if (!rowCount) return res.status(404).json({ error: 'That order no longer exists.' });
  res.json({ ok: true });
}));

// ---------- admin: invoices ----------
const INVOICE_STATUSES = ['draft', 'sent', 'paid', 'void'];
const INVOICE_STATUS_NAMES = { draft: 'Draft', sent: 'Sent', paid: 'Paid', void: 'Void' };
const DEFAULT_BUSINESS = {
  name: 'Small Town Golf Co.',
  address: '',
  phone: '',
  email: 'SmallTownGolfCo@gmail.com',
  website: 'smalltowngolfco.com',
  notes: 'Thank you for supporting a local business!',
};
async function getBusiness(db = pool) {
  const { rows } = await db.query(`SELECT value FROM settings WHERE key = 'business'`);
  return { ...DEFAULT_BUSINESS, ...(rows[0] ? rows[0].value : {}) };
}
function businessFromText(b) {
  return [b.name, b.address, [b.phone, b.email].filter(Boolean).join(' · '), b.website].filter(Boolean).join('\n');
}
const invoiceNo = (id) => `INV-${1000 + id}`;

// Line items: [{ description, qty, unit_cents }]. Quantities may have decimals (e.g. 1.5 hours).
function cleanItems(v) {
  if (!Array.isArray(v) || v.length > 60) return undefined;
  const out = [];
  for (const it of v) {
    if (!it || typeof it !== 'object') return undefined;
    const description = clean(it.description, 1000);
    const qtyRaw = it.qty === '' || it.qty === null || it.qty === undefined ? 0 : Number(String(it.qty).replace(/,/g, ''));
    if (!Number.isFinite(qtyRaw) || qtyRaw < 0 || qtyRaw > 1_000_000) return undefined;
    const unit = it.unit_dollars !== undefined ? moneyToCents(it.unit_dollars) : (Number.isInteger(it.unit_cents) ? it.unit_cents : null);
    if (unit === undefined || (unit !== null && (unit < 0 || unit > 1_000_000_000))) return undefined;
    if (!description && !qtyRaw && !unit) continue; // drop blank rows
    out.push({ description, qty: Math.round(qtyRaw * 100) / 100, unit_cents: unit || 0 });
  }
  return out;
}
function invoiceTotals(inv) {
  const items = Array.isArray(inv.items) ? inv.items : [];
  const subtotal = items.reduce((s, it) => s + Math.round((Number(it.qty) || 0) * (it.unit_cents || 0)), 0);
  const discount = Math.min(inv.discount_cents || 0, subtotal);
  const taxRate = Number(inv.tax_percent) || 0;
  const tax = Math.round((subtotal - discount) * taxRate / 100);
  const total = subtotal - discount + tax;
  return { subtotal_cents: subtotal, discount_cents: discount, tax_cents: tax, total_cents: total,
    balance_cents: Math.max(0, total - (inv.paid_cents || 0)) };
}
function shapeInvoice(r) {
  return { ...r, tax_percent: Number(r.tax_percent) || 0, issue_date: r.issue_date ? toISODate(r.issue_date) : null,
    needed_by: r.needed_by ? toISODate(r.needed_by) : null,
    order_no: r.order_id ? orderNo(r.order_id) : null, ...invoiceTotals(r) };
}
const INVOICE_EDITABLE = {
  number: (v) => clean(v, 40) || undefined,
  status: (v) => (INVOICE_STATUSES.includes(v) ? v : undefined),
  issue_date: (v) => (v === '' || v === null ? null : dateOrNull(v) || undefined),
  due_text: (v) => clean(v, 80),
  from_text: (v) => clean(v, 1000),
  bill_to: (v) => clean(v, 1000),
  items: (v) => cleanItems(v),
  discount_cents: (v) => { const c = moneyToCents(v); return c === undefined ? undefined : c || 0; },
  tax_percent: (v) => { if (v === '' || v === null) return 0; const n = Number(String(v).replace(/%/g, '')); return Number.isFinite(n) && n >= 0 && n <= 100 ? Math.round(n * 1000) / 1000 : undefined; },
  paid_cents: (v) => { const c = moneyToCents(v); return c === undefined ? undefined : c || 0; },
  notes: (v) => clean(v, 4000),
  design_text: (v) => clean(v, 4000),
  needed_by: (v) => (v === '' || v === null ? null : dateOrNull(v) || undefined),
  picture: (v) => (['none', 'logo', 'preview'].includes(v) ? v : undefined),
};
const INVOICE_LABELS = { number: 'Invoice number', status: 'Status', issue_date: 'Invoice date', due_text: 'Due',
  from_text: 'From', bill_to: 'Bill to', items: 'Line items', discount_cents: 'Discount', tax_percent: 'Tax %',
  paid_cents: 'Amount paid', notes: 'Notes', design_text: 'Design details', needed_by: 'Needed by', picture: 'Picture' };
function readInvoiceEdits(body) {
  const out = {}; const bad = [];
  for (const [k, fn] of Object.entries(INVOICE_EDITABLE)) {
    if (Object.prototype.hasOwnProperty.call(body, k)) {
      const v = fn(body[k]);
      if (v === undefined) bad.push(INVOICE_LABELS[k]); else out[k] = v;
    }
  }
  return { out, bad };
}
// What an invoice copies from an order. Used when creating one and by "Copy from order".
function invoiceFromOrder(order) {
  const qty = order.quantity || 0;
  const price = order.price_cents;
  const details = [order.ball_color && `${order.ball_color} balls`, order.logo_choice].filter(Boolean).join(', ');
  const desc = `Custom printed golf balls${details ? ` (${details})` : ''}${order.occasion ? ` – ${order.occasion}` : ''}`;
  let item;
  if (qty > 0 && price !== null && price % qty === 0) item = { description: desc, qty, unit_cents: price / qty };
  else if (qty > 0 && price !== null) item = { description: `${desc} – ${qty} balls`, qty: 1, unit_cents: price };
  else if (qty > 0) item = { description: desc, qty, unit_cents: 0 };
  else item = { description: desc, qty: 1, unit_cents: price || 0 };
  return {
    bill_to: [order.customer_name, order.organization, order.email, order.phone].filter(Boolean).join('\n'),
    item,
    design_text: order.design_notes || '',
    needed_by: order.need_by ? toISODate(order.need_by) : null,
    paid_cents: order.paid_cents || 0,
    picture: order.preview_image ? 'preview' : order.logo_image ? 'logo' : 'none',
    has_logo: !!order.logo_image,
    has_preview: !!order.preview_image,
  };
}

app.get('/api/admin/orders/:id/invoice-copy', requireAdmin, wrap(async (req, res) => {
  const { rows } = await pool.query('SELECT * FROM orders WHERE id = $1', [intOrNull(req.params.id)]);
  if (!rows.length) return res.status(404).json({ error: 'That order no longer exists.' });
  res.json({ copy: invoiceFromOrder(rows[0]) });
}));

const INVOICE_COLS = `i.*, o.customer_name AS order_customer, o.paid_cents AS order_paid_cents,
  (o.logo_image IS NOT NULL) AS order_has_logo, (o.preview_image IS NOT NULL) AS order_has_preview`;

// ---------- standard products (your cost per ball) ----------
// A product matches an order when its name appears in the order's item text (case doesn't matter).
// The longest matching name wins, so "Wilson Boost" and "Wilson Boost Pro" can both exist.
const normText = (t) => String(t || '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
async function getProducts(db = pool) {
  const { rows } = await db.query(`SELECT value FROM settings WHERE key = 'products'`);
  return rows[0] && Array.isArray(rows[0].value) ? rows[0].value : [];
}
function matchProduct(products, text) {
  const hay = ` ${normText(text)} `;
  let best = null;
  for (const p of products) {
    const n = normText(p.name);
    if (n && hay.includes(` ${n} `) && (!best || n.length > normText(best.name).length)) best = p;
  }
  return best;
}
function costsFor(product, quantity) {
  if (!product) return { unit: null, material: null };
  return { unit: product.cost_cents, material: quantity ? product.cost_cents * quantity : null };
}

app.get('/api/admin/products', requireAdmin, wrap(async (req, res) => {
  res.json({ products: await getProducts() });
}));
app.put('/api/admin/products', requireAdmin, adminJson, wrap(async (req, res) => {
  const list = Array.isArray((req.body || {}).products) ? req.body.products : null;
  if (!list || list.length > 200) return res.status(400).json({ error: 'Could not read the product list.' });
  const products = [];
  const seen = new Set();
  for (const raw of list) {
    const name = clean((raw || {}).name, 80);
    if (!name && ((raw || {}).cost === '' || (raw || {}).cost === undefined)) continue; // blank row
    const cost = moneyToCents((raw || {}).cost);
    if (!name || !normText(name)) return res.status(400).json({ error: 'Every product needs a name.' });
    if (cost === null || cost === undefined) return res.status(400).json({ error: `Add a cost per ball for ${name}.` });
    const key = normText(name);
    if (seen.has(key)) return res.status(400).json({ error: `${name} is listed twice.` });
    seen.add(key);
    products.push({ name, cost_cents: cost });
  }
  const client = await pool.connect();
  let filled = 0;
  try {
    await client.query('BEGIN');
    await client.query(`INSERT INTO settings (key, value) VALUES ('products', $1)
      ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, [JSON.stringify(products)]);
    // Fill in cost on open orders that don't have one yet. Orders with a cost already are never changed.
    const { rows } = await client.query(`SELECT id, design_notes, quantity, material_cost_cents FROM orders
      WHERE unit_cost_cents IS NULL AND status <> 'cancelled' AND design_notes IS NOT NULL`);
    for (const o of rows) {
      const p = matchProduct(products, o.design_notes);
      if (!p) continue;
      const c = costsFor(p, o.quantity);
      await client.query(`UPDATE orders SET unit_cost_cents = $1,
          material_cost_cents = COALESCE(material_cost_cents, $2), updated_at = now() WHERE id = $3`, [c.unit, c.material, o.id]);
      await logEvent(client, o.id, 'edit', `Cost filled from standard product "${p.name}" (${fmtMoney(p.cost_cents)} per ball)`);
      filled += 1;
    }
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally { client.release(); }
  res.json({ ok: true, products, filled });
}));

app.get('/api/admin/business', requireAdmin, wrap(async (req, res) => {
  res.json({ business: await getBusiness() });
}));
app.put('/api/admin/business', requireAdmin, adminJson, wrap(async (req, res) => {
  const b = req.body || {};
  const value = {
    name: clean(b.name, 120) || DEFAULT_BUSINESS.name,
    address: clean(b.address, 400), phone: clean(b.phone, 40), email: clean(b.email, 200),
    website: clean(b.website, 200), notes: clean(b.notes, 2000),
  };
  await pool.query(`INSERT INTO settings (key, value) VALUES ('business', $1)
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, [JSON.stringify(value)]);
  res.json({ ok: true, business: value });
}));

app.get('/api/admin/invoices', requireAdmin, wrap(async (req, res) => {
  const where = []; const args = [];
  const status = clean(req.query.status, 20);
  if (status && INVOICE_STATUSES.includes(status)) { args.push(status); where.push(`i.status = $${args.length}`); }
  const orderId = intOrNull(req.query.order);
  if (orderId) { args.push(orderId); where.push(`i.order_id = $${args.length}`); }
  const q = clean(req.query.q, 100);
  if (q) { args.push(`%${q}%`); where.push(`(i.number ILIKE $${args.length} OR i.bill_to ILIKE $${args.length} OR o.customer_name ILIKE $${args.length})`); }
  const { rows } = await pool.query(`SELECT ${INVOICE_COLS} FROM invoices i LEFT JOIN orders o ON o.id = i.order_id
    ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY i.created_at DESC LIMIT 500`, args);
  const { rows: counts } = await pool.query(`SELECT status, count(*)::int AS n FROM invoices GROUP BY status`);
  res.json({ invoices: rows.map(shapeInvoice), counts: Object.fromEntries(counts.map((r) => [r.status, r.n])) });
}));

app.get('/api/admin/invoices/:id', requireAdmin, wrap(async (req, res) => {
  const { rows } = await pool.query(`SELECT ${INVOICE_COLS} FROM invoices i LEFT JOIN orders o ON o.id = i.order_id WHERE i.id = $1`,
    [intOrNull(req.params.id)]);
  if (!rows.length) return res.status(404).json({ error: 'That invoice no longer exists.' });
  res.json({ invoice: shapeInvoice(rows[0]) });
}));

// Create an invoice, either filled in from an order (orderId) or blank.
app.post('/api/admin/invoices', requireAdmin, adminJson, wrap(async (req, res) => {
  const body = req.body || {};
  const orderId = intOrNull(body.orderId);
  const issue = dateOrNull(body.issueDate);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const biz = await getBusiness(client);
    let order = null;
    if (orderId) {
      const { rows } = await client.query('SELECT * FROM orders WHERE id = $1', [orderId]);
      if (!rows.length) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'That order no longer exists.' }); }
      order = rows[0];
    }
    const d = order ? invoiceFromOrder(order) : null;
    const { rows } = await client.query(
      `INSERT INTO invoices (order_id, issue_date, due_text, from_text, bill_to, items, paid_cents, notes, design_text, needed_by, picture)
       VALUES ($1, COALESCE($2::date, current_date), 'Due on receipt', $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id`,
      [order ? order.id : null, issue, businessFromText(biz), d ? d.bill_to : '',
        JSON.stringify(d ? [d.item] : [{ description: '', qty: 1, unit_cents: 0 }]), d ? d.paid_cents : 0, biz.notes,
        d ? d.design_text : null, d ? d.needed_by : null, d ? d.picture : 'none']);
    const id = rows[0].id;
    // Use INV-<1000+id>; if that number was typed onto another invoice by hand, add a letter.
    let number = invoiceNo(id);
    for (const suffix of ['', '-B', '-C', '-D', '-E']) {
      const { rows: dup } = await client.query('SELECT 1 FROM invoices WHERE number = $1', [invoiceNo(id) + suffix]);
      if (!dup.length) { number = invoiceNo(id) + suffix; break; }
    }
    await client.query('UPDATE invoices SET number = $1 WHERE id = $2', [number, id]);
    if (order) await logEvent(client, order.id, 'edit', `Invoice ${number} created`);
    await client.query('COMMIT');
    res.status(201).json({ ok: true, id, number });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error(err);
    res.status(500).json({ error: 'Could not create the invoice. Try again.' });
  } finally { client.release(); }
}));

app.patch('/api/admin/invoices/:id', requireAdmin, adminJson, wrap(async (req, res) => {
  const id = intOrNull(req.params.id);
  const { out, bad } = readInvoiceEdits(req.body || {});
  if (bad.length) return res.status(400).json({ error: `Check these fields: ${bad.join(', ')}.` });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows: cur } = await client.query('SELECT * FROM invoices WHERE id = $1 FOR UPDATE', [id]);
    if (!cur.length) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'That invoice no longer exists.' }); }
    const before = cur[0];
    if (out.number && out.number !== before.number) {
      const { rows: dup } = await client.query('SELECT 1 FROM invoices WHERE number = $1 AND id <> $2', [out.number, id]);
      if (dup.length) { await client.query('ROLLBACK'); return res.status(400).json({ error: `Invoice number ${out.number} is already used.` }); }
    }
    const sets = []; const vals = [];
    for (const [k, v] of Object.entries(out)) {
      vals.push(k === 'items' ? JSON.stringify(v) : v); sets.push(`${k} = $${vals.length}`);
    }
    if (sets.length) {
      vals.push(id);
      await client.query(`UPDATE invoices SET ${sets.join(', ')}, updated_at = now() WHERE id = $${vals.length}`, vals);
    }
    if (before.order_id && out.status && out.status !== before.status) {
      await logEvent(client, before.order_id, 'edit',
        `Invoice ${out.number || before.number}: ${INVOICE_STATUS_NAMES[before.status]} → ${INVOICE_STATUS_NAMES[out.status]}`);
    }
    await client.query('COMMIT');
    res.json({ ok: true });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error(err);
    res.status(500).json({ error: 'Could not save the invoice. Try again.' });
  } finally { client.release(); }
}));

app.delete('/api/admin/invoices/:id', requireAdmin, wrap(async (req, res) => {
  const id = intOrNull(req.params.id);
  const { rows } = await pool.query('DELETE FROM invoices WHERE id = $1 RETURNING order_id, number', [id]);
  if (!rows.length) return res.status(404).json({ error: 'That invoice no longer exists.' });
  if (rows[0].order_id) await logEvent(pool, rows[0].order_id, 'edit', `Invoice ${rows[0].number} deleted`);
  res.json({ ok: true });
}));

app.get('/api/admin/export.csv', requireAdmin, wrap(async (req, res) => {
  const { rows } = await pool.query(`SELECT ${LIST_COLS}, design_notes, internal_notes FROM orders ORDER BY created_at DESC`);
  const head = ['Order', 'Placed', 'Source', 'Status', 'Customer', 'Email', 'Phone', 'Team / business', 'Occasion', 'Quantity',
    'Ball color', 'Need by', 'Logo', 'Total quote', 'Your cost per ball', 'Material cost', 'Profit', 'Paid', 'Balance', 'Payment method', 'Design details', 'Internal notes'];
  const esc = (v) => {
    let s = v === null || v === undefined ? '' : String(v);
    if (/^[=+\-@\t\r]/.test(s) && !/^-\d+(\.\d+)?$/.test(s)) s = `'${s}`; // stop spreadsheet formula injection (plain negative numbers are safe)
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const money = (c) => (c === null || c === undefined ? '' : (c / 100).toFixed(2));
  const lines = [head.join(',')];
  for (const r of rows) {
    lines.push([
      orderNo(r.id), new Date(r.created_at).toISOString().slice(0, 10), r.source, STATUS_NAMES[r.status] || r.status,
      r.customer_name, r.email, r.phone, r.organization, r.occasion, r.quantity, r.ball_color, r.need_by || '',
      r.logo_choice, money(r.price_cents), money(r.unit_cost_cents), money(r.material_cost_cents),
      r.price_cents === null || r.material_cost_cents === null ? '' : money(r.price_cents - r.material_cost_cents), money(r.paid_cents),
      r.price_cents === null ? '' : money(Math.max(0, r.price_cents - r.paid_cents)),
      r.payment_method, r.design_notes, r.internal_notes,
    ].map(esc).join(','));
  }
  res.set('Content-Type', 'text/csv; charset=utf-8');
  res.set('Content-Disposition', `attachment; filename="small-town-golf-orders-${new Date().toISOString().slice(0, 10)}.csv"`);
  res.send('﻿' + lines.join('\r\n'));
}));

// ---------- the owner's Business Hub (off unless HUB_URL is set) ----------
const HL = require('./hublink');
app.get('/api/hub', wrap(async (req, res) => {
  if (!(await HL.feedOk('golf', req))) return res.status(404).json({ error: 'Not found.' });
  const { rows } = await pool.query(`
    SELECT id, source, customer_name, quantity, design_notes, created_at, to_char(need_by, 'Mon FMDD') AS due, status,
      (need_by < (now() AT TIME ZONE 'America/New_York')::date) AS late, (need_by <= (now() AT TIME ZONE 'America/New_York')::date + 2) AS soon
    FROM orders WHERE status NOT IN ('shipped','delivered','cancelled') ORDER BY created_at DESC LIMIT 200`);
  const { rows: [m] } = await pool.query(`SELECT COALESCE(sum(GREATEST(COALESCE(price_cents,0) - paid_cents, 0)) FILTER (WHERE source <> 'vinted'), 0)::bigint AS owed,
    COALESCE(sum(price_cents) FILTER (WHERE date_trunc('month', created_at AT TIME ZONE 'America/New_York') = date_trunc('month', now() AT TIME ZONE 'America/New_York')), 0)::bigint AS month
    FROM orders WHERE status <> 'cancelled'`);
  const items = [];
  for (const o of rows) {
    const what = [o.quantity ? `${o.quantity} balls` : '', o.source === 'vinted' ? clean(o.design_notes || '', 90) : ''].filter(Boolean).join(', ');
    const base = { to: `/admin#order-${o.id}` };
    if (o.late) items.push({ ...base, id: `late:${o.id}`, level: 'urgent', title: `${orderNo(o.id)} for ${o.customer_name} is late`, text: `It was needed ${o.due}. ${what}` });
    else if (o.soon) items.push({ ...base, id: `due:${o.id}`, level: 'normal', title: `${orderNo(o.id)} for ${o.customer_name} is due ${o.due}`, text: what });
    else if (o.status === 'new') items.push({ ...base, id: `new:${o.id}`, level: 'normal', title: `New ${o.source === 'vinted' ? 'Vinted' : 'website'} order from ${o.customer_name}`, text: what });
  }
  const usd = (c) => '$' + Math.round(Number(c) / 100).toLocaleString('en-US');
  res.set('Cache-Control', 'no-store').json({ stats: { golf: [
    { label: 'orders to finish', value: String(rows.length) }, { label: 'new', value: String(rows.filter((o) => o.status === 'new').length) },
    { label: 'sold this month', value: usd(m.month) }, { label: 'owed to you', value: usd(m.owed) }] }, items: items.slice(0, 40) });
}));
app.get('/hub/in', wrap(async (req, res) => {
  const to = await HL.loginOk('golf', req.query);
  if (!to) return res.redirect(303, '/admin');
  setSession(res, makeToken(), SESSION_HOURS * 3600);
  res.set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' }).type('html').send(HL.onward(to));
}));

app.use('/api', (req, res) => res.status(404).json({ error: 'Not found.' }));

// ---------- pages ----------
app.get(['/admin', '/admin/'], (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.set('X-Robots-Tag', 'noindex, nofollow');
  res.sendFile(path.join(__dirname, 'admin.html'));
});
app.get('/healthz', async (req, res) => {
  try { await pool.query('SELECT 1'); res.json({ ok: true }); } catch { res.status(503).json({ ok: false }); }
});
// Only these files are public. Everything else in the project (server code, settings) is never served.
const PUBLIC_FILES = new Set(['index.html', 'og-image.jpg', 'favicon.png', 'apple-touch-icon.png', 'robots.txt', 'sitemap.xml']);
app.get('/', (req, res) => { res.set('Cache-Control', 'no-cache'); res.sendFile(path.join(__dirname, 'index.html')); });
app.get('/:file', (req, res, next) => {
  const f = req.params.file;
  if (!PUBLIC_FILES.has(f)) return next();
  res.set('Cache-Control', /\.(png|jpg)$/.test(f) ? 'public, max-age=604800' : 'no-cache');
  res.sendFile(path.join(__dirname, f));
});
app.use((req, res) => res.status(404).sendFile(path.join(__dirname, 'index.html')));

// JSON errors (bad JSON, too large) instead of HTML stack traces.
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (err.type === 'entity.too.large') return res.status(413).json({ error: 'That upload is too large. Try a smaller image.' });
  if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Something went wrong sending the form. Try again.' });
  console.error(err);
  res.status(500).json({ error: 'Something went wrong. Try again.' });
});

// One-time fix (Dec 22, 2026): four shipping labels created duplicate orders (STG-1007..1010) for
// sales Tyler had already entered by hand (STG-1002..1005). Move the tracking onto his orders, mark them
// Shipped, and remove the duplicates. Every step checks the rows are exactly as expected, so it is a no-op
// once done or if anything has been changed by hand.
async function mergeDec22LabelDuplicates() {
  const pairs = [ // [hand-entered id, label duplicate id, Vinted transaction id]
    [5, 7, '25481941516'], [4, 8, '25360257490'], [3, 9, '25359172170'], [2, 10, '25355068592'],
  ];
  const client = await pool.connect();
  try {
    for (const [keep, dupe, tx] of pairs) {
      await client.query('BEGIN');
      const { rows: d } = await client.query(
        `SELECT * FROM orders WHERE id = $1 AND vinted_transaction_id = $2 AND customer_name = 'Vinted buyer'
           AND price_cents IS NULL AND paid_cents = 0 FOR UPDATE`, [dupe, tx]);
      const { rows: k } = await client.query(
        `SELECT * FROM orders WHERE id = $1 AND source = 'manual' AND tracking_code IS NULL
           AND vinted_transaction_id IS NULL FOR UPDATE`, [keep]);
      const { rows: inv } = await client.query('SELECT 1 FROM invoices WHERE order_id = $1', [dupe]);
      if (!d.length || !k.length || inv.length) { await client.query('ROLLBACK'); continue; }
      await client.query(`UPDATE orders SET tracking_code = $1, vinted_transaction_id = $2,
          status = CASE WHEN status IN ('delivered','cancelled') THEN status ELSE 'shipped' END, updated_at = now()
        WHERE id = $3`, [d[0].tracking_code, tx, keep]);
      if (!['delivered', 'cancelled', 'shipped'].includes(k[0].status)) {
        await logEvent(client, keep, 'status', `Status: ${STATUS_NAMES[k[0].status] || k[0].status} → Shipped (Vinted shipping label)`);
      }
      await logEvent(client, keep, 'edit', `Tracking: ${d[0].tracking_code} · Vinted transaction ${tx} (moved from duplicate ${orderNo(dupe)}, now removed)`);
      await client.query('DELETE FROM orders WHERE id = $1', [dupe]);
      await client.query('COMMIT');
      console.log(`Merged duplicate ${orderNo(dupe)} into ${orderNo(keep)}`);
    }
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Duplicate merge skipped:', err.message);
  } finally { client.release(); }
}

migrate()
  .then(() => mergeDec22LabelDuplicates())
  .then(() => app.listen(PORT, () => console.log(`Small Town Golf Co. running on port ${PORT}`)))
  .catch((err) => { console.error('Database setup failed:', err); process.exit(1); });
