import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import express from 'express';
import type { Request, Response, NextFunction } from 'express';

const PORT = 3000;
const ROOT_DIR = process.cwd();
const DATA_DIR = path.resolve(ROOT_DIR, 'data');
const UPLOAD_DIR = path.resolve(ROOT_DIR, 'uploads');

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const db = new DatabaseSync(path.join(DATA_DIR, 'dna-builders.db'));
db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS project_inquiries (
    id TEXT PRIMARY KEY,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT NOT NULL,
    property_location TEXT NOT NULL,
    project_type TEXT NOT NULL,
    estimated_budget TEXT NOT NULL DEFAULT '',
    preferred_timeline TEXT NOT NULL DEFAULT '',
    project_description TEXT NOT NULL,
    attachments_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'new',
    created_at TEXT NOT NULL,
    dedupe_hash TEXT NOT NULL,
    client_request_id TEXT
  );
  CREATE INDEX IF NOT EXISTS idx_inquiries_created_at ON project_inquiries(created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_inquiries_dedupe ON project_inquiries(dedupe_hash, created_at);

  CREATE TABLE IF NOT EXISTS staged_uploads (
    id TEXT PRIMARY KEY,
    original_name TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    storage_key TEXT NOT NULL,
    delete_token TEXT NOT NULL,
    inquiry_id TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS admin_credentials (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    passcode_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    created_at TEXT NOT NULL
  );
`);

const ALLOWED_PROJECT_TYPES = new Set([
  'Interior Home Improvements',
  'Exterior Home Improvements',
  'Landscaping',
  'Hardscaping',
  'Waterproofing',
  'Drainage Solutions',
  'Full Home Renovations',
  'Small Home Repairs',
  'Other',
]);

const ALLOWED_BUDGETS = new Set([
  '',
  'Under $1,500',
  '$1,500 – $5,000',
  '$5,000 – $15,000',
  '$15,000 – $35,000',
  '$35,000+',
  'Not Sure Yet',
]);

const ALLOWED_TIMELINES = new Set([
  '',
  'As Soon As Possible',
  'Within 1 Month',
  'Within 3 Months',
  'Within 6 Months',
  'Just Exploring',
]);

const ALLOWED_STATUSES = new Set(['new', 'reviewed', 'scheduled', 'archived']);

const ALLOWED_IMAGE_MIMES = new Map<string, string>([
  ['image/jpeg', '.jpg'],
  ['image/png', '.png'],
  ['image/webp', '.webp'],
  ['image/heic', '.heic'],
]);

const MAX_UPLOAD_BYTES = 5 * 1024 * 1024;
const MAX_ATTACHMENTS_PER_INQUIRY = 4;

interface RateEntry {
  count: number;
  resetAt: number;
}
const inquiryRateMap = new Map<string, RateEntry>();
const uploadRateMap = new Map<string, RateEntry>();
const authRateMap = new Map<string, RateEntry>();
const adminSessions = new Map<string, number>();

function checkRateLimit(map: Map<string, RateEntry>, key: string, maxRequests: number, windowMs: number): boolean {
  const now = Date.now();
  const entry = map.get(key);
  if (!entry || entry.resetAt <= now) {
    map.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (entry.count >= maxRequests) return false;
  entry.count += 1;
  return true;
}

function getClientIp(req: Request): string {
  const raw = req.ip || req.socket.remoteAddress || 'unknown';
  return String(raw).slice(0, 64);
}

function detectImageMagicMime(buf: Buffer): string | null {
  if (buf.length < 12) return null;
  // JPEG: FF D8 FF
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'image/jpeg';
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return 'image/png';
  }
  // WEBP: RIFF....WEBP
  if (buf.subarray(0, 4).toString('ascii') === 'RIFF' && buf.subarray(8, 12).toString('ascii') === 'WEBP') {
    return 'image/webp';
  }
  // HEIC / ISO BMFF: ....ftypheic / heix / mif1 / msf1
  if (buf.subarray(4, 8).toString('ascii') === 'ftyp') {
    const brand = buf.subarray(8, 12).toString('ascii');
    if (['heic', 'heix', 'hevc', 'hevx', 'mif1', 'msf1'].includes(brand)) return 'image/heic';
  }
  return null;
}

function resolveUploadPath(storageKey: string): string {
  const safeName = path.basename(storageKey);
  const resolved = path.resolve(UPLOAD_DIR, safeName);
  if (!resolved.startsWith(UPLOAD_DIR + path.sep)) {
    throw new Error('Invalid storage path');
  }
  return resolved;
}

function sanitizeDisplayFilename(raw: string): string {
  const base = path.basename(raw || 'image.jpg').replace(/[^\w.\- ()]/g, '_').trim();
  return (base || 'attachment.jpg').slice(0, 120);
}

function isSafeHttpsWebhookUrl(rawUrl: string): boolean {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== 'https:') return false;
    const host = u.hostname.toLowerCase();
    if (
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '::1' ||
      host === '169.254.169.254' ||
      host.startsWith('10.') ||
      host.startsWith('192.168.') ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(host)
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

async function sendInquiryNotification(inquiry: {
  id: string;
  fullName: string;
  email: string;
  phone: string;
  propertyLocation: string;
  projectType: string;
  estimatedBudget: string;
  preferredTimeline: string;
  projectDescription: string;
  attachmentCount: number;
  createdAt: string;
}): Promise<void> {
  const resendKey = (process.env.RESEND_API_KEY || '').trim();
  const notifyTo = (process.env.INQUIRY_NOTIFY_EMAIL || 'info@dnabuilders.ca').trim();
  const webhookUrl = (process.env.INQUIRY_WEBHOOK_URL || '').trim();

  if (resendKey) {
    try {
      const lines = [
        `New Project Inquiry — DNA Builders`,
        `Reference ID: ${inquiry.id}`,
        `Name: ${inquiry.fullName}`,
        `Email: ${inquiry.email}`,
        `Phone: ${inquiry.phone}`,
        `Property Location: ${inquiry.propertyLocation}`,
        `Project Type: ${inquiry.projectType}`,
        `Estimated Budget: ${inquiry.estimatedBudget || 'Not provided'}`,
        `Preferred Timeline: ${inquiry.preferredTimeline || 'Not provided'}`,
        `Attachments: ${inquiry.attachmentCount}`,
        `Submitted: ${inquiry.createdAt}`,
        '',
        'Project Details:',
        inquiry.projectDescription,
      ];
      await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${resendKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          from: 'DNA Builders Inquiries <onboarding@resend.dev>',
          to: [notifyTo],
          reply_to: inquiry.email,
          subject: `New Project Inquiry: ${inquiry.projectType} — ${inquiry.fullName}`,
          text: lines.join('\n'),
        }),
      });
    } catch {
      // Do not fail customer inquiry persistence if external email provider is unreachable
    }
  }

  if (webhookUrl && isSafeHttpsWebhookUrl(webhookUrl)) {
    try {
      await fetch(webhookUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ event: 'project_inquiry.created', inquiry }),
      });
    } catch {
      // Non-blocking notification hook
    }
  }
}

function getEnvPasscode(): string {
  return (process.env.ADMIN_PASSCODE || '').trim();
}

function getStoredAdminRow(): { passcode_hash: string; salt: string } | undefined {
  return db.prepare('SELECT passcode_hash, salt FROM admin_credentials WHERE id = 1').get() as
    | { passcode_hash: string; salt: string }
    | undefined;
}

function createAdminSession(): string {
  const token = crypto.randomBytes(32).toString('hex');
  adminSessions.set(token, Date.now() + 1000 * 60 * 60 * 8);
  return token;
}

function requireAdmin(req: Request, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization || '';
  const match = /^Bearer\s+([a-f0-9]{64})$/i.exec(authHeader.trim());
  if (!match) {
    res.status(401).json({ error: 'Administrator authentication required.' });
    return;
  }
  const token = match[1];
  const expiresAt = adminSessions.get(token);
  if (!expiresAt || expiresAt <= Date.now()) {
    adminSessions.delete(token);
    res.status(401).json({ error: 'Administrator session expired. Please sign in again.' });
    return;
  }
  next();
}

function verifyPasscode(candidate: string): boolean {
  const envCode = getEnvPasscode();
  if (envCode) {
    const a = crypto.createHash('sha256').update(candidate).digest();
    const b = crypto.createHash('sha256').update(envCode).digest();
    return crypto.timingSafeEqual(a, b);
  }
  const stored = getStoredAdminRow();
  if (!stored) return false;
  const derived = crypto.scryptSync(candidate, stored.salt, 64);
  const expected = Buffer.from(stored.passcode_hash, 'hex');
  return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
}

function renderLegalPage(title: string, eyebrow: string, sections: Array<{ heading: string; paragraphs: string[] }>): string {
  const bodyHtml = sections
    .map(
      (sec) => `
      <section class="legal-sec">
        <h2>${sec.heading}</h2>
        ${sec.paragraphs.map((p) => `<p>${p}</p>`).join('')}
      </section>`
    )
    .join('');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title} — DNA Builders</title>
<link rel="icon" type="image/png" href="/assets/aistudio/image_f83eb9ed.png">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter+Tight:wght@300;400;500;600&display=swap">
<style>
  :root{--dark:#111214;--lt:#F7F8F9;--acc:#B01515;--muted:rgba(247,248,249,.70);--border:rgba(247,248,249,.14)}
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:var(--dark);color:var(--lt);font-family:'Inter Tight',system-ui,sans-serif;-webkit-font-smoothing:antialiased;line-height:1.65;padding:48px 24px 80px}
  .wrap{max-width:820px;margin:0 auto}
  .top{display:flex;justify-content:space-between;align-items:center;gap:16px;padding-bottom:28px;border-bottom:1px solid var(--border);margin-bottom:48px;flex-wrap:wrap}
  .brand{display:inline-flex;align-items:center;text-decoration:none;background:#fff;border-radius:10px;padding:5px 12px}
  .brand img{height:38px;width:auto;display:block}
  .back{color:var(--lt);text-decoration:none;font-size:13px;border:1px solid var(--border);padding:8px 16px;border-radius:999px;transition:border-color .2s}
  .back:hover{border-color:var(--acc)}
  .eyebrow{font-size:11px;letter-spacing:.3em;text-transform:uppercase;color:var(--acc);margin-bottom:14px}
  h1{font-size:clamp(32px,5vw,52px);font-weight:400;letter-spacing:-.025em;line-height:1.08;margin-bottom:16px}
  .lead{color:var(--muted);font-size:15px;margin-bottom:40px}
  .legal-sec{padding:26px 0;border-top:1px solid var(--border)}
  .legal-sec h2{font-size:20px;font-weight:500;margin-bottom:12px;color:var(--lt)}
  .legal-sec p{color:var(--muted);font-size:14.5px;margin-bottom:12px}
  .legal-sec p:last-child{margin-bottom:0}
  a.lnk{color:var(--acc);text-decoration:underline;text-underline-offset:3px}
</style>
</head>
<body>
  <div class="wrap">
    <header class="top">
      <a class="brand" href="/">
        <img src="/assets/aistudio/image_f83eb9ed.png" alt="DNA Builders">
      </a>
      <a class="back" href="/">← Back to Website</a>
    </header>
    <div class="eyebrow">${eyebrow}</div>
    <h1>${title}</h1>
    <p class="lead">DNA Builders · Mitchell, ON, Canada</p>
    ${bodyHtml}
  </div>
</body>
</html>`;
}

const PRIVACY_SECTIONS = [
  {
    heading: 'Information You Submit',
    paragraphs: [
      'When you complete the project inquiry form on this website, we collect only the information you choose to provide: your full name, email address, phone number, property location, project type, optional estimated budget and preferred timeline, project description, and any optional reference photos you attach.',
    ],
  },
  {
    heading: 'How We Use Your Information',
    paragraphs: [
      'Submitted project inquiries are used solely to review your residential or agricultural project request, respond to your message, and coordinate consultations or estimates with DNA Builders.',
      'We do not sell, rent, or trade your contact details or uploaded project photos to third parties.',
    ],
  },
  {
    heading: 'Cookies & Browser Storage',
    paragraphs: [
      'This website does not use third-party advertising trackers or behavioral marketing cookies. Essential browser requests are used only to load website assets and submit your inquiry securely.',
    ],
  },
  {
    heading: 'Contact Regarding Your Inquiry',
    paragraphs: [
      'If you would like to update or request removal of a previously submitted inquiry, contact us directly at <a class="lnk" href="mailto:info@dnabuilders.ca">info@dnabuilders.ca</a>, message DNA Builders on Messenger, or call <a class="lnk" href="tel:+15193016323">+1 519-301-6323</a>.',
    ],
  },
];

const TERMS_SECTIONS = [
  {
    heading: 'Website Information & Estimates',
    paragraphs: [
      'Content presented on this website—including project imagery, service descriptions, and process overviews—is provided for general informational purposes.',
      'Submitting a project inquiry or selecting an estimated budget range does not constitute a binding contract or final price quote. Formal project scopes, pricing, and schedules are established only after an on-site consultation and a written agreement.',
    ],
  },
  {
    heading: 'Submitted Materials & Photographs',
    paragraphs: [
      'By submitting reference images or inspiration photographs through the inquiry form, you confirm that you have the right to share those files for the purpose of discussing your residential or agricultural project.',
    ],
  },
  {
    heading: 'Service Area',
    paragraphs: [
      'DNA Builders serves the residential and agricultural sectors in Mitchell, ON and across southwest Ontario since 2022.',
    ],
  },
  {
    heading: 'Contact',
    paragraphs: [
      'Questions regarding these terms may be directed to <a class="lnk" href="mailto:info@dnabuilders.ca">info@dnabuilders.ca</a> or <a class="lnk" href="tel:+15193016323">+1 519-301-6323</a>.',
    ],
  },
];

async function startServer(): Promise<void> {
  const app = express();
  app.set('trust proxy', 1);

  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    next();
  });

  app.get('/privacy-policy', (_req, res) => {
    res.type('html').send(renderLegalPage('Privacy Policy', 'LEGAL INFORMATION', PRIVACY_SECTIONS));
  });

  app.get('/terms-of-service', (_req, res) => {
    res.type('html').send(renderLegalPage('Terms of Service', 'LEGAL INFORMATION', TERMS_SECTIONS));
  });

  app.post(
    '/api/inquiries/upload',
    express.raw({
      type: ['image/jpeg', 'image/png', 'image/webp', 'image/heic'],
      limit: MAX_UPLOAD_BYTES,
    }),
    (req, res) => {
      const ip = getClientIp(req);
      if (!checkRateLimit(uploadRateMap, ip, 20, 15 * 60 * 1000)) {
        res.status(429).json({ error: 'Too many file uploads. Please wait a few minutes and try again.' });
        return;
      }

      const buf = req.body;
      if (!Buffer.isBuffer(buf) || buf.length === 0) {
        res.status(400).json({ error: 'Please select a valid image file (JPG, PNG, WEBP, or HEIC up to 5 MB).' });
        return;
      }
      if (buf.length > MAX_UPLOAD_BYTES) {
        res.status(413).json({ error: 'Image exceeds the 5 MB file size limit.' });
        return;
      }

      const detectedMime = detectImageMagicMime(buf);
      if (!detectedMime || !ALLOWED_IMAGE_MIMES.has(detectedMime)) {
        res.status(400).json({ error: 'Unsupported file format. Please upload a JPG, PNG, WEBP, or HEIC image.' });
        return;
      }

      const ext = ALLOWED_IMAGE_MIMES.get(detectedMime)!;
      const id = crypto.randomUUID();
      const storageKey = `${id}${ext}`;
      const deleteToken = crypto.randomBytes(24).toString('hex');
      const rawNameHeader = typeof req.headers['x-file-name'] === 'string' ? req.headers['x-file-name'] : `photo${ext}`;
      let decodedName = rawNameHeader;
      try {
        decodedName = decodeURIComponent(rawNameHeader);
      } catch {
        decodedName = rawNameHeader;
      }
      const originalName = sanitizeDisplayFilename(decodedName);

      try {
        const destPath = resolveUploadPath(storageKey);
        fs.writeFileSync(destPath, buf);
        db.prepare(
          `INSERT INTO staged_uploads (id, original_name, mime_type, size_bytes, storage_key, delete_token, inquiry_id, created_at)
           VALUES (?, ?, ?, ?, ?, ?, NULL, ?)`
        ).run(id, originalName, detectedMime, buf.length, storageKey, deleteToken, new Date().toISOString());

        res.status(201).json({
          ok: true,
          attachment: {
            id,
            originalName,
            mimeType: detectedMime,
            sizeBytes: buf.length,
            deleteToken,
          },
        });
      } catch {
        res.status(500).json({ error: 'Unable to save the uploaded image right now.' });
      }
    }
  );

  app.delete('/api/inquiries/upload/:id', (req, res) => {
    const id = String(req.params.id || '').trim();
    const token = typeof req.headers['x-delete-token'] === 'string' ? req.headers['x-delete-token'].trim() : '';
    if (!id || !token) {
      res.status(400).json({ error: 'Missing attachment identifier or deletion token.' });
      return;
    }

    const row = db
      .prepare('SELECT id, storage_key, delete_token, inquiry_id FROM staged_uploads WHERE id = ?')
      .get(id) as
      | { id: string; storage_key: string; delete_token: string; inquiry_id: string | null }
      | undefined;

    if (!row || row.inquiry_id !== null) {
      res.status(404).json({ error: 'Attachment not found.' });
      return;
    }

    const a = Buffer.from(token);
    const b = Buffer.from(row.delete_token);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      res.status(403).json({ error: 'Invalid deletion token.' });
      return;
    }

    try {
      const target = resolveUploadPath(row.storage_key);
      if (fs.existsSync(target)) fs.unlinkSync(target);
      db.prepare('DELETE FROM staged_uploads WHERE id = ?').run(id);
      res.json({ ok: true });
    } catch {
      res.status(500).json({ error: 'Failed to remove attachment.' });
    }
  });

  app.use('/api', express.json({ limit: '100kb' }));

  app.post('/api/inquiries', (req, res) => {
    const ip = getClientIp(req);
    if (!checkRateLimit(inquiryRateMap, ip, 10, 15 * 60 * 1000)) {
      res.status(429).json({ error: 'Too many submissions from your connection. Please wait a few minutes and try again.' });
      return;
    }

    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};

    // Honeypot & anti-bot timing check
    const honeypot = typeof body.companyWebsite === 'string' ? body.companyWebsite.trim() : '';
    if (honeypot.length > 0) {
      res.status(400).json({ error: 'Unable to process submission.' });
      return;
    }

    const renderedAt = typeof body.formRenderedAt === 'number' ? body.formRenderedAt : 0;
    if (renderedAt > 0 && Date.now() - renderedAt < 1200) {
      res.status(400).json({ error: 'Please take a moment to review your inquiry before submitting.' });
      return;
    }

    const fullName = typeof body.fullName === 'string' ? body.fullName.trim() : '';
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    const phone = typeof body.phone === 'string' ? body.phone.trim() : '';
    const propertyLocation = typeof body.propertyLocation === 'string' ? body.propertyLocation.trim() : '';
    const projectType = typeof body.projectType === 'string' ? body.projectType.trim() : '';
    const estimatedBudget = typeof body.estimatedBudget === 'string' ? body.estimatedBudget.trim() : '';
    const preferredTimeline = typeof body.preferredTimeline === 'string' ? body.preferredTimeline.trim() : '';
    const projectDescription = typeof body.projectDescription === 'string' ? body.projectDescription.trim() : '';
    const clientRequestId =
      typeof body.clientRequestId === 'string' ? body.clientRequestId.trim().slice(0, 80) : '';

    if (fullName.length < 2 || fullName.length > 120) {
      res.status(400).json({ error: 'Please enter your full name (2–120 characters).' });
      return;
    }
    if (email.length > 180 || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
      res.status(400).json({ error: 'Please enter a valid email address.' });
      return;
    }
    const phoneDigits = phone.replace(/\D/g, '');
    if (phone.length > 30 || phoneDigits.length < 7 || phoneDigits.length > 15) {
      res.status(400).json({ error: 'Please enter a valid phone number.' });
      return;
    }
    if (propertyLocation.length < 2 || propertyLocation.length > 160) {
      res.status(400).json({ error: 'Please enter your property city or area.' });
      return;
    }
    if (!ALLOWED_PROJECT_TYPES.has(projectType)) {
      res.status(400).json({ error: 'Please select a valid project type.' });
      return;
    }
    if (!ALLOWED_BUDGETS.has(estimatedBudget)) {
      res.status(400).json({ error: 'Please select a valid estimated budget option.' });
      return;
    }
    if (!ALLOWED_TIMELINES.has(preferredTimeline)) {
      res.status(400).json({ error: 'Please select a valid preferred timeline option.' });
      return;
    }
    if (projectDescription.length < 10 || projectDescription.length > 4000) {
      res.status(400).json({ error: 'Please tell us about your project (at least 10 characters).' });
      return;
    }

    const attachmentIdsRaw = Array.isArray(body.attachmentIds) ? body.attachmentIds : [];
    const attachmentIds: string[] = [];
    for (const item of attachmentIdsRaw) {
      if (typeof item === 'string' && /^[a-f0-9-]{36}$/i.test(item) && !attachmentIds.includes(item)) {
        attachmentIds.push(item);
      }
    }
    if (attachmentIds.length > MAX_ATTACHMENTS_PER_INQUIRY) {
      res.status(400).json({ error: `You may attach up to ${MAX_ATTACHMENTS_PER_INQUIRY} images.` });
      return;
    }

    if (clientRequestId) {
      const existingByReq = db
        .prepare('SELECT id, created_at FROM project_inquiries WHERE client_request_id = ?')
        .get(clientRequestId) as { id: string; created_at: string } | undefined;
      if (existingByReq) {
        res.status(200).json({ ok: true, id: existingByReq.id, createdAt: existingByReq.created_at, duplicate: true });
        return;
      }
    }

    const dedupeHash = crypto
      .createHash('sha256')
      .update(`${email}|${phoneDigits}|${projectType}|${projectDescription.toLowerCase()}`)
      .digest('hex');

    const tenMinutesAgo = new Date(Date.now() - 10 * 60 * 1000).toISOString();
    const recentDup = db
      .prepare('SELECT id FROM project_inquiries WHERE dedupe_hash = ? AND created_at >= ?')
      .get(dedupeHash, tenMinutesAgo) as { id: string } | undefined;
    if (recentDup) {
      res.status(409).json({
        error: 'We already received this project inquiry a moment ago. Please wait before submitting again.',
      });
      return;
    }

    const id = crypto.randomUUID();
    const createdAt = new Date().toISOString();
    const attachedRefs: Array<{ id: string; originalName: string; mimeType: string; sizeBytes: number }> = [];

    try {
      db.exec('BEGIN');
      for (const attId of attachmentIds) {
        const row = db
          .prepare('SELECT id, original_name, mime_type, size_bytes, inquiry_id FROM staged_uploads WHERE id = ?')
          .get(attId) as
          | { id: string; original_name: string; mime_type: string; size_bytes: number; inquiry_id: string | null }
          | undefined;
        if (!row || row.inquiry_id !== null) {
          throw new Error('INVALID_ATTACHMENT');
        }
        attachedRefs.push({
          id: row.id,
          originalName: row.original_name,
          mimeType: row.mime_type,
          sizeBytes: row.size_bytes,
        });
      }

      db.prepare(
        `INSERT INTO project_inquiries (
          id, full_name, email, phone, property_location, project_type,
          estimated_budget, preferred_timeline, project_description,
          attachments_json, status, created_at, dedupe_hash, client_request_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?, ?)`
      ).run(
        id,
        fullName,
        email,
        phone,
        propertyLocation,
        projectType,
        estimatedBudget,
        preferredTimeline,
        projectDescription,
        JSON.stringify(attachedRefs),
        createdAt,
        dedupeHash,
        clientRequestId || null
      );

      for (const att of attachedRefs) {
        db.prepare('UPDATE staged_uploads SET inquiry_id = ? WHERE id = ?').run(id, att.id);
      }
      db.exec('COMMIT');
    } catch (err) {
      try {
        db.exec('ROLLBACK');
      } catch {
        // ignore rollback error
      }
      if (err instanceof Error && err.message === 'INVALID_ATTACHMENT') {
        res.status(400).json({ error: 'One or more uploaded image attachments could not be verified. Please re-upload and try again.' });
        return;
      }
      res.status(500).json({ error: 'Unable to save your inquiry right now. Please try again or call +1 519-301-6323.' });
      return;
    }

    void sendInquiryNotification({
      id,
      fullName,
      email,
      phone,
      propertyLocation,
      projectType,
      estimatedBudget,
      preferredTimeline,
      projectDescription,
      attachmentCount: attachedRefs.length,
      createdAt,
    });

    res.status(201).json({
      ok: true,
      id,
      createdAt,
    });
  });

  app.get('/api/admin/status', (_req, res) => {
    const hasEnv = getEnvPasscode().length > 0;
    const hasStored = Boolean(getStoredAdminRow());
    res.json({
      configured: hasEnv || hasStored,
      needsSetup: !hasEnv && !hasStored,
    });
  });

  app.post('/api/admin/claim', (req, res) => {
    const ip = getClientIp(req);
    if (!checkRateLimit(authRateMap, ip, 10, 15 * 60 * 1000)) {
      res.status(429).json({ error: 'Too many attempts. Please wait and try again.' });
      return;
    }
    if (getEnvPasscode().length > 0 || getStoredAdminRow()) {
      res.status(409).json({ error: 'Administrator passcode is already configured.' });
      return;
    }
    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const passcode = typeof body.passcode === 'string' ? body.passcode.trim() : '';
    if (passcode.length < 8 || passcode.length > 128) {
      res.status(400).json({ error: 'Passcode must be between 8 and 128 characters.' });
      return;
    }

    const salt = crypto.randomBytes(16).toString('hex');
    const hash = crypto.scryptSync(passcode, salt, 64).toString('hex');
    try {
      db.prepare('INSERT INTO admin_credentials (id, passcode_hash, salt, created_at) VALUES (1, ?, ?, ?)').run(
        hash,
        salt,
        new Date().toISOString()
      );
      const token = createAdminSession();
      res.status(201).json({ ok: true, token });
    } catch {
      res.status(409).json({ error: 'Administrator passcode is already configured.' });
    }
  });

  app.post('/api/admin/login', (req, res) => {
    const ip = getClientIp(req);
    if (!checkRateLimit(authRateMap, ip, 10, 15 * 60 * 1000)) {
      res.status(429).json({ error: 'Too many login attempts. Please wait 15 minutes and try again.' });
      return;
    }
    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const passcode = typeof body.passcode === 'string' ? body.passcode.trim() : '';
    if (!passcode || !verifyPasscode(passcode)) {
      res.status(401).json({ error: 'Invalid administrator passcode.' });
      return;
    }
    const token = createAdminSession();
    res.json({ ok: true, token });
  });

  app.get('/api/inquiries', requireAdmin, (_req, res) => {
    const rows = db
      .prepare(
        `SELECT id, full_name, email, phone, property_location, project_type,
                estimated_budget, preferred_timeline, project_description,
                attachments_json, status, created_at
         FROM project_inquiries
         ORDER BY created_at DESC
         LIMIT 200`
      )
      .all() as Array<Record<string, unknown>>;

    const inquiries = rows.map((r) => ({
      id: r.id,
      fullName: r.full_name,
      email: r.email,
      phone: r.phone,
      propertyLocation: r.property_location,
      projectType: r.project_type,
      estimatedBudget: r.estimated_budget,
      preferredTimeline: r.preferred_timeline,
      projectDescription: r.project_description,
      attachments: JSON.parse(String(r.attachments_json || '[]')),
      status: r.status,
      createdAt: r.created_at,
    }));
    res.json({ inquiries });
  });

  app.patch('/api/inquiries/:id', requireAdmin, (req, res) => {
    const id = String(req.params.id || '').trim();
    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const status = typeof body.status === 'string' ? body.status.trim() : '';
    if (!ALLOWED_STATUSES.has(status)) {
      res.status(400).json({ error: 'Invalid status value.' });
      return;
    }
    const info = db.prepare('UPDATE project_inquiries SET status = ? WHERE id = ?').run(status, id);
    if (info.changes === 0) {
      res.status(404).json({ error: 'Inquiry not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.get('/api/inquiries/attachments/:id', requireAdmin, (req, res) => {
    const id = String(req.params.id || '').trim();
    const row = db
      .prepare('SELECT storage_key, mime_type, original_name FROM staged_uploads WHERE id = ?')
      .get(id) as { storage_key: string; mime_type: string; original_name: string } | undefined;
    if (!row) {
      res.status(404).json({ error: 'Attachment not found.' });
      return;
    }
    try {
      const filePath = resolveUploadPath(row.storage_key);
      if (!fs.existsSync(filePath)) {
        res.status(404).json({ error: 'Attachment file missing.' });
        return;
      }
      res.setHeader('Content-Type', row.mime_type);
      res.setHeader('Content-Disposition', `inline; filename="${row.original_name.replace(/"/g, '')}"`);
      res.sendFile(filePath);
    } catch {
      res.status(400).json({ error: 'Invalid attachment reference.' });
    }
  });

  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(ROOT_DIR, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const { createServer } = await import('vite');
    const vite = await createServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`DNA Builders server listening on http://localhost:${PORT}`);
  });
}

void startServer();
