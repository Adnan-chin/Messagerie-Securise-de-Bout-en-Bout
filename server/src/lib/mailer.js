// lib/mailer.js
// -----------------------------------------------------------------------------
// SMTP sender for the one-time codes (nodemailer). Codes are never logged in
// production.
//
// Modes (chosen once, from the environment):
//   * SMTP_HOST set                      -> real SMTP delivery.
//   * no SMTP_HOST, NODE_ENV != production -> DEV fallback: the mail is printed
//                                            in the server log (so the flows can
//                                            be tested without a mail server).
//   * no SMTP_HOST, NODE_ENV = production -> sendMail() throws, nothing is logged.
//
// FIXED (emails never arrived):
//   1. IPv6: smtp.gmail.com resolves to an IPv6 address first. Docker (and many
//      home networks) have no IPv6 route, so nodemailer waited for the timeout
//      and the code never left the machine. IPv4 is now forced by default
//      (SMTP_FAMILY=4; set 6 or 0 to change it).
//   2. Port 465 needs implicit TLS. With the old "SMTP_SECURE === 'true'" only,
//      forgetting SMTP_SECURE=true on port 465 hung until the timeout. It is now
//      deduced from the port when SMTP_SECURE is empty.
//   3. Gmail "app passwords" are displayed as "abcd efgh ijkl mnop". The spaces
//      are not part of the password: they are removed for Gmail hosts.
//   4. No timeouts at all (2 minutes of silence on a blocked port) -> 10-20 s.
//   5. MAIL_FROM empty -> "No sender address" on every send. It now falls back
//      to SMTP_USER.
//   6. Credentials could travel in clear text if STARTTLS was not offered:
//      STARTTLS is now required whenever SMTP credentials are configured
//      (SMTP_REQUIRE_TLS=false to opt out on a trusted private relay).
//   7. Transient network errors are retried once; the real reason (EAUTH,
//      ETIMEDOUT...) is logged with a hint instead of a bare stack trace, and
//      verifyMailer() checks the SMTP login at startup (index.js).
// -----------------------------------------------------------------------------
import nodemailer from 'nodemailer';

const IS_PRODUCTION = () => process.env.NODE_ENV === 'production';

const GMAIL_HOST_RE = /(^|\.)(gmail|googlemail)\.com$/i;
const LOOPBACK_RE = /^(localhost|127\.\d+\.\d+\.\d+|::1|\[::1\])$/i;
const TRANSIENT_CODES = new Set([
  'ETIMEDOUT', 'ECONNRESET', 'ECONNECTION', 'ESOCKET', 'EDNS', 'EAI_AGAIN', 'ENETUNREACH',
]);

/** "true"/"1"/"yes" -> true, "false"/"0"/"no" -> false, anything else -> undefined. */
function parseBool(value) {
  if (typeof value !== 'string') return undefined;
  const v = value.trim().toLowerCase();
  if (['true', '1', 'yes', 'on'].includes(v)) return true;
  if (['false', '0', 'no', 'off'].includes(v)) return false;
  return undefined;
}

/**
 * Builds the nodemailer options from an environment object, or null when
 * SMTP_HOST is not set. Pure function: unit-tested without any network.
 */
export function buildTransportOptions(env = process.env) {
  const host = (env.SMTP_HOST ?? '').trim();
  if (!host) return null;

  const port = Number(env.SMTP_PORT) > 0 ? Number(env.SMTP_PORT) : 587;
  const secure = parseBool(env.SMTP_SECURE) ?? port === 465;

  const user = (env.SMTP_USER ?? '').trim();
  let pass = env.SMTP_PASS ?? '';
  if (GMAIL_HOST_RE.test(host)) pass = pass.replace(/\s+/g, '');   // "abcd efgh ijkl mnop"

  const family = [0, 4, 6].includes(Number(env.SMTP_FAMILY)) && env.SMTP_FAMILY !== ''
    && env.SMTP_FAMILY !== undefined ? Number(env.SMTP_FAMILY) : 4;

  const timeout = Number(env.SMTP_TIMEOUT_MS) >= 1000 ? Number(env.SMTP_TIMEOUT_MS) : 10_000;

  const requireTlsDefault = Boolean(user) && !LOOPBACK_RE.test(host);
  const requireTLS = !secure && (parseBool(env.SMTP_REQUIRE_TLS) ?? requireTlsDefault);

  return {
    host,
    port,
    secure,
    ...(requireTLS ? { requireTLS: true } : {}),
    ...(user ? { auth: { user, pass } } : {}),
    family,                                   // 4 = IPv4 only (see header, point 1)
    connectionTimeout: timeout,
    greetingTimeout: timeout,
    socketTimeout: timeout * 2,
    tls: { minVersion: 'TLSv1.2' },
  };
}

/** "Secureline <a@b.c>" from MAIL_FROM, else SMTP_USER, else null. */
export function resolveFrom(env = process.env) {
  const from = (env.MAIL_FROM ?? '').trim();
  if (from) return from;
  const user = (env.SMTP_USER ?? '').trim();
  return user.includes('@') ? user : null;
}

const options = buildTransportOptions();
const transporter = options ? nodemailer.createTransport(options) : null;

// Test seam: replaces the whole delivery step (see test/integration/email.test.js).
let customSender = null;
export function setMailSender(fn) { customSender = typeof fn === 'function' ? fn : null; }

/** "alice@example.com" -> "a***e@example.com" for logs. */
const maskForLog = (to) => String(to).replace(/^(.).*(.)@/, '$1***$2@');

/** Short, secret-free explanation of the usual SMTP failures. */
export function explainMailError(err) {
  const code = err?.code ?? '';
  const resp = err?.responseCode;
  if (code === 'EAUTH' || resp === 535 || resp === 534) {
    return 'SMTP login refused: check SMTP_USER / SMTP_PASS (Gmail needs an "app password" with 2-step verification, not the account password)';
  }
  if (code === 'ETIMEDOUT' || code === 'ESOCKET' || code === 'ECONNECTION' || code === 'ENETUNREACH') {
    return 'cannot reach the SMTP server: check SMTP_HOST / SMTP_PORT, outbound firewall, and SMTP_FAMILY (4 = IPv4, the default)';
  }
  if (code === 'EDNS' || code === 'ENOTFOUND' || code === 'EAI_AGAIN') {
    return 'SMTP host name does not resolve: check SMTP_HOST and the container DNS';
  }
  if (code === 'EENVELOPE' || resp === 550 || resp === 553 || resp === 554) {
    return 'the SMTP server refused the sender or the recipient: check MAIL_FROM (Gmail only accepts the authenticated address)';
  }
  if (/STARTTLS|SSL|TLS/i.test(String(err?.message))) {
    return 'TLS problem: port 587 needs SMTP_SECURE=false (STARTTLS), port 465 needs SMTP_SECURE=true';
  }
  return 'unexpected SMTP error';
}

/** Rejects anything that is not one plain address: no header injection, no list. */
function assertSingleAddress(to) {
  if (typeof to !== 'string' || to.length > 254 || /[\s,;<>"\\\r\n]/.test(to) || !/^[^@]+@[^@]+$/.test(to)) {
    throw Object.assign(new Error('invalid recipient'), { code: 'EENVELOPE' });
  }
}

/**
 * Sends one plain-text mail. Throws on failure (callers decide what to tell the
 * user); the reason is logged here, once, without credentials.
 */
export async function sendMail({ to, subject, text }) {
  assertSingleAddress(to);

  if (customSender) { await customSender({ to, subject, text }); return; }

  if (!transporter) {
    if (IS_PRODUCTION()) throw new Error('SMTP_HOST is not set: cannot send email');
    // Dev only: show the mail instead of sending it.
    console.log(`[dev mail] to=${to} subject="${subject}"\n${text}`);
    return;
  }

  const from = resolveFrom();
  if (!from) throw new Error('MAIL_FROM (or SMTP_USER) is not set: no sender address');

  let lastError;
  for (let attempt = 1; attempt <= 2; attempt += 1) {
    try {
      await transporter.sendMail({ from, to, subject, text });
      return;
    } catch (err) {
      lastError = err;
      if (attempt === 1 && TRANSIENT_CODES.has(err?.code)) {
        await new Promise((r) => setTimeout(r, 1000));
        continue;
      }
      break;
    }
  }
  console.error(
    `[mail] delivery to ${maskForLog(to)} failed (${lastError?.code ?? 'ERR'}`
    + `${lastError?.responseCode ? ` ${lastError.responseCode}` : ''}): ${explainMailError(lastError)}`,
  );
  throw lastError;
}

/**
 * Startup self-check (index.js): logs whether mail can really leave the server.
 * Never throws and never blocks the start. Returns the mode and the outcome.
 */
export async function verifyMailer() {
  if (!transporter) {
    if (IS_PRODUCTION()) {
      console.error('[mail] SMTP_HOST is not set in production: confirmation and recovery codes CANNOT be sent');
      return { mode: 'unconfigured', ok: false };
    }
    console.warn('[mail] SMTP_HOST is empty: mails are only printed in this log (dev mode)');
    return { mode: 'console', ok: true };
  }
  if (!resolveFrom()) {
    console.error('[mail] MAIL_FROM and SMTP_USER are both empty: no sender address, every send will fail');
    return { mode: 'smtp', ok: false };
  }
  try {
    await transporter.verify();
    console.log(`[mail] SMTP ready: ${options.host}:${options.port} (secure=${options.secure}, ipv${options.family || 'auto'})`);
    return { mode: 'smtp', ok: true };
  } catch (err) {
    console.error(`[mail] SMTP check FAILED on ${options.host}:${options.port} (${err?.code ?? 'ERR'}): ${explainMailError(err)}`);
    return { mode: 'smtp', ok: false, code: err?.code };
  }
}
