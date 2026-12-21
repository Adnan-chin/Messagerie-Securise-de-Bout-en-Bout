// test/unit/mailer.test.js
// Unit tests of lib/mailer.js. No network: only the pure option builder, the
// sender resolution, the error hints and the recipient guard are exercised.
import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildTransportOptions, resolveFrom, explainMailError, sendMail, setMailSender,
} from '../../lib/mailer.js';

afterEach(() => setMailSender(null));

test('no SMTP_HOST -> no transport (dev console mode / production error)', () => {
  assert.equal(buildTransportOptions({}), null);
  assert.equal(buildTransportOptions({ SMTP_HOST: '   ' }), null);
});

test('Gmail on 587: STARTTLS, IPv4 forced, timeouts, spaces removed from the app password', () => {
  const o = buildTransportOptions({
    SMTP_HOST: 'smtp.gmail.com', SMTP_PORT: '587', SMTP_SECURE: 'false',
    SMTP_USER: 'me@gmail.com', SMTP_PASS: 'abcd efgh ijkl mnop',
  });
  assert.equal(o.host, 'smtp.gmail.com');
  assert.equal(o.port, 587);
  assert.equal(o.secure, false);
  assert.equal(o.requireTLS, true);                 // credentials never in clear text
  assert.equal(o.family, 4);                        // the IPv6 black hole of Docker
  assert.deepEqual(o.auth, { user: 'me@gmail.com', pass: 'abcdefghijklmnop' });
  assert.ok(o.connectionTimeout > 0 && o.greetingTimeout > 0 && o.socketTimeout > 0);
});

test('spaces are kept in the password of a non-Gmail server', () => {
  const o = buildTransportOptions({ SMTP_HOST: 'mail.example.org', SMTP_USER: 'u', SMTP_PASS: 'a b c' });
  assert.equal(o.auth.pass, 'a b c');
});

test('port 465 means implicit TLS even when SMTP_SECURE is empty; an explicit value wins', () => {
  assert.equal(buildTransportOptions({ SMTP_HOST: 'h', SMTP_PORT: '465' }).secure, true);
  assert.equal(buildTransportOptions({ SMTP_HOST: 'h', SMTP_PORT: '465', SMTP_SECURE: '' }).secure, true);
  assert.equal(buildTransportOptions({ SMTP_HOST: 'h', SMTP_PORT: '587' }).secure, false);
  assert.equal(buildTransportOptions({ SMTP_HOST: 'h', SMTP_PORT: '587', SMTP_SECURE: 'TRUE' }).secure, true);
  assert.equal(buildTransportOptions({ SMTP_HOST: 'h', SMTP_PORT: '465', SMTP_SECURE: 'false' }).secure, false);
});

test('invalid or missing port falls back to 587', () => {
  assert.equal(buildTransportOptions({ SMTP_HOST: 'h' }).port, 587);
  assert.equal(buildTransportOptions({ SMTP_HOST: 'h', SMTP_PORT: 'abc' }).port, 587);
});

test('SMTP_FAMILY: 4 by default, 0 / 4 / 6 accepted, garbage ignored', () => {
  const fam = (v) => buildTransportOptions({ SMTP_HOST: 'h', ...(v === undefined ? {} : { SMTP_FAMILY: v }) }).family;
  assert.equal(fam(undefined), 4);
  assert.equal(fam(''), 4);
  assert.equal(fam('0'), 0);
  assert.equal(fam('6'), 6);
  assert.equal(fam('7'), 4);
  assert.equal(fam('ipv6'), 4);
});

test('STARTTLS is required with credentials, except on loopback or when disabled', () => {
  const base = { SMTP_HOST: 'mail.example.org', SMTP_USER: 'u', SMTP_PASS: 'p' };
  assert.equal(buildTransportOptions(base).requireTLS, true);
  assert.equal(buildTransportOptions({ ...base, SMTP_REQUIRE_TLS: 'false' }).requireTLS, undefined);
  assert.equal(buildTransportOptions({ ...base, SMTP_HOST: '127.0.0.1' }).requireTLS, undefined);
  assert.equal(buildTransportOptions({ SMTP_HOST: 'mail.example.org' }).requireTLS, undefined);   // no credentials
  assert.equal(buildTransportOptions({ ...base, SMTP_PORT: '465' }).requireTLS, undefined);       // already TLS
});

test('no SMTP_USER -> no auth block (open relay / local sink)', () => {
  assert.equal(buildTransportOptions({ SMTP_HOST: 'h' }).auth, undefined);
});

test('MAIL_FROM wins, SMTP_USER is the fallback, otherwise null', () => {
  assert.equal(resolveFrom({ MAIL_FROM: 'Secureline <a@b.c>', SMTP_USER: 'x@y.z' }), 'Secureline <a@b.c>');
  assert.equal(resolveFrom({ MAIL_FROM: '  ', SMTP_USER: 'x@y.z' }), 'x@y.z');
  assert.equal(resolveFrom({ SMTP_USER: 'not-an-address' }), null);
  assert.equal(resolveFrom({}), null);
});

test('error hints name the cause and never contain credentials', () => {
  assert.match(explainMailError({ code: 'EAUTH', responseCode: 535 }), /app password/i);
  assert.match(explainMailError({ code: 'ETIMEDOUT' }), /SMTP_FAMILY/);
  assert.match(explainMailError({ code: 'EDNS' }), /resolve/);
  assert.match(explainMailError({ responseCode: 553 }), /MAIL_FROM/);
  assert.match(explainMailError(new Error('Greeting never received: STARTTLS')), /TLS/);
  assert.match(explainMailError(new Error('boom')), /unexpected/);
});

test('sendMail refuses anything that is not ONE plain address (header injection)', async () => {
  let sent = 0;
  setMailSender(async () => { sent += 1; });
  const bad = [
    'a@b.com\r\nBcc: evil@x.com', 'a@b.com,c@d.com', 'a@b.com;c@d.com', 'Name <a@b.com>',
    '"a b"@c.com', 'no-at-sign', '', null, undefined, 'a@b.com ', 'a@@b.com',
  ];
  for (const to of bad) {
    await assert.rejects(sendMail({ to, subject: 's', text: 't' }), /invalid recipient/, String(to));
  }
  assert.equal(sent, 0);
  await sendMail({ to: 'a@b.com', subject: 's', text: 't' });
  assert.equal(sent, 1);
});

test('without SMTP and outside production the dev fallback prints and resolves', async () => {
  const logs = [];
  const orig = console.log;
  console.log = (...a) => logs.push(a.join(' '));
  try {
    await sendMail({ to: 'a@b.com', subject: 'Hello', text: 'CODE-123' });
  } finally { console.log = orig; }
  assert.match(logs.join('\n'), /\[dev mail\] to=a@b\.com/);
  assert.match(logs.join('\n'), /CODE-123/);
});
