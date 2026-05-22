// Targeted script-level NAME redaction tests.
//
// These cover the high-confidence contexts the package promises to catch at
// the regex layer (without the LLM audit pass):
//   - Chat speaker labels with timestamps
//   - Email-style headers
//   - Titled names (Dr./Mr./Mrs./...)
//   - Role-keyword + full name
//   - Single first-name after conversational verb
//
// Free-prose names like "Marcus Chen launched the project last quarter."
// are NOT in scope for the script layer — those belong to the LLM audit pass.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scrub } from '../src/scrub.js';
import { restore } from '../src/restore.js';
import { createSession, listRedactions } from '../src/sessions.js';

async function scrubAndCollect(input) {
  const session = createSession();
  const { text } = await scrub(input, session);
  const nameValues = listRedactions(session)
    .filter((item) => item.label === 'NAME')
    .map((item) => item.value);
  return { text, session, nameValues };
}

// ---------------------------------------------------------------------------
// The original screenshot bug — sample #162.
// All three speaker names + the in-prose full name "Nicholas Johnson" must be
// caught at the regex layer.
// ---------------------------------------------------------------------------

test('chat transcript: sample #162 — speaker labels + role full name', async () => {
  const input = [
    'Amanda [10:32 AM]: just got off the phone w/ the customer',
    'Justin [10:32 AM]: it was Nicholas Johnson, +1-646-742-7020',
    'Sarah [10:33 AM]: he confirmed his SSN 489-47-6850 and DOB 09/19/1954'
  ].join('\n');

  const { text, nameValues, session } = await scrubAndCollect(input);

  for (const expected of ['Amanda', 'Justin', 'Sarah', 'Nicholas Johnson']) {
    assert.ok(
      nameValues.includes(expected),
      `expected NAME redaction "${expected}", got ${JSON.stringify(nameValues)}`
    );
    assert.ok(
      !text.includes(expected),
      `expected scrubbed text to NOT contain "${expected}", got: ${text}`
    );
  }

  // Existing structured PII must still redact.
  assert.match(text, /\[\[PHONE_(?:US|E164)_1\]\]/);
  assert.match(text, /\[\[SSN_1\]\]/);
  assert.match(text, /\[\[DOB_1\]\]/);

  // Round-trip: restore() must reproduce the original input exactly.
  assert.equal(restore(text, session), input);
});

// ---------------------------------------------------------------------------
// Chat speaker labels
// ---------------------------------------------------------------------------

test('chat speaker: first-name with [HH:MM AM] marker', async () => {
  const { nameValues } = await scrubAndCollect('Amanda [10:32 AM]: hello');
  assert.deepEqual(nameValues, ['Amanda']);
});

test('chat speaker: full name with [HH:MM PM] marker', async () => {
  const { nameValues } = await scrubAndCollect('Sarah Johnson [9:05 PM]: ok');
  assert.deepEqual(nameValues, ['Sarah Johnson']);
});

test('chat speaker: titled name with [HH:MM AM] marker', async () => {
  const { nameValues } = await scrubAndCollect('Dr. Sarah Johnson [10:33 AM]: yes');
  assert.deepEqual(nameValues, ['Dr. Sarah Johnson']);
});

test('chat speaker: parenthesized 24h timestamp', async () => {
  const { nameValues } = await scrubAndCollect('Justin (10:32): ok');
  assert.deepEqual(nameValues, ['Justin']);
});

test('chat speaker: hyphen-separator after timestamp', async () => {
  const { nameValues } = await scrubAndCollect('Amanda [10:32 AM] - hello there');
  assert.deepEqual(nameValues, ['Amanda']);
});

test('chat speaker: hyphenated first name', async () => {
  const { nameValues } = await scrubAndCollect('Mary-Anne [10:32 AM]: hi');
  assert.deepEqual(nameValues, ['Mary-Anne']);
});

test('chat speaker: apostrophe name', async () => {
  const { nameValues } = await scrubAndCollect("O'Brien [10:32 AM]: hi");
  assert.deepEqual(nameValues, ["O'Brien"]);
});

test('chat speaker: McDonald-style internal caps', async () => {
  const { nameValues } = await scrubAndCollect('McDonald [10:32 AM]: hi');
  assert.deepEqual(nameValues, ['McDonald']);
});

test('chat speaker: must NOT match a weekday + colon (no timestamp)', async () => {
  const { nameValues, text } = await scrubAndCollect('Monday: agenda starts here');
  assert.deepEqual(nameValues, []);
  assert.ok(text.includes('Monday'));
});

test('chat speaker: must NOT match a log keyword + timestamp', async () => {
  // "Note" is in the blocklist; even with a timestamp it should be rejected.
  const { nameValues } = await scrubAndCollect('Note [10:32 AM]: be careful');
  assert.deepEqual(nameValues, []);
});

// ---------------------------------------------------------------------------
// Email-style headers
// ---------------------------------------------------------------------------

test('email header: From: with angle-bracket address', async () => {
  const { nameValues } = await scrubAndCollect('From: John Smith <john@example.com>');
  assert.ok(nameValues.includes('John Smith'));
});

test('email header: To: at end of line', async () => {
  const { nameValues } = await scrubAndCollect('To: Dr. Jane Doe\nSubject: hi');
  assert.ok(nameValues.includes('Dr. Jane Doe'));
});

test('email header: CC: with comma list catches first name', async () => {
  const { nameValues } = await scrubAndCollect('CC: Anne-Marie O\u2019Neill, other@example.com');
  assert.ok(nameValues.includes('Anne-Marie O\u2019Neill'));
});

// ---------------------------------------------------------------------------
// Titled names (Dr./Mr./Mrs./Ms./Prof./...)
// ---------------------------------------------------------------------------

test('titled: Dr. <First> <Last> mid-sentence', async () => {
  const { nameValues } = await scrubAndCollect('Please call Dr. Sarah Johnson at noon.');
  assert.ok(nameValues.includes('Dr. Sarah Johnson'));
});

test('titled: Mr. <First> <Last> at sentence start', async () => {
  const { nameValues } = await scrubAndCollect('Mr. John Smith left a voicemail.');
  assert.ok(nameValues.includes('Mr. John Smith'));
});

test('titled: Mrs. with hyphenated/apostrophe last name', async () => {
  const { nameValues } = await scrubAndCollect("Mrs. Anne-Marie O'Neill signed the form.");
  assert.ok(nameValues.includes("Mrs. Anne-Marie O'Neill"));
});

test('titled: Prof. <Last> only is still a high-confidence match', async () => {
  const { nameValues } = await scrubAndCollect('Prof. Garcia will lecture today.');
  assert.ok(nameValues.includes('Prof. Garcia'));
});

// ---------------------------------------------------------------------------
// Role-keyword + full name
// ---------------------------------------------------------------------------

test('role: patient <Full Name>', async () => {
  const { nameValues } = await scrubAndCollect('Patient Maria Garcia arrived at 9.');
  assert.ok(nameValues.includes('Maria Garcia'));
});

test('role: customer <Full Name>', async () => {
  const { nameValues } = await scrubAndCollect('The customer Nicholas Johnson called back.');
  assert.ok(nameValues.includes('Nicholas Johnson'));
});

test('role: spoke with <Full Name>', async () => {
  const { nameValues } = await scrubAndCollect('I spoke with Emily Wilson yesterday about the move.');
  assert.ok(nameValues.includes('Emily Wilson'));
});

test('role: it was <Full Name>', async () => {
  const { nameValues } = await scrubAndCollect('Justin says it was Nicholas Johnson.');
  assert.ok(nameValues.includes('Nicholas Johnson'));
});

test('role: my name is <Full Name>', async () => {
  const { nameValues } = await scrubAndCollect('Hi, my name is Jane Doe and I work here.');
  assert.ok(nameValues.includes('Jane Doe'));
});

test('role: this is <Full Name>', async () => {
  const { nameValues } = await scrubAndCollect('Hello, this is Marcus Chen calling about my order.');
  assert.ok(nameValues.includes('Marcus Chen'));
});

test('role: signed by <Full Name>', async () => {
  const { nameValues } = await scrubAndCollect('Approved and signed by Rachel Adams on Tuesday.');
  assert.ok(nameValues.includes('Rachel Adams'));
});

test('role: forwarded to <Full Name>', async () => {
  const { nameValues } = await scrubAndCollect('Alex Chen forwarded to Priya Patel for review.');
  assert.ok(nameValues.includes('Priya Patel'));
});

test('role: agent does NOT eat company-noun + capitalized word', async () => {
  // "Customer Service Tom" — the validator rejects "Service" as a name token.
  const { nameValues } = await scrubAndCollect('Customer Service Tom Hartley confirmed.');
  // We want EITHER the full "Tom Hartley" or nothing — but never "Service Tom Hartley".
  for (const v of nameValues) {
    assert.ok(!/^Service /.test(v), `unexpected service-prefixed NAME: ${v}`);
  }
});

// ---------------------------------------------------------------------------
// Single first-name after conversational verb
// ---------------------------------------------------------------------------

test('verb: called <First>', async () => {
  const { nameValues } = await scrubAndCollect('I called Amanda yesterday at noon.');
  assert.ok(nameValues.includes('Amanda'));
});

test('verb: from <First>', async () => {
  const { nameValues } = await scrubAndCollect('Message from Sarah about the appointment.');
  assert.ok(nameValues.includes('Sarah'));
});

test('verb: hey <First>,', async () => {
  const { nameValues } = await scrubAndCollect('Hey Justin, can you call me back?');
  assert.ok(nameValues.includes('Justin'));
});

test('verb: dear <First>', async () => {
  const { nameValues } = await scrubAndCollect('Dear Maria, thank you for reaching out.');
  assert.ok(nameValues.includes('Maria'));
});

test('verb: must NOT redact "from Monday" (weekday blocklist)', async () => {
  const { nameValues, text } = await scrubAndCollect('Message from Monday\'s standup notes.');
  assert.deepEqual(nameValues, []);
  assert.ok(text.includes('Monday'));
});

test('verb: must NOT redact "from Acme" (org blocklist)', async () => {
  const { nameValues } = await scrubAndCollect('Forwarded from Acme to legal review.');
  // "Acme" is in COMMON_NON_NAME_WORDS — the script should defer to the LLM
  // audit for company/codename detection.
  assert.deepEqual(nameValues, []);
});

// ---------------------------------------------------------------------------
// Free-prose names that intentionally stay un-redacted at the script layer.
// These cases prove the script doesn't claim to be a general-purpose NER.
// ---------------------------------------------------------------------------

test('skip: bare full name with no context is left for the LLM audit', async () => {
  const { nameValues } = await scrubAndCollect('Marcus Chen launched the new project last quarter.');
  assert.deepEqual(nameValues, []);
});

test('skip: project codename is not redacted by NAME patterns', async () => {
  const { nameValues } = await scrubAndCollect('We are calling it Project Nightingale internally.');
  // Single-word "Project" is in the blocklist, two-word "Project Nightingale"
  // has no role keyword in front, so script declines.
  assert.deepEqual(nameValues, []);
});

test('skip: company name in free prose is not NAME', async () => {
  const { nameValues } = await scrubAndCollect('Globex Corporation acquired the assets.');
  assert.deepEqual(nameValues, []);
});

// ---------------------------------------------------------------------------
// Restore round-trip safety.
// Even with multiple overlapping NAME pattern hits, restore() must rebuild
// the original input character-for-character.
// ---------------------------------------------------------------------------

test('restore round-trips a multi-name chat transcript', async () => {
  const input = [
    'Amanda [10:32 AM]: just got off the phone w/ the customer',
    'Justin [10:32 AM]: it was Nicholas Johnson',
    'Sarah [10:33 AM]: he confirmed everything',
    'Dr. Sarah Johnson [10:34 AM]: thanks',
    'Patient Maria Garcia spoke with Emily Wilson yesterday.'
  ].join('\n');
  const session = createSession();
  const { text } = await scrub(input, session);
  assert.equal(restore(text, session), input);
});
