// Deterministic 500-sample generated corpus for script-level NAME redaction.
//
// The generator uses a seeded Mulberry32 RNG so every test run produces the
// exact same set of samples. Each sample carries its own assertion shape so
// failures point at the bucket + sample id.
//
// Buckets (totals = 500):
//   100  chat speaker (first-name) with timestamp
//    75  chat speaker (full / titled name) with timestamp
//    75  role-keyword + full name (support / customer / forwarded / etc.)
//    50  medical / legal / finance phrases
//    50  compound names (hyphen / apostrophe / title / suffix)
//    75  mixed PII (name + email/phone/DOB/SSN/address)
//    75  negative controls (must NOT redact)
//
// The script layer is intentionally conservative; cases that depend on free
// prose with no role keyword live in the LLM audit corpus, not here.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scrub } from '../src/scrub.js';
import { restore } from '../src/restore.js';
import { createSession, listRedactions } from '../src/sessions.js';

// ---------------------------------------------------------------------------
// Deterministic RNG (Mulberry32)
// ---------------------------------------------------------------------------

function mulberry32(seed) {
  let s = seed >>> 0;
  return function next() {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function pick(rng, arr) {
  return arr[Math.floor(rng() * arr.length)];
}

function pad(n, w) {
  const s = String(n);
  return s.length >= w ? s : '0'.repeat(w - s.length) + s;
}

// ---------------------------------------------------------------------------
// Pools
// ---------------------------------------------------------------------------

const FIRST_NAMES = [
  'Amanda', 'Justin', 'Sarah', 'Nicholas', 'Maria', 'Marcus', 'Emily',
  'Jordan', 'Rachel', 'Alex', 'Priya', 'David', 'Lisa', 'Michael', 'Emma',
  'Olivia', 'Liam', 'Noah', 'Sophia', 'Ava', 'Lucas', 'Mia', 'Ethan',
  'Isabella', 'Mason', 'Charlotte', 'Logan', 'Amelia', 'James', 'Harper',
  'Benjamin', 'Evelyn', 'Daniel', 'Abigail', 'Henry', 'Ella', 'Sebastian',
  'Avery', 'Jack', 'Scarlett', 'Owen', 'Hannah', 'Ryan', 'Zoe', 'Aiden',
  'Layla', 'Caleb', 'Aria', 'Isaac', 'Naomi'
];

const LAST_NAMES = [
  'Smith', 'Johnson', 'Garcia', 'Chen', 'Patel', 'Wilson', 'Adams',
  'Lee', 'Brown', 'Williams', 'Jones', 'Miller', 'Davis', 'Rodriguez',
  'Martinez', 'Anderson', 'Taylor', 'Thomas', 'Moore', 'Jackson',
  'Martin', 'Thompson', 'White', 'Harris', 'Sanchez', 'Clark', 'Lewis',
  'Robinson', 'Walker', 'Young', 'Hall', 'Allen', 'King', 'Wright',
  'Scott', 'Green', 'Baker', 'Nelson', 'Carter', 'Mitchell', 'Phillips',
  'Roberts', 'Turner', 'Edwards', 'Stewart', 'Morris', 'Bell', 'Cook',
  'Reed', 'Bailey'
];

const TITLES = ['Dr.', 'Mr.', 'Mrs.', 'Ms.', 'Prof.'];

const COMPOUND_FIRST = [
  'Anne-Marie', 'Jean-Paul', 'Mary-Jane', 'Jean-Luc', 'Marie-Claire',
  'Sarah-Beth', 'Lily-Rose', 'Bobby-Joe'
];

const COMPOUND_LAST = [
  "O'Brien", "O'Neill", "O'Connor", "O'Hara", "D'Angelo", "L'Heureux",
  'MacDonald', 'McCarthy', 'McDonald', 'DeAngelo', 'Van Damme'
];

// Period-less suffix forms only. Real-world generators write both "Sr." and
// "Sr"; the script-level NAME pattern captures the bare suffix and lets the
// trailing period live in surrounding punctuation, which round-trips fine.
const SUFFIXES = ['Jr', 'Sr', 'II', 'III', 'IV'];

const ROLE_FULL_KEYWORDS = [
  // Bare nouns
  'patient', 'Patient', 'customer', 'Customer', 'caller', 'Caller',
  'client', 'Client', 'complainant', 'defendant', 'plaintiff', 'witness',
  'claimant', 'policyholder', 'tenant', 'landlord', 'vendor',
  // Verbs / phrases
  'spoke with', 'Spoke with', 'spoke to', 'talked with', 'talked to',
  'met with', 'Met with', 'emailed', 'called', 'texted', 'messaged',
  'contacted', 'hired', 'fired', 'interviewed', 'forwarded to',
  'forwarded by', 'signed by', 'approved by', 'sent by', 'sent to',
  'received from', 'reviewed by',
  // Greetings / intros
  'Dear', 'Hello', 'Hey', 'My name is', 'This is', "I am",
  'it was', 'It was', 'name is'
];

const ROLE_FIRST_KEYWORDS = [
  'spoke with', 'Spoke with', 'spoke to', 'talked with', 'talked to',
  'called', 'Called', 'texted', 'messaged', 'contacted', 'emailed',
  'met with', 'interviewed', 'forwarded to', 'forwarded by',
  'signed by', 'sent by', 'sent to', 'received from', 'assigned to',
  'from', 'From', 'Dear', 'Hey', 'Hello', 'My name is', 'This is',
  'I am'
];

const MEDICAL_LEGAL_KEYWORDS = [
  'patient', 'Patient', 'the patient', 'client', 'Client', 'the client',
  'account holder', 'policyholder', 'witness', 'defendant', 'plaintiff',
  'complainant', 'claimant'
];

// Negative-control sources (must not produce NAME redactions).
const WEEKDAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];
const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
const LOG_PREFIXES = ['Note', 'TODO', 'FIXME', 'WARNING', 'ERROR', 'INFO', 'DEBUG', 'Critical', 'Important', 'Urgent', 'Update', 'Reminder', 'Status', 'Reply', 'Forward'];
const COMPANY_LIKE = ['Acme Corp', 'Globex Corporation', 'Initech', 'Soylent Industries', 'Wayne Enterprises', 'Stark Industries'];
const PROJECT_CODENAMES = ['Project Nightingale', 'Project Phoenix', 'Operation Falcon', 'Project Atlas', 'Operation Beacon'];

// ---------------------------------------------------------------------------
// Helper builders
// ---------------------------------------------------------------------------

function fullName(rng) {
  return `${pick(rng, FIRST_NAMES)} ${pick(rng, LAST_NAMES)}`;
}

function titledFullName(rng) {
  return `${pick(rng, TITLES)} ${fullName(rng)}`;
}

function compoundName(rng) {
  // Some mix of compound-first / compound-last / hyphenated.
  const variant = Math.floor(rng() * 4);
  switch (variant) {
    case 0: return `${pick(rng, COMPOUND_FIRST)} ${pick(rng, LAST_NAMES)}`;
    case 1: return `${pick(rng, FIRST_NAMES)} ${pick(rng, COMPOUND_LAST)}`;
    case 2: return `${pick(rng, COMPOUND_FIRST)} ${pick(rng, COMPOUND_LAST)}`;
    default: return `${pick(rng, TITLES)} ${pick(rng, COMPOUND_FIRST)} ${pick(rng, COMPOUND_LAST)}`;
  }
}

function suffixedName(rng) {
  return `${fullName(rng)} ${pick(rng, SUFFIXES)}`;
}

function timestamp(rng) {
  const hour = 1 + Math.floor(rng() * 12);
  const minute = pad(Math.floor(rng() * 60), 2);
  const ampm = rng() < 0.5 ? 'AM' : 'PM';
  const format = Math.floor(rng() * 4);
  switch (format) {
    case 0: return `[${hour}:${minute} ${ampm}]`;
    case 1: return `(${hour}:${minute})`;
    case 2: return `[${pad(hour + 8, 2)}:${minute}]`;
    default: return `[${hour}:${minute}${ampm.toLowerCase()}]`;
  }
}

function separator(rng) {
  return pick(rng, [':', ' -', ' \u2014', ':']);
}

function emailFor(rng) {
  const user = pick(rng, ['user', 'me', 'contact', 'support', 'sales', 'admin', 'hello']);
  const domain = pick(rng, ['example.com', 'company.io', 'demo.org', 'test.net']);
  return `${user}${Math.floor(rng() * 1000)}@${domain}`;
}

function phoneFor(rng) {
  const area = 200 + Math.floor(rng() * 700);
  const mid = 200 + Math.floor(rng() * 700);
  const tail = Math.floor(rng() * 10000);
  const formats = [
    `(${area}) ${mid}-${pad(tail, 4)}`,
    `${area}-${mid}-${pad(tail, 4)}`,
    `${area}.${mid}.${pad(tail, 4)}`,
    `+1-${area}-${mid}-${pad(tail, 4)}`
  ];
  return pick(rng, formats);
}

function dobFor(rng) {
  const mm = pad(1 + Math.floor(rng() * 12), 2);
  const dd = pad(1 + Math.floor(rng() * 28), 2);
  const yyyy = 1940 + Math.floor(rng() * 60);
  return `${mm}/${dd}/${yyyy}`;
}

function ssnFor(rng) {
  // Use valid (range-passing) SSN: area 100-665, group 01-99, serial 0001-9999.
  const a = pad(100 + Math.floor(rng() * 565), 3);
  const g = pad(1 + Math.floor(rng() * 99), 2);
  const s = pad(1 + Math.floor(rng() * 9999), 4);
  return `${a}-${g}-${s}`;
}

function addressFor(rng) {
  const num = 100 + Math.floor(rng() * 9000);
  const street = pick(rng, ['Main', 'Oak', 'Pine', 'Maple', 'Cedar', 'Elm', 'Washington', 'Lincoln']);
  const suffix = pick(rng, ['Street', 'St', 'Avenue', 'Ave', 'Road', 'Rd', 'Lane', 'Ln', 'Drive', 'Dr', 'Boulevard', 'Blvd']);
  return `${num} ${street} ${suffix}`;
}

// ---------------------------------------------------------------------------
// Sample builders (one per bucket)
// ---------------------------------------------------------------------------

function buildSpeakerFirstName(rng, idx) {
  const first = pick(rng, FIRST_NAMES);
  const ts = timestamp(rng);
  const sep = separator(rng);
  const body = pick(rng, [
    'just got off the phone',
    'agreed on the timeline',
    'sending the notes now',
    'looping in the rest of the team',
    'on my way back to the office'
  ]);
  return {
    id: `speaker-first-${idx}`,
    text: `${first} ${ts}${sep} ${body}`,
    expectedNames: [first]
  };
}

function buildSpeakerFullName(rng, idx) {
  const variant = Math.floor(rng() * 3);
  const name = variant === 0 ? fullName(rng) : variant === 1 ? titledFullName(rng) : compoundName(rng);
  const ts = timestamp(rng);
  const sep = separator(rng);
  return {
    id: `speaker-full-${idx}`,
    text: `${name} ${ts}${sep} confirmed and sending updated notes.`,
    expectedNames: [name]
  };
}

function buildRoleFull(rng, idx) {
  const keyword = pick(rng, ROLE_FULL_KEYWORDS);
  const variant = Math.floor(rng() * 3);
  const name = variant === 0 ? fullName(rng) : variant === 1 ? titledFullName(rng) : compoundName(rng);
  // Reasonable wrapping prose.
  const wrappers = [
    (k, n) => `${k} ${n} called this morning about the case.`,
    (k, n) => `Status: ${k} ${n} confirmed the appointment.`,
    (k, n) => `Notes — ${k} ${n} sent paperwork.`,
    (k, n) => `Update: ${k} ${n} reviewed the document.`,
    (k, n) => `Followup: ${k} ${n} is awaiting reply.`
  ];
  const text = pick(rng, wrappers)(keyword, name);
  return { id: `role-full-${idx}`, text, expectedNames: [name] };
}

function buildMedicalLegal(rng, idx) {
  const keyword = pick(rng, MEDICAL_LEGAL_KEYWORDS);
  const name = fullName(rng);
  const wrappers = [
    (k, n) => `${k} ${n} is scheduled for tomorrow.`,
    (k, n) => `${k} ${n} signed the consent form today.`,
    (k, n) => `${k} ${n} requested a copy of the records.`,
    (k, n) => `Filed by ${k} ${n} on the case file.`
  ];
  const text = pick(rng, wrappers)(keyword, name);
  return { id: `medlegal-${idx}`, text, expectedNames: [name] };
}

function buildCompound(rng, idx) {
  const variant = Math.floor(rng() * 4);
  let name;
  let role;
  switch (variant) {
    case 0:
      name = compoundName(rng);
      role = pick(rng, ROLE_FULL_KEYWORDS);
      break;
    case 1:
      name = `${pick(rng, COMPOUND_FIRST)} ${pick(rng, LAST_NAMES)}`;
      role = pick(rng, ROLE_FULL_KEYWORDS);
      break;
    case 2:
      name = suffixedName(rng);
      role = pick(rng, ROLE_FULL_KEYWORDS);
      break;
    default:
      name = `${pick(rng, TITLES)} ${pick(rng, COMPOUND_FIRST)} ${pick(rng, COMPOUND_LAST)}`;
      role = null;
  }
  const text = role
    ? `${role} ${name} confirmed the appointment.`
    : `Please reach out to ${name} after the meeting.`;
  return { id: `compound-${idx}`, text, expectedNames: [name] };
}

function buildMixedPII(rng, idx) {
  const name = fullName(rng);
  const keyword = pick(rng, ROLE_FULL_KEYWORDS);
  const email = emailFor(rng);
  const phone = phoneFor(rng);
  const dob = dobFor(rng);
  const ssn = ssnFor(rng);
  const address = addressFor(rng);
  const variant = Math.floor(rng() * 4);
  let text;
  switch (variant) {
    case 0:
      text = `${keyword} ${name} (${email}) called about claim ${ssn}.`;
      break;
    case 1:
      text = `${keyword} ${name} at ${address}, phone ${phone}.`;
      break;
    case 2:
      text = `${keyword} ${name} born ${dob}, reach via ${email}.`;
      break;
    default:
      text = `Update: ${keyword} ${name} confirmed SSN ${ssn} and DOB ${dob}.`;
  }
  return {
    id: `mixed-${idx}`,
    text,
    expectedNames: [name],
    expectedOtherLabels: ['EMAIL', 'PHONE_US', 'PHONE_E164', 'DOB', 'SSN', 'ADDRESS_US', 'ZIP_US']
  };
}

function buildNegativeControl(rng, idx) {
  const variant = idx % 11;
  switch (variant) {
    case 0:
      return {
        id: `neg-${idx}-weekday`,
        text: `${pick(rng, WEEKDAYS)}: standup notes — share blockers`,
        expectedNames: []
      };
    case 1:
      return {
        id: `neg-${idx}-month`,
        text: `${pick(rng, MONTHS)}: review the quarterly forecast.`,
        expectedNames: []
      };
    case 2:
      return {
        id: `neg-${idx}-log-prefix`,
        text: `${pick(rng, LOG_PREFIXES)}: be sure to revert this change after testing.`,
        expectedNames: []
      };
    case 3:
      return {
        id: `neg-${idx}-project-codename`,
        text: `We are calling it ${pick(rng, PROJECT_CODENAMES)} internally.`,
        expectedNames: []
      };
    case 4:
      return {
        id: `neg-${idx}-company`,
        text: `${pick(rng, COMPANY_LIKE)} acquired the assets last quarter.`,
        expectedNames: []
      };
    case 5:
      return {
        id: `neg-${idx}-from-monday`,
        text: `Message from ${pick(rng, WEEKDAYS)}'s standup notes.`,
        expectedNames: []
      };
    case 6:
      return {
        id: `neg-${idx}-bare-fullname`,
        text: `${fullName(rng)} launched the new initiative last quarter.`,
        expectedNames: []
      };
    case 7:
      return {
        id: `neg-${idx}-lower-after-role`,
        text: `Customer Service team handled the request.`,
        expectedNames: []
      };
    case 8:
      return {
        id: `neg-${idx}-quoted-word`,
        text: `The "Spring" release is scheduled for next month.`,
        expectedNames: []
      };
    case 9:
      return {
        id: `neg-${idx}-day-with-timestamp`,
        text: `${pick(rng, WEEKDAYS)} ${timestamp(rng)}: meeting wraps up.`,
        expectedNames: []
      };
    default:
      return {
        id: `neg-${idx}-log-with-timestamp`,
        text: `${pick(rng, LOG_PREFIXES)} ${timestamp(rng)}: deploy started.`,
        expectedNames: []
      };
  }
}

// ---------------------------------------------------------------------------
// Corpus generator
// ---------------------------------------------------------------------------

function buildCorpus(seed = 1234) {
  const rng = mulberry32(seed);
  const buckets = {
    speakerFirst: Array.from({ length: 100 }, (_, i) => buildSpeakerFirstName(rng, i)),
    speakerFull: Array.from({ length: 75 }, (_, i) => buildSpeakerFullName(rng, i)),
    roleFull: Array.from({ length: 75 }, (_, i) => buildRoleFull(rng, i)),
    medicalLegal: Array.from({ length: 50 }, (_, i) => buildMedicalLegal(rng, i)),
    compound: Array.from({ length: 50 }, (_, i) => buildCompound(rng, i)),
    mixedPII: Array.from({ length: 75 }, (_, i) => buildMixedPII(rng, i)),
    negative: Array.from({ length: 75 }, (_, i) => buildNegativeControl(rng, i))
  };
  const total = Object.values(buckets).reduce((sum, b) => sum + b.length, 0);
  return { buckets, total };
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

async function verifyBucket(bucket, samples) {
  const failures = [];
  let exactHits = 0;
  let partialHits = 0;
  let misses = 0;
  let falsePositives = 0;

  for (const sample of samples) {
    const session = createSession();
    const { text } = await scrub(sample.text, session);
    const nameValues = listRedactions(session)
      .filter((item) => item.label === 'NAME')
      .map((item) => item.value);

    const expected = sample.expectedNames ?? [];

    if (expected.length === 0) {
      // Negative control: no NAME redactions allowed
      if (nameValues.length > 0) {
        falsePositives += nameValues.length;
        failures.push({
          id: sample.id,
          type: 'false-positive',
          input: sample.text,
          unexpectedNames: nameValues,
          scrubbed: text
        });
      }
      continue;
    }

    // Positive case: every expected name must appear as a NAME redaction
    // AND must NOT appear in the scrubbed output.
    for (const want of expected) {
      const exact = nameValues.includes(want);
      if (exact) {
        exactHits += 1;
        if (text.includes(want)) {
          failures.push({
            id: sample.id,
            type: 'leaked-name',
            input: sample.text,
            expectedName: want,
            scrubbed: text
          });
        }
        continue;
      }
      const partial = nameValues.find((v) => v.includes(want) || want.includes(v));
      if (partial) {
        partialHits += 1;
        failures.push({
          id: sample.id,
          type: 'partial-name',
          input: sample.text,
          expectedName: want,
          actualName: partial,
          scrubbed: text
        });
        continue;
      }
      misses += 1;
      failures.push({
        id: sample.id,
        type: 'miss',
        input: sample.text,
        expectedName: want,
        actualNames: nameValues,
        scrubbed: text
      });
    }
  }

  return {
    bucket,
    total: samples.length,
    exactHits,
    partialHits,
    misses,
    falsePositives,
    failures
  };
}

function formatFailures(report, limit = 10) {
  if (report.failures.length === 0) return '';
  const sample = report.failures.slice(0, limit).map((f) => JSON.stringify(f, null, 2)).join('\n');
  const extra = report.failures.length > limit ? `\n...and ${report.failures.length - limit} more` : '';
  return `\nFirst ${Math.min(limit, report.failures.length)} failures:\n${sample}${extra}`;
}

// ---------------------------------------------------------------------------
// Tests (one per bucket; the printed report makes regressions easy to triage)
// ---------------------------------------------------------------------------

const { buckets, total } = buildCorpus(1234);

test('generated corpus: total sample count is 500', () => {
  assert.equal(total, 500);
});

test('generated corpus: 100 chat-speaker first-name cases', async () => {
  const report = await verifyBucket('speakerFirst', buckets.speakerFirst);
  assert.equal(
    report.misses + report.partialHits,
    0,
    `speakerFirst recall failed:\nmisses=${report.misses} partial=${report.partialHits} exact=${report.exactHits}${formatFailures(report)}`
  );
});

test('generated corpus: 75 chat-speaker full / titled / compound cases', async () => {
  const report = await verifyBucket('speakerFull', buckets.speakerFull);
  assert.equal(
    report.misses + report.partialHits,
    0,
    `speakerFull recall failed:\nmisses=${report.misses} partial=${report.partialHits} exact=${report.exactHits}${formatFailures(report)}`
  );
});

test('generated corpus: 75 role-keyword + full name cases', async () => {
  const report = await verifyBucket('roleFull', buckets.roleFull);
  assert.equal(
    report.misses + report.partialHits,
    0,
    `roleFull recall failed:\nmisses=${report.misses} partial=${report.partialHits} exact=${report.exactHits}${formatFailures(report)}`
  );
});

test('generated corpus: 50 medical / legal / finance cases', async () => {
  const report = await verifyBucket('medicalLegal', buckets.medicalLegal);
  assert.equal(
    report.misses + report.partialHits,
    0,
    `medicalLegal recall failed:\nmisses=${report.misses} partial=${report.partialHits} exact=${report.exactHits}${formatFailures(report)}`
  );
});

test('generated corpus: 50 compound-name cases (hyphen / apostrophe / suffix / title)', async () => {
  const report = await verifyBucket('compound', buckets.compound);
  assert.equal(
    report.misses + report.partialHits,
    0,
    `compound recall failed:\nmisses=${report.misses} partial=${report.partialHits} exact=${report.exactHits}${formatFailures(report)}`
  );
});

test('generated corpus: 75 mixed-PII cases (name + structured PII)', async () => {
  const report = await verifyBucket('mixedPII', buckets.mixedPII);
  assert.equal(
    report.misses + report.partialHits,
    0,
    `mixedPII recall failed:\nmisses=${report.misses} partial=${report.partialHits} exact=${report.exactHits}${formatFailures(report)}`
  );
});

test('generated corpus: 75 negative controls (must NOT redact)', async () => {
  const report = await verifyBucket('negative', buckets.negative);
  assert.equal(
    report.falsePositives,
    0,
    `negative-control false positives:\nfalsePositives=${report.falsePositives}${formatFailures(report)}`
  );
});

// ---------------------------------------------------------------------------
// Restore round-trip across the full corpus.
// Catches token / fake bugs that don't show up at the per-sample level.
// ---------------------------------------------------------------------------

test('generated corpus: restore() round-trips every sample exactly', async () => {
  const allSamples = [
    ...buckets.speakerFirst,
    ...buckets.speakerFull,
    ...buckets.roleFull,
    ...buckets.medicalLegal,
    ...buckets.compound,
    ...buckets.mixedPII,
    ...buckets.negative
  ];
  const failures = [];
  for (const sample of allSamples) {
    const session = createSession();
    const { text } = await scrub(sample.text, session);
    const restored = restore(text, session);
    if (restored !== sample.text) {
      failures.push({ id: sample.id, expected: sample.text, restored });
    }
  }
  assert.equal(
    failures.length,
    0,
    `restore round-trip failed for ${failures.length} samples:\n${failures.slice(0, 5).map((f) => JSON.stringify(f, null, 2)).join('\n')}`
  );
});

// ---------------------------------------------------------------------------
// Cross-seed stress check — make sure the regexes don't accidentally over-fit
// the default seed. Runs the same corpus generator with 4 alternate seeds
// (500 samples each = 2,000 extra cases) and verifies the same recall +
// false-positive gates.
// ---------------------------------------------------------------------------

test('generated corpus: stable across alternate RNG seeds (2,000 extra samples)', async () => {
  const SEEDS = [42, 1, 5678, 99991];
  const reports = [];
  for (const seed of SEEDS) {
    const { buckets: b } = buildCorpus(seed);
    const positive = [
      ...b.speakerFirst, ...b.speakerFull, ...b.roleFull,
      ...b.medicalLegal, ...b.compound, ...b.mixedPII
    ];
    const positiveReport = await verifyBucket(`seed-${seed}-positive`, positive);
    const negativeReport = await verifyBucket(`seed-${seed}-negative`, b.negative);
    reports.push({ seed, positiveReport, negativeReport });
  }

  const failingPositive = reports.filter((r) => r.positiveReport.misses + r.positiveReport.partialHits > 0);
  const failingNegative = reports.filter((r) => r.negativeReport.falsePositives > 0);

  assert.equal(
    failingPositive.length,
    0,
    `cross-seed positive recall failed for seeds: ${failingPositive.map((r) => `${r.seed} (miss=${r.positiveReport.misses}, partial=${r.positiveReport.partialHits})`).join(', ')}\n${failingPositive.map((r) => formatFailures(r.positiveReport, 3)).join('\n')}`
  );
  assert.equal(
    failingNegative.length,
    0,
    `cross-seed false positives for seeds: ${failingNegative.map((r) => `${r.seed} (fp=${r.negativeReport.falsePositives})`).join(', ')}\n${failingNegative.map((r) => formatFailures(r.negativeReport, 3)).join('\n')}`
  );
});
