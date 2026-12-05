import { createHash } from 'node:crypto';

export const SPACE_TYPE = process.env.COMAIL_CALENDAR_NAMESPACE || 'email.atmos.calendarPrototype';
if (!['email.atmos.calendarPrototype', 'email.atmos.calendar'].includes(SPACE_TYPE)) throw new Error('Unsupported fixture namespace');
export const PERSONAL_TYPE = SPACE_TYPE === 'email.atmos.calendar' ? 'email.atmos.calendarPersonal' : 'email.atmos.calendarPersonalPrototype';
export const COLLECTIONS = ['policy', 'revision', 'proposal'].map(name => `${SPACE_TYPE}.${name}`);
const snapshots = new WeakMap();
const eventFields = ['id', 'uid', 'title', 'description', 'start', 'timeZone', 'duration',
  'showWithoutTime', 'recurrenceRules', 'recurrenceOverrides', 'status', 'participants', 'publicSource'];
const scheduleFields = ['start', 'timeZone', 'duration', 'showWithoutTime', 'recurrenceRules', 'recurrenceOverrides'];
const identifier = /^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$/;
const did = /^did:(?:plc|web):[A-Za-z0-9.:%_-]{1,200}$/;
const fail = reason => { throw new Error(`Calendar ${reason}`); };

export function canonicalJSON(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJSON).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonicalJSON(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

export const digest = value => createHash('sha256').update(canonicalJSON(value)).digest('hex');

export function spaceOwner(space) {
  const match = /^at:\/\/(did:(?:plc|web):[A-Za-z0-9.:%_-]+)\/space\/email\.atmos\.calendar(?:Prototype)?\/([A-Za-z0-9._~-]{1,128})$/.exec(space);
  if (!match || space.split('/')[4] !== SPACE_TYPE) fail('space is invalid');
  return match[1];
}

function object(value, keys, required = keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
    Object.keys(value).some(key => !keys.includes(key)) || required.some(key => !Object.hasOwn(value, key))) fail('record shape is invalid');
}

function id(value) { if (typeof value !== 'string' || !identifier.test(value)) fail('record identity is invalid'); }
function text(value, maximum) { if (typeof value !== 'string' || value.length > maximum) fail('event text is invalid'); }

function localDate(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$/.test(value)) fail('event date is invalid');
  const date = new Date(`${value}Z`);
  if (!Number.isFinite(date.valueOf()) || date.toISOString().slice(0, 19) !== value) fail('event date is invalid');
}

export function validateEvent(event) {
  try {
    object(event, eventFields, eventFields.filter(field => !['recurrenceRules', 'recurrenceOverrides', 'participants', 'publicSource'].includes(field)));
    id(event.id); text(event.uid, 255); text(event.title, 1024); text(event.description, 4096);
    if (!event.uid || !event.title || /[\r\n]/.test(event.uid)) fail('event identity is invalid');
    localDate(event.start);
    if (typeof event.timeZone !== 'string') fail('event timezone is invalid');
    new Intl.DateTimeFormat('en', { timeZone: event.timeZone });
    if (typeof event.duration !== 'string' || event.duration === 'P' || event.duration.endsWith('T') ||
      !/^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/.test(event.duration)) fail('event duration is invalid');
    const parts = event.duration.match(/^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/).slice(1).map(n => Number(n || 0));
    const seconds = parts[0] * 86400 + parts[1] * 3600 + parts[2] * 60 + parts[3];
    if (!(seconds >= 0 && seconds <= 366 * 86400)) fail('event duration is invalid');
    if (typeof event.showWithoutTime !== 'boolean' || !['confirmed', 'cancelled'].includes(event.status)) fail('event status is invalid');
    if (event.publicSource !== undefined) {
      const source = event.publicSource;
      object(source, ['uri', 'cid']);
      // Canonical DAG-CBOR CIDv1 with a SHA-256 digest, as used by AT records.
      if (typeof source.uri !== 'string' || !/^at:\/\/did:(?:plc|web):[A-Za-z0-9.:%_-]+\/community\.lexicon\.calendar\.event\/[A-Za-z0-9._~:-]+$/.test(source.uri)
        || typeof source.cid !== 'string' || !/^bafyrei[a-h][a-z2-7]{50}[aeimquy4]$/.test(source.cid)
        || event.uid !== source.uri || event.showWithoutTime
        || ['recurrenceRules', 'recurrenceOverrides', 'participants'].some(field => Object.hasOwn(event, field))) fail('public source is invalid');
    }
    if (event.recurrenceRules !== undefined) {
      if (!Array.isArray(event.recurrenceRules) || event.recurrenceRules.length !== 1) fail('event recurrence is unsupported');
      const rule = event.recurrenceRules[0];
      object(rule, ['frequency', 'count', 'interval'], ['frequency', 'count']);
      if (!['daily', 'weekly'].includes(rule.frequency) || !Number.isInteger(rule.count) || rule.count < 1 || rule.count > 1000 ||
        (rule.interval !== undefined && (!Number.isInteger(rule.interval) || rule.interval < 1 || rule.interval > 52))) fail('event recurrence is invalid');
    }
    if (event.recurrenceOverrides !== undefined) {
      const overrides = event.recurrenceOverrides;
      if (!overrides || typeof overrides !== 'object' || Array.isArray(overrides) || Object.keys(overrides).length > 100) fail('event overrides are invalid');
      for (const [date, override] of Object.entries(overrides)) {
        localDate(date); object(override, ['excluded', 'title', 'description', 'start', 'timeZone', 'duration', 'showWithoutTime', 'participants'], []);
        if (override.excluded !== undefined && typeof override.excluded !== 'boolean') fail('event exclusion is invalid');
        if (Array.isArray(override.participants) && !override.participants.length) fail('event occurrence participants are empty');
        const instance = { ...event, start: date, ...override };
        delete instance.recurrenceRules; delete instance.recurrenceOverrides; delete instance.excluded;
        validateEvent(instance);
      }
    }
    if (event.participants !== undefined) {
      if (!Array.isArray(event.participants) || event.participants.length > 100) fail('event participants are invalid');
      const seen = new Set();
      for (const participant of event.participants) {
        object(participant, ['did', 'status']);
        if (!did.test(participant.did) || seen.has(participant.did) || !['accepted', 'declined', 'tentative'].includes(participant.status)) fail('event participant is invalid');
        seen.add(participant.did);
      }
    }
    return event;
  } catch { fail('event is invalid or unsupported'); }
}

function chain(values, name) {
  const byId = new Map(), byParent = new Map();
  for (const value of values) {
    id(value.id);
    if (byId.has(value.id)) fail(`${name} identity is duplicated`);
    byId.set(value.id, value);
    const parent = value.parent ?? null;
    if (byParent.has(parent)) fail(`${name} fork detected`);
    byParent.set(parent, value);
  }
  const ordered = [], visited = new Set();
  let parent = null;
  while (byParent.has(parent)) {
    const value = byParent.get(parent);
    if (visited.has(value.id)) fail(`${name} history is cyclic`);
    visited.add(value.id); ordered.push(value); parent = value.id;
  }
  if (ordered.length !== values.length || !ordered.length) fail(`${name} history is incomplete`);
  return ordered;
}

function validatePolicy(policy, owner) {
  object(policy, ['id', 'parent', 'members'], ['id', 'members']);
  id(policy.id);
  if (policy.parent !== null && policy.parent !== undefined) id(policy.parent);
  if (!Array.isArray(policy.members) || !policy.members.length || policy.members.length > 100) fail('policy members are invalid');
  const seen = new Set();
  for (const member of policy.members) {
    object(member, ['did', 'role']);
    if (!did.test(member.did) || seen.has(member.did) || !['owner', 'editor', 'viewer'].includes(member.role) ||
      (member.role === 'owner' && member.did !== owner)) fail('policy access is invalid');
    seen.add(member.did);
  }
  if (policy.members.find(member => member.did === owner)?.role !== 'owner') fail('policy owner is missing');
}

function proposal(proposed) {
  object(proposed, ['id', 'eventId', 'base', 'policy', 'patch', 'author', 'recurrenceId', 'publicRefresh'], ['id', 'eventId', 'base', 'policy', 'patch', 'author']);
  for (const field of ['id', 'eventId', 'base', 'policy']) id(proposed[field]);
  if (typeof proposed.author !== 'string' || !did.test(proposed.author)) fail('proposal author is invalid');
  object(proposed.patch, eventFields.filter(field => !['id', 'uid'].includes(field)), []);
  if (!Object.keys(proposed.patch).length) fail('proposal patch is empty');
  if (Object.hasOwn(proposed, 'recurrenceId')) {
    localDate(proposed.recurrenceId);
    if (Object.keys(proposed.patch).length !== 1 || !Object.hasOwn(proposed.patch, 'participants')) fail('proposal occurrence requires an attendee response');
  }
  if (Object.hasOwn(proposed, 'publicRefresh') && (proposed.publicRefresh !== true ||
    Object.hasOwn(proposed, 'recurrenceId') || !Object.hasOwn(proposed.patch, 'publicSource'))) fail('public refresh is invalid');
  if (Buffer.byteLength(canonicalJSON(proposed)) > 16384) fail('proposal exceeds the limit');
}

function occurrence(event, recurrenceId) {
  const overrides = event.recurrenceOverrides ?? {};
  if (Object.hasOwn(overrides, recurrenceId)) {
    if (overrides[recurrenceId].excluded === true) fail('occurrence is cancelled');
    return overrides[recurrenceId];
  }
  const rule = event.recurrenceRules?.[0];
  if (!rule) {
    if (Object.keys(overrides).length && event.start === recurrenceId) return {};
    fail('occurrence date does not exist');
  }
  const start = new Date(`${event.start}Z`);
  const interval = (rule.interval ?? 1) * (rule.frequency === 'weekly' ? 7 : 1);
  for (let i = 0; i < rule.count; i++) {
    const date = new Date(start);
    date.setUTCDate(start.getUTCDate() + i * interval);
    if (date.toISOString().slice(0, 19) === recurrenceId) return {};
  }
  fail('occurrence date does not exist');
}

const occurrenceParticipant = (event, override, author) =>
  override.participants?.find(p => p.did === author) ?? event.participants?.find(p => p.did === author);
const occurrenceReplies = event => Object.fromEntries(Object.entries(event.recurrenceOverrides ?? {})
  .filter(([, override]) => Object.hasOwn(override, 'participants')).map(([key, override]) => [key, override.participants]));

function applyProposal(history, currentPolicy, proposed) {
  proposal(proposed);
  const role = currentPolicy.members.find(member => member.did === proposed.author)?.role;
  const response = Object.keys(proposed.patch).length === 1 && proposed.patch.participants !== undefined;
  if (!role || (role === 'viewer' && !response)) fail('access denied');
  if (proposed.policy !== currentPolicy.id) fail('policy conflict');
  const baseline = history.find(revision => revision.id === proposed.base);
  const latest = history.at(-1);
  if (!baseline || proposed.eventId !== latest.event.id || baseline.event.id !== proposed.eventId) fail('proposal history is missing');
  if (latest.event.status === 'cancelled') fail('event is cancelled');
  const publicRefresh = proposed.publicRefresh === true;
  if (publicRefresh) {
    const before = latest.event.publicSource, after = proposed.patch.publicSource;
    const allowed = ['uid', 'title', 'description', 'start', 'timeZone', 'duration', 'showWithoutTime', 'status', 'publicSource'];
    if (role !== 'owner' || !before || !after || before.uri !== after.uri ||
      (proposed.patch.uid !== undefined && proposed.patch.uid !== latest.event.uid) ||
      Object.keys(proposed.patch).some(field => !allowed.includes(field))) fail('access denied for public source refresh');
  } else if (Object.hasOwn(proposed.patch, 'publicSource') || latest.event.publicSource
    && !(role === 'owner' && Object.keys(proposed.patch).length === 1 && proposed.patch.status === 'cancelled')) fail('access denied for public source edit');
  if (Object.hasOwn(proposed.patch, 'status') && role !== 'owner') fail('access denied for cancellation');
  let patch = proposed.patch;
  if (Object.hasOwn(patch, 'participants')) {
    if (!response || !Array.isArray(patch.participants) || patch.participants.length !== 1 || patch.participants[0].did !== proposed.author) fail('access denied for attendee response');
    const recurrenceId = proposed.recurrenceId;
    const previous = recurrenceId === undefined ? baseline.event : occurrence(baseline.event, recurrenceId);
    const current = recurrenceId === undefined ? latest.event : occurrence(latest.event, recurrenceId);
    const participants = [...(current.participants ?? []).filter(p => p.did !== proposed.author), patch.participants[0]];
    const replies = participants.sort((a, b) => a.did < b.did ? -1 : a.did > b.did ? 1 : 0);
    patch = recurrenceId === undefined ? { participants: replies } : {
      recurrenceOverrides: { ...latest.event.recurrenceOverrides, [recurrenceId]: { ...current, participants: replies } },
    };
    const before = occurrenceParticipant(baseline.event, previous, proposed.author);
    const now = occurrenceParticipant(latest.event, current, proposed.author);
    if (canonicalJSON(before) !== canonicalJSON(now)) fail('attendee response conflict');
  } else {
    if (Object.hasOwn(patch, 'recurrenceOverrides') && canonicalJSON(occurrenceReplies(latest.event)) !== canonicalJSON(occurrenceReplies(patch))) fail('access denied for attendee response edit');
    const fields = Object.keys(patch);
    const conflictFields = fields.some(field => scheduleFields.includes(field))
      ? [...new Set([...fields, ...scheduleFields])] : fields;
    for (const field of conflictFields) {
      if (canonicalJSON(baseline.event[field]) !== canonicalJSON(latest.event[field])) fail('event edit conflict');
    }
  }
  const event = structuredClone({ ...latest.event, ...patch });
  validateEvent(event);
  return event;
}

function validCommitTimestamp(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value) || value.startsWith('0000-')) return false;
  const date = new Date(value);
  return Number.isFinite(date.getTime()) && date.toISOString() === value.replace('Z', '.000Z');
}

function revisionIdentity(parent, policy, proposed, committedAt) {
  const value = { parent, policy, proposed };
  if (committedAt !== undefined) return `revision-v2-${digest({ ...value, committedAt })}`;
  return `revision-${digest(value)}`;
}

export function reduceCalendar(space, records) {
  const owner = spaceOwner(space);
  if (!Array.isArray(records) || records.length > 4096) fail('snapshot exceeds the limit');
  const canonical = records.filter(record => ['policy', 'revision'].includes(record.collection));
  for (const record of canonical) {
    if (record.author !== owner) fail('canonical record requires the owner');
    if (record.key !== record.value?.id) fail('record identity mismatch');
  }
  const policies = chain(canonical.filter(record => record.collection === 'policy').map(record => record.value), 'policy');
  for (const policy of policies) validatePolicy(policy, owner);
  const policyById = new Map(policies.map(policy => [policy.id, policy]));
  const policyOrder = new Map(policies.map((policy, index) => [policy.id, index]));
  let lastPolicy = -1;
  const revisions = chain(canonical.filter(record => record.collection === 'revision').map(record => record.value), 'revision');
  const history = [], accepted = new Set();
  for (const revision of revisions) {
    object(revision, ['id', 'parent', 'event', 'accepted', 'policy', 'committedAt'], ['id', 'event', 'accepted', 'policy']);
    const timestamped = Object.hasOwn(revision, 'committedAt');
    if (timestamped !== revision.id.startsWith('revision-v2-') || timestamped && !validCommitTimestamp(revision.committedAt)) fail('revision commit timestamp is invalid');
    if (history.length && history.at(-1).committedAt !== undefined && !timestamped) fail('revision commit timestamp is missing');
    if (!history.length && timestamped && revision.id !== `revision-v2-${digest({ space, policy: revision.policy, event: revision.event, committedAt: revision.committedAt })}`) fail('root revision identity mismatch');
    const effectivePolicy = policyById.get(revision.policy);
    if (!effectivePolicy) fail('revision policy history is missing');
    if (revision.event.publicSource && (!timestamped || policies.some(policy => policy.members.length !== 1))) fail('public source requires private timestamped history');
    if (policyOrder.get(revision.policy) < lastPolicy) fail('revision policy history moves backwards');
    lastPolicy = policyOrder.get(revision.policy);
    validateEvent(revision.event);
    if (!Array.isArray(revision.accepted) || revision.accepted.length !== (history.length ? 1 : 0)) fail('revision acceptance is invalid');
    if (history.length) {
      const proposed = revision.accepted[0];
      if (accepted.has(proposed.id)) fail('proposal identity is duplicated');
      const expected = applyProposal(history, effectivePolicy, proposed);
      if (canonicalJSON(expected) !== canonicalJSON(revision.event)) fail('accepted event differs from proposal');
      const expectedId = revisionIdentity(revision.parent, revision.policy, proposed, revision.committedAt);
      if (revision.id !== expectedId) fail('revision identity mismatch');
      accepted.add(proposed.id);
    }
    history.push(revision);
  }
  const internals = structuredClone({ owner, policy: policies.at(-1), revisions: history });
  const state = { owner, policy: structuredClone(internals.policy), events: [structuredClone(history.at(-1).event)],
    revision: history.at(-1).id };
  snapshots.set(state, internals);
  return state;
}

export function acceptChange(state, proposed, committedAt) {
  const stored = snapshots.get(state);
  if (!stored) fail('snapshot is not validated');
  proposal(proposed);
  if (committedAt !== undefined && !validCommitTimestamp(committedAt)) fail('revision commit timestamp is invalid');
  const previous = stored.revisions.find(revision => revision.accepted.some(item => item.id === proposed.id));
  if (previous) {
    if (canonicalJSON(previous.accepted[0]) !== canonicalJSON(proposed)) fail('request identity was reused');
    return structuredClone(previous);
  }
  if (stored.revisions.at(-1).committedAt !== undefined && committedAt === undefined) fail('revision commit timestamp is missing');
  if (committedAt !== undefined) {
    for (const revision of stored.revisions) {
      if (revision.committedAt > committedAt) committedAt = revision.committedAt;
    }
  }
  const event = applyProposal(stored.revisions, stored.policy, proposed);
  const parent = stored.revisions.at(-1).id;
  const policy = stored.policy.id;
  const revision = { id: revisionIdentity(parent, policy, proposed, committedAt), parent, event,
    accepted: [structuredClone(proposed)], policy };
  if (committedAt !== undefined) revision.committedAt = committedAt;
  return revision;
}

export function calendarManifest(state) {
  const stored = snapshots.get(state);
  if (!stored) fail('snapshot is not validated');
  return digest({ owner: stored.owner, policy: stored.policy,
    event: stored.revisions.at(-1).event, revision: stored.revisions.at(-1).id });
}
