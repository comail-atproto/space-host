import assert from 'node:assert/strict';
import test from 'node:test';
import { reduceCalendar, acceptChange, validateEvent, calendarManifest, digest } from '../src/calendar.mjs';

const alice = 'did:plc:alice';
const bob = 'did:plc:bob';
const eve = 'did:plc:eve';
const space = `at://${alice}/space/email.atmos.calendarPrototype/shared`;
const root = { id: 'event-one', uid: 'event-one@example.test', title: 'Synthetic meeting',
  description: 'Invented event', start: '2030-03-04T10:00:00', timeZone: 'America/New_York',
  duration: 'PT1H', showWithoutTime: false, recurrenceRules: [{ frequency: 'weekly', count: 3 }],
  recurrenceOverrides: { '2030-03-11T10:00:00': { excluded: true } }, status: 'confirmed' };
const policy = { id: 'policy-one', parent: null, members: [{ did: alice, role: 'owner' }, { did: bob, role: 'editor' }] };
const entry = (collection, author, value) => ({ collection, author, key: value.id, value });
const base = [entry('policy', alice, policy), entry('revision', alice, {
  id: 'revision-one', parent: null, event: root, accepted: [], policy: policy.id,
})];
const change = (id, patch, author = bob) => ({ id, eventId: root.id, base: 'revision-one',
  policy: policy.id, patch, author });

test('independent concurrent fields merge and accepted state survives proposal deletion', () => {
  const state = reduceCalendar(space, base);
  const first = acceptChange(state, change('change-one', { title: 'Changed synthetic title' }));
  const after = reduceCalendar(space, [...base, entry('revision', alice, first)]);
  const second = acceptChange(after, change('change-two', { description: 'Concurrent description' }, alice));
  const records = [...base, entry('revision', alice, first), entry('revision', alice, second)];
  const result = reduceCalendar(space, records);
  assert.equal(result.events[0].title, 'Changed synthetic title');
  assert.equal(result.events[0].description, 'Concurrent description');
  assert.equal(calendarManifest(result), calendarManifest(reduceCalendar(space, records.toReversed())));
  assert.deepEqual(result.events[0].recurrenceOverrides, root.recurrenceOverrides);
});

test('occurrence overrides preserve base identity through acceptance, rebuild and retry', () => {
  const overrides = { '2030-03-11T10:00:00': { title: 'Moved meeting', description: 'Only this date',
    start: '2030-03-12T12:00:00', timeZone: 'Europe/London', duration: 'PT2H', showWithoutTime: false },
    '2030-03-20T10:00:00': {} };
  const proposed = change('override-edit', { recurrenceOverrides: overrides });
  const accepted = acceptChange(reduceCalendar(space, base), proposed);
  const recovered = reduceCalendar(space, [...base, entry('revision', alice, accepted)]);
  assert.deepEqual(recovered.events[0].recurrenceOverrides, overrides);
  assert.equal(recovered.events[0].start, root.start);
  assert.equal(recovered.events[0].title, root.title);
  assert.deepEqual(acceptChange(recovered, proposed), accepted);
  const extraDates = { ...root, recurrenceOverrides: { '2030-03-20T10:00:00': {} } };
  delete extraDates.recurrenceRules;
  assert.doesNotThrow(() => validateEvent(extraDates));
  for (const invalid of [{ uid: 'foreign' }, { participants: [] }, { privacy: 'private' },
    { start: '2030-02-31T10:00:00' }, { duration: 'PT-1S' }, { excluded: 'true' }, { title: null }]) {
    assert.throws(() => validateEvent({ ...root, recurrenceOverrides: { '2030-03-11T10:00:00': invalid } }));
  }
});

test('a concurrent edit of the same field conflicts without changing accepted state', () => {
  const first = acceptChange(reduceCalendar(space, base), change('change-one', { title: 'First title' }));
  const state = reduceCalendar(space, [...base, entry('revision', alice, first)]);
  assert.throws(() => acceptChange(state, change('change-two', { title: 'Second title' })), /conflict/);
  assert.equal(state.events[0].title, 'First title');
});

test('recurrence, start, timezone, and duration form one conflict group', () => {
  const first = acceptChange(reduceCalendar(space, base), change('change-one', { start: '2030-03-04T11:00:00' }));
  const state = reduceCalendar(space, [...base, entry('revision', alice, first)]);
  assert.throws(() => acceptChange(state, change('change-two', { recurrenceRules: [{ frequency: 'daily', count: 2 }] })), /conflict/);
});

test('removed or read-only members cannot contribute accepted changes', () => {
  const removed = { id: 'policy-two', parent: policy.id, members: [{ did: alice, role: 'owner' }] };
  const state = reduceCalendar(space, [...base, entry('policy', alice, removed)]);
  assert.throws(() => acceptChange(state, change('after-removal', { title: 'Forbidden' })), /access/);
  assert.throws(() => acceptChange(reduceCalendar(space, base), change('foreign', { title: 'Forbidden' }, eve)), /access/);
  const viewer = { ...removed, members: [...removed.members, { did: bob, role: 'viewer' }] };
  assert.throws(() => acceptChange(reduceCalendar(space, [...base, entry('policy', alice, viewer)]), change('viewer', { title: 'Forbidden' })), /access/);
});

test('cancellation is retained through rebuild and stale edits cannot resurrect it', () => {
  const cancelled = acceptChange(reduceCalendar(space, base), change('cancel', { status: 'cancelled' }, alice));
  const state = reduceCalendar(space, [...base, entry('revision', alice, cancelled)]);
  assert.equal(state.events[0].status, 'cancelled');
  assert.throws(() => acceptChange(state, change('resurrect', { title: 'Stale title' })), /cancelled/);
});

test('retry identity returns the same revision and rejects reused identifiers with different contents', () => {
  const proposal = change('retry', { title: 'Same request' });
  const accepted = acceptChange(reduceCalendar(space, base), proposal);
  const state = reduceCalendar(space, [...base, entry('revision', alice, accepted)]);
  assert.deepEqual(acceptChange(state, proposal), accepted);
  assert.throws(() => acceptChange(state, { ...proposal, patch: { title: 'Different request' } }), /identity/);
});

test('foreign canonical records, incomplete history, and owner forks fail closed', () => {
  const revision = acceptChange(reduceCalendar(space, base), change('change', { title: 'Accepted' }));
  assert.throws(() => reduceCalendar(space, [...base, entry('revision', bob, revision)]), /owner/);
  assert.throws(() => reduceCalendar(space, [base[0], entry('revision', alice, revision)]), /history/);
  const other = acceptChange(reduceCalendar(space, base), change('other', { description: 'Fork' }, alice));
  assert.throws(() => reduceCalendar(space, [...base, entry('revision', alice, revision), entry('revision', alice, other)]), /fork/);
});

test('event validation rejects invalid dates, unsupported fields, unbounded recurrence, and public URLs', () => {
  assert.doesNotThrow(() => validateEvent(root));
  for (const altered of [
    { ...root, start: '2030-02-31T10:00:00' },
    { ...root, timeZone: 'Unknown/Timezone' },
    { ...root, duration: 'PT-1S' },
    { ...root, recurrenceRules: [{ frequency: 'weekly' }] },
    { ...root, recurrenceRules: [{ frequency: 'weekly', count: 10001 }] },
    { ...root, attachments: ['https://public.example.test/private'] },
    { ...root, recurrenceOverrides: { 'invalid': { excluded: true } } },
  ]) assert.throws(() => validateEvent(altered), /event/);
});

test('viewers can respond for themselves and concurrent responses retain both participants', () => {
  const viewers = { id: 'policy-two', parent: policy.id, members: [policy.members[0], { did: bob, role: 'viewer' }] };
  const records = [...base, entry('policy', alice, viewers)];
  const bobResponse = { ...change('bob-response', { participants: [{ did: bob, status: 'accepted' }] }), policy: viewers.id };
  const aliceResponse = { ...change('alice-response', { participants: [{ did: alice, status: 'tentative' }] }, alice), policy: viewers.id };
  const first = acceptChange(reduceCalendar(space, records), bobResponse);
  const second = acceptChange(reduceCalendar(space, [...records, entry('revision', alice, first)]), aliceResponse);
  assert.deepEqual(second.event.participants, [{ did: alice, status: 'tentative' }, { did: bob, status: 'accepted' }]);
  assert.throws(() => acceptChange(reduceCalendar(space, records), { ...bobResponse,
    patch: { participants: [{ did: alice, status: 'declined' }] } }), /access/);
  const latest = reduceCalendar(space, [...records, entry('revision', alice, first)]);
  assert.throws(() => acceptChange(latest, { ...bobResponse, id: 'stale-response',
    patch: { participants: [{ did: bob, status: 'declined' }] } }), /conflict/);
});

test('attendee response order is deterministic across runtimes and locales', () => {
  const upper = 'did:web:Z.example', lower = 'did:web:a.example';
  const members = { id: 'policy-two', parent: policy.id, members: [policy.members[0],
    { did: upper, role: 'viewer' }, { did: lower, role: 'viewer' }] };
  const records = [...base, entry('policy', alice, members)];
  const response = (id, author) => ({ ...change(id, { participants: [{ did: author, status: 'accepted' }] }, author), policy: members.id });
  const first = acceptChange(reduceCalendar(space, records), response('upper-response', upper));
  const second = acceptChange(reduceCalendar(space, [...records, entry('revision', alice, first)]), response('lower-response', lower));
  assert.deepEqual(second.event.participants.map(participant => participant.did), [upper, lower]);
});

const responseDate = '2030-03-11T10:00:00';
const occurrenceBase = () => {
  const records = structuredClone(base);
  records[1].value.event.participants = [{ did: alice, status: 'accepted' }, { did: bob, status: 'accepted' }];
  records[1].value.event.recurrenceOverrides = {
    [responseDate]: { title: 'Moved', start: '2030-03-12T12:00:00' },
    '2030-03-20T10:00:00': {},
  };
  return records;
};
const occurrenceResponse = (id, author, status, recurrenceId = responseDate) => ({
  ...change(id, { participants: [{ did: author, status }] }, author), recurrenceId,
});

test('occurrence responses preserve series, moved details, other dates and accepted retry', () => {
  const records = occurrenceBase();
  const original = structuredClone(records[1].value.event);
  const viewerPolicy = { id: 'policy-two', parent: policy.id, members: [policy.members[0], { did: bob, role: 'viewer' }] };
  records.push(entry('policy', alice, viewerPolicy));
  const proposed = { ...occurrenceResponse('bob-instance', bob, 'declined'), policy: viewerPolicy.id };
  const first = acceptChange(reduceCalendar(space, records), proposed);
  records.push(entry('revision', alice, first));
  const second = acceptChange(reduceCalendar(space, records), {
    ...occurrenceResponse('alice-instance', alice, 'tentative'), policy: viewerPolicy.id,
  });
  records.push(entry('revision', alice, second));
  const recovered = reduceCalendar(space, records);
  const current = recovered.events[0];
  assert.deepEqual(current.participants, original.participants);
  assert.equal(current.title, original.title);
  assert.equal(current.start, original.start);
  assert.deepEqual(current.recurrenceOverrides, { ...original.recurrenceOverrides,
    [responseDate]: { ...original.recurrenceOverrides[responseDate], participants: [
      { did: alice, status: 'tentative' }, { did: bob, status: 'declined' },
    ] },
  });
  assert.deepEqual(acceptChange(recovered, proposed), first);
  assert.throws(() => acceptChange(recovered, { ...proposed, recurrenceId: '2030-03-18T10:00:00' }), /identity/);
});

test('occurrence responses reject foreign actors, stale inherited replies and cancelled dates', () => {
  const records = occurrenceBase();
  const state = reduceCalendar(space, records);
  const first = acceptChange(state, occurrenceResponse('first', bob, 'declined'));
  const latest = reduceCalendar(space, [...records, entry('revision', alice, first)]);
  assert.throws(() => acceptChange(latest, occurrenceResponse('stale', bob, 'tentative')), /conflict/);
  assert.throws(() => acceptChange(state, { ...occurrenceResponse('foreign', bob, 'declined'),
    patch: { participants: [{ did: alice, status: 'declined' }] } }), /access/);
  assert.throws(() => acceptChange(reduceCalendar(space, base), occurrenceResponse('excluded', bob, 'declined')), /cancelled/);
  for (const recurrenceId of ['', '2030-02-31T10:00:00', '2030-03-12T12:00:00', '2030-03-25T10:00:00']) {
    assert.throws(() => acceptChange(state, occurrenceResponse('invented', bob, 'declined', recurrenceId)), /date|occurrence|proposal/);
  }
  assert.throws(() => acceptChange(state, { ...occurrenceResponse('mixed', bob, 'declined'), patch: { title: 'Foreign edit' } }), /proposal/);
  const series = acceptChange(state, change('series-reply', { participants: [{ did: bob, status: 'tentative' }] }));
  const afterSeries = reduceCalendar(space, [...records, entry('revision', alice, series)]);
  assert.throws(() => acceptChange(afterSeries, occurrenceResponse('stale-inherited', bob, 'declined')), /conflict/);
});

test('extra dates without a rule and untouched rule instances accept own responses', () => {
  const records = occurrenceBase();
  delete records[1].value.event.recurrenceRules;
  const extra = acceptChange(reduceCalendar(space, records), occurrenceResponse('extra', bob, 'declined', '2030-03-20T10:00:00'));
  assert.deepEqual(extra.event.recurrenceOverrides['2030-03-20T10:00:00'].participants, [{ did: bob, status: 'declined' }]);
  const regular = acceptChange(reduceCalendar(space, occurrenceBase()), occurrenceResponse('regular', bob, 'declined', '2030-03-18T10:00:00'));
  assert.deepEqual(regular.event.recurrenceOverrides['2030-03-18T10:00:00'].participants, [{ did: bob, status: 'declined' }]);
});

test('ordinary edits cannot replace or erase an occurrence response', () => {
  const records = occurrenceBase();
  const first = acceptChange(reduceCalendar(space, records), occurrenceResponse('reply', bob, 'declined'));
  const state = reduceCalendar(space, [...records, entry('revision', alice, first)]);
  for (const author of [alice, bob]) {
    for (const erase of [false, true]) {
      const recurrenceOverrides = structuredClone(first.event.recurrenceOverrides);
      if (erase) delete recurrenceOverrides[responseDate].participants;
      else recurrenceOverrides[responseDate].participants = [{ did: bob, status: 'accepted' }];
      assert.throws(() => acceptChange(state, { ...change('forged', { recurrenceOverrides }, author), base: first.id }), /access/);
    }
  }
  const recurrenceOverrides = structuredClone(first.event.recurrenceOverrides);
  recurrenceOverrides[responseDate].title = 'Edited after response';
  assert.doesNotThrow(() => acceptChange(state, { ...change('preserved', { recurrenceOverrides }, alice), base: first.id }));
});

test('occurrence replies retain their own status after a later series response and keep exception bounds', () => {
  const records = occurrenceBase();
  const first = acceptChange(reduceCalendar(space, records), occurrenceResponse('instance', bob, 'declined'));
  records.push(entry('revision', alice, first));
  const series = acceptChange(reduceCalendar(space, records), change('series', { participants: [{ did: bob, status: 'tentative' }] }));
  assert.equal(series.event.participants.find(p => p.did === bob).status, 'tentative');
  assert.deepEqual(series.event.recurrenceOverrides[responseDate].participants, [{ did: bob, status: 'declined' }]);
  const full = occurrenceBase();
  full[1].value.event.recurrenceOverrides = Object.fromEntries(Array.from({ length: 100 }, (_, i) => [
    `2031-${String(Math.floor(i / 28) + 1).padStart(2, '0')}-${String(i % 28 + 1).padStart(2, '0')}T10:00:00`, {},
  ]));
  const state = reduceCalendar(space, full);
  const original = structuredClone(state.events[0]);
  assert.throws(() => acceptChange(state, occurrenceResponse('overflow', bob, 'declined')), /event/);
  assert.deepEqual(state.events[0], original);
});


test('accepted revisions cannot return to an earlier policy', () => {
  const newer = { id: 'policy-two', parent: policy.id, members: policy.members };
  const records = [...base, entry('policy', alice, newer)];
  const proposed = { ...change('first', { title: 'Accepted title' }), policy: newer.id };
  const first = acceptChange(reduceCalendar(space, records), proposed);
  const rollback = change('rollback', { description: 'Earlier policy' }, alice);
  const second = { id: `revision-${digest({ parent: first.id, policy: policy.id, proposed: rollback })}`,
    parent: first.id, policy: policy.id, accepted: [rollback], event: { ...first.event, description: 'Earlier policy' } };
  assert.throws(() => reduceCalendar(space, [...records, entry('revision', alice, first), entry('revision', alice, second)]), /policy/);
});

test('owner commit times bind revision identity and survive accepted retry', () => {
  const committedAt = '2026-10-09T03:00:00Z';
  const timedRoot = { ...structuredClone(base[1].value), committedAt };
  timedRoot.id = `revision-v2-${digest({ space, policy: policy.id, event: root, committedAt })}`;
  const records = [base[0], entry('revision', alice, timedRoot)];
  const state = reduceCalendar(space, records);
  const proposed = { ...change('timestamp-edit', { title: 'Edited synthetic meeting' }), base: state.revision };
  const accepted = acceptChange(state, proposed, '2026-10-09T03:02:00Z');
  assert.equal(accepted.committedAt, '2026-10-09T03:02:00Z');
  assert.match(accepted.id, /^revision-v2-/);
  const rebuilt = reduceCalendar(space, [...records, entry('revision', alice, accepted)]);
  assert.deepEqual(acceptChange(rebuilt, proposed, '2026-10-09T04:00:00Z'), accepted);
  for (const strip of [false, true]) {
    for (const changed of [timedRoot, accepted]) {
      const altered = structuredClone(changed);
      if (strip) delete altered.committedAt;
      else altered.committedAt = '2026-10-09T05:00:00Z';
      const history = changed === timedRoot
        ? [base[0], entry('revision', alice, altered)]
        : [...records, entry('revision', alice, altered)];
      assert.throws(() => reduceCalendar(space, history), /revision/);
    }
  }
  assert.throws(() => acceptChange(state, proposed), /timestamp/);
});

test('backward clock changes retain the latest owner time without rewriting retries', () => {
  const committedAt = '2026-10-09T03:00:00Z';
  const timedRoot = { ...structuredClone(base[1].value), committedAt };
  timedRoot.id = `revision-v2-${digest({ space, policy: policy.id, event: root, committedAt })}`;
  const records = [base[0], entry('revision', alice, timedRoot)];
  let state = reduceCalendar(space, records), proposed, accepted;
  for (const [index, time] of ['2026-10-09T03:02:00Z', '2026-10-09T03:03:00Z', '2026-10-09T02:59:00Z'].entries()) {
    const patch = index === 2 ? { description: 'Edited after the clock moved backward' } : { title: 'Edited meeting' };
    proposed = { ...change(`clock-${index}`, patch, alice), base: state.revision };
    accepted = acceptChange(state, proposed, time);
    assert.equal(accepted.committedAt, index === 2 ? '2026-10-09T03:03:00Z' : time);
    records.push(entry('revision', alice, accepted));
    state = reduceCalendar(space, records);
  }
  assert.deepEqual(acceptChange(state, proposed, '2026-10-09T02:00:00Z'), accepted);
});

test('zero durations survive accepted history, source rebuild and retry', () => {
  for (const duration of ['PT0S', 'PT0M', 'PT0H', 'P0D', 'P0DT0S']) {
    const proposal = change('zero-duration', { duration,
      recurrenceOverrides: { '2030-03-11T10:00:00': { duration } } });
    const accepted = acceptChange(reduceCalendar(space, base), proposal);
    const recovered = reduceCalendar(space, [...base, entry('revision', alice, accepted)]);
    assert.equal(recovered.events[0].duration, duration);
    assert.equal(recovered.events[0].recurrenceOverrides['2030-03-11T10:00:00'].duration, duration);
    assert.deepEqual(acceptChange(recovered, proposal), accepted);
  }
});

test('duration validation rejects empty components, negative values and overflow', () => {
  for (const duration of ['', 'P', 'PT', 'P1DT', 'P0DT', 'PT-1S', '-PT1S', 'P367D', 'P366DT1S', 'PT31622401S', 'PT999999999999999999999S']) {
    assert.throws(() => validateEvent({ ...root, duration }), /event/);
  }
});
