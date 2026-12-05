import assert from 'node:assert/strict';
import test from 'node:test';
import { reduceCalendar, acceptChange, validateEvent, digest } from '../src/calendar.mjs';

const actor = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa';
const source = { uri: 'at://did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/community.lexicon.calendar.event/3m3z2a2b3c4d5', cid: 'bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' };
const space = `at://${actor}/space/email.atmos.calendarPrototype/primary`;
const event = { id: 'linked-event', uid: source.uri, publicSource: source, title: 'Synthetic public meeting', description: 'Public description', start: '2030-03-04T10:00:00', timeZone: 'UTC', duration: 'PT1H', showWithoutTime: false, status: 'confirmed' };
const policy = { id: 'policy-one', members: [{ did: actor, role: 'owner' }] };
const committedAt = '2030-03-01T10:00:00Z';
const revision = { id: `revision-v2-${digest({ space, policy: policy.id, event, committedAt })}`, event, policy: policy.id, committedAt, accepted: [] };
const records = [policy, revision].map(value => ({ collection: value === policy ? 'policy' : 'revision', author: actor, key: value.id, value }));

test('public source identity and version survive independent reconstruction', () => {
  const state = reduceCalendar(space, records.toReversed());
  assert.deepEqual(state.events[0].publicSource, source);
  for (const patch of [{ title: 'Invented organizer edit' }, { publicSource: { ...source, uri: source.uri.replace('bbbb', 'cccc') } }, { participants: [{ did: actor, status: 'accepted' }] }]) {
    assert.throws(() => acceptChange(state, { id: 'attempt', eventId: event.id, policy: policy.id, base: revision.id, author: actor, patch }, '2030-03-02T10:00:00Z'));
  }
  const hidden = acceptChange(state, { id: 'hide-private-copy', eventId: event.id, policy: policy.id, base: revision.id, author: actor, patch: { status: 'cancelled' } }, '2030-03-02T10:00:00Z');
  assert.equal(hidden.event.status, 'cancelled');
  assert.deepEqual(hidden.event.publicSource, source);
});

test('a verified owner refresh can advance only organizer-owned public fields', () => {
  const state = reduceCalendar(space, records);
  const refreshedSource = { ...source, cid: `${source.cid.slice(0, -1)}e` };
  const refreshed = acceptChange(state, {
    id: 'refresh-public-event', eventId: event.id, policy: policy.id, base: revision.id, author: actor,
    publicRefresh: true, patch: { title: 'Organizer update', publicSource: refreshedSource },
  }, '2030-03-02T10:00:00Z');
  assert.equal(refreshed.event.title, 'Organizer update');
  assert.deepEqual(refreshed.event.publicSource, refreshedSource);
  assert.throws(() => acceptChange(state, {
    id: 'refresh-private-fields', eventId: event.id, policy: policy.id, base: revision.id, author: actor,
    publicRefresh: true, patch: { participants: [{ did: actor, status: 'accepted' }], publicSource: refreshedSource },
  }, '2030-03-02T10:00:00Z'));
});

test('source references exclude handles, other collections and private properties', () => {
  for (const invalid of [
    { ...source, uri: source.uri.replace('did:plc:bbbbbbbbbbbbbbbbbbbbbbbb', 'organizer.example') },
    { ...source, uri: source.uri.replace('community.lexicon.calendar.event', 'app.bsky.feed.post') },
    { ...source, uri: `${source.uri}?version=1` },
    { ...source, cid: 'not-a-cid' },
    { ...source, cid: source.cid.replace('bafyrei', 'bafyre7') },
    { ...source, privateNotes: 'Not public source data' },
  ]) assert.throws(() => validateEvent({ ...event, publicSource: invalid }));
  assert.throws(() => validateEvent({ ...event, uid: 'unrelated-uid' }));
});
