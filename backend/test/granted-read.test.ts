// Roadmap 8.3 / design 9.4: a granted device reading its source's records.
//
// The signing message is built here from the published layout (docs/protocol.md),
// not from the route, so a disagreement is a failing test.
import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import {
  b64,
  newAccount,
  newDevice,
  newDeviceKeys,
  random,
  seqOf,
  signedRecord,
  startApp,
  type Account,
  type Device,
} from './helpers.js';

let app: Awaited<ReturnType<typeof startApp>>;
let owner: Account;
/** `reader` holds a grant on `source`; `other` is the same account's, ungranted. */
let reader: Device;
let source: Device;
let other: Device;

before(async () => {
  app = await startApp();
  owner = await newAccount(app);
  reader = await newDevice(app, owner);
  source = await newDevice(app, owner);
  other = await newDevice(app, owner);

  for (const counter of [0, 1, 2]) {
    const response = await app.inject({
      method: 'POST',
      url: '/siot/records',
      payload: signedRecord(source, seqOf(1, counter)),
    });
    assert.equal(response.statusCode, 201, response.body);
  }

  const grant = await app.inject({
    method: 'POST',
    url: '/siot/grants',
    headers: { cookie: owner.cookie },
    payload: { device_a_id: reader.id, device_b_id: source.id, ciphertext: random(60) },
  });
  assert.equal(grant.statusCode, 201, grant.body);
});

after(async () => {
  await app.close();
});

async function challengeFor(device: Device): Promise<string> {
  const response = await app.inject({ method: 'POST', url: `/siot/devices/${device.id}/challenge` });
  assert.equal(response.statusCode, 200, response.body);
  return response.json().challenge;
}

type Read = {
  caller: Device;
  of?: Device;
  signer?: Device;
  challenge?: string;
  after?: string;
  before?: string;
  order?: 'asc' | 'desc';
  limit?: number;
};

async function body(read: Read) {
  const of = read.of ?? source;
  const challenge = read.challenge ?? (await challengeFor(read.caller));
  const afterSeq = read.after ?? '0';
  const beforeSeq = read.before ?? '0';
  const order = read.order ?? 'asc';
  const limit = read.limit ?? 100;

  const fixed = Buffer.alloc(19);
  fixed.writeBigUInt64BE(BigInt(afterSeq), 0);
  fixed.writeBigUInt64BE(BigInt(beforeSeq), 8);
  fixed.writeUInt8(order === 'desc' ? 1 : 0, 16);
  fixed.writeUInt16BE(limit, 17);
  const message = Buffer.concat([
    Buffer.from('siot/granted-read/v1'),
    read.caller.idBytes,
    of.idBytes,
    Buffer.from(challenge, 'base64url'),
    fixed,
  ]);

  return {
    source_device_id: of.id,
    challenge,
    after_seq: afterSeq,
    before_seq: beforeSeq,
    order,
    limit,
    sig: b64(crypto.sign(null, message, (read.signer ?? read.caller).privateKey)),
  };
}

const post = (caller: Device, payload: object) =>
  app.inject({ method: 'POST', url: `/siot/devices/${caller.id}/granted-records`, payload });

test('a granted device reads the whole history, including what predates the grant', async () => {
  const response = await post(reader, await body({ caller: reader }));
  assert.equal(response.statusCode, 200, response.body);
  assert.equal(response.headers['cache-control'], 'no-store');

  const owned = await app.inject({
    method: 'GET',
    url: `/siot/devices/${source.id}/records`,
    headers: { cookie: owner.cookie },
  });
  assert.deepEqual(response.json(), owned.json());
  assert.equal(response.json().records.length, 3);
});

test('bounds, order and limit page the way the owner route does', async () => {
  const seqs = async (read: Omit<Read, 'caller'>) => {
    const response = await post(reader, await body({ caller: reader, ...read }));
    assert.equal(response.statusCode, 200, response.body);
    return response.json().records.map((record: { seq: string }) => record.seq);
  };

  assert.deepEqual(await seqs({ order: 'desc', limit: 1 }), [seqOf(1, 2)]);
  assert.deepEqual(await seqs({ after: seqOf(1, 0) }), [seqOf(1, 1), seqOf(1, 2)]);
  assert.deepEqual(await seqs({ after: seqOf(1, 0), before: seqOf(1, 2) }), [seqOf(1, 1)]);
});

test('no grant is 403, in either direction', async () => {
  const ungranted = await post(other, await body({ caller: other }));
  assert.equal(ungranted.statusCode, 403);

  // The source cannot read its reader: a grant has a direction.
  const reversed = await post(source, await body({ caller: source, of: reader }));
  assert.equal(reversed.statusCode, 403);

  // A made-up source answers exactly like a real one with no grant.
  const madeUp = await post(other, await body({ caller: other, of: newDeviceKeys() }));
  assert.equal(madeUp.body, ungranted.body);
});

test('a signature by any other key is 401, even the source device', async () => {
  for (const signer of [other, source]) {
    const response = await post(reader, await body({ caller: reader, signer }));
    assert.equal(response.statusCode, 401);
  }
});

test('changing any signed field after signing is 401', async () => {
  const changes = [
    { source_device_id: other.id },
    { after_seq: '1' },
    { before_seq: seqOf(9, 0) },
    { order: 'desc' },
    { limit: 99 },
  ];
  for (const change of changes) {
    const response = await post(reader, { ...(await body({ caller: reader })), ...change });
    assert.equal(response.statusCode, 401, JSON.stringify(change));
  }
});

test('a request cannot be replayed', async () => {
  const payload = await body({ caller: reader });
  assert.equal((await post(reader, payload)).statusCode, 200);
  assert.equal((await post(reader, payload)).statusCode, 401);
});

test('two copies of one request racing: exactly one is answered', async () => {
  const payload = await body({ caller: reader });
  const statuses = await Promise.all([post(reader, payload), post(reader, payload)]);
  assert.deepEqual(statuses.map((response) => response.statusCode).sort(), [200, 401]);
});

test('a bad signature does not spend the challenge', async () => {
  const challenge = await challengeFor(reader);
  const forged = await post(reader, await body({ caller: reader, challenge, signer: other }));
  assert.equal(forged.statusCode, 401);
  const genuine = await post(reader, await body({ caller: reader, challenge }));
  assert.equal(genuine.statusCode, 200, genuine.body);
});

test('a forged, altered, borrowed or expired challenge is 401', async (t) => {
  const forged = random(56);
  const altered = Buffer.from(await challengeFor(reader), 'base64url');
  altered[7] ^= 1; // the expiry, so the MAC no longer covers it
  const borrowed = await challengeFor(other);

  for (const challenge of [forged, b64(altered), borrowed]) {
    const response = await post(reader, await body({ caller: reader, challenge }));
    assert.equal(response.statusCode, 401);
  }

  const old = await challengeFor(reader);
  const now = Date.now();
  t.mock.method(Date, 'now', () => now + 61_000);
  const expired = await post(reader, await body({ caller: reader, challenge: old }));
  assert.equal(expired.statusCode, 401);
});

test('an unregistered caller is 404, and a missing field is 400', async () => {
  const stranger = newDeviceKeys();
  const unknown = await post(stranger, await body({ caller: stranger }));
  assert.equal(unknown.statusCode, 404);

  const { limit: _limit, ...short } = await body({ caller: reader });
  assert.equal((await post(reader, short)).statusCode, 400);
});

test('deleting the source ends the read', async () => {
  const gone = await newDevice(app, owner);
  await app.inject({
    method: 'POST',
    url: '/siot/grants',
    headers: { cookie: owner.cookie },
    payload: { device_a_id: reader.id, device_b_id: gone.id, ciphertext: random(60) },
  });
  assert.equal((await post(reader, await body({ caller: reader, of: gone }))).statusCode, 200);

  await app.inject({
    method: 'DELETE',
    url: `/siot/devices/${gone.id}`,
    headers: { cookie: owner.cookie },
  });
  assert.equal((await post(reader, await body({ caller: reader, of: gone }))).statusCode, 403);
});
