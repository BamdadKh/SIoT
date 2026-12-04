// Roadmap 4.9: which half-finished states a delete can leave behind.
//
// The server half (cascade, cross-owner 404, re-registration) is covered by
// `backend/test/devices.test.ts`. This is the client's half: the order of the
// two steps, and what is left when one of them fails.
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { deleteInOrder, DeleteError } from '../app/src/lib/delete-device.js';
import { deleteDevice } from '../app/src/lib/api.js';
import { joinDevices, PAIRED, UNREGISTERED, ORPHAN } from '../app/src/lib/device-list.js';
import {
  emptyVaultDocument,
  addDevice,
  findDevice,
  listDevices,
  removeDevice,
} from '../lib/crypto/vault-document.js';
import { generateDevice } from '../lib/crypto/device.js';
import { toBase64Url } from '../lib/crypto/encoding.js';

/** A server and a vault that remember what was done to them, and can fail. */
async function world({ onServer = true, inVault = true } = {}) {
  const device = await generateDevice();
  const id = toBase64Url(device.deviceId);

  const state = {
    server: new Set(onServer ? [id] : []),
    document: inVault
      ? addDevice(emptyVaultDocument(), {
          deviceId: device.deviceId,
          deviceSecret: device.deviceSecret,
          name: 'greenhouse',
        })
      : emptyVaultDocument(),
    version: 3,
    calls: [],
    fail: {},
  };

  const step = (name) => {
    state.calls.push(name);
    if (state.fail[name]) throw new Error(`${name} failed`);
  };

  const io = {
    deleteFromServer: async (target) => {
      step('server');
      state.server.delete(target);
    },
    loadVault: async () => {
      step('load');
      return { version: state.version, document: state.document };
    },
    storeVault: async (version, document) => {
      step('store');
      assert.equal(version, state.version, 'written against the version just read');
      state.document = document;
      state.version += 1;
    },
    findDevice,
    removeDevice,
  };

  /** What the device list would show for it now. */
  const row = () =>
    joinDevices(
      listDevices(state.document),
      [...state.server].map((device_id) => ({ device_id, last_seq: '0', last_seen_at: null })),
    ).find((entry) => entry.id === id) ?? null;

  return { id, state, io, row };
}

test('a paired device goes from the server first, then the vault', async () => {
  const { state, io, row } = await world();
  assert.equal(row().state, PAIRED);

  const result = await deleteInOrder(row(), io);

  assert.deepEqual(result, { fromServer: true, fromVault: true });
  assert.deepEqual(state.calls, ['server', 'load', 'store']);
  assert.equal(row(), null);
});

test('an orphan takes the server step and never touches the vault', async () => {
  const { state, io, row } = await world({ inVault: false });
  assert.equal(row().state, ORPHAN);

  const result = await deleteInOrder(row(), io);

  assert.deepEqual(result, { fromServer: true, fromVault: false });
  assert.deepEqual(state.calls, ['server']);
  assert.equal(row(), null);
});

test('an unregistered device takes the vault step and never calls the server', async () => {
  const { state, io, row } = await world({ onServer: false });
  assert.equal(row().state, UNREGISTERED);

  const result = await deleteInOrder(row(), io);

  assert.deepEqual(result, { fromServer: false, fromVault: true });
  assert.deepEqual(state.calls, ['load', 'store']);
  assert.equal(row(), null);
});

for (const failing of ['load', 'store']) {
  test(`a failed vault ${failing} after the server delete leaves UNREGISTERED, and a retry finishes`, async () => {
    const { id, state, io, row } = await world();
    state.fail[failing] = true;

    await assert.rejects(deleteInOrder(row(), io), (error) => {
      assert.ok(error instanceof DeleteError);
      assert.equal(error.halfDone, true);
      assert.match(error.cause.message, new RegExp(failing));
      return true;
    });
    assert.equal(row().state, UNREGISTERED);
    assert.ok(findDevice(state.document, id), 'the DEVICE_SECRET is still held');

    state.fail = {};
    state.calls = [];
    await deleteInOrder(row(), io);
    assert.deepEqual(state.calls, ['load', 'store']);
    assert.equal(row(), null);
  });
}

test('a failed server delete changes nothing and never reaches the vault', async () => {
  const { state, io, row } = await world();
  state.fail.server = true;

  await assert.rejects(deleteInOrder(row(), io), (error) => error.halfDone === false);

  assert.deepEqual(state.calls, ['server']);
  assert.equal(row().state, PAIRED);
});

test('an entry already gone from the vault is success, with no write', async () => {
  const { id, state, io, row } = await world();
  const stale = row();
  // The earlier attempt's write landed and only its response was lost.
  state.document = removeDevice(state.document, id);

  await deleteInOrder(stale, io);

  assert.deepEqual(state.calls, ['server', 'load']);
  assert.equal(row(), null);
});

test('deleteDevice folds a 404 into success and nothing else', async (t) => {
  const original = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = original;
  });
  const answer = (status) => {
    globalThis.fetch = async () =>
      new Response(status === 204 ? null : JSON.stringify({ message: 'no' }), {
        status,
        headers: { 'content-type': 'application/json' },
      });
  };

  for (const status of [204, 404]) {
    answer(status);
    await deleteDevice('abc');
  }
  for (const status of [401, 500]) {
    answer(status);
    await assert.rejects(deleteDevice('abc'), (error) => error.status === status);
  }
});
