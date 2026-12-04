/**
 * The two halves of deleting a device, in order (roadmap 4.9).
 *
 * **A delete is two deletes and nothing can make them one transaction.** The
 * server row goes by `DELETE /devices/:id` and the vault entry by an ordinary
 * `PUT /vault`, so the order is chosen the way 4.4 chose the provisioning order:
 * by which half-finished state a person can be left holding. The server row goes
 * first. A vault write that then fails leaves the device `UNREGISTERED`, a state
 * the list already renders and which costs nothing to finish from. The other
 * order manufactures an `ORPHAN`: records nothing can ever decrypt, storage
 * nothing can reclaim, and a `DEVICE_ID` that can never be registered again
 * because the row still holds the primary key.
 *
 * The two mismatch states each collapse to one of those steps: an orphan has no
 * vault entry to remove, and an unregistered device has no server row to delete.
 *
 * The server call and the vault are passed in, and nothing here imports React or
 * crypto, so `node --test` can fail either half and look at what is left.
 */

import { ORPHAN, UNREGISTERED } from './device-list.js';

/** A delete that did not finish. `cause` is what stopped it. */
export class DeleteError extends Error {
  constructor(cause, halfDone) {
    super('the device was not fully deleted', { cause });
    this.name = 'DeleteError';
    /** The server row went and the vault entry did not. */
    this.halfDone = halfDone;
  }
}

/**
 * @param {{ id: string, state: string }} device a row from `joinDevices`.
 * @param {object} io
 * @param {(id: string) => Promise<void>} io.deleteFromServer must treat an
 *        already-absent device as success.
 * @param {() => Promise<{ version: number, document: object }>} io.loadVault
 * @param {(version: number, document: object) => Promise<unknown>} io.storeVault
 * @param {(document: object, id: string) => object|null} io.findDevice
 * @param {(document: object, id: string) => object} io.removeDevice
 * @param {(step: 'server'|'vault') => void} [io.onStep]
 * @returns {Promise<{ fromServer: boolean, fromVault: boolean }>}
 */
export async function deleteInOrder(device, io) {
  const fromServer = device.state !== UNREGISTERED;
  const fromVault = device.state !== ORPHAN;

  let serverGone = false;
  try {
    if (fromServer) {
      io.onStep?.('server');
      await io.deleteFromServer(device.id);
      serverGone = true;
    }

    if (fromVault) {
      io.onStep?.('vault');
      // Re-read rather than writing from what the screen loaded: a write built
      // on a stale version is a 409.
      const { version, document } = await io.loadVault();
      // Already absent is the goal state, not a failure. A retry after a vault
      // write whose response was lost must not report an error for something
      // that has in fact been achieved.
      if (io.findDevice(document, device.id)) {
        await io.storeVault(version, io.removeDevice(document, device.id));
      }
    }
  } catch (failure) {
    throw new DeleteError(failure, serverGone && fromVault);
  }

  return { fromServer, fromVault };
}
