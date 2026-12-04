/**
 * A granted device reading its source's records (design Section 9.4, roadmap 8.3).
 *
 * Device A holds a grant on Device B and no session, so it authenticates the way
 * it does everything else: with its Ed25519 signature. The server checks two
 * things, that the caller is A and that a grant row (A, B) exists, and returns
 * the same ciphertext the owner's route returns. It learns nothing it did not
 * already hold, and it cannot read what it hands back.
 *
 * **Freshness comes from a challenge, not a timestamp**, because a device may
 * have no clock. The challenge is stateless to issue:
 *
 *   expiry(8B BE, unix seconds) || random(16B) || HMAC-SHA256(server_secret, ...)
 *
 * so asking for one, which anyone can, stores nothing. It is recorded only once
 * a valid signature has been presented with it, and a second presentation is
 * refused, so a captured request cannot be replayed to watch B's records arrive.
 *
 * The signed message starts with its own label, so a signature made here cannot
 * be mistaken for a record (which starts with the AAD's version byte) or for a
 * command ack, and neither of those can be presented here.
 */

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { Type } from '@sinclair/typebox';
import type { FastifyPluginAsyncTypebox } from '@fastify/type-provider-typebox';
import { config } from '../config.js';
import { Base64UrlBytes, decodeBase64Url, encodeBase64Url } from '../lib/base64url.js';
import { verifyEd25519 } from '../lib/ed25519.js';
import { httpError } from '../lib/http-error.js';
import { RECORDS_PAGE_MAX, recordPage, RecordsListResponse } from '../lib/record-page.js';
import { parseSeq, seqToBytes, SeqString } from '../lib/seq.js';
import {
  CHALLENGE_BYTES,
  CHALLENGE_TTL_SECONDS,
  DEVICE_ID_BYTES,
  GRANTED_READ_LABEL,
  SIG_BYTES,
} from '../lib/wire-format.js';

const DeviceId = Base64UrlBytes(DEVICE_ID_BYTES, '128-bit device identifier');
const Challenge = Base64UrlBytes(CHALLENGE_BYTES, 'server-issued single-use challenge');

const Params = Type.Object({ device_id: DeviceId });

/**
 * Every field is required, so there are no defaults for the signer and the
 * server to disagree about. `after_seq` and `before_seq` of "0" mean no bound:
 * `seq` 0 is never accepted by `POST /records`, so nothing is lost by it.
 */
const ReadBody = Type.Object(
  {
    source_device_id: DeviceId,
    challenge: Challenge,
    after_seq: SeqString,
    before_seq: SeqString,
    order: Type.Union([Type.Literal('asc'), Type.Literal('desc')]),
    limit: Type.Integer({ minimum: 1, maximum: RECORDS_PAGE_MAX }),
    sig: Base64UrlBytes(SIG_BYTES, 'Ed25519 over the granted-read message'),
  },
  { additionalProperties: false },
);

const MAC_BYTES = 32;
const BODY_BYTES = CHALLENGE_BYTES - MAC_BYTES;

/** Bound to the device it was issued to, so one device's challenge is no use to another. */
function challengeMac(deviceId: Buffer, body: Buffer): Buffer {
  return createHmac('sha256', config.serverSecret)
    .update('siot/challenge/v1')
    .update(deviceId)
    .update(body)
    .digest();
}

function issueChallenge(deviceId: Buffer): Buffer {
  const body = Buffer.alloc(BODY_BYTES);
  body.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000) + CHALLENGE_TTL_SECONDS));
  randomBytes(BODY_BYTES - 8).copy(body, 8);
  return Buffer.concat([body, challengeMac(deviceId, body)]);
}

function challengeIsLive(deviceId: Buffer, challenge: Buffer): boolean {
  const body = challenge.subarray(0, BODY_BYTES);
  if (!timingSafeEqual(challengeMac(deviceId, body), challenge.subarray(BODY_BYTES))) return false;
  return body.readBigUInt64BE() >= BigInt(Math.floor(Date.now() / 1000));
}

export const grantedReadRoutes: FastifyPluginAsyncTypebox = async (app) => {
  /**
   * A challenge for this device to sign. Issued without checking that the
   * device exists: the answer is the same either way and nothing is stored.
   */
  app.post(
    '/devices/:device_id/challenge',
    { schema: { params: Params, response: { 200: Type.Object({ challenge: Challenge }) } } },
    async (req, reply) => {
      const deviceId = decodeBase64Url(req.params.device_id, DEVICE_ID_BYTES);
      reply.header('cache-control', 'no-store');
      return { challenge: encodeBase64Url(issueChallenge(deviceId)) };
    },
  );

  app.post(
    '/devices/:device_id/granted-records',
    { schema: { params: Params, body: ReadBody, response: { 200: RecordsListResponse } } },
    async (req, reply) => {
      const deviceId = decodeBase64Url(req.params.device_id, DEVICE_ID_BYTES);
      const sourceId = decodeBase64Url(req.body.source_device_id, DEVICE_ID_BYTES);
      const challenge = decodeBase64Url(req.body.challenge, CHALLENGE_BYTES);
      const sig = decodeBase64Url(req.body.sig, SIG_BYTES);

      let afterSeq: bigint;
      let beforeSeq: bigint;
      try {
        afterSeq = parseSeq(req.body.after_seq);
        beforeSeq = parseSeq(req.body.before_seq);
      } catch (err) {
        throw httpError(400, (err as Error).message);
      }

      // 404 for an unregistered caller, as on `POST /records`: it is the signal
      // firmware latches on to stop.
      const device = await app.pg.queryOne<{ sign_pub: Buffer }>(
        'select sign_pub from devices where device_id = $1',
        [deviceId],
      );
      if (!device) throw httpError(404, 'unknown device_id');

      if (!challengeIsLive(deviceId, challenge)) {
        throw httpError(401, 'challenge is not one this server issued, or it has expired');
      }

      const limit = Buffer.alloc(2);
      limit.writeUInt16BE(req.body.limit);
      const message = Buffer.concat([
        Buffer.from(GRANTED_READ_LABEL),
        deviceId,
        sourceId,
        challenge,
        seqToBytes(afterSeq),
        seqToBytes(beforeSeq),
        Buffer.from([req.body.order === 'desc' ? 1 : 0]),
        limit,
      ]);
      if (!verifyEd25519(device.sign_pub, message, sig)) {
        throw httpError(401, 'signature does not verify against the registered sign_pub');
      }

      // Spent only after the signature, so nobody else can burn a device's
      // challenge. `NX` makes the check and the mark one step, and the entry
      // outlives the challenge it marks.
      const spent = await app.redis.set(
        `chal:${encodeBase64Url(challenge.subarray(BODY_BYTES))}`,
        '1',
        'EX',
        CHALLENGE_TTL_SECONDS * 2,
        'NX',
      );
      if (spent !== 'OK') throw httpError(401, 'challenge has already been used');

      // Checked after authentication, so an unauthenticated caller cannot probe
      // which grants exist or whether a source device does.
      const granted = await app.pg.queryOne(
        'select 1 from grants where device_a_id = $1 and device_b_id = $2 limit 1',
        [deviceId, sourceId],
      );
      if (!granted) throw httpError(403, 'no grant from that device to this one');

      reply.header('cache-control', 'no-store');
      return recordPage(app.pg, sourceId, {
        afterSeq: afterSeq === 0n ? undefined : afterSeq,
        beforeSeq: beforeSeq === 0n ? undefined : beforeSeq,
        order: req.body.order,
        limit: req.body.limit,
      });
    },
  );
};
