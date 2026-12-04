/**
 * One page of a device's records, shared by the two routes that return them: the
 * owner's `GET /devices/:id/records` and the grantee's signed read. The query
 * and the response shape live here so the two cannot drift. Who is allowed to
 * ask is each route's own business and happens before this is called.
 */

import { Type } from '@sinclair/typebox';
import type { Postgres } from '../db/postgres.js';
import { Base64UrlBytes, Base64UrlVariableBytes, encodeBase64Url } from './base64url.js';
import { SeqString } from './seq.js';
import {
  NONCE_BYTES,
  RECORD_CIPHERTEXT_MAX_BYTES,
  RECORD_CIPHERTEXT_MIN_BYTES,
} from './wire-format.js';

export const RECORDS_PAGE_DEFAULT = 100;
export const RECORDS_PAGE_MAX = 500;

export const RecordsListResponse = Type.Object({
  records: Type.Array(
    Type.Object({
      seq: SeqString,
      nonce: Base64UrlBytes(NONCE_BYTES, '0x00000000 || seq'),
      ciphertext: Base64UrlVariableBytes(
        RECORD_CIPHERTEXT_MIN_BYTES,
        RECORD_CIPHERTEXT_MAX_BYTES,
        'AES-256-GCM(device_data_key, nonce, CBOR{t,r}, AAD)',
      ),
      created_at: Type.String({ format: 'date-time' }),
    }),
  ),
});

export interface RecordPageOptions {
  /** Exclusive bounds, already checked to be uint64. */
  afterSeq?: bigint;
  beforeSeq?: bigint;
  order: 'asc' | 'desc';
  limit: number;
}

export async function recordPage(pg: Postgres, deviceId: Buffer, options: RecordPageOptions) {
  // Mapped through this expression rather than concatenated, so the SQL string
  // stays a constant either way.
  const direction = options.order === 'desc' ? 'desc' : 'asc';

  // Built rather than fixed, because a sentinel upper bound would have to be a
  // literal above the uint64 range and that is a number to get wrong once.
  const params: unknown[] = [deviceId];
  const conditions = ['device_id = $1'];
  if (options.afterSeq !== undefined) {
    conditions.push(`seq > $${params.push(options.afterSeq.toString())}`);
  }
  if (options.beforeSeq !== undefined) {
    conditions.push(`seq < $${params.push(options.beforeSeq.toString())}`);
  }

  const rows = await pg.query<{
    seq: string;
    nonce: Buffer;
    ciphertext: Buffer;
    created_at: Date;
  }>(
    `select seq, nonce, ciphertext, created_at
       from records
      where ${conditions.join(' and ')}
      order by seq ${direction}
      limit $${params.push(options.limit)}`,
    params,
  );

  return {
    records: rows.rows.map((row) => ({
      seq: row.seq,
      nonce: encodeBase64Url(row.nonce),
      ciphertext: encodeBase64Url(row.ciphertext),
      created_at: row.created_at.toISOString(),
    })),
  };
}
