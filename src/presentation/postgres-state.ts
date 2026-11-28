// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { Pool, type PoolClient, type PoolConfig, type QueryResultRow } from 'pg';
import { openBlob, sealBlob } from '../store/encryption.js';
import { RuntimeError } from '../errors.js';
import type {
  CredentialMetadata,
  PersistedVerificationReceipt,
  PresentationStateStore,
  SignedPresentationRequest,
  StoredCredential,
  StoredPresentationRequestBinding,
} from './types.js';

const SCHEMA_VERSION = 2;

export class PostgresPresentationStateStore implements PresentationStateStore {
  readonly capabilities = { kind: 'postgresql', shared: true, transactional: true } as const;
  private readonly key: Uint8Array;
  private constructor(
    private readonly pool: Pool,
    encryptionKey: Uint8Array,
    private readonly closePool: boolean,
  ) {
    if (encryptionKey.byteLength !== 32) throw new RuntimeError('invalid_encryption_key');
    this.key = new Uint8Array(encryptionKey);
  }

  static async open(config: PoolConfig, encryptionKey: Uint8Array): Promise<PostgresPresentationStateStore> {
    const pool = new Pool(config);
    const store = new PostgresPresentationStateStore(pool, encryptionKey, true);
    try { await store.migrate(); }
    catch (error) { await store.close(); throw error; }
    return store;
  }

  static async fromPool(pool: Pool, encryptionKey: Uint8Array): Promise<PostgresPresentationStateStore> {
    const store = new PostgresPresentationStateStore(pool, encryptionKey, false);
    await store.migrate();
    return store;
  }

  private async migrate(): Promise<void> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock($1)', [1_862_726_001]);
      await client.query(`
        CREATE TABLE IF NOT EXISTS vp_schema_version (singleton BOOLEAN PRIMARY KEY DEFAULT TRUE, version INTEGER NOT NULL);
        INSERT INTO vp_schema_version(singleton,version) VALUES(TRUE,0) ON CONFLICT(singleton) DO NOTHING;
      `);
      const version = await client.query<{version:number}>('SELECT version FROM vp_schema_version WHERE singleton=TRUE FOR UPDATE');
      const current = Number(version.rows[0]?.version ?? -1);
      if (current < 0 || current > SCHEMA_VERSION) throw new RuntimeError('vp_schema_version_unsupported');
      if (current < 1) {
        await client.query(`
          CREATE TABLE vp_credentials (
            id TEXT PRIMARY KEY, identity_ref TEXT NOT NULL, digest TEXT NOT NULL UNIQUE, type TEXT NOT NULL,
            issuer TEXT NOT NULL, subject TEXT NOT NULL, status TEXT NOT NULL, trust TEXT NOT NULL,
            disclosure TEXT NOT NULL, valid_from TEXT, valid_until TEXT, claim_count INTEGER NOT NULL,
            imported_at TEXT NOT NULL, verified_at TEXT NOT NULL, reason_code TEXT,
            generation INTEGER NOT NULL, ciphertext TEXT NOT NULL
          );
          CREATE INDEX vp_credentials_query ON vp_credentials(identity_ref,type,issuer,subject,trust,status);
          CREATE TABLE vp_requests (
            request_id TEXT PRIMARY KEY, caller_id TEXT NOT NULL, tenant_id TEXT, identity_ref TEXT NOT NULL,
            peer_did TEXT NOT NULL, purpose TEXT NOT NULL, protocol TEXT NOT NULL, protocol_version TEXT,
            operation TEXT NOT NULL, session_id TEXT NOT NULL, request_digest TEXT NOT NULL,
            challenge_hash TEXT NOT NULL, expires_at BIGINT NOT NULL, consumed_at BIGINT,
            generation INTEGER NOT NULL, ciphertext TEXT NOT NULL
          );
          CREATE INDEX vp_requests_expiry ON vp_requests(expires_at);
          CREATE TABLE vp_consumed_challenges (
            challenge_hash TEXT NOT NULL, caller_id TEXT NOT NULL, tenant_key TEXT NOT NULL,
            presentation_id TEXT NOT NULL UNIQUE, presentation_digest TEXT NOT NULL UNIQUE,
            expires_at BIGINT NOT NULL, PRIMARY KEY(challenge_hash,caller_id,tenant_key)
          );
          CREATE INDEX vp_consumed_challenges_expiry ON vp_consumed_challenges(expires_at);
          CREATE TABLE vp_receipts (
            receipt_id TEXT PRIMARY KEY, request_id TEXT NOT NULL, caller_id TEXT NOT NULL,
            tenant_id TEXT, session_id TEXT NOT NULL, operation TEXT NOT NULL,
            request_digest TEXT NOT NULL, expires_at BIGINT NOT NULL,
            generation INTEGER NOT NULL, ciphertext TEXT NOT NULL
          );
          CREATE INDEX vp_receipts_expiry ON vp_receipts(expires_at);
          UPDATE vp_schema_version SET version=1 WHERE singleton=TRUE;
        `);
      }
      if (current < 2) {
        await client.query(`
          ALTER TABLE vp_requests ADD COLUMN tenant_key TEXT NOT NULL DEFAULT '';
          ALTER TABLE vp_requests ADD COLUMN idempotency_key TEXT;
          ALTER TABLE vp_requests ADD COLUMN creation_digest TEXT;
          ALTER TABLE vp_requests ADD COLUMN cryptosuite TEXT;
          ALTER TABLE vp_requests ADD COLUMN policy_version TEXT;
          UPDATE vp_requests SET tenant_key=COALESCE(tenant_id,'');
          CREATE UNIQUE INDEX vp_requests_idempotency
            ON vp_requests(caller_id,tenant_key,idempotency_key) WHERE idempotency_key IS NOT NULL;
          UPDATE vp_schema_version SET version=2 WHERE singleton=TRUE;
        `);
      }
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally { client.release(); }
  }

  async saveCredential(metadata: CredentialMetadata, rawJson: string): Promise<void> {
    const ciphertext = sealBlob(JSON.stringify({
      rawJson, identityRef: metadata.identityRef, digest: metadata.digest,
    }), this.key, credentialRecordId(metadata.id), 1);
    try {
      await this.pool.query(`INSERT INTO vp_credentials
        (id,identity_ref,digest,type,issuer,subject,status,trust,disclosure,valid_from,valid_until,
         claim_count,imported_at,verified_at,reason_code,generation,ciphertext)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,1,$16)`, [
        metadata.id, metadata.identityRef, metadata.digest, metadata.type, metadata.issuer,
        metadata.subject, metadata.status, metadata.trust, metadata.disclosure,
        metadata.validFrom ?? null, metadata.validUntil ?? null, metadata.claimCount,
        metadata.importedAt, metadata.verifiedAt, metadata.reasonCode ?? null, ciphertext,
      ]);
    } catch (error) {
      if (pgCode(error) === '23505') throw new RuntimeError('credential_already_imported');
      throw error;
    }
  }

  async replaceCredential(previousId: string, metadata: CredentialMetadata, rawJson: string): Promise<void> {
    const ciphertext = sealBlob(JSON.stringify({
      rawJson, identityRef: metadata.identityRef, digest: metadata.digest,
    }), this.key, credentialRecordId(metadata.id), 1);
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const previous = await client.query(`SELECT identity_ref,type,subject FROM vp_credentials
        WHERE id=$1 FOR UPDATE`, [previousId]);
      const row = previous.rows[0];
      if (!row || String(row.identity_ref) !== metadata.identityRef || String(row.type) !== metadata.type
        || String(row.subject) !== metadata.subject) throw new RuntimeError('vp_credential_invalid');
      await client.query(`INSERT INTO vp_credentials
        (id,identity_ref,digest,type,issuer,subject,status,trust,disclosure,valid_from,valid_until,
         claim_count,imported_at,verified_at,reason_code,generation,ciphertext)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,1,$16)`, [
        metadata.id, metadata.identityRef, metadata.digest, metadata.type, metadata.issuer,
        metadata.subject, metadata.status, metadata.trust, metadata.disclosure,
        metadata.validFrom ?? null, metadata.validUntil ?? null, metadata.claimCount,
        metadata.importedAt, metadata.verifiedAt, metadata.reasonCode ?? null, ciphertext,
      ]);
      const removed = await client.query('DELETE FROM vp_credentials WHERE id=$1', [previousId]);
      if (removed.rowCount !== 1) throw new RuntimeError('vp_credential_invalid');
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      if (pgCode(error) === '23505') throw new RuntimeError('credential_already_imported');
      throw error;
    } finally { client.release(); }
  }

  async updateCredentialMetadata(metadata: CredentialMetadata): Promise<void> {
    const result = await this.pool.query(`UPDATE vp_credentials SET identity_ref=$1,type=$2,issuer=$3,
      subject=$4,status=$5,trust=$6,disclosure=$7,valid_from=$8,valid_until=$9,claim_count=$10,
      verified_at=$11,reason_code=$12 WHERE id=$13 AND digest=$14`, [
      metadata.identityRef, metadata.type, metadata.issuer, metadata.subject, metadata.status,
      metadata.trust, metadata.disclosure, metadata.validFrom ?? null, metadata.validUntil ?? null,
      metadata.claimCount, metadata.verifiedAt, metadata.reasonCode ?? null, metadata.id, metadata.digest,
    ]);
    if (result.rowCount !== 1) throw new RuntimeError('credential_not_found');
  }

  async listCredentialMetadata(): Promise<CredentialMetadata[]> {
    const result = await this.pool.query(`SELECT id,identity_ref,digest,type,issuer,subject,status,trust,
      disclosure,valid_from,valid_until,claim_count,imported_at,verified_at,reason_code
      FROM vp_credentials ORDER BY imported_at,id`);
    return result.rows.map(rowToCredentialMetadata);
  }

  async loadCredential(id: string): Promise<StoredCredential | undefined> {
    const result = await this.pool.query('SELECT * FROM vp_credentials WHERE id=$1', [id]);
    const row = result.rows[0];
    if (!row) return undefined;
    try {
      const stored = JSON.parse(openBlob(String(row.ciphertext), this.key,
        credentialRecordId(id), Number(row.generation)));
      if (typeof stored?.rawJson !== 'string' || stored.identityRef !== String(row.identity_ref)
        || stored.digest !== String(row.digest)) throw new Error();
      const credential = JSON.parse(stored.rawJson);
      if (!credential || typeof credential !== 'object' || Array.isArray(credential)) throw new Error();
      return { ...rowToCredentialMetadata(row), rawJson: stored.rawJson, credential };
    } catch { throw new RuntimeError('credential_record_corrupt'); }
  }

  async deleteCredential(id: string): Promise<void> {
    await this.pool.query('DELETE FROM vp_credentials WHERE id=$1', [id]);
  }

  async saveRequest(binding: StoredPresentationRequestBinding, signed: SignedPresentationRequest): Promise<void> {
    const ciphertext = sealBlob(JSON.stringify({ signed, binding }), this.key,
      requestRecordId(binding.requestId), 1);
    try {
      await this.pool.query(`INSERT INTO vp_requests
        (request_id,caller_id,tenant_id,identity_ref,peer_did,purpose,protocol,protocol_version,
         operation,session_id,request_digest,challenge_hash,expires_at,consumed_at,generation,ciphertext,
         tenant_key,idempotency_key,creation_digest,cryptosuite,policy_version)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,NULL,1,$14,$15,$16,$17,$18,$19)`, [
        binding.requestId, binding.caller.callerId, binding.caller.tenantId ?? null,
        binding.identityRef, binding.peerDid, binding.purpose, binding.protocol,
        binding.protocolVersion ?? null, binding.operation, binding.sessionId,
        binding.requestDigest, binding.challengeHash, binding.expiresAt, ciphertext,
        binding.caller.tenantId ?? '', binding.idempotencyKey ?? null,
        binding.creationDigest ?? null, binding.cryptosuite ?? null, binding.policyVersion ?? null,
      ]);
    } catch (error) {
      if (pgCode(error) === '23505') throw new RuntimeError('vp_request_exists');
      throw error;
    }
  }

  async loadRequestByIdempotency(
    callerId: string, tenantId: string | undefined, idempotencyKey: string,
  ) {
    const result = await this.pool.query(`SELECT request_id FROM vp_requests
      WHERE caller_id=$1 AND tenant_key=$2 AND idempotency_key=$3`, [callerId, tenantId ?? '', idempotencyKey]);
    return result.rows[0] ? this.loadRequest(String(result.rows[0].request_id)) : undefined;
  }

  async loadRequest(requestId: string): Promise<{
    binding: StoredPresentationRequestBinding;
    signed: SignedPresentationRequest;
  } | undefined> {
    const result = await this.pool.query('SELECT * FROM vp_requests WHERE request_id=$1', [requestId]);
    const row = result.rows[0];
    if (!row) return undefined;
    try {
      const stored = JSON.parse(openBlob(String(row.ciphertext), this.key,
        requestRecordId(requestId), Number(row.generation)));
      const binding = rowToRequestBinding(row);
      if (!stored?.signed || !stored.binding || !sameRequestBinding(binding, stored.binding)) throw new Error();
      return { binding, signed: stored.signed };
    } catch { throw new RuntimeError('vp_request_record_corrupt'); }
  }

  async consumeChallenge(
    requestId: string, expected: StoredPresentationRequestBinding, now: number,
    presentationId: string, presentationDigest: string,
  ): Promise<void> {
    await this.consumeTransaction(requestId, expected, now, presentationId, presentationDigest);
  }

  async consumeChallengeAndSaveReceipt(
    requestId: string, expected: StoredPresentationRequestBinding, now: number,
    presentationId: string, presentationDigest: string, receipt: PersistedVerificationReceipt,
  ): Promise<void> {
    if (!sameRequestBinding(receipt.binding, expected) || receipt.result.requestId !== requestId
      || receipt.result.presentationDigest !== presentationDigest
      || receipt.receiptId !== receipt.result.receiptId) throw new RuntimeError('vp_receipt_binding_mismatch');
    await this.consumeTransaction(requestId, expected, now, presentationId, presentationDigest, receipt);
  }

  private async consumeTransaction(
    requestId: string, expected: StoredPresentationRequestBinding, now: number,
    presentationId: string, presentationDigest: string, receipt?: PersistedVerificationReceipt,
  ): Promise<void> {
    if (!presentationId || presentationId.length > 256
      || !/^sha256:[0-9a-f]{64}$/.test(presentationDigest)) throw new RuntimeError('vp_malformed');
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const result = await client.query('SELECT * FROM vp_requests WHERE request_id=$1 FOR UPDATE', [requestId]);
      const row = result.rows[0];
      if (!row) throw new RuntimeError('vp_request_unknown');
      const actual = rowToRequestBinding(row);
      if (!sameRequestBinding(actual, expected)) throw new RuntimeError('vp_request_binding_mismatch');
      if (actual.consumedAt !== undefined) throw new RuntimeError('vp_replay_detected');
      if (!Number.isFinite(now) || actual.expiresAt <= now) throw new RuntimeError('vp_request_expired');
      await client.query('DELETE FROM vp_consumed_challenges WHERE expires_at <= $1', [now]);
      await client.query(`INSERT INTO vp_consumed_challenges
        (challenge_hash,caller_id,tenant_key,presentation_id,presentation_digest,expires_at)
        VALUES($1,$2,$3,$4,$5,$6)`, [actual.challengeHash, actual.caller.callerId,
        actual.caller.tenantId ?? '', presentationId, presentationDigest, actual.expiresAt]);
      const updated = await client.query(`UPDATE vp_requests SET consumed_at=$1
        WHERE request_id=$2 AND consumed_at IS NULL`, [now, requestId]);
      if (updated.rowCount !== 1) throw new RuntimeError('vp_replay_detected');
      if (receipt) await this.saveReceiptRow(client, receipt);
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      if (pgCode(error) === '23505') throw new RuntimeError('vp_replay_detected');
      throw error;
    } finally { client.release(); }
  }

  private async saveReceiptRow(client: PoolClient, receipt: PersistedVerificationReceipt): Promise<void> {
    const ciphertext = sealBlob(JSON.stringify(receipt), this.key, receiptRecordId(receipt.receiptId), 1);
    await client.query(`INSERT INTO vp_receipts
      (receipt_id,request_id,caller_id,tenant_id,session_id,operation,request_digest,expires_at,generation,ciphertext)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,1,$9)`, [receipt.receiptId, receipt.binding.requestId,
      receipt.binding.caller.callerId, receipt.binding.caller.tenantId ?? null,
      receipt.binding.sessionId, receipt.binding.operation, receipt.binding.requestDigest,
      Date.parse(receipt.result.expiresAt), ciphertext]);
  }

  async loadReceipt(receiptId: string): Promise<PersistedVerificationReceipt | undefined> {
    const result = await this.pool.query('SELECT * FROM vp_receipts WHERE receipt_id=$1', [receiptId]);
    const row = result.rows[0];
    if (!row) return undefined;
    try {
      return JSON.parse(openBlob(String(row.ciphertext), this.key,
        receiptRecordId(receiptId), Number(row.generation)));
    } catch { throw new RuntimeError('vp_receipt_record_corrupt'); }
  }

  async deleteExpired(now: number): Promise<number> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('DELETE FROM vp_consumed_challenges WHERE expires_at <= $1', [now]);
      const requests = await client.query('DELETE FROM vp_requests WHERE expires_at <= $1', [now]);
      await client.query('DELETE FROM vp_receipts WHERE expires_at <= $1', [now]);
      await client.query('COMMIT');
      return requests.rowCount ?? 0;
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally { client.release(); }
  }

  async close(): Promise<void> {
    this.key.fill(0);
    if (this.closePool) await this.pool.end();
  }
}

function rowToCredentialMetadata(row: QueryResultRow): CredentialMetadata {
  return {
    id: String(row.id), identityRef: String(row.identity_ref), digest: String(row.digest),
    type: String(row.type), issuer: String(row.issuer), subject: String(row.subject),
    status: String(row.status) as CredentialMetadata['status'],
    trust: String(row.trust) as CredentialMetadata['trust'],
    disclosure: String(row.disclosure) as CredentialMetadata['disclosure'],
    ...(row.valid_from === null ? {} : { validFrom: String(row.valid_from) }),
    ...(row.valid_until === null ? {} : { validUntil: String(row.valid_until) }),
    claimCount: Number(row.claim_count), importedAt: String(row.imported_at),
    verifiedAt: String(row.verified_at),
    ...(row.reason_code === null ? {} : { reasonCode: String(row.reason_code) }),
  };
}

function rowToRequestBinding(row: QueryResultRow): StoredPresentationRequestBinding {
  return {
    requestId: String(row.request_id), caller: {
      callerId: String(row.caller_id),
      ...(row.tenant_id === null ? {} : { tenantId: String(row.tenant_id) }),
    },
    identityRef: String(row.identity_ref), peerDid: String(row.peer_did), purpose: String(row.purpose),
    protocol: String(row.protocol) as StoredPresentationRequestBinding['protocol'],
    ...(row.protocol_version === null ? {} : { protocolVersion: String(row.protocol_version) }),
    operation: String(row.operation), sessionId: String(row.session_id),
    requestDigest: String(row.request_digest), challengeHash: String(row.challenge_hash),
    expiresAt: Number(row.expires_at),
    ...(row.consumed_at === null ? {} : { consumedAt: Number(row.consumed_at) }),
    ...(row.idempotency_key === null ? {} : { idempotencyKey: String(row.idempotency_key) }),
    ...(row.creation_digest === null ? {} : { creationDigest: String(row.creation_digest) }),
    ...(row.cryptosuite === null ? {} : { cryptosuite: String(row.cryptosuite) }),
    ...(row.policy_version === null ? {} : { policyVersion: String(row.policy_version) }),
  };
}

function sameRequestBinding(
  left: StoredPresentationRequestBinding,
  right: StoredPresentationRequestBinding,
): boolean {
  return left.requestId === right.requestId && left.caller.callerId === right.caller.callerId
    && left.caller.tenantId === right.caller.tenantId && left.identityRef === right.identityRef
    && left.peerDid === right.peerDid && left.purpose === right.purpose
    && left.protocol === right.protocol && left.protocolVersion === right.protocolVersion
    && left.operation === right.operation && left.sessionId === right.sessionId
    && left.requestDigest === right.requestDigest && left.challengeHash === right.challengeHash
    && left.expiresAt === right.expiresAt && left.idempotencyKey === right.idempotencyKey
    && left.creationDigest === right.creationDigest && left.cryptosuite === right.cryptosuite
    && left.policyVersion === right.policyVersion;
}

function credentialRecordId(id: string): string { return `vp:credential:${id}`; }
function requestRecordId(id: string): string { return `vp:request:${id}`; }
function receiptRecordId(id: string): string { return `vp:receipt:${id}`; }
function pgCode(error: unknown): string {
  return error && typeof error === 'object' && 'code' in error ? String(error.code) : '';
}
