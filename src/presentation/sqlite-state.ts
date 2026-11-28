// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { DatabaseSync } from 'node:sqlite';
import { createHash } from 'node:crypto';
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

export class SqlitePresentationStateStore implements PresentationStateStore {
  readonly capabilities = { kind: 'sqlite', shared: false, transactional: true } as const;
  private readonly db: DatabaseSync;
  private readonly key: Uint8Array;

  constructor(path: string, encryptionKey: Uint8Array) {
    if (encryptionKey.byteLength !== 32) throw new RuntimeError('invalid_encryption_key');
    this.key = new Uint8Array(encryptionKey);
    this.db = new DatabaseSync(path);
    try {
      this.migrate();
    } catch (error) {
      this.key.fill(0);
      this.db.close();
      throw error;
    }
  }

  private migrate(): void {
    this.db.exec('PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON;');
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS vp_schema_version (version INTEGER NOT NULL);
        INSERT INTO vp_schema_version(version) SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM vp_schema_version);
      `);
      const current = Number(this.db.prepare('SELECT version FROM vp_schema_version').get()?.version ?? -1);
      if (current < 0 || current > SCHEMA_VERSION) throw new RuntimeError('vp_schema_version_unsupported');
      if (current < 1) {
        this.db.exec(`
          CREATE TABLE vp_credentials (
            id TEXT PRIMARY KEY, identity_ref TEXT NOT NULL, digest TEXT NOT NULL UNIQUE, type TEXT NOT NULL,
            issuer TEXT NOT NULL, subject TEXT NOT NULL, status TEXT NOT NULL,
            trust TEXT NOT NULL, disclosure TEXT NOT NULL, valid_from TEXT,
            valid_until TEXT, claim_count INTEGER NOT NULL, imported_at TEXT NOT NULL,
            verified_at TEXT NOT NULL, reason_code TEXT, generation INTEGER NOT NULL,
            ciphertext TEXT NOT NULL
          );
          CREATE INDEX vp_credentials_query ON vp_credentials(identity_ref, type, issuer, subject, trust, status);
          CREATE TABLE vp_requests (
            request_id TEXT PRIMARY KEY, caller_id TEXT NOT NULL, tenant_id TEXT,
            identity_ref TEXT NOT NULL, peer_did TEXT NOT NULL, purpose TEXT NOT NULL,
            protocol TEXT NOT NULL, protocol_version TEXT, operation TEXT NOT NULL,
            session_id TEXT NOT NULL, request_digest TEXT NOT NULL,
            challenge_hash TEXT NOT NULL, expires_at INTEGER NOT NULL,
            consumed_at INTEGER, generation INTEGER NOT NULL, ciphertext TEXT NOT NULL
          );
          CREATE TABLE vp_consumed_challenges (
            challenge_hash TEXT NOT NULL, caller_id TEXT NOT NULL, tenant_key TEXT NOT NULL,
            presentation_id TEXT NOT NULL UNIQUE, presentation_digest TEXT NOT NULL UNIQUE,
            expires_at INTEGER NOT NULL, PRIMARY KEY(challenge_hash, caller_id, tenant_key)
          );
          CREATE TABLE vp_receipts (
            receipt_id TEXT PRIMARY KEY, request_id TEXT NOT NULL, caller_id TEXT NOT NULL,
            tenant_id TEXT, session_id TEXT NOT NULL, operation TEXT NOT NULL,
            request_digest TEXT NOT NULL, expires_at INTEGER NOT NULL,
            generation INTEGER NOT NULL, ciphertext TEXT NOT NULL
          );
          UPDATE vp_schema_version SET version=1;
        `);
      }
      if (current < 2) {
        this.db.exec(`
          ALTER TABLE vp_requests ADD COLUMN tenant_key TEXT NOT NULL DEFAULT '';
          ALTER TABLE vp_requests ADD COLUMN idempotency_key TEXT;
          ALTER TABLE vp_requests ADD COLUMN creation_digest TEXT;
          ALTER TABLE vp_requests ADD COLUMN cryptosuite TEXT;
          ALTER TABLE vp_requests ADD COLUMN policy_version TEXT;
          UPDATE vp_requests SET tenant_key=COALESCE(tenant_id,'');
          CREATE UNIQUE INDEX vp_requests_idempotency
            ON vp_requests(caller_id,tenant_key,idempotency_key) WHERE idempotency_key IS NOT NULL;
          UPDATE vp_schema_version SET version=2;
        `);
      }
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  async saveCredential(metadata: CredentialMetadata, rawJson: string): Promise<void> {
    const id = credentialRecordId(metadata.id);
    const ciphertext = sealBlob(JSON.stringify({
      rawJson, identityRef: metadata.identityRef, digest: metadata.digest,
    }), this.key, id, 1);
    try {
      this.db.prepare(`INSERT INTO vp_credentials
        (id,identity_ref,digest,type,issuer,subject,status,trust,disclosure,valid_from,valid_until,claim_count,imported_at,verified_at,reason_code,generation,ciphertext)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?)`).run(
        metadata.id, metadata.identityRef, metadata.digest, metadata.type, metadata.issuer, metadata.subject,
        metadata.status, metadata.trust, metadata.disclosure, metadata.validFrom ?? null,
        metadata.validUntil ?? null, metadata.claimCount, metadata.importedAt,
        metadata.verifiedAt, metadata.reasonCode ?? null, ciphertext,
      );
    } catch (error) {
      if (String(error).includes('UNIQUE')) throw new RuntimeError('credential_already_imported');
      throw error;
    }
  }

  async replaceCredential(previousId: string, metadata: CredentialMetadata, rawJson: string): Promise<void> {
    const ciphertext = sealBlob(JSON.stringify({
      rawJson, identityRef: metadata.identityRef, digest: metadata.digest,
    }), this.key, credentialRecordId(metadata.id), 1);
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const previous = this.db.prepare('SELECT identity_ref,type,subject FROM vp_credentials WHERE id=?').get(previousId);
      if (!previous || String(previous.identity_ref) !== metadata.identityRef
        || String(previous.type) !== metadata.type || String(previous.subject) !== metadata.subject) {
        throw new RuntimeError('vp_credential_invalid');
      }
      this.db.prepare(`INSERT INTO vp_credentials
        (id,identity_ref,digest,type,issuer,subject,status,trust,disclosure,valid_from,valid_until,claim_count,imported_at,verified_at,reason_code,generation,ciphertext)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?)`).run(
        metadata.id, metadata.identityRef, metadata.digest, metadata.type, metadata.issuer, metadata.subject,
        metadata.status, metadata.trust, metadata.disclosure, metadata.validFrom ?? null,
        metadata.validUntil ?? null, metadata.claimCount, metadata.importedAt,
        metadata.verifiedAt, metadata.reasonCode ?? null, ciphertext,
      );
      const removed = this.db.prepare('DELETE FROM vp_credentials WHERE id=?').run(previousId);
      if (Number(removed.changes) !== 1) throw new RuntimeError('vp_credential_invalid');
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      if (String(error).includes('UNIQUE')) throw new RuntimeError('credential_already_imported');
      throw error;
    }
  }

  async listCredentialMetadata(): Promise<CredentialMetadata[]> {
    return this.db.prepare(`SELECT id,identity_ref,digest,type,issuer,subject,status,trust,disclosure,
      valid_from,valid_until,claim_count,imported_at,verified_at,reason_code FROM vp_credentials ORDER BY imported_at,id`)
      .all().map(rowToCredentialMetadata);
  }

  async updateCredentialMetadata(metadata: CredentialMetadata): Promise<void> {
    const result = this.db.prepare(`UPDATE vp_credentials SET identity_ref=?,type=?,issuer=?,subject=?,status=?,trust=?,
      disclosure=?,valid_from=?,valid_until=?,claim_count=?,verified_at=?,reason_code=? WHERE id=? AND digest=?`).run(
      metadata.identityRef, metadata.type, metadata.issuer, metadata.subject, metadata.status, metadata.trust,
      metadata.disclosure, metadata.validFrom ?? null, metadata.validUntil ?? null,
      metadata.claimCount, metadata.verifiedAt, metadata.reasonCode ?? null,
      metadata.id, metadata.digest,
    );
    if (Number(result.changes) !== 1) throw new RuntimeError('credential_not_found');
  }

  async loadCredential(id: string): Promise<StoredCredential | undefined> {
    const row = this.db.prepare('SELECT * FROM vp_credentials WHERE id=?').get(id);
    if (!row) return undefined;
    const generation = Number(row.generation);
    let rawJson: string;
    let credential: Record<string, unknown>;
    try {
      const stored = JSON.parse(openBlob(String(row.ciphertext), this.key, credentialRecordId(id), generation));
      if (typeof stored?.rawJson !== 'string' || stored.identityRef !== String(row.identity_ref)
        || stored.digest !== String(row.digest)) throw new Error();
      rawJson = stored.rawJson;
      credential = JSON.parse(rawJson);
      if (!credential || typeof credential !== 'object' || Array.isArray(credential)) throw new Error();
    } catch {
      throw new RuntimeError('credential_record_corrupt');
    }
    return { ...rowToCredentialMetadata(row), rawJson, credential };
  }

  async deleteCredential(id: string): Promise<void> {
    this.db.prepare('DELETE FROM vp_credentials WHERE id=?').run(id);
  }

  async saveRequest(binding: StoredPresentationRequestBinding, signed: SignedPresentationRequest): Promise<void> {
    const id = requestRecordId(binding.requestId);
    const ciphertext = sealBlob(JSON.stringify({ signed, binding }), this.key, id, 1);
    try {
      this.db.prepare(`INSERT INTO vp_requests
        (request_id,caller_id,tenant_id,identity_ref,peer_did,purpose,protocol,protocol_version,operation,session_id,request_digest,challenge_hash,expires_at,consumed_at,generation,ciphertext,tenant_key,idempotency_key,creation_digest,cryptosuite,policy_version)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,1,?,?,?,?,?,?)`).run(
        binding.requestId, binding.caller.callerId, binding.caller.tenantId ?? null,
        binding.identityRef, binding.peerDid, binding.purpose, binding.protocol,
        binding.protocolVersion ?? null, binding.operation, binding.sessionId,
        binding.requestDigest, binding.challengeHash, binding.expiresAt, ciphertext,
        binding.caller.tenantId ?? '', binding.idempotencyKey ?? null,
        binding.creationDigest ?? null, binding.cryptosuite ?? null, binding.policyVersion ?? null,
      );
    } catch (error) {
      if (String(error).includes('UNIQUE')) throw new RuntimeError('vp_request_exists');
      throw error;
    }
  }

  async loadRequestByIdempotency(callerId: string, tenantId: string | undefined, idempotencyKey: string) {
    const row = this.db.prepare(`SELECT request_id FROM vp_requests
      WHERE caller_id=? AND tenant_key=? AND idempotency_key=?`).get(callerId, tenantId ?? '', idempotencyKey);
    return row ? this.loadRequest(String(row.request_id)) : undefined;
  }

  async loadRequest(requestId: string): Promise<{ binding: StoredPresentationRequestBinding; signed: SignedPresentationRequest } | undefined> {
    const row = this.db.prepare('SELECT * FROM vp_requests WHERE request_id=?').get(requestId);
    if (!row) return undefined;
    let signed: SignedPresentationRequest;
    try {
      const stored = JSON.parse(openBlob(String(row.ciphertext), this.key, requestRecordId(requestId), Number(row.generation)));
      const actual = rowToRequestBinding(row);
      if (!stored?.signed || !stored.binding || !sameRequestBinding(actual, stored.binding)) throw new Error();
      signed = stored.signed;
    } catch {
      throw new RuntimeError('vp_request_record_corrupt');
    }
    return { binding: rowToRequestBinding(row), signed };
  }

  async consumeChallenge(requestId: string, expected: StoredPresentationRequestBinding, now: number,
    presentationId: string, presentationDigest: string): Promise<void> {
    this.consumeTransaction(requestId, expected, now, presentationId, presentationDigest);
  }

  async consumeChallengeAndSaveReceipt(requestId: string, expected: StoredPresentationRequestBinding, now: number,
    presentationId: string, presentationDigest: string, receipt: PersistedVerificationReceipt): Promise<void> {
    if (!sameRequestBinding(receipt.binding, expected) || receipt.result.requestId !== requestId
      || receipt.result.presentationDigest !== presentationDigest || receipt.receiptId !== receipt.result.receiptId) {
      throw new RuntimeError('vp_receipt_binding_mismatch');
    }
    this.consumeTransaction(requestId, expected, now, presentationId, presentationDigest, receipt);
  }

  private consumeTransaction(requestId: string, expected: StoredPresentationRequestBinding, now: number,
    presentationId: string, presentationDigest: string, receipt?: PersistedVerificationReceipt): void {
    if (!presentationId || presentationId.length > 256 || !/^sha256:[0-9a-f]{64}$/.test(presentationDigest)) {
      throw new RuntimeError('vp_malformed');
    }
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const row = this.db.prepare('SELECT * FROM vp_requests WHERE request_id=?').get(requestId);
      if (!row) throw new RuntimeError('vp_request_unknown');
      const actual = rowToRequestBinding(row);
      if (!sameRequestBinding(actual, expected)) throw new RuntimeError('vp_request_binding_mismatch');
      if (actual.consumedAt !== undefined) throw new RuntimeError('vp_replay_detected');
      if (!Number.isFinite(now) || actual.expiresAt <= now) throw new RuntimeError('vp_request_expired');
      this.db.prepare('DELETE FROM vp_consumed_challenges WHERE expires_at <= ?').run(now);
      try {
        this.db.prepare(`INSERT INTO vp_consumed_challenges
          (challenge_hash,caller_id,tenant_key,presentation_id,presentation_digest,expires_at) VALUES (?,?,?,?,?,?)`).run(
          actual.challengeHash, actual.caller.callerId, actual.caller.tenantId ?? '',
          presentationId, presentationDigest, actual.expiresAt,
        );
      } catch {
        throw new RuntimeError('vp_replay_detected');
      }
      const updated = this.db.prepare('UPDATE vp_requests SET consumed_at=? WHERE request_id=? AND consumed_at IS NULL').run(now, requestId);
      if (Number(updated.changes) !== 1) throw new RuntimeError('vp_replay_detected');
      if (receipt) this.saveReceiptRow(receipt);
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  async deleteExpired(now: number): Promise<number> {
    this.db.prepare('DELETE FROM vp_consumed_challenges WHERE expires_at <= ?').run(now);
    const result = this.db.prepare('DELETE FROM vp_requests WHERE expires_at <= ?').run(now);
    this.db.prepare('DELETE FROM vp_receipts WHERE expires_at <= ?').run(now);
    return Number(result.changes);
  }

  private saveReceiptRow(receipt: PersistedVerificationReceipt): void {
    const id = receiptRecordId(receipt.receiptId);
    const ciphertext = sealBlob(JSON.stringify(receipt), this.key, id, 1);
    this.db.prepare(`INSERT INTO vp_receipts
      (receipt_id,request_id,caller_id,tenant_id,session_id,operation,request_digest,expires_at,generation,ciphertext)
      VALUES (?,?,?,?,?,?,?,?,1,?)`).run(
      receipt.receiptId, receipt.binding.requestId, receipt.binding.caller.callerId,
      receipt.binding.caller.tenantId ?? null, receipt.binding.sessionId,
      receipt.binding.operation, receipt.binding.requestDigest,
      Date.parse(receipt.result.expiresAt), ciphertext,
    );
  }

  async loadReceipt(receiptId: string): Promise<PersistedVerificationReceipt | undefined> {
    const row = this.db.prepare('SELECT * FROM vp_receipts WHERE receipt_id=?').get(receiptId);
    if (!row) return undefined;
    try {
      return JSON.parse(openBlob(String(row.ciphertext), this.key, receiptRecordId(receiptId), Number(row.generation)));
    } catch {
      throw new RuntimeError('vp_receipt_record_corrupt');
    }
  }

  close(): void {
    this.key.fill(0);
    this.db.close();
  }
}

function rowToCredentialMetadata(row: Record<string, unknown>): CredentialMetadata {
  return {
    id: String(row.id), identityRef: String(row.identity_ref), digest: String(row.digest), type: String(row.type),
    issuer: String(row.issuer), subject: String(row.subject),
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

function rowToRequestBinding(row: Record<string, unknown>): StoredPresentationRequestBinding {
  return {
    requestId: String(row.request_id),
    caller: { callerId: String(row.caller_id), ...(row.tenant_id === null ? {} : { tenantId: String(row.tenant_id) }) },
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

function sameRequestBinding(left: StoredPresentationRequestBinding, right: StoredPresentationRequestBinding): boolean {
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

export function sha256Text(value: string): string {
  return `sha256:${createHash('sha256').update(value, 'utf8').digest('hex')}`;
}
