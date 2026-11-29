// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { randomUUID } from 'node:crypto';
import { canonicalJson, parsePreservedCredential, presentationDigest, validateCurrentCredentialStructure, validateOanCredentialSchemaBindings } from '@openagenet/oan-sdk-ts';
import { OAN_VP_ERROR_CODES } from '@openagenet/oan-sdk-ts/protocol-types';
import type { AuditSink } from '../audit/index.js';
import { RuntimeError } from '../errors.js';
import type {
  CredentialDisclosure,
  CredentialMetadata,
  CredentialVerifier,
  PresentationStateStore,
  StoredCredential,
} from '../presentation/types.js';

export * from './archive.js';

export interface CredentialImportOptions {
  rawJson: string;
  mediaType: string;
  disclosure: CredentialDisclosure;
  identityRef: string;
  quarantineInvalid?: boolean;
  replaceCredentialId?: string;
}

export class RuntimeCredentialStore {
  constructor(
    private readonly state: PresentationStateStore,
    private readonly verifier: CredentialVerifier,
    private readonly audit: AuditSink,
    private readonly now = Date.now,
  ) {}

  async importCredential(options: CredentialImportOptions): Promise<CredentialMetadata> {
    const snapshot = structuredClone(options);
    try {
      const preserved = parsePreservedCredential(snapshot.rawJson, snapshot.mediaType);
      if (preserved.representation === 'unsupported') throw new RuntimeError('vp_credential_invalid');
      validateCurrentCredentialStructure(preserved.parsed);
      validateOanCredentialSchemaBindings(preserved.parsed);
      rejectSecrets(preserved.parsed);
      const now = this.now();
      let evidence;
      try {
        evidence = await this.verifier.verify(structuredClone(preserved.parsed), { purpose: 'import', now });
      } catch { throw new RuntimeError('vp_credential_status_unknown'); }
      validateEvidence(evidence);
      const trusted = isTrusted(evidence, now);
      if (!trusted && !snapshot.quarantineInvalid) throw new RuntimeError(evidenceReason(evidence, trustFailure(evidence, now)));
      const timestamp = new Date(now).toISOString();
      const metadata: CredentialMetadata = {
        id: randomUUID(),
        identityRef: snapshot.identityRef,
        digest: await presentationDigest(preserved.parsed),
        type: evidence.type,
        issuer: evidence.issuer,
        subject: evidence.subject,
        status: normalizedStatus(evidence, now),
        trust: trusted ? 'trusted' : 'quarantined',
        disclosure: snapshot.disclosure,
        ...(evidence.validFrom ? { validFrom: evidence.validFrom } : {}),
        ...(evidence.validUntil ? { validUntil: evidence.validUntil } : {}),
        claimCount: countClaims(preserved.parsed),
        importedAt: timestamp,
        verifiedAt: timestamp,
        ...(!trusted ? { reasonCode: evidenceReason(evidence, trustFailure(evidence, now)) } : {}),
      };
      const existing = (await this.state.listCredentialMetadata()).find(item =>
        item.identityRef === metadata.identityRef && item.digest === metadata.digest);
      if (existing) return structuredClone(existing);
      try {
        if (snapshot.replaceCredentialId) {
          const previous = await this.state.loadCredential(snapshot.replaceCredentialId);
          if (!previous || previous.identityRef !== metadata.identityRef || previous.type !== metadata.type
            || previous.subject !== metadata.subject) throw new RuntimeError('vp_credential_invalid');
          await this.state.replaceCredential(previous.id, metadata, preserved.rawJson);
        } else {
          await this.state.saveCredential(metadata, preserved.rawJson);
        }
      } catch (error) {
        const recoverable = error instanceof RuntimeError
          && (error.code === 'credential_already_imported'
            || (snapshot.replaceCredentialId !== undefined && error.code === 'vp_credential_invalid'));
        if (!recoverable) throw error;
        const concurrent = (await this.state.listCredentialMetadata()).find(item =>
          item.identityRef === metadata.identityRef && item.digest === metadata.digest);
        if (!concurrent) throw error;
        return structuredClone(concurrent);
      }
      await this.audit.append({ timestamp, action: 'credential_import', outcome: trusted ? 'allowed' : 'denied', identityRef: snapshot.identityRef, ...(!trusted ? { code: metadata.reasonCode } : {}) }).catch(() => {});
      return structuredClone(metadata);
    } catch (error) {
      await this.audit.append({ timestamp: new Date(this.now()).toISOString(), action: 'credential_import', outcome: 'denied', identityRef: snapshot.identityRef, code: safeCode(error, 'vp_credential_invalid') }).catch(() => {});
      throw error;
    }
  }

  async listMetadata(filter: Partial<Pick<CredentialMetadata, 'identityRef' | 'type' | 'issuer' | 'subject' | 'trust' | 'status' | 'disclosure'>> = {}): Promise<CredentialMetadata[]> {
    const entries = await this.state.listCredentialMetadata();
    return entries.filter(entry => Object.entries(filter).every(([key, value]) => entry[key as keyof CredentialMetadata] === value));
  }

  async eligible(identityRef: string): Promise<CredentialMetadata[]> {
    const now = this.now();
    return (await this.state.listCredentialMetadata()).filter(entry => entry.identityRef === identityRef && entry.trust === 'trusted'
      && entry.status === 'active' && entry.disclosure !== 'prohibited'
      && (!entry.validFrom || Date.parse(entry.validFrom) <= now)
      && (!entry.validUntil || Date.parse(entry.validUntil) > now));
  }

  async load(id: string): Promise<StoredCredential> {
    const value = await this.state.loadCredential(id);
    if (!value) throw new RuntimeError('credential_not_found');
    return value;
  }

  async refresh(id: string): Promise<CredentialMetadata> {
    const stored = await this.load(id);
    const now = this.now();
    let evidence;
    try {
      evidence = await this.verifier.verify(structuredClone(stored.credential), { purpose: 'presentation', now });
    } catch { throw new RuntimeError('vp_credential_status_unknown'); }
    validateEvidence(evidence);
    const trusted = isTrusted(evidence, now);
    const metadata: CredentialMetadata = {
      ...stored,
      type: evidence.type, issuer: evidence.issuer, subject: evidence.subject,
      status: normalizedStatus(evidence, now), trust: trusted ? 'trusted' : 'quarantined',
      verifiedAt: new Date(now).toISOString(),
      ...(evidence.validFrom ? { validFrom: evidence.validFrom } : {}),
      ...(evidence.validUntil ? { validUntil: evidence.validUntil } : {}),
      ...(!trusted ? { reasonCode: evidenceReason(evidence, trustFailure(evidence, now)) } : { reasonCode: undefined }),
    };
    delete (metadata as Partial<StoredCredential>).credential;
    delete (metadata as Partial<StoredCredential>).rawJson;
    await this.state.updateCredentialMetadata(metadata);
    return structuredClone(metadata);
  }

  async delete(id: string, identityRef: string): Promise<void> {
    const stored = await this.load(id);
    if (stored.identityRef !== identityRef) throw new RuntimeError('credential_not_found');
    await this.state.deleteCredential(id);
    await this.audit.append({ timestamp: new Date(this.now()).toISOString(), action: 'credential_delete', outcome: 'allowed', identityRef }).catch(() => {});
  }
}

function isTrusted(evidence: Awaited<ReturnType<CredentialVerifier['verify']>>, now: number): boolean {
  return evidence.valid && evidence.signature === 'valid' && evidence.issuerAuthorization === 'valid'
    && normalizedStatus(evidence, now) === 'active';
}

function normalizedStatus(evidence: Awaited<ReturnType<CredentialVerifier['verify']>>, now: number): CredentialMetadata['status'] {
  if (evidence.validFrom && (!Number.isFinite(Date.parse(evidence.validFrom)) || Date.parse(evidence.validFrom) > now)) return 'unknown';
  if (evidence.validUntil && (!Number.isFinite(Date.parse(evidence.validUntil)) || Date.parse(evidence.validUntil) <= now)) return 'expired';
  return evidence.status;
}

function validateEvidence(evidence: Awaited<ReturnType<CredentialVerifier['verify']>>): void {
  if (!evidence || typeof evidence.type !== 'string' || !evidence.type
    || typeof evidence.issuer !== 'string' || !evidence.issuer
    || typeof evidence.subject !== 'string' || !evidence.subject) throw new RuntimeError('credential_verifier_invalid_result');
}

function trustFailure(evidence: Awaited<ReturnType<CredentialVerifier['verify']>>, now: number): string {
  if (evidence.signature !== 'valid') return 'vp_credential_invalid';
  if (evidence.issuerAuthorization !== 'valid') return evidence.reasonCode === 'vp_issuer_authorization_time_invalid'
    ? evidence.reasonCode : 'vp_issuer_untrusted';
  if (evidence.status === 'revoked') return 'vp_credential_revoked';
  if (normalizedStatus(evidence, now) === 'expired') return 'vp_credential_expired';
  return 'vp_credential_status_unknown';
}

function evidenceReason(evidence: Awaited<ReturnType<CredentialVerifier['verify']>>, fallback: string): string {
  return typeof evidence.reasonCode === 'string' && (OAN_VP_ERROR_CODES as readonly string[]).includes(evidence.reasonCode)
    ? evidence.reasonCode : fallback;
}

function countClaims(value: unknown): number {
  if (value === null || typeof value !== 'object') return 1;
  if (Array.isArray(value)) return value.reduce((sum, item) => sum + countClaims(item), 0);
  return Object.entries(value).reduce((sum, [key, item]) => sum + (key === 'proof' ? 0 : countClaims(item)), 0);
}

function rejectSecrets(value: unknown): void {
  if (!value || typeof value !== 'object') return;
  for (const [key, entry] of Object.entries(value)) {
    if (/^(privateKey.*|secretKey|seed)$/i.test(key) || (key === 'd' && 'kty' in value)) throw new RuntimeError('secret_in_credential');
    rejectSecrets(entry);
  }
  canonicalJson(value);
}

function safeCode(error: unknown, fallback: string): string {
  return error instanceof RuntimeError && /^[a-z0-9_:.-]{1,96}$/.test(error.code) ? error.code : fallback;
}
