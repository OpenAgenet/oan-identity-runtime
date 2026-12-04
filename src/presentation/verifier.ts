// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { randomUUID } from 'node:crypto';
import {
  presentationDigest,
  requiredCredentialsSatisfied,
  validateCurrentCredentialStructure,
  validateOanCredentialSchemaBindings,
  validateVerifiablePresentationStructure,
  verifyPresentationBindings,
  verifyVerifiablePresentationProof,
} from '@openagenet/oan-sdk-ts';
import type { OanCredentialVerificationResult, OanPresentationVerificationResult } from '@openagenet/oan-sdk-ts/protocol-types';
import { PRESENTATION_CONTRACT_DIGEST } from './contract.js';
import { OAN_VP_ERROR_CODES } from '@openagenet/oan-sdk-ts/protocol-types';
import type { IdentityRepository } from '../catalog/index.js';
import type { SessionManager } from '../session/index.js';
import type { AuditSink } from '../audit/index.js';
import { RuntimeError } from '../errors.js';
import { RuntimePresentationPolicy } from './policy.js';
import { requireSession } from './request-manager.js';
import type {
  CredentialVerifier,
  HolderRelationshipVerifier,
  PersistedVerificationReceipt,
  PresentationHolderKeyResolver,
  PresentationStateStore,
  PresentationVerifyInput,
  StoredPresentationRequestBinding,
  InfrastructureAdmissionClaims,
} from './types.js';
import { RUNTIME_MAX_PRESENTATION_BYTES } from './runtime-limits.js';

export class PresentationVerifier {
  constructor(private readonly deps: {
    catalog: IdentityRepository;
    sessions: SessionManager;
    state: PresentationStateStore;
    policy: RuntimePresentationPolicy;
    credentials: CredentialVerifier;
    holderKeys: PresentationHolderKeyResolver;
    holderRelationship: HolderRelationshipVerifier;
    audit: AuditSink;
    now?: () => number;
    verifierVersion?: string;
    maxPresentationBytes?: number;
  }) {}

  async verify(input: PresentationVerifyInput): Promise<OanPresentationVerificationResult> {
    const snapshot = structuredClone(input);
    const now = this.now();
    try {
      const stored = await this.deps.state.loadRequest(snapshot.requestId);
      if (!stored) throw new RuntimeError('vp_request_unknown');
      assertContextBinding(snapshot, stored.binding);
      const identity = await this.deps.catalog.get(snapshot.context.identityRef);
      if (identity.status !== 'registered' || stored.signed.request.verifier !== identity.did) throw new RuntimeError('vp_audience_mismatch');
      await requireSession(this.deps.sessions, snapshot.context, identity.did, now);
      const policyDecision = this.deps.policy.authorize(snapshot.context, stored.signed.request, identity.did);
      if (stored.binding.expiresAt <= now) throw new RuntimeError('vp_request_expired');
      let presentationBytes: number;
      try { presentationBytes = new TextEncoder().encode(JSON.stringify(snapshot.presentation)).byteLength; }
      catch { throw new RuntimeError('vp_malformed'); }
      if (presentationBytes > (this.deps.maxPresentationBytes ?? RUNTIME_MAX_PRESENTATION_BYTES)) {
        throw new RuntimeError('vp_too_large');
      }
      await validateVerifiablePresentationStructure(snapshot.presentation);
      const proof = snapshot.presentation.proof;
      if (!proof) throw new RuntimeError('vp_holder_proof_invalid');
      await verifyPresentationBindings(snapshot.presentation, stored.signed.request);
      const presentationCreatedAt = Date.parse(snapshot.presentation.presentationContext.createdAt);
      const presentationExpiresAt = Date.parse(snapshot.presentation.presentationContext.expiresAt);
      if (presentationCreatedAt > now + 30_000 || presentationExpiresAt <= now) throw new RuntimeError('vp_request_expired');
      let publicKey: Record<string, unknown>;
      try {
        publicKey = await this.deps.holderKeys.resolve({ holder: snapshot.presentation.holder, verificationMethod: proof.verificationMethod });
      } catch { throw new RuntimeError('vp_holder_key_version_unknown'); }
      await verifyVerifiablePresentationProof(snapshot.presentation, publicKey);

      const verificationCredentials = snapshot.presentation.verifiableCredential.map(credential => {
        try {
          validateCurrentCredentialStructure(credential);
          validateOanCredentialSchemaBindings(credential);
          return structuredClone(credential);
        }
        catch { throw new RuntimeError('vp_credential_invalid'); }
      });

      const credentialResults: OanCredentialVerificationResult[] = [];
      const infrastructureClaims: InfrastructureAdmissionClaims[] = [];
      let governance: OanPresentationVerificationResult['governance'] = { state: 'not_checked', freshness: 'not_checked' };
      let governanceChecked = true;
      for (const credential of verificationCredentials) {
        const credentialProof = credential.proof as {
          cryptosuite: OanCredentialVerificationResult['cryptosuite'];
          verificationMethod: string;
        };
        let evidence;
        try {
          evidence = await this.deps.credentials.verify(structuredClone(credential), { purpose: 'presentation', now });
        } catch { throw new RuntimeError('vp_credential_status_unknown'); }
        if (evidence.signature !== 'valid') throw new RuntimeError('vp_credential_invalid');
        if (evidence.issuerAuthorization !== 'valid') throw new RuntimeError(
          evidence.reasonCode === 'vp_issuer_authorization_time_invalid'
            && (OAN_VP_ERROR_CODES as readonly string[]).includes(evidence.reasonCode)
            ? evidence.reasonCode : 'vp_issuer_untrusted',
        );
        const status = normalizeStatus(evidence.status, evidence.validFrom, evidence.validUntil, now);
        if (status !== 'active') throw new RuntimeError(statusError(status));
        if (!evidence.governance) {
          governanceChecked = false;
        } else {
          if (evidence.governance.state !== 'active' || evidence.governance.freshness !== 'current') {
            throw new RuntimeError('vp_governance_rejected');
          }
        }
        if (!evidence.valid) throw new RuntimeError('vp_credential_invalid');
        let holderMatches = false;
        try {
          holderMatches = await this.deps.holderRelationship.verify({
            holder: snapshot.presentation.holder,
            credential,
            subject: evidence.subject,
            purpose: stored.signed.request.purpose,
            operation: stored.signed.request.operation,
            verifier: stored.signed.request.verifier,
            ...(stored.signed.request.requestBinding ? { requestBinding: stored.signed.request.requestBinding } : {}),
            presentationCredentials: verificationCredentials,
          });
        } catch { throw new RuntimeError('vp_holder_relationship_invalid'); }
        if (!holderMatches) {
          throw new RuntimeError('vp_holder_relationship_invalid');
        }
        credentialResults.push({
          type: evidence.type, issuer: evidence.issuer, subject: evidence.subject,
          cryptosuite: credentialProof.cryptosuite,
          verificationMethod: credentialProof.verificationMethod,
          signature: 'valid', status: 'active', issuerAuthorization: 'valid', claimsPolicy: 'satisfied',
        });
        if (evidence.effectiveClaims) infrastructureClaims.push(structuredClone(evidence.effectiveClaims));
      }
      if (governanceChecked && credentialResults.length > 0) governance = { state: 'active', freshness: 'current' };
      if (!requiredCredentialsSatisfied(stored.signed.request, verificationCredentials)) {
        throw new RuntimeError('vp_credential_missing');
      }
      const verifiedPresentationDigest = await presentationDigest(snapshot.presentation);
      const verifiedAt = new Date(now).toISOString();
      const expiresAt = new Date(Math.min(stored.binding.expiresAt, Date.parse(snapshot.presentation.presentationContext.expiresAt))).toISOString();
      const receiptId = randomUUID();
      const projectedInfrastructureClaims = isInfrastructurePurpose(stored.signed.request.purpose)
        ? projectInfrastructureClaims(snapshot.presentation.holder, infrastructureClaims) : undefined;
      if (policyDecision.infrastructureRole
        && projectedInfrastructureClaims?.role !== policyDecision.infrastructureRole) {
        throw new RuntimeError('vp_policy_denied');
      }
      const result: OanPresentationVerificationResult = {
        schemaVersion: '1', contractDigest: PRESENTATION_CONTRACT_DIGEST, decision: 'allow', errorCode: null,
        representation: 'json-ld-data-integrity', cryptosuite: proof.cryptosuite,
        mediaType: 'application/vp', verifierVersion: this.deps.verifierVersion ?? 'oan-identity-runtime/1.0.1',
        caller: snapshot.context.caller.callerId, tenant: snapshot.context.caller.tenantId ?? '',
        holder: snapshot.presentation.holder, verifier: identity.did,
        requestId: snapshot.requestId, sessionId: snapshot.context.sessionId,
        operation: snapshot.context.operation,
        ...(snapshot.presentation.presentationContext.requestBindingDigest
          ? { requestBindingDigest: snapshot.presentation.presentationContext.requestBindingDigest } : {}),
        presentationDigest: verifiedPresentationDigest,
        presentation: { structure: 'valid', holderProof: 'valid', requestBinding: 'valid', replay: 'fresh' },
        verification: { structure: 'valid', holderProof: 'valid', credentialProofs: 'valid' },
        validation: {
          requestBinding: 'valid', replay: 'fresh', credentialStatus: 'valid',
          issuerAuthorization: 'valid', governance: 'valid', policy: 'valid',
        },
        credentials: credentialResults,
        governance,
        effectiveClaims: {
          subjectDid: snapshot.presentation.holder,
          credentialTypes: [...new Set(credentialResults.map(item => item.type))].sort(),
          ...(projectedInfrastructureClaims ?? {}),
        },
        receiptId, verifiedAt, expiresAt,
      };
      const receipt: PersistedVerificationReceipt = { receiptId, binding: stored.binding, result };
      await this.deps.state.consumeChallengeAndSaveReceipt(
        snapshot.requestId, stored.binding, now, snapshot.presentation.id, verifiedPresentationDigest, receipt,
      );
      await this.deps.audit.append({ timestamp: verifiedAt, action: 'presentation_verify', outcome: 'allowed', identityRef: snapshot.context.identityRef }).catch(() => {});
      return structuredClone(result);
    } catch (error) {
      await this.deps.audit.append({ timestamp: new Date(now).toISOString(), action: 'presentation_verify', outcome: 'denied', identityRef: snapshot.context.identityRef, code: safeCode(error) }).catch(() => {});
      throw error;
    }
  }

  private now(): number { return (this.deps.now ?? Date.now)(); }
}

function isInfrastructurePurpose(value: string): boolean {
  return value === 'infrastructure-node-admission' || value === 'infrastructure-node-reauthentication';
}

function projectInfrastructureClaims(holder: string, claims: InfrastructureAdmissionClaims[]): Record<string, unknown> {
  const matching = claims.filter(value => value.subjectDid === holder);
  if (matching.length !== 1) throw new RuntimeError('vp_holder_relationship_invalid');
  const value = matching[0];
  return {
    ...(value.role ? { role: value.role } : {}),
    ...(value.endpoint ? { endpoint: value.endpoint } : {}),
    ...(value.authorizedDomains ? { authorizedDomains: [...value.authorizedDomains].sort() } : {}),
    ...(value.didDocumentStableHash ? { didDocumentStableHash: value.didDocumentStableHash } : {}),
    ...(value.authorizedCredentialTypes
      ? { authorizedCredentialTypes: [...value.authorizedCredentialTypes].sort() } : {}),
    ...(value.credentialStatusEndpoint
      ? { credentialStatusEndpoint: value.credentialStatusEndpoint } : {}),
    ...(value.governancePolicyHash
      ? { governancePolicyHash: value.governancePolicyHash } : {}),
    ...(value.governanceVersion ? { governanceVersion: value.governanceVersion } : {}),
  };
}

function assertContextBinding(input: PresentationVerifyInput, binding: StoredPresentationRequestBinding): void {
  const context = input.context;
  if (binding.requestId !== input.requestId || binding.caller.callerId !== context.caller.callerId
    || binding.caller.tenantId !== context.caller.tenantId || binding.identityRef !== context.identityRef
    || binding.peerDid !== context.peerDid || binding.purpose !== context.purpose
    || binding.protocol !== context.protocol || binding.protocolVersion !== context.protocolVersion
    || binding.operation !== context.operation || binding.sessionId !== context.sessionId) {
    throw new RuntimeError('vp_request_binding_mismatch');
  }
}

function normalizeStatus(status: string, validFrom: string | undefined, validUntil: string | undefined, now: number) {
  if (validFrom && (!Number.isFinite(Date.parse(validFrom)) || Date.parse(validFrom) > now)) return 'unknown';
  if (validUntil && (!Number.isFinite(Date.parse(validUntil)) || Date.parse(validUntil) <= now)) return 'expired';
  return status;
}

function statusError(status: string): string {
  if (status === 'revoked') return 'vp_credential_revoked';
  if (status === 'expired') return 'vp_credential_expired';
  return 'vp_credential_status_unknown';
}

function safeCode(error: unknown): string {
  if (error instanceof RuntimeError) return error.code;
  const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : '';
  return /^vp_[a-z0-9_]+$/.test(code) ? code : 'vp_credential_invalid';
}
