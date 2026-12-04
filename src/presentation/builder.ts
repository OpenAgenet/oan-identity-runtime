// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { randomUUID } from 'node:crypto';
import {
  createUnsignedPresentationPayload,
  parsePreservedCredential,
  prepareCredentialForPresentation,
  presentationDigest,
  requiredCredentialsSatisfied,
  signVerifiablePresentation,
} from '@openagenet/oan-sdk-ts';
import type { IdentityRepository } from '../catalog/index.js';
import type { OanCredentialRequirementItem } from '@openagenet/oan-sdk-ts/protocol-types';
import type { SigningKeyResolver } from '../key-provider/index.js';
import type { SessionManager } from '../session/index.js';
import type { AuditSink } from '../audit/index.js';
import { RuntimeError } from '../errors.js';
import { RuntimeCredentialStore } from '../credential-store/index.js';
import { RuntimePresentationPolicy } from './policy.js';
import { assertSignerBinding, PresentationRequestManager, requireSession, selectIdentityKey } from './request-manager.js';
import type {
  CredentialMetadata,
  HolderRelationshipVerifier,
  PresentationApproval,
  PresentationGenerationReceipt,
  PresentationOperationContext,
  SignedPresentationRequest,
  StoredCredential,
} from './types.js';
import { RUNTIME_MAX_PRESENTATION_BYTES } from './runtime-limits.js';

export class PresentationBuilder {
  constructor(private readonly deps: {
    catalog: IdentityRepository;
    keys: SigningKeyResolver;
    sessions: SessionManager;
    credentials: RuntimeCredentialStore;
    requests: PresentationRequestManager;
    policy: RuntimePresentationPolicy;
    approval: PresentationApproval;
    holderRelationship: HolderRelationshipVerifier;
    audit: AuditSink;
    now?: () => number;
    maxPresentationBytes?: number;
  }) {}

  async create(input: {
    context: PresentationOperationContext;
    signedRequest: SignedPresentationRequest;
    cryptosuite?: 'eddsa-jcs-2022' | 'oan-sm2-sm3-jcs-2026' | 'mldsa44-jcs-2024';
  }): Promise<{ presentation: Awaited<ReturnType<typeof signVerifiablePresentation>>; receipt: PresentationGenerationReceipt }> {
    const snapshot = structuredClone(input);
    const signedRequest = await this.deps.requests.verify(snapshot.context, snapshot.signedRequest);
    const request = signedRequest.request;
    const now = this.now();
    const identity = await this.deps.catalog.get(snapshot.context.identityRef);
    if (identity.status !== 'registered' || request.expectedHolder !== identity.did) throw new RuntimeError('vp_holder_relationship_invalid');
    await requireSession(this.deps.sessions, snapshot.context, identity.did, now);
    for (const metadata of await this.deps.credentials.listMetadata({ identityRef: snapshot.context.identityRef })) {
      if (metadata.disclosure !== 'prohibited' && couldSatisfyRequest(metadata, request.requiredCredentials)) {
        await this.deps.credentials.refresh(metadata.id);
      }
    }
    const eligible = (await this.deps.credentials.eligible(snapshot.context.identityRef))
      .filter(metadata => couldSatisfyRequest(metadata, request.requiredCredentials))
      .sort((left, right) => left.claimCount - right.claimCount || left.digest.localeCompare(right.digest));
    const candidates: Array<{ stored: StoredCredential; presented: Record<string, unknown>; matching: Record<string, unknown> }> = [];
    const credentialIds = new Map<string, string>();
    for (const metadata of eligible) {
      const stored = await this.deps.credentials.load(metadata.id);
      let holderMatches = false;
      try {
        holderMatches = await this.deps.holderRelationship.verify({ holder: identity.did, credential: stored.credential, subject: stored.subject, purpose: request.purpose });
      } catch { throw new RuntimeError('vp_holder_relationship_invalid'); }
      if (!holderMatches) continue;
      const preserved = parsePreservedCredential(stored.rawJson, 'application/json');
      const credentialId = typeof preserved.parsed.id === 'string' ? preserved.parsed.id : stored.id;
      const previousDigest = credentialIds.get(credentialId);
      if (previousDigest && previousDigest !== stored.digest) throw new RuntimeError('vp_credential_conflict');
      if (previousDigest === stored.digest) continue;
      credentialIds.set(credentialId, stored.digest);
      if (isInfrastructurePurpose(request.purpose)
        && ['OANInfrastructureAuthorizationCredential', 'OANVCIssuerAuthorizationCredential']
          .includes(stored.type)
        && stored.subject !== identity.did) throw new RuntimeError('vp_holder_relationship_invalid');
      const presented = await prepareCredentialForPresentation(preserved);
      candidates.push({ stored, presented, matching: structuredClone(preserved.parsed) });
    }
    const selected = selectMinimal(request, candidates);
    if (!selected) throw new RuntimeError('vp_credential_missing');
    const selectedMetadata = selected.map(item => metadataOnly(item.stored));
    const decision = this.deps.policy.requireSelectedCredentials(
      snapshot.context, request, identity.did, selectedMetadata,
    );
    const { challenge: _challenge, ...approvalRequest } = request;
    if (decision.approvalRequired) {
      let approved = false;
      try {
        approved = await this.deps.approval.approve({
          context: snapshot.context, request: approvalRequest, credentials: selectedMetadata,
        });
      } catch { throw new RuntimeError('vp_consent_required'); }
      if (!approved) throw new RuntimeError('vp_consent_required');
    }
    const keyBinding = selectIdentityKey(identity, 'presentation', snapshot.cryptosuite);
    const signer = await this.deps.keys.resolve(keyBinding.keyRef, 'presentation');
    if (signer.keyId !== keyBinding.verificationMethodId) throw new RuntimeError('identity_key_binding_mismatch');
    await assertSignerBinding(identity, signer);
    const createdAt = new Date(now).toISOString();
    const unsigned = await createUnsignedPresentationPayload({
      id: `urn:uuid:${randomUUID()}`, request, holder: identity.did,
      credentials: selected.map(item => item.presented), createdAt,
    });
    const proofBudget = signer.algorithm === 'ML-DSA-44' ? 4096 : 1024;
    if (new TextEncoder().encode(JSON.stringify(unsigned)).byteLength + proofBudget
      > (this.deps.maxPresentationBytes ?? RUNTIME_MAX_PRESENTATION_BYTES)) throw new RuntimeError('vp_too_large');
    const presentation = await signVerifiablePresentation({ presentation: unsigned, request, created: createdAt, signer });
    const receipt: PresentationGenerationReceipt = {
      schemaVersion: '1', receiptId: randomUUID(), requestId: request.requestId,
      holder: identity.did, verifier: request.verifier,
      credentialDigests: selected.map(item => item.stored.digest),
      presentationDigest: await presentationDigest(presentation), generatedAt: createdAt,
    };
    await this.deps.audit.append({ timestamp: createdAt, action: 'presentation_create', outcome: 'allowed', identityRef: snapshot.context.identityRef }).catch(() => {});
    return { presentation, receipt };
  }

  private now(): number { return (this.deps.now ?? Date.now)(); }
}

function isInfrastructurePurpose(value: string): boolean {
  return value === 'infrastructure-node-admission' || value === 'infrastructure-node-reauthentication';
}

function metadataOnly(stored: StoredCredential) {
  const { rawJson: _rawJson, credential: _credential, ...metadata } = stored;
  return structuredClone(metadata);
}

function couldSatisfyRequest(
  metadata: CredentialMetadata,
  requirements: readonly OanCredentialRequirementItem[],
): boolean {
  return requirements.some(item => ('oneOf' in item ? item.oneOf : [item]).some(requirement =>
    requirement.type === metadata.type
      && (requirement.trustedIssuers.length === 0 || requirement.trustedIssuers.includes(metadata.issuer))));
}

function selectMinimal(
  request: SignedPresentationRequest['request'],
  candidates: Array<{ stored: StoredCredential; presented: Record<string, unknown>; matching: Record<string, unknown> }>,
) {
  const selected: typeof candidates = [];
  for (const candidate of candidates) {
    selected.push(candidate);
    if (requiredCredentialsSatisfied(request, selected.map(item => item.matching))) break;
  }
  if (!requiredCredentialsSatisfied(request, selected.map(item => item.matching))) return undefined;
  for (let index = selected.length - 1; index >= 0; index -= 1) {
    const without = selected.filter((_, candidateIndex) => candidateIndex !== index);
    if (requiredCredentialsSatisfied(request, without.map(item => item.matching))) selected.splice(index, 1);
  }
  return selected;
}
