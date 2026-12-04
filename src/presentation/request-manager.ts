// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { randomBytes, randomUUID } from 'node:crypto';
import {
  canonicalJson,
  createPresentationRequest,
  ed25519PublicKeyMultibase,
  parsePresentationRequest,
  presentationRequestDigest,
  signPresentationRequest,
  verifySignedPresentationRequest,
} from '@openagenet/oan-sdk-ts';
import type { OanCredentialRequirementItem, OanRequestBinding } from '@openagenet/oan-sdk-ts/protocol-types';
import type { IdentityRepository } from '../catalog/index.js';
import type { SigningKeyResolver } from '../key-provider/index.js';
import type { SessionManager } from '../session/index.js';
import type { AuditSink } from '../audit/index.js';
import { RuntimeError } from '../errors.js';
import { sha256Text } from './sqlite-state.js';
import { RuntimePresentationPolicy } from './policy.js';
import type {
  PresentationOperationContext,
  PresentationRequestKeyResolver,
  PresentationStateStore,
  SignedPresentationRequest,
  StoredPresentationRequestBinding,
} from './types.js';

export class PresentationRequestManager {
  constructor(private readonly deps: {
    catalog: IdentityRepository;
    keys: SigningKeyResolver;
    sessions: SessionManager;
    state: PresentationStateStore;
    policy: RuntimePresentationPolicy;
    audit: AuditSink;
    requestKeys: PresentationRequestKeyResolver;
    now?: () => number;
  }) {}

  async create(input: {
    context: PresentationOperationContext;
    requiredCredentials: OanCredentialRequirementItem[];
    optionalCredentials?: OanCredentialRequirementItem[];
    requestBinding?: OanRequestBinding;
    lifetimeMs?: number;
    idempotencyKey?: string;
    policyVersion?: string;
    cryptosuite?: 'eddsa-jcs-2022' | 'oan-sm2-sm3-jcs-2026' | 'mldsa44-jcs-2024';
  }): Promise<SignedPresentationRequest> {
    const snapshot = structuredClone(input);
    const now = this.now();
    const identity = await this.deps.catalog.get(snapshot.context.identityRef);
    if (identity.status !== 'registered') throw new RuntimeError('identity_not_ready_for_presentation');
    await requireSession(this.deps.sessions, snapshot.context, identity.did, now);
    const lifetimeMs = snapshot.lifetimeMs ?? 60_000;
    if (!Number.isInteger(lifetimeMs) || lifetimeMs < 1_000 || lifetimeMs > 60_000) throw new RuntimeError('vp_request_expired');
    const idempotencyKey = snapshot.idempotencyKey;
    if (idempotencyKey !== undefined && !/^[A-Za-z0-9._:-]{16,128}$/.test(idempotencyKey)) {
      throw new RuntimeError('vp_malformed');
    }
    const creationDigest = sha256Text(canonicalJson({
      context: snapshot.context,
      requiredCredentials: snapshot.requiredCredentials,
      optionalCredentials: snapshot.optionalCredentials ?? [],
      requestBinding: snapshot.requestBinding ?? null,
      lifetimeMs,
      policyVersion: snapshot.policyVersion ?? 'default',
      cryptosuite: snapshot.cryptosuite ?? null,
    }));
    if (idempotencyKey) {
      const existing = await this.deps.state.loadRequestByIdempotency(
        snapshot.context.caller.callerId, snapshot.context.caller.tenantId, idempotencyKey,
      );
      if (existing) {
        if (existing.binding.creationDigest !== creationDigest || existing.binding.expiresAt <= now) {
          throw new RuntimeError('vp_request_binding_mismatch');
        }
        return structuredClone(existing.signed);
      }
    }
    const request = createPresentationRequest({
      requestId: randomUUID(), verifier: identity.did,
      expectedHolder: snapshot.context.peerDid, purpose: snapshot.context.purpose,
      challenge: randomBytes(32).toString('base64url'), domain: domainForRequest(snapshot.context, snapshot.requestBinding, identity.did),
      createdAt: new Date(now).toISOString(), expiresAt: new Date(now + lifetimeMs).toISOString(),
      sessionId: snapshot.context.sessionId, protocol: snapshot.context.protocol,
      protocolVersion: snapshot.context.protocolVersion, operation: snapshot.context.operation,
      requiredCredentials: snapshot.requiredCredentials,
      optionalCredentials: snapshot.optionalCredentials ?? [], requestBinding: snapshot.requestBinding,
    });
    this.deps.policy.authorize(snapshot.context, request, identity.did);
    const keyBinding = selectIdentityKey(identity, 'presentation-request', snapshot.cryptosuite);
    const signer = await this.deps.keys.resolve(keyBinding.keyRef, 'presentation-request');
    if (signer.keyId !== keyBinding.verificationMethodId) throw new RuntimeError('identity_key_binding_mismatch');
    await assertSignerBinding(identity, signer);
    let signed: SignedPresentationRequest;
    try { signed = await signPresentationRequest(request, signer); }
    catch { throw new RuntimeError('vp_request_signature_invalid'); }
    const binding = {
      ...await bindingFor(snapshot.context, request),
      ...(idempotencyKey ? { idempotencyKey, creationDigest } : {}),
      cryptosuite: signed.signature.cryptosuite,
      policyVersion: snapshot.policyVersion ?? 'default',
    };
    try { await this.deps.state.saveRequest(binding, signed); }
    catch (error) {
      if (!idempotencyKey) throw error;
      const existing = await this.deps.state.loadRequestByIdempotency(
        snapshot.context.caller.callerId, snapshot.context.caller.tenantId, idempotencyKey,
      );
      if (!existing || existing.binding.creationDigest !== creationDigest || existing.binding.expiresAt <= now) throw error;
      return structuredClone(existing.signed);
    }
    await this.deps.audit.append({ timestamp: new Date(now).toISOString(), action: 'presentation_request_create', outcome: 'allowed', identityRef: snapshot.context.identityRef }).catch(() => {});
    return structuredClone(signed);
  }

  async verify(context: PresentationOperationContext, signed: SignedPresentationRequest): Promise<SignedPresentationRequest> {
    const contextSnapshot = structuredClone(context);
    const snapshot = structuredClone(signed);
    const identity = await this.deps.catalog.get(contextSnapshot.identityRef);
    if (identity.status !== 'registered') throw new RuntimeError('identity_not_ready_for_presentation');
    const now = this.now();
    await requireSession(this.deps.sessions, contextSnapshot, identity.did, now);
    const request = parsePresentationRequest(snapshot.request);
    this.deps.policy.authorize(contextSnapshot, request, identity.did);
    if (request.domain !== domainForRequest(contextSnapshot, request.requestBinding, request.verifier)) throw new RuntimeError('vp_audience_mismatch');
    if (Date.parse(request.createdAt) > now + 30_000 || Date.parse(request.expiresAt) <= now) throw new RuntimeError('vp_request_expired');
    if (snapshot.signature.type !== 'DataIntegrityProof'
      || snapshot.signature.proofPurpose !== 'authentication'
      || !snapshot.signature.verificationMethod.startsWith(`${request.verifier}#`)) throw new RuntimeError('vp_request_signature_invalid');
    let publicKey: Record<string, unknown>;
    try {
      publicKey = await this.deps.requestKeys.resolve({ verifier: request.verifier, verificationMethod: snapshot.signature.verificationMethod });
    } catch { throw new RuntimeError('vp_holder_key_version_unknown'); }
    try { await verifySignedPresentationRequest(snapshot, publicKey); }
    catch { throw new RuntimeError('vp_request_signature_invalid'); }
    await this.deps.audit.append({ timestamp: new Date(now).toISOString(), action: 'presentation_request_verify', outcome: 'allowed', identityRef: contextSnapshot.identityRef }).catch(() => {});
    return snapshot;
  }

  async load(requestId: string) {
    return this.deps.state.loadRequest(requestId);
  }

  private now(): number { return (this.deps.now ?? Date.now)(); }
}

async function bindingFor(context: PresentationOperationContext, request: ReturnType<typeof createPresentationRequest>): Promise<StoredPresentationRequestBinding> {
  return {
    ...structuredClone(context), requestId: request.requestId,
    requestDigest: await presentationRequestDigest(request), challengeHash: sha256Text(request.challenge),
    expiresAt: Date.parse(request.expiresAt),
  };
}

export async function requireSession(sessions: SessionManager, context: PresentationOperationContext, localDid: string, now = Date.now()) {
  const session = await (sessions.requireAuthenticatedForCaller
    ? sessions.requireAuthenticatedForCaller(context.caller, context.sessionId, localDid, context.peerDid)
    : sessions.requireAuthenticated(context.sessionId, localDid, context.peerDid));
  if (session.id !== context.sessionId || session.state !== 'authenticated'
    || session.localDid !== localDid || session.peerDid !== context.peerDid
    || Date.parse(session.expiresAt) <= now
    || (session.binding && (session.binding.protocol !== context.protocol
      || session.binding.protocolVersion !== context.protocolVersion))) throw new RuntimeError('session_not_authenticated');
  return session;
}

export async function assertSignerBinding(identity: Awaited<ReturnType<IdentityRepository['get']>>, signer: Awaited<ReturnType<SigningKeyResolver['resolve']>>) {
  const method = identity.didDocument.verificationMethod?.find(candidate => candidate.id === signer.keyId);
  const publicJwk = await signer.publicKey();
  const methodJwk = method?.publicKeyJwk;
  const jwkMatches = methodJwk?.x === publicJwk.x && methodJwk?.crv === publicJwk.crv
    && methodJwk?.kty === publicJwk.kty;
  const signerMultikey = publicJwk.type === 'Multikey' && typeof publicJwk.publicKeyMultibase === 'string'
    ? publicJwk.publicKeyMultibase
    : publicJwk.kty === 'OKP' && publicJwk.crv === 'Ed25519' ? ed25519PublicKeyMultibase(publicJwk) : undefined;
  const multikeyMatches = method?.type === 'Multikey' && method.publicKeyJwk === undefined
    && method.publicKeyMultibase === signerMultikey;
  if (method?.controller !== identity.did
    || !identity.didDocument.authentication?.includes(signer.keyId)
    || (!jwkMatches && !multikeyMatches) || 'd' in publicJwk) throw new RuntimeError('identity_key_binding_mismatch');
}

export function selectIdentityKey(
  identity: Awaited<ReturnType<IdentityRepository['get']>>,
  purpose: 'presentation-request' | 'presentation',
  cryptosuite?: 'eddsa-jcs-2022' | 'oan-sm2-sm3-jcs-2026' | 'mldsa44-jcs-2024',
): {keyRef: string; verificationMethodId: string} {
  if (cryptosuite === undefined) return {keyRef: identity.keyRef, verificationMethodId: identity.verificationMethodId};
  const binding = identity.keyBindings?.find(value => value.cryptosuite === cryptosuite && value.purposes.includes(purpose));
  if (!binding) {
    const primary = identity.didDocument.verificationMethod?.find(method => method.id === identity.verificationMethodId);
    if (cryptosuite === 'eddsa-jcs-2022' && primary?.publicKeyJwk?.kty === 'OKP'
      && primary.publicKeyJwk.crv === 'Ed25519') {
      return {keyRef: identity.keyRef, verificationMethodId: identity.verificationMethodId};
    }
    throw new RuntimeError('identity_key_binding_mismatch');
  }
  return {keyRef: binding.keyRef, verificationMethodId: binding.verificationMethodId};
}

function domainFor(did: string): string { return `urn:oan:vp:${did}`; }

function domainForRequest(context: PresentationOperationContext, binding: OanRequestBinding | undefined, did: string): string {
  if (context.protocol !== 'oan-infrastructure-admission') return domainFor(did);
  try {
    const target = new URL(binding?.target ?? '');
    if (!target.hostname || target.username || target.password || target.search || target.hash) throw new Error('invalid');
    return target.port ? `${target.hostname.toLowerCase()}:${target.port}` : target.hostname.toLowerCase();
  } catch { throw new RuntimeError('vp_malformed'); }
}
