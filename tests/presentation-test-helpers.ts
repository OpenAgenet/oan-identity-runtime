// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { encode as base58Encode } from 'base58-universal';
import {
  canonicalJson,
  createJwkOanSigner,
  createMldsa44OanSigner,
  createOanIdentityRecord,
  signVerifiableCredential,
  verifyVerifiableCredential,
  type OanSigner,
} from '@openagenet/oan-sdk-ts';
import {
  IdentityCatalog,
  KeyProviderRegistry,
  MemoryAuditSink,
  MemoryKeyProvider,
  PresentationBuilder,
  PresentationReceiptInspector,
  PresentationRequestManager,
  PresentationRuntime,
  PresentationVerifier,
  RuntimeCredentialStore,
  RuntimePresentationPolicy,
  SqlitePresentationStateStore,
  type CredentialVerificationEvidence,
  type CredentialMetadata,
  type CredentialVerifier,
  type PresentationApproval,
  type PresentationOperationContext,
} from '../src/index.js';

export async function createPresentationHarness(options: {mldsa44?: boolean} = {}) {
  const directory = mkdtempSync(join(tmpdir(), 'oan-vp-runtime-'));
  const key = randomBytes(32);
  const verifierIdentity = await createOanIdentityRecord({ label: 'verifier', resourceType: 'controller', kind: 'subject' });
  const holderIdentity = await createOanIdentityRecord({ label: 'holder', resourceType: 'controller', kind: 'subject' });
  const issuerIdentity = await createOanIdentityRecord({ label: 'issuer', resourceType: 'controller', kind: 'subject' });
  const holderMldsa44 = options.mldsa44 ? await mldsa44IdentityBinding(holderIdentity, 67) : undefined;
  const verifierCatalog = await catalogWith('verifier', verifierIdentity, 'verifier-key');
  const holderCatalog = await catalogWith('holder', holderIdentity, 'holder-key', holderMldsa44);
  const verifierKeys = await keysWith('verifier-key', verifierIdentity.verificationMethodId, verifierIdentity.privateKeyJwk);
  const holderKeys = await keysWith('holder-key', holderIdentity.verificationMethodId, holderIdentity.privateKeyJwk, holderMldsa44);
  const session = {
    async requireAuthenticated(id: string, localDid: string, peerDid: string) {
      return { id, localDid, peerDid, state: 'authenticated' as const, expiresAt: new Date(Date.now() + 120_000).toISOString(), binding: { protocol: 'http', protocolVersion: '1.1', serviceRef: `${peerDid}#service` } };
    },
  };
  const credentialVerifier = new TestCredentialVerifier(new Map([[issuerIdentity.did, issuerIdentity.publicKeyJwk]]));
  const requestKeys = {
    calls: 0,
    async resolve(input: { verifier: string; verificationMethod: string }) {
      this.calls += 1;
      if (input.verifier !== verifierIdentity.did || input.verificationMethod !== verifierIdentity.verificationMethodId) throw new Error('unknown_verifier');
      return structuredClone(verifierIdentity.publicKeyJwk);
    },
  };
  const holderKeysResolver = {
    calls: 0,
    failure: undefined as Error | undefined,
    async resolve(input: { holder: string; verificationMethod: string }) {
      this.calls += 1;
      if (this.failure) throw this.failure;
      if (input.holder !== holderIdentity.did) throw new Error('unknown_holder');
      if (holderMldsa44 && input.verificationMethod === holderMldsa44.verificationMethodId) {
        return structuredClone(holderMldsa44.publicKey);
      }
      if (input.verificationMethod !== holderIdentity.verificationMethodId) throw new Error('unknown_holder');
      return structuredClone(holderIdentity.publicKeyJwk);
    },
  };
  const holderRelationship = {
    async verify(input: { holder: string; subject: string }) { return input.holder === input.subject; },
  };
  const verifierContext: PresentationOperationContext = {
    caller: { callerId: 'verifier-host', tenantId: 'tenant-a' }, identityRef: 'verifier',
    peerDid: holderIdentity.did, purpose: 'protected-resource-invocation', protocol: 'http',
    protocolVersion: '1.1', operation: 'POST /invoke', sessionId: 'session-1',
  };
  const holderContext: PresentationOperationContext = {
    caller: { callerId: 'holder-host', tenantId: 'tenant-a' }, identityRef: 'holder',
    peerDid: verifierIdentity.did, purpose: 'protected-resource-invocation', protocol: 'http',
    protocolVersion: '1.1', operation: 'POST /invoke', sessionId: 'session-1',
  };
  const credentialRules = [{
    type: 'ExampleCredential', allowedClaims: ['/credentialSubject/id'], mode: 'automatic' as const,
  }];
  const policy = new RuntimePresentationPolicy([
    { ...verifierContext, callerId: verifierContext.caller.callerId, tenantId: verifierContext.caller.tenantId, credentials: credentialRules },
    { ...holderContext, callerId: holderContext.caller.callerId, tenantId: holderContext.caller.tenantId, credentials: credentialRules },
  ].map(({ caller, ...rule }) => rule));
  const verifierState = new SqlitePresentationStateStore(join(directory, 'verifier.sqlite'), key);
  const holderState = new SqlitePresentationStateStore(join(directory, 'holder.sqlite'), key);
  const verifierAudit = new MemoryAuditSink();
  const holderAudit = new MemoryAuditSink();
  const verifierRequestManager = new PresentationRequestManager({
    catalog: verifierCatalog, keys: verifierKeys, sessions: session, state: verifierState,
    policy, audit: verifierAudit, requestKeys,
  });
  const holderRequestManager = new PresentationRequestManager({
    catalog: holderCatalog, keys: holderKeys, sessions: session, state: holderState,
    policy, audit: holderAudit, requestKeys,
  });
  const holderCredentialStore = new RuntimeCredentialStore(holderState, credentialVerifier, holderAudit);
  const approval: PresentationApproval & {
    allowed: boolean; calls: number; failure?: Error;
    seen?: readonly CredentialMetadata[]; seenRequest?: Record<string, unknown>;
  } = {
    allowed: true, calls: 0,
    async approve(input) {
      this.calls += 1; this.seen = structuredClone(input.credentials);
      this.seenRequest = structuredClone(input.request) as unknown as Record<string, unknown>;
      if (this.failure) throw this.failure;
      return this.allowed;
    },
  };
  const builder = new PresentationBuilder({
    catalog: holderCatalog, keys: holderKeys, sessions: session, credentials: holderCredentialStore,
    requests: holderRequestManager, policy, approval, holderRelationship, audit: holderAudit,
  });
  const verifier = new PresentationVerifier({
    catalog: verifierCatalog, sessions: session, state: verifierState, policy,
    credentials: credentialVerifier, holderKeys: holderKeysResolver, holderRelationship,
    audit: verifierAudit,
  });
  const receipts = new PresentationReceiptInspector(verifierState);
  const runtime = new PresentationRuntime({
    credentials: holderCredentialStore, requests: holderRequestManager, builder, verifier,
    receipts, trustedHostCallers: ['holder-host'],
    ...(holderMldsa44 ? {cryptosuites: ['eddsa-jcs-2022', 'mldsa44-jcs-2024'] as const} : {}),
  });
  return {
    directory, key, verifierIdentity, holderIdentity, issuerIdentity,
    verifierState, holderState, verifierAudit, holderAudit,
    verifierRequestManager, holderRequestManager, holderCredentialStore,
    builder, verifier, receipts, runtime, approval, verifierContext, holderContext,
    credentialVerifier, session, policy, verifierCatalog, holderCatalog, verifierKeys, holderKeys,
    holderKeysResolver, holderRelationship, requestKeys, holderMldsa44,
  };
}

export async function signedCredential(options: {
  issuer: Awaited<ReturnType<typeof createOanIdentityRecord>>;
  subject: string;
  extraClaims?: Record<string, unknown>;
  status?: 'active' | 'revoked' | 'suspended' | 'unknown';
  validFrom?: string;
  validUntil?: string;
  nativeRepresentation?: boolean;
}): Promise<string> {
  const signer = await createJwkOanSigner(options.issuer.verificationMethodId, options.issuer.privateKeyJwk);
  const unsigned = {
    ...(options.nativeRepresentation ? {} : { '@context': ['https://www.w3.org/ns/credentials/v2', 'https://www.openagenet.xyz/ns/credentials'] }),
    id: `urn:uuid:${crypto.randomUUID()}`,
    type: ['VerifiableCredential', 'ExampleCredential'],
    issuer: options.issuer.did,
    validFrom: options.validFrom ?? new Date(Date.now() - 60_000).toISOString(),
    validUntil: options.validUntil ?? new Date(Date.now() + 300_000).toISOString(),
    credentialSubject: { id: options.subject, ...(options.extraClaims ?? {}) },
    credentialStatus: { id: 'urn:status:test', type: 'TestStatus', status: options.status ?? 'active' },
  };
  if (options.nativeRepresentation) {
    const signature = await signer.signPreparedInput(new TextEncoder().encode(canonicalJson(unsigned)));
    return JSON.stringify({ ...unsigned, proof: {
      type: 'DataIntegrityProof', cryptosuite: 'test-eddsa-jcs-2026',
      verificationMethod: options.issuer.verificationMethodId,
      proofPurpose: 'assertionMethod', proofValue: `z${base58Encode(new Uint8Array(signature))}`,
    } });
  }
  return JSON.stringify(await signVerifiableCredential(unsigned, signer));
}

class TestCredentialVerifier implements CredentialVerifier {
  private signatureOverride?: CredentialVerificationEvidence['signature'];
  private statusOverride?: CredentialVerificationEvidence['status'];
  private issuerAuthorizationOverride?: CredentialVerificationEvidence['issuerAuthorization'];
  private governanceOverride?: CredentialVerificationEvidence['governance'];
  private validOverride?: boolean;
  private failure?: Error;
  constructor(private readonly issuers: Map<string, Record<string, unknown>>) {}
  setSignature(signature?: CredentialVerificationEvidence['signature']): void { this.signatureOverride = signature; }
  setStatus(status?: CredentialVerificationEvidence['status']): void { this.statusOverride = status; }
  setValid(valid?: boolean): void { this.validOverride = valid; }
  setIssuerAuthorization(status?: CredentialVerificationEvidence['issuerAuthorization']): void {
    this.issuerAuthorizationOverride = status;
  }
  setGovernance(governance?: CredentialVerificationEvidence['governance']): void { this.governanceOverride = governance; }
  setFailure(error?: Error): void { this.failure = error; }
  async verify(credential: Readonly<Record<string, unknown>>): Promise<CredentialVerificationEvidence> {
    if (this.failure) throw this.failure;
    const issuer = typeof credential.issuer === 'string' ? credential.issuer : '';
    const subject = typeof (credential.credentialSubject as Record<string, unknown> | undefined)?.id === 'string'
      ? String((credential.credentialSubject as Record<string, unknown>).id) : '';
    const types = Array.isArray(credential.type) ? credential.type.filter((value): value is string => typeof value === 'string') : [];
    const type = types.find(value => value !== 'VerifiableCredential') ?? '';
    const proof = credential.proof as Record<string, unknown> | undefined;
    let signature: CredentialVerificationEvidence['signature'] = 'invalid';
    const publicJwk = this.issuers.get(issuer);
    try {
      if (publicJwk && proof?.verificationMethod === `${issuer}#key-1`
        && proof.proofPurpose === 'assertionMethod' && typeof proof.proofValue === 'string') {
        await verifyVerifiableCredential(structuredClone(credential), publicJwk);
        signature = 'valid';
      }
    } catch { signature = 'invalid'; }
    const rawStatus = (credential.credentialStatus as Record<string, unknown> | undefined)?.status;
    const status = ['active', 'revoked', 'suspended', 'unknown'].includes(String(rawStatus))
      ? String(rawStatus) as CredentialVerificationEvidence['status'] : 'unknown';
    return {
      valid: this.validOverride ?? Boolean(type && issuer && subject), signature: this.signatureOverride ?? signature,
      issuerAuthorization: this.issuerAuthorizationOverride ?? (publicJwk ? 'valid' : 'invalid'),
      status: this.statusOverride ?? status, type, issuer, subject,
      ...(this.governanceOverride ? { governance: this.governanceOverride } : {}),
      validFrom: typeof credential.validFrom === 'string' ? credential.validFrom : undefined,
      validUntil: typeof credential.validUntil === 'string' ? credential.validUntil : undefined,
    };
  }
}

type Mldsa44IdentityBinding = {
  verificationMethodId: string;
  keyRef: string;
  seed: Uint8Array;
  publicKey: Record<string, unknown>;
};

async function mldsa44IdentityBinding(
  identity: Awaited<ReturnType<typeof createOanIdentityRecord>>,
  seedByte: number,
): Promise<Mldsa44IdentityBinding> {
  const verificationMethodId = `${identity.did}#key-mldsa44`;
  const seed = new Uint8Array(32).fill(seedByte);
  const signer = await createMldsa44OanSigner(verificationMethodId, {async loadSeed() { return new Uint8Array(seed); }});
  return {verificationMethodId, keyRef: 'holder-mldsa44-key', seed, publicKey: await signer.publicKey()};
}

async function catalogWith(
  id: string,
  identity: Awaited<ReturnType<typeof createOanIdentityRecord>>,
  keyRef: string,
  mldsa44?: Mldsa44IdentityBinding,
) {
  const catalog = new IdentityCatalog();
  const didDocument = structuredClone(identity.didDocument);
  if (mldsa44) {
    didDocument.verificationMethod!.push({
      id: mldsa44.verificationMethodId, type: 'Multikey', controller: identity.did,
      publicKeyMultibase: String(mldsa44.publicKey.publicKeyMultibase),
    });
    didDocument.authentication!.push(mldsa44.verificationMethodId);
  }
  await catalog.add({ id, did: identity.did, kind: 'controller', status: 'registered',
    verificationMethodId: identity.verificationMethodId, keyRef, didDocument, evidenceRefs: [],
    ...(mldsa44 ? {keyBindings: [{
      verificationMethodId: mldsa44.verificationMethodId, keyRef: mldsa44.keyRef,
      cryptosuite: 'mldsa44-jcs-2024' as const, purposes: ['presentation' as const],
    }]} : {}),
  });
  return catalog;
}

async function keysWith(
  keyRef: string,
  method: string,
  privateJwk: Record<string, unknown>,
  mldsa44?: Mldsa44IdentityBinding,
) {
  const provider = new MemoryKeyProvider();
  await provider.importJwk(keyRef, method, privateJwk);
  if (mldsa44) {
    await provider.importMldsa44Seed(
      mldsa44.keyRef, mldsa44.verificationMethodId, mldsa44.seed,
      String(mldsa44.publicKey.publicKeyMultibase),
    );
  }
  return new KeyProviderRegistry([provider], [{
    id: keyRef, providerId: provider.id, providerKeyId: keyRef,
    purposes: ['presentation-request', 'presentation'],
  }, ...(mldsa44 ? [{
    id: mldsa44.keyRef, providerId: provider.id, providerKeyId: mldsa44.keyRef,
    purposes: ['presentation'],
  }] : [])]);
}

export function requestRequirements(issuerDid: string) {
  return [{
    type: 'ExampleCredential', trustedIssuers: [issuerDid], requiredClaims: ['/credentialSubject/id'],
  }];
}

export type Harness = Awaited<ReturnType<typeof createPresentationHarness>>;
