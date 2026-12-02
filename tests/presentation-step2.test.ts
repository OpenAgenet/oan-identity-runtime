// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import test from 'node:test';
import type { Pool } from 'pg';
import { DataType, newDb } from 'pg-mem';
import {
  PostgresPresentationStateStore,
  RuntimeCredentialStore,
  RuntimePresentationPolicy,
  infrastructureAdmissionPolicyRules,
  LocalRootTrustCredentialVerifier,
  type PersistedVerificationReceipt,
  type StoredPresentationRequestBinding,
} from '../src/index.js';
import { createPresentationHarness, requestRequirements, signedCredential } from './presentation-test-helpers.js';

test('step2 request creation is idempotent and conflicting reuse fails closed', async () => {
  const harness = await createPresentationHarness();
  try {
    const input = {
      context: harness.verifierContext,
      requiredCredentials: requestRequirements(harness.issuerIdentity.did),
      idempotencyKey: 'admission-request-0001',
      policyVersion: 'infrastructure-v1',
    };
    const [first, second] = await Promise.all([
      harness.verifierRequestManager.create(input),
      harness.verifierRequestManager.create(input),
    ]);
    assert.equal(second.request.requestId, first.request.requestId);
    assert.equal(second.request.challenge, first.request.challenge);
    assert.deepEqual(second.signature, first.signature);
    await assert.rejects(harness.verifierRequestManager.create({
      ...input,
      requiredCredentials: [{
        type: 'DifferentCredential', trustedIssuers: [], requiredClaims: [],
      }],
    }), /vp_request_binding_mismatch|vp_request_exists/);
  } finally {
    harness.verifierState.close();
    harness.holderState.close();
  }
});

test('step2 infrastructure policy requires the authorization VC and never asks for consent', () => {
  const localDid = 'did:oan:TEST:root';
  const peerDid = 'did:oan:TEST:registrar';
  const context = {
    caller: { callerId: 'root-admission', tenantId: 'infrastructure' },
    identityRef: 'root', peerDid, purpose: 'infrastructure-node-admission',
    protocol: 'oan-infrastructure-admission' as const, protocolVersion: '1.0', operation: 'infrastructure.admission.establish', sessionId: 'session-1',
  };
  const requiredClaims = [
    '/credentialSubject/id', '/credentialSubject/role', '/credentialSubject/endpoint',
    '/credentialSubject/authorizedDomains', '/credentialSubject/didDocumentHash',
  ];
  const policy = new RuntimePresentationPolicy(infrastructureAdmissionPolicyRules([{
    callerId: 'root-admission', tenantId: 'infrastructure', identityRef: 'root',
    peerDid, protocol: 'oan-infrastructure-admission', role: 'registrar',
  }]));
  const request = {
    profile: 'oan-vp-request' as const, requestId: 'request-1', verifier: localDid,
    expectedHolder: peerDid, audience: peerDid, purpose: context.purpose,
    challenge: 'challenge', domain: `urn:oan:vp:${localDid}`,
    createdAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 60_000).toISOString(),
    sessionId: context.sessionId, protocol: 'oan-infrastructure-admission', protocolVersion: '1.0', operation: context.operation,
    requiredCredentials: [{
      type: 'OANInfrastructureAuthorizationCredential', trustedIssuers: [localDid],
      requiredClaims,
    }], optionalCredentials: [],
  };
  assert.deepEqual(policy.authorize(context, request, localDid), {
    approvalRequired: false, allowedTypes: ['OANInfrastructureAuthorizationCredential'],
    nonInteractive: true, infrastructureRole: 'registrar',
  });
  assert.equal(policy.requireSelectedCredentials(context, request, localDid, [{
    type: 'OANInfrastructureAuthorizationCredential', disclosure: 'restricted',
  } as any]).approvalRequired, false);
  assert.throws(() => policy.authorize(context, {
    ...request, requiredCredentials: [],
  }, localDid), /vp_credential_missing|vp_policy_denied/);
  assert.throws(() => policy.authorize(context, {
    ...request,
    requiredCredentials: [{ oneOf: [{
      type: 'OANInfrastructureAuthorizationCredential', trustedIssuers: [localDid], requiredClaims,
    }, {
      type: 'OtherCredential', trustedIssuers: [localDid], requiredClaims: [],
    }] }],
  }, localDid), /vp_credential_missing|vp_policy_denied/);
});

test('step2 infrastructure role policies require their complete role-specific claim set', () => {
  const localDid = 'did:oan:TEST:root';
  const peerDid = 'did:oan:TEST:node';
  const commonClaims = [
    '/credentialSubject/id', '/credentialSubject/role', '/credentialSubject/endpoint',
    '/credentialSubject/authorizedDomains', '/credentialSubject/didDocumentHash',
  ];
  for (const role of ['registrar', 'discovery', 'vc_issuer'] as const) {
    for (const [purpose, operation] of [
      ['infrastructure-node-admission', 'infrastructure.admission.establish'],
      ['infrastructure-node-reauthentication', 'infrastructure.admission.refresh'],
    ] as const) {
    const context = {
      caller: { callerId: 'root-admission', tenantId: 'infrastructure' },
      identityRef: 'root', peerDid, purpose, protocol: 'oan-infrastructure-admission' as const, protocolVersion: '1.0', operation, sessionId: 'session-1',
    };
    const policy = new RuntimePresentationPolicy(infrastructureAdmissionPolicyRules([{
      callerId: 'root-admission', tenantId: 'infrastructure', identityRef: 'root', peerDid,
      protocol: 'oan-infrastructure-admission', role,
    }]));
    const claims = role === 'vc_issuer'
      ? [
        '/credentialSubject/id', '/credentialSubject/role', '/credentialSubject/endpoint',
        '/credentialSubject/didDocumentHash',
        '/credentialSubject/authorizedCredentialTypes',
        '/credentialSubject/credentialStatusEndpoint',
        '/credentialSubject/governancePolicyHash',
      ] : commonClaims;
    const credentialType = role === 'vc_issuer'
      ? 'OANVCIssuerAuthorizationCredential' : 'OANInfrastructureAuthorizationCredential';
    const request = {
      profile: 'oan-vp-request' as const, requestId: `request-${role}`, verifier: localDid,
      expectedHolder: peerDid, audience: peerDid, purpose, challenge: 'challenge',
      domain: `urn:oan:vp:${localDid}`, createdAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 60_000).toISOString(), sessionId: 'session-1',
      protocol: 'oan-infrastructure-admission' as const, protocolVersion: '1.0', operation,
      requiredCredentials: [{
        type: credentialType, trustedIssuers: [localDid], requiredClaims: claims,
      }], optionalCredentials: [],
    };
    assert.equal(policy.authorize(context, request, localDid).infrastructureRole, role);
    assert.throws(() => policy.authorize(context, {
      ...request,
      requiredCredentials: [{
        type: credentialType, trustedIssuers: [localDid],
        requiredClaims: claims.slice(0, -1),
      }],
    }, localDid), /vp_credential_missing/);
    }
  }
});

test('step2 trusted credential replacement is atomic and idempotent import stays single-copy', async () => {
  const harness = await createPresentationHarness();
  try {
    const firstRaw = await signedCredential({
      issuer: harness.issuerIdentity, subject: harness.holderIdentity.did, extraClaims: { version: 1 },
    });
    const first = await harness.holderCredentialStore.importCredential({
      rawJson: firstRaw, mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    const duplicate = await harness.holderCredentialStore.importCredential({
      rawJson: firstRaw, mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    assert.equal(duplicate.id, first.id);
    const secondRaw = await signedCredential({
      issuer: harness.issuerIdentity, subject: harness.holderIdentity.did, extraClaims: { version: 2 },
    });
    const second = await harness.holderCredentialStore.importCredential({
      rawJson: secondRaw, mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
      replaceCredentialId: first.id,
    });
    assert.notEqual(second.id, first.id);
    assert.equal(await harness.holderState.loadCredential(first.id), undefined);
    assert.equal((await harness.holderState.listCredentialMetadata()).length, 1);
  } finally {
    harness.verifierState.close();
    harness.holderState.close();
  }
});

test('step2 concurrent credential readers observe one complete generation during replacement', async () => {
  const harness = await createPresentationHarness();
  try {
    const firstRaw = await signedCredential({
      issuer: harness.issuerIdentity, subject: harness.holderIdentity.did, extraClaims: { version: 1 },
    });
    const first = await harness.holderCredentialStore.importCredential({
      rawJson: firstRaw, mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    const secondRaw = await signedCredential({
      issuer: harness.issuerIdentity, subject: harness.holderIdentity.did, extraClaims: { version: 2 },
    });
    const replacement = harness.holderCredentialStore.importCredential({
      rawJson: secondRaw, mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
      replaceCredentialId: first.id,
    });
    const snapshots = await Promise.all(Array.from({ length: 32 }, async () =>
      (await harness.holderState.listCredentialMetadata()).map(value => value.id)));
    const second = await replacement;
    for (const ids of snapshots) {
      assert.equal(ids.length, 1);
      assert([first.id, second.id].includes(ids[0]!));
    }
    assert.deepEqual((await harness.holderState.listCredentialMetadata()).map(value => value.id), [second.id]);
  } finally {
    harness.verifierState.close();
    harness.holderState.close();
  }
});

test('step2 running holder rejects a revoked generation and resumes with its replacement', async () => {
  const harness = await createPresentationHarness();
  try {
    const first = await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did,
        extraClaims: { generation: 1 } }),
      mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    assert.deepEqual((await harness.holderCredentialStore.eligible('holder')).map(value => value.id), [first.id]);
    harness.credentialVerifier.setStatus('revoked');
    const revoked = await harness.holderCredentialStore.refresh(first.id);
    assert.equal(revoked.status, 'revoked');
    assert.equal(revoked.reasonCode, 'vp_credential_revoked');
    assert.deepEqual(await harness.holderCredentialStore.eligible('holder'), []);
    harness.credentialVerifier.setStatus();
    const replacement = await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did,
        extraClaims: { generation: 2 } }),
      mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
      replaceCredentialId: first.id,
    });
    assert.deepEqual((await harness.holderCredentialStore.eligible('holder')).map(value => value.id), [replacement.id]);
    assert.equal(await harness.holderState.loadCredential(first.id), undefined);
  } finally {
    harness.verifierState.close();
    harness.holderState.close();
  }
});

test('step2 local Root trust adapter returns only validated infrastructure claims', async () => {
  const rootDid = 'did:oan:TEST:root';
  const nodeDid = 'did:oan:TEST:node';
  const verifier = new LocalRootTrustCredentialVerifier({
    async verify() {
      return {
        valid: true, signature: 'valid', issuerAuthorization: 'unknown', status: 'active',
        type: 'OANInfrastructureAuthorizationCredential', issuer: rootDid, subject: nodeDid,
      } as const;
    },
  }, rootDid, {
    async verifyInfrastructureAuthorization() {
      return {
        active: true, current: true, governanceVersion: '42',
        claims: {
          subjectDid: nodeDid, role: 'registrar', endpoint: 'https://registrar.example',
          authorizedDomains: ['example'], didDocumentStableHash: 'sha256:' + 'a'.repeat(64),
        },
      };
    },
  });
  const result = await verifier.verify({
    id: 'urn:uuid:credential', issuer: rootDid, credentialSubject: { id: nodeDid },
  }, { purpose: 'presentation', now: Date.now() });
  assert.equal(result.valid, true);
  assert.deepEqual(result.effectiveClaims, {
    subjectDid: nodeDid, role: 'registrar', endpoint: 'https://registrar.example',
    authorizedDomains: ['example'], didDocumentStableHash: 'sha256:' + 'a'.repeat(64),
    governanceVersion: '42',
  });
});

test('step4 local Root trust adapter enforces the complete VC Issuer claim set', async () => {
  const rootDid = 'did:oan:TEST:root';
  const nodeDid = 'did:oan:TEST:issuer';
  const claims = {
    subjectDid: nodeDid,
    role: 'vc_issuer' as const,
    endpoint: 'https://issuer.example/',
    didDocumentStableHash: `sha256:${'a'.repeat(64)}`,
    authorizedCredentialTypes: ['OANAuditResultCredential', 'OANQualificationCredential'],
    credentialStatusEndpoint: 'https://issuer.example/credentials/status',
    governancePolicyHash: `sha256:${'b'.repeat(64)}`,
  };
  const verifyClaims = async (candidate: typeof claims) => new LocalRootTrustCredentialVerifier({
    async verify() {
      return {
        valid: true, signature: 'valid', issuerAuthorization: 'unknown', status: 'active',
        type: 'OANVCIssuerAuthorizationCredential', issuer: rootDid, subject: nodeDid,
      } as const;
    },
  }, rootDid, {
    async verifyInfrastructureAuthorization() {
      return { active: true, current: true, governanceVersion: '7', claims: candidate };
    },
  }).verify({
    id: 'urn:uuid:issuer-credential', issuer: rootDid, credentialSubject: { id: nodeDid },
  }, { purpose: 'presentation', now: Date.now() });
  const verifier = new LocalRootTrustCredentialVerifier({
    async verify() {
      return {
        valid: true, signature: 'valid', issuerAuthorization: 'unknown', status: 'active',
        type: 'OANVCIssuerAuthorizationCredential', issuer: rootDid, subject: nodeDid,
      } as const;
    },
  }, rootDid, {
    async verifyInfrastructureAuthorization() {
      return { active: true, current: true, governanceVersion: '7', claims };
    },
  });
  const result = await verifier.verify({
    id: 'urn:uuid:issuer-credential', issuer: rootDid, credentialSubject: { id: nodeDid },
  }, { purpose: 'presentation', now: Date.now() });
  assert.equal(result.valid, true);
  assert.deepEqual(result.effectiveClaims, { ...claims, governanceVersion: '7' });

  const invalid = new LocalRootTrustCredentialVerifier({
    async verify() {
      return {
        valid: true, signature: 'valid', issuerAuthorization: 'unknown', status: 'active',
        type: 'OANVCIssuerAuthorizationCredential', issuer: rootDid, subject: nodeDid,
      } as const;
    },
  }, rootDid, {
    async verifyInfrastructureAuthorization() {
      return {
        active: true, current: true, governanceVersion: '7',
        claims: { ...claims, governancePolicyHash: undefined },
      };
    },
  });
  await assert.rejects(() => invalid.verify({
    id: 'urn:uuid:issuer-credential', issuer: rootDid, credentialSubject: { id: nodeDid },
  }, { purpose: 'presentation', now: Date.now() }), /vp_trust_adapter_invalid/);

  const confused = new LocalRootTrustCredentialVerifier({
    async verify() {
      return {
        valid: true, signature: 'valid', issuerAuthorization: 'unknown', status: 'active',
        type: 'OANInfrastructureAuthorizationCredential', issuer: rootDid, subject: nodeDid,
      } as const;
    },
  }, rootDid, {
    async verifyInfrastructureAuthorization() {
      return { active: true, current: true, governanceVersion: '7', claims };
    },
  });
  await assert.rejects(() => confused.verify({
    id: 'urn:uuid:issuer-credential', issuer: rootDid, credentialSubject: { id: nodeDid },
  }, { purpose: 'presentation', now: Date.now() }), /vp_trust_adapter_invalid/);
  await assert.rejects(() => verifyClaims({
    ...claims,
    authorizedCredentialTypes: ['OANQualificationCredential', 'OANAuditResultCredential'],
  }), /vp_trust_adapter_invalid/);
  await assert.rejects(() => verifyClaims({
    ...claims,
    credentialStatusEndpoint: 'https://ISSUER.example/credentials/status',
  }), /vp_trust_adapter_invalid/);
  await assert.rejects(() => verifyClaims({
    ...claims,
    didDocumentStableHash: `sha256:${'A'.repeat(64)}`,
  }), /vp_trust_adapter_invalid/);
});

test('step2 PostgreSQL store atomically consumes one challenge across two runtime stores', async () => {
  const harness = await createPresentationHarness();
  const db = newDb({ autoCreateForeignKeyIndices: true, noAstCoverageCheck: true });
  db.public.registerFunction({
    name: 'pg_advisory_xact_lock', args: [DataType.integer], returns: DataType.integer,
    implementation: () => 1,
  });
  const adapter = db.adapters.createPg();
  const pool = new adapter.Pool() as unknown as Pool;
  const key = randomBytes(32);
  const firstStore = await PostgresPresentationStateStore.fromPool(pool, key);
  const secondStore = await PostgresPresentationStateStore.fromPool(pool, key);
  try {
    const first = binding('request-1', 'challenge-1');
    await firstStore.saveRequest(first, signed('request-1'));
    const otherTenant = {
      ...binding('request-tenant-b', 'challenge-tenant-b'),
      caller: { callerId: first.caller.callerId, tenantId: 'tenant-b' },
      idempotencyKey: first.idempotencyKey,
    };
    await secondStore.saveRequest(otherTenant, signed(otherTenant.requestId));
    assert.equal((await firstStore.loadRequestByIdempotency(
      first.caller.callerId, first.caller.tenantId, first.idempotencyKey!,
    ))?.binding.requestId, first.requestId);
    assert.equal((await secondStore.loadRequestByIdempotency(
      otherTenant.caller.callerId, otherTenant.caller.tenantId, otherTenant.idempotencyKey!,
    ))?.binding.requestId, otherTenant.requestId);
    const receipt = verificationReceipt(first, 'receipt-1', 'sha256:' + '1'.repeat(64));
    const outcomes = await Promise.allSettled([
      firstStore.consumeChallengeAndSaveReceipt(first.requestId, first, Date.now(), 'presentation-1', receipt.result.presentationDigest, receipt),
      secondStore.consumeChallengeAndSaveReceipt(first.requestId, first, Date.now(), 'presentation-1', receipt.result.presentationDigest, receipt),
    ]);
    assert.equal(outcomes.filter(value => value.status === 'fulfilled').length, 1);
    assert.equal(outcomes.filter(value => value.status === 'rejected').length, 1);
    assert.equal((await firstStore.loadReceipt('receipt-1'))?.receiptId, 'receipt-1');
    const raw = await signedCredential({
      issuer: harness.issuerIdentity, subject: harness.holderIdentity.did,
      extraClaims: { version: 1 },
    });
    const firstCredentials = new RuntimeCredentialStore(
      firstStore, harness.credentialVerifier, harness.holderAudit,
    );
    const secondCredentials = new RuntimeCredentialStore(
      secondStore, harness.credentialVerifier, harness.holderAudit,
    );
    const imported = await Promise.all([
      firstCredentials.importCredential({
        rawJson: raw, mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
      }),
      secondCredentials.importCredential({
        rawJson: raw, mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
      }),
    ]);
    assert.equal(imported[0]?.id, imported[1]?.id);
    assert.equal((await firstStore.listCredentialMetadata()).length, 1);
  } finally {
    await firstStore.close();
    await secondStore.close();
    await pool.end();
    harness.verifierState.close();
    harness.holderState.close();
  }
});

function binding(requestId: string, challenge: string): StoredPresentationRequestBinding {
  return {
    requestId, caller: { callerId: 'root', tenantId: 'infrastructure' }, identityRef: 'root',
    peerDid: 'did:oan:TEST:node', purpose: 'infrastructure-node-admission', protocol: 'oan-infrastructure-admission',
    protocolVersion: '1.0', operation: 'infrastructure.admission.establish', sessionId: 'session-1',
    requestDigest: 'sha256:' + 'a'.repeat(64), challengeHash: 'sha256:' + challenge.padEnd(64, '0').slice(0, 64),
    expiresAt: Date.now() + 60_000, idempotencyKey: `idempotency-${requestId}`,
    creationDigest: 'sha256:' + 'b'.repeat(64), cryptosuite: 'eddsa-jcs-2022',
    policyVersion: 'infrastructure-v1',
  };
}

function signed(requestId: string): any {
  return { request: { requestId }, signature: { cryptosuite: 'eddsa-jcs-2022' } };
}

function verificationReceipt(
  value: StoredPresentationRequestBinding, receiptId: string, digest: string,
): PersistedVerificationReceipt {
  return {
    receiptId, binding: value, result: {
      schemaVersion: '1', contractDigest: 'sha256:' + 'c'.repeat(64), decision: 'allow', errorCode: null,
      representation: 'json-ld-data-integrity', cryptosuite: 'eddsa-jcs-2022',
      mediaType: 'application/vp', verifierVersion: 'test', caller: 'root', tenant: 'infrastructure',
      holder: value.peerDid, verifier: 'did:oan:TEST:root', requestId: value.requestId,
      sessionId: value.sessionId, operation: value.operation, presentationDigest: digest,
      presentation: { structure: 'valid', holderProof: 'valid', requestBinding: 'valid', replay: 'fresh' },
      verification: { structure: 'valid', holderProof: 'valid', credentialProofs: 'valid' },
      validation: { requestBinding: 'valid', replay: 'fresh', credentialStatus: 'valid', issuerAuthorization: 'valid', governance: 'valid', policy: 'valid' },
      credentials: [], governance: { state: 'active', freshness: 'current' },
      effectiveClaims: { subjectDid: value.peerDid, credentialTypes: [] }, receiptId,
      verifiedAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 60_000).toISOString(),
    },
  };
}
