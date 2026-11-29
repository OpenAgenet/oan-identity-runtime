// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import test from 'node:test';
import assert from 'node:assert/strict';
import { rmSync } from 'node:fs';
import { oanNativeCredentialEnvelopeAdapter, presentationRequestDigest } from '@openagenet/oan-sdk-ts';
import { PresentationBuilder, PresentationVerifier } from '../src/index.js';
import { createPresentationHarness, requestRequirements, signedCredential } from './presentation-test-helpers.js';

test('S2: two runtimes complete request, minimal selection, signing, verification and bound receipt', async () => {
  const harness = await createPresentationHarness();
  try {
    const verbose = await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did, extraClaims: { profile: { name: 'holder', region: 'test' } } }),
      mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    const minimal = await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did }),
      mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    assert(minimal.claimCount < verbose.claimCount);
    const signedRequest = await harness.verifierRequestManager.create({
      context: harness.verifierContext,
      requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const created = await harness.builder.create({ context: harness.holderContext, signedRequest });
    assert.deepEqual(created.receipt.credentialDigests, [minimal.digest]);
    assert.equal(created.presentation.verifiableCredential.length, 1);
    assert.equal('d' in await harness.holderKeys.resolve('holder-key', 'presentation').then(signer => signer.publicKey()), false);

    const result = await harness.verifier.verify({
      context: harness.verifierContext, presentation: created.presentation,
      requestId: signedRequest.request.requestId,
    });
    assert.equal(result.decision, 'allow');
    assert.equal(result.presentation.holderProof, 'valid');
    assert.equal(result.credentials[0]?.signature, 'valid');
    assert.equal(result.credentials[0]?.status, 'active');
    assert.equal(result.governance.state, 'not_checked');
    const inspected = await harness.receipts.inspect(
      result.receiptId, harness.verifierContext, await presentationRequestDigest(signedRequest.request),
    );
    assert.equal(inspected.presentationDigest, result.presentationDigest);
    await assert.rejects(harness.receipts.inspect(
      result.receiptId,
      { ...harness.verifierContext, caller: { ...harness.verifierContext.caller, tenantId: 'tenant-b' } },
      await presentationRequestDigest(signedRequest.request),
    ), /vp_receipt_binding_mismatch/);
    await assert.rejects(harness.receipts.inspect(
      result.receiptId, harness.verifierContext, 'sha256:not-the-bound-request',
    ), /vp_receipt_binding_mismatch/);
    await assert.rejects(harness.receipts.inspect(
      result.receiptId, { ...harness.verifierContext, protocolVersion: '2.0' },
      await presentationRequestDigest(signedRequest.request),
    ), /vp_receipt_binding_mismatch/);
    const logs = JSON.stringify([...harness.verifierAudit.list(), ...harness.holderAudit.list()]);
    assert.equal(logs.includes(signedRequest.request.challenge), false);
    assert.equal(logs.includes(created.presentation.proof?.proofValue ?? 'missing-proof'), false);
    assert.equal(logs.includes(JSON.stringify(created.presentation.verifiableCredential[0])), false);
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: OAN native credential is enveloped for transport and unwrapped before full verification', async () => {
  const harness = await createPresentationHarness();
  try {
    await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did, nativeRepresentation: true }),
      mediaType: 'application/json', disclosure: 'public', identityRef: 'holder',
    });
    const builder = new PresentationBuilder({
      catalog: harness.holderCatalog, keys: harness.holderKeys, sessions: harness.session,
      credentials: harness.holderCredentialStore, requests: harness.holderRequestManager,
      policy: harness.policy, approval: harness.approval, holderRelationship: harness.holderRelationship,
      representationAdapter: oanNativeCredentialEnvelopeAdapter, audit: harness.holderAudit,
    });
    const signedRequest = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const created = await builder.create({ context: harness.holderContext, signedRequest });
    assert.deepEqual(created.presentation.verifiableCredential[0]?.type, ['EnvelopedVerifiableCredential']);
    assert.match(String(created.presentation.verifiableCredential[0]?.id), /^data:application\/oan-vc\+json;base64,/);
    const result = await harness.verifier.verify({
      context: harness.verifierContext, presentation: created.presentation,
      requestId: signedRequest.request.requestId,
    });
    assert.equal(result.decision, 'allow');
    assert.equal(result.credentials[0]?.type, 'ExampleCredential');
    assert.equal(result.credentials[0]?.subject, harness.holderIdentity.did);
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: concurrent verification consumes a challenge exactly once', async () => {
  const harness = await createPresentationHarness();
  try {
    await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did }),
      mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    const signedRequest = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const { presentation } = await harness.builder.create({ context: harness.holderContext, signedRequest });
    const attempts = await Promise.allSettled([
      harness.verifier.verify({ context: harness.verifierContext, presentation, requestId: signedRequest.request.requestId }),
      harness.verifier.verify({ context: harness.verifierContext, presentation, requestId: signedRequest.request.requestId }),
    ]);
    assert.equal(attempts.filter(item => item.status === 'fulfilled').length, 1);
    const rejected = attempts.find(item => item.status === 'rejected') as PromiseRejectedResult;
    assert.match(String(rejected.reason), /vp_replay_detected/);
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: tenant, session and request mismatches fail before challenge consumption', async () => {
  const harness = await createPresentationHarness();
  try {
    await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did }),
      mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    const signedRequest = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const { presentation } = await harness.builder.create({ context: harness.holderContext, signedRequest });
    const mismatchedContexts = [
      { ...harness.verifierContext, caller: { ...harness.verifierContext.caller, callerId: 'other-caller' } },
      { ...harness.verifierContext, caller: { ...harness.verifierContext.caller, tenantId: 'tenant-b' } },
      { ...harness.verifierContext, identityRef: 'other-identity' },
      { ...harness.verifierContext, peerDid: 'did:oan:other-peer' },
      { ...harness.verifierContext, purpose: 'other-purpose' },
      { ...harness.verifierContext, protocol: 'mcp' as const },
      { ...harness.verifierContext, protocolVersion: '2.0' },
      { ...harness.verifierContext, operation: 'GET /other' },
      { ...harness.verifierContext, sessionId: 'other-session' },
    ];
    for (const context of mismatchedContexts) {
      await assert.rejects(harness.verifier.verify({
        context, presentation, requestId: signedRequest.request.requestId,
      }), /vp_request_binding_mismatch/);
    }
    const result = await harness.verifier.verify({
      context: harness.verifierContext, presentation, requestId: signedRequest.request.requestId,
    });
    assert.equal(result.decision, 'allow');
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: secondary audit failure cannot reverse an atomically committed verification', async () => {
  const harness = await createPresentationHarness();
  try {
    await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did }),
      mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    const signedRequest = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const { presentation } = await harness.builder.create({ context: harness.holderContext, signedRequest });
    const verifier = new PresentationVerifier({
      catalog: harness.verifierCatalog, sessions: harness.session, state: harness.verifierState,
      policy: harness.policy, credentials: harness.credentialVerifier,
      holderKeys: harness.holderKeysResolver, holderRelationship: harness.holderRelationship,
      audit: { async append() { throw new Error('audit_backend_secret'); } },
    });
    const result = await verifier.verify({
      context: harness.verifierContext, presentation, requestId: signedRequest.request.requestId,
    });
    assert.equal(result.decision, 'allow');
    assert(await harness.verifierState.loadReceipt(result.receiptId));
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S3: holder relationship verifier receives the complete execution and credential scope', async () => {
  const harness = await createPresentationHarness();
  try {
    await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did }),
      mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    const signedRequest = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const { presentation } = await harness.builder.create({ context: harness.holderContext, signedRequest });
    let observed: Record<string, unknown> | undefined;
    const verifier = new PresentationVerifier({
      catalog: harness.verifierCatalog, sessions: harness.session, state: harness.verifierState,
      policy: harness.policy, credentials: harness.credentialVerifier, holderKeys: harness.holderKeysResolver,
      holderRelationship: { async verify(input) { observed = structuredClone(input) as unknown as Record<string, unknown>; return true; } },
      audit: harness.verifierAudit,
    });
    const result = await verifier.verify({
      context: harness.verifierContext, presentation, requestId: signedRequest.request.requestId,
    });
    assert.equal(result.decision, 'allow');
    assert.equal(observed?.operation, harness.verifierContext.operation);
    assert.equal(observed?.verifier, harness.verifierIdentity.did);
    assert.equal((observed?.presentationCredentials as unknown[])?.length, 1);
    assert.equal(observed?.purpose, harness.verifierContext.purpose);
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});
