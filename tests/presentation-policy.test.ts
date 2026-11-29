// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import test from 'node:test';
import assert from 'node:assert/strict';
import { rmSync } from 'node:fs';
import { createPresentationHarness, requestRequirements, signedCredential } from './presentation-test-helpers.js';
import { FixedWindowPresentationRateLimiter, PresentationRuntime } from '../src/index.js';

test('S2: restricted credential requires explicit approval and denial does not produce a VP', async () => {
  const harness = await createPresentationHarness();
  try {
    await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did }),
      mediaType: 'application/vc+ld+json', disclosure: 'restricted', identityRef: 'holder',
    });
    const signedRequest = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    harness.approval.allowed = false;
    await assert.rejects(
      harness.builder.create({ context: harness.holderContext, signedRequest }),
      /vp_consent_required/,
    );
    assert.equal(harness.approval.calls, 1);
    assert.equal('rawJson' in harness.approval.seen![0]!, false);
    assert.equal('credential' in harness.approval.seen![0]!, false);
    assert.equal('challenge' in harness.approval.seenRequest!, false);
    harness.approval.failure = new Error('approval_backend_secret');
    await assert.rejects(
      harness.builder.create({ context: harness.holderContext, signedRequest }), /vp_consent_required/,
    );
    harness.approval.failure = undefined;
    harness.approval.allowed = true;
    const created = await harness.builder.create({ context: harness.holderContext, signedRequest });
    assert(created.presentation.proof?.proofValue.startsWith('z'));
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: unknown or excessive credential requests are denied before signing', async () => {
  const harness = await createPresentationHarness();
  try {
    await assert.rejects(harness.verifierRequestManager.create({
      context: harness.verifierContext,
      requiredCredentials: [{ type: 'UnknownCredential', trustedIssuers: [], requiredClaims: ['/credentialSubject/secret'] }],
    }), /vp_policy_denied/);
    assert.equal((await harness.verifierState.deleteExpired(Date.now() + 120_000)), 0);
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: credentials are isolated by local identity reference before holder selection', async () => {
  const harness = await createPresentationHarness();
  try {
    await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did }),
      mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'another-local-identity',
    });
    const signedRequest = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    await assert.rejects(
      harness.builder.create({ context: harness.holderContext, signedRequest }), /vp_credential_missing/,
    );
    await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did }),
      mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    assert((await harness.builder.create({ context: harness.holderContext, signedRequest })).presentation.proof);
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: advertised Runtime presentation limit is enforced before holder signing', async () => {
  const harness = await createPresentationHarness();
  try {
    await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({
        issuer: harness.issuerIdentity, subject: harness.holderIdentity.did,
        extraClaims: { largeButValidClaim: Array.from({ length: 30 }, () => 'x'.repeat(7_000)) },
      }),
      mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    const signedRequest = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    await assert.rejects(
      harness.builder.create({ context: harness.holderContext, signedRequest }), /vp_too_large/,
    );
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: versioned runtime facade reports capabilities and refuses unknown versions and untrusted imports', async () => {
  const harness = await createPresentationHarness();
  try {
    const capability = await harness.runtime.dispatch({ callerId: 'holder-host', tenantId: 'tenant-a' }, {
      schemaVersion: '1', requestId: 'capability-1', operation: 'presentation.capabilities',
    });
    assert.equal(capability.decision, 'allow');
    assert.deepEqual((capability.result as { profiles: string[] }).profiles, ['oan-vp']);
    assert.equal((capability.result as { operations: string[] }).operations.includes('presentation.capabilities'), true);
    const unsupported = await harness.runtime.dispatch({ callerId: 'holder-host' }, {
      schemaVersion: '2', requestId: 'bad-version', operation: 'presentation.capabilities',
    });
    assert.equal(unsupported.decision, 'deny');
    assert.equal(unsupported.errorCode, 'vp_profile_unsupported');
    const unknownOperation = await harness.runtime.dispatch({ callerId: 'holder-host', tenantId: 'tenant-a' }, {
      schemaVersion: '1', requestId: 'unknown-operation', operation: 'presentation.future-operation' as never,
    });
    assert.equal(unknownOperation.decision, 'unsupported');
    assert.equal(unknownOperation.errorCode, 'vp_profile_unsupported');
    const rawJson = await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did });
    const denied = await harness.runtime.dispatch({ callerId: 'untrusted', tenantId: 'tenant-a' }, {
      schemaVersion: '1', requestId: 'import-1', operation: 'credential.import',
      input: { rawJson, mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder' },
    });
    assert.equal(denied.decision, 'deny');
    assert.equal(denied.errorCode, 'vp_policy_denied');
    const largerCredential = await signedCredential({
      issuer: harness.issuerIdentity, subject: harness.holderIdentity.did,
      extraClaims: { values: Array.from({ length: 3 }, () => 'x'.repeat(2_000)) },
    });
    assert(largerCredential.length > 4_096);
    const imported = await harness.runtime.dispatch({ callerId: 'holder-host', tenantId: 'tenant-a' }, {
      schemaVersion: '1', requestId: 'import-large', operation: 'credential.import',
      input: { rawJson: largerCredential, mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder' },
    });
    assert.equal(imported.decision, 'allow');
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: Runtime exposes explicit atomic credential replacement without overloading import', async () => {
  const harness = await createPresentationHarness();
  const caller = { callerId: 'holder-host', tenantId: 'tenant-a' };
  try {
    const firstRaw = await signedCredential({
      issuer: harness.issuerIdentity, subject: harness.holderIdentity.did, extraClaims: { generation: 1 },
    });
    const first = await harness.runtime.dispatch(caller, {
      schemaVersion: '1', requestId: 'initial-import', operation: 'credential.import',
      input: { rawJson: firstRaw, mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder' },
    });
    assert.equal(first.decision, 'allow');
    const firstId = String((first.result as { id: string }).id);

    const ordinaryRaw = await signedCredential({
      issuer: harness.issuerIdentity, subject: harness.holderIdentity.did, extraClaims: { generation: 2 },
    });
    const ordinary = await harness.runtime.dispatch(caller, {
      schemaVersion: '1', requestId: 'ordinary-import', operation: 'credential.import',
      input: {
        rawJson: ordinaryRaw, mediaType: 'application/vc+ld+json', disclosure: 'public',
        identityRef: 'holder', replaceCredentialId: firstId,
      },
    });
    assert.equal(ordinary.decision, 'allow');
    assert(await harness.holderState.loadCredential(firstId));

    const replacementRaw = await signedCredential({
      issuer: harness.issuerIdentity, subject: harness.holderIdentity.did, extraClaims: { generation: 3 },
    });
    const replacement = await harness.runtime.dispatch(caller, {
      schemaVersion: '1', requestId: 'explicit-replace', operation: 'credential.replace',
      input: {
        rawJson: replacementRaw, mediaType: 'application/vc+ld+json', disclosure: 'public',
        identityRef: 'holder', replaceCredentialId: firstId,
      },
    });
    assert.equal(replacement.decision, 'allow');
    assert.equal(await harness.holderState.loadCredential(firstId), undefined);

    const current = await harness.holderState.listCredentialMetadata();
    const currentIds = current.map(value => value.id);
    const invalidReplacementRaw = await signedCredential({
      issuer: harness.issuerIdentity,
      subject: 'did:oan:Abc12:123456789ABCDEFGHJKLMNPQRSTUVWXY',
      extraClaims: { generation: 4 },
    });
    const rejected = await harness.runtime.dispatch(caller, {
      schemaVersion: '1', requestId: 'invalid-replace', operation: 'credential.replace',
      input: {
        rawJson: invalidReplacementRaw, mediaType: 'application/vc+ld+json', disclosure: 'public',
        identityRef: 'holder', replaceCredentialId: String((replacement.result as { id: string }).id),
      },
    });
    assert.equal(rejected.decision, 'deny');
    assert.deepEqual((await harness.holderState.listCredentialMetadata()).map(value => value.id), currentIds);
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: Runtime rate limiting is scoped and bounded by caller, tenant, peer and operation', async () => {
  const harness = await createPresentationHarness();
  let now = 1_000_000;
  try {
    const limiter = new FixedWindowPresentationRateLimiter({ limit: 1, windowMs: 1_000, maxKeys: 2, now: () => now });
    assert.equal(limiter.consume(harness.verifierContext, 'presentation.request.create'), true);
    assert.equal(limiter.consume(harness.verifierContext, 'presentation.request.create'), false);
    assert.equal(limiter.consume(
      { ...harness.verifierContext, caller: { ...harness.verifierContext.caller, tenantId: 'tenant-b' } },
      'presentation.request.create',
    ), true);
    now += 1_000;
    assert.equal(limiter.consume(harness.verifierContext, 'presentation.request.create'), true);
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: Runtime facade enforces request-creation rate limits before creating another challenge', async () => {
  const harness = await createPresentationHarness();
  try {
    const runtime = new PresentationRuntime({
      credentials: harness.holderCredentialStore, requests: harness.holderRequestManager,
      builder: harness.builder, verifier: harness.verifier, receipts: harness.receipts,
      trustedHostCallers: ['holder-host'],
      rateLimiter: new FixedWindowPresentationRateLimiter({ limit: 1, windowMs: 60_000 }),
    });
    const frame = {
      schemaVersion: '1', operation: 'presentation.request.create' as const,
      input: { context: harness.holderContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did) },
    };
    const first = await runtime.dispatch(harness.holderContext.caller, { ...frame, requestId: 'rate-1' });
    const second = await runtime.dispatch(harness.holderContext.caller, { ...frame, requestId: 'rate-2' });
    assert.equal(first.decision, 'allow');
    assert.equal(second.decision, 'deny');
    assert.equal(second.errorCode, 'vp_policy_denied');
    assert.equal((await harness.holderState.deleteExpired(Date.now() + 120_000)), 1);
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});
