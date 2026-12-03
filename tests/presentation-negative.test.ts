// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import test from 'node:test';
import assert from 'node:assert/strict';
import { rmSync } from 'node:fs';
import { createVerifiablePresentation, signVerifiablePresentation } from '@openagenet/oan-sdk-ts';
import { createPresentationHarness, requestRequirements, signedCredential } from './presentation-test-helpers.js';

test('S2: valid holder proof cannot hide a damaged internal VC and failure does not consume challenge', async () => {
  const harness = await createPresentationHarness();
  try {
    const raw = await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did });
    await harness.holderCredentialStore.importCredential({
      rawJson: raw, mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    const signedRequest = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const valid = await harness.builder.create({ context: harness.holderContext, signedRequest });
    const damagedCredential = structuredClone(valid.presentation.verifiableCredential[0]!);
    (damagedCredential.proof as Record<string, unknown>).proofValue = `z${'1'.repeat(87)}`;
    const holderSigner = await harness.holderKeys.resolve('holder-key', 'presentation');
    const damagedPresentation = await createVerifiablePresentation({
      id: valid.presentation.id, request: signedRequest.request,
      holder: harness.holderIdentity.did, credentials: [damagedCredential],
      createdAt: valid.presentation.presentationContext.createdAt, signer: holderSigner,
    });
    await assert.rejects(harness.verifier.verify({
      context: harness.verifierContext, presentation: damagedPresentation,
      requestId: signedRequest.request.requestId,
    }), /vp_credential_invalid/);
    const result = await harness.verifier.verify({
      context: harness.verifierContext, presentation: valid.presentation,
      requestId: signedRequest.request.requestId,
    });
    assert.equal(result.decision, 'allow');
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: revoked VC is reported as revoked and cannot consume a valid request', async () => {
  const harness = await createPresentationHarness();
  try {
    const activeRaw = await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did });
    await harness.holderCredentialStore.importCredential({
      rawJson: activeRaw, mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    const signedRequest = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const valid = await harness.builder.create({ context: harness.holderContext, signedRequest });
    const revokedCredential = JSON.parse(await signedCredential({
      issuer: harness.issuerIdentity, subject: harness.holderIdentity.did, status: 'revoked',
    }));
    const holderSigner = await harness.holderKeys.resolve('holder-key', 'presentation');
    const revokedPresentation = await createVerifiablePresentation({
      id: valid.presentation.id, request: signedRequest.request,
      holder: harness.holderIdentity.did, credentials: [revokedCredential],
      createdAt: valid.presentation.presentationContext.createdAt, signer: holderSigner,
    });
    await assert.rejects(harness.verifier.verify({
      context: harness.verifierContext, presentation: revokedPresentation,
      requestId: signedRequest.request.requestId,
    }), /vp_credential_revoked/);
    assert.equal((await harness.verifier.verify({
      context: harness.verifierContext, presentation: valid.presentation,
      requestId: signedRequest.request.requestId,
    })).decision, 'allow');
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: a trust verifier invalidates a remotely revoked VC with the lifecycle reason', async () => {
  const harness = await createPresentationHarness();
  try {
    await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did }),
      mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    const signedRequest = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const presentation = await harness.builder.create({ context: harness.holderContext, signedRequest });
    harness.credentialVerifier.setStatus('revoked');
    harness.credentialVerifier.setValid(false);
    await assert.rejects(harness.verifier.verify({
      context: harness.verifierContext, presentation: presentation.presentation,
      requestId: signedRequest.request.requestId,
    }), /vp_credential_revoked/);
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: credential rejection priority remains deterministic when several checks fail', async () => {
  const cases = [
    { name: 'signature', signature: 'invalid', issuer: 'invalid', status: 'revoked', governance: { state: 'revoked', freshness: 'stale' }, valid: false, expected: 'vp_credential_invalid' },
    { name: 'issuer', signature: 'valid', issuer: 'invalid', status: 'revoked', governance: { state: 'revoked', freshness: 'stale' }, valid: false, expected: 'vp_issuer_untrusted' },
    { name: 'revoked', signature: 'valid', issuer: 'valid', status: 'revoked', governance: { state: 'revoked', freshness: 'stale' }, valid: false, expected: 'vp_credential_revoked' },
    { name: 'expired', signature: 'valid', issuer: 'valid', status: 'expired', governance: { state: 'revoked', freshness: 'stale' }, valid: false, expected: 'vp_credential_expired' },
    { name: 'unknown', signature: 'valid', issuer: 'valid', status: 'unknown', governance: { state: 'revoked', freshness: 'stale' }, valid: false, expected: 'vp_credential_status_unknown' },
    { name: 'governance', signature: 'valid', issuer: 'valid', status: 'active', governance: { state: 'revoked', freshness: 'stale' }, valid: false, expected: 'vp_governance_rejected' },
    { name: 'generic validity', signature: 'valid', issuer: 'valid', status: 'active', governance: { state: 'active', freshness: 'current' }, valid: false, expected: 'vp_credential_invalid' },
  ] as const;
  for (const item of cases) {
    const harness = await createPresentationHarness();
    try {
      await harness.holderCredentialStore.importCredential({
        rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did }),
        mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
      });
      const signedRequest = await harness.verifierRequestManager.create({
        context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
      });
      const presentation = await harness.builder.create({ context: harness.holderContext, signedRequest });
      harness.credentialVerifier.setSignature(item.signature);
      harness.credentialVerifier.setIssuerAuthorization(item.issuer);
      harness.credentialVerifier.setStatus(item.status);
      harness.credentialVerifier.setGovernance(item.governance);
      harness.credentialVerifier.setValid(item.valid);
      await assert.rejects(harness.verifier.verify({
        context: harness.verifierContext, presentation: presentation.presentation,
        requestId: signedRequest.request.requestId,
      }), new RegExp(item.expected), item.name);
    } finally {
      harness.verifierState.close(); harness.holderState.close();
      rmSync(harness.directory, { recursive: true, force: true });
    }
  }
});

test('S2: issuer authorization and unavailable status fail closed without consuming the request', async () => {
  const harness = await createPresentationHarness();
  try {
    await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did }),
      mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });

    const issuerRequest = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const issuerPresentation = await harness.builder.create({ context: harness.holderContext, signedRequest: issuerRequest });
    harness.credentialVerifier.setIssuerAuthorization('invalid');
    await assert.rejects(harness.verifier.verify({
      context: harness.verifierContext, presentation: issuerPresentation.presentation,
      requestId: issuerRequest.request.requestId,
    }), /vp_issuer_untrusted/);
    harness.credentialVerifier.setIssuerAuthorization();
    assert.equal((await harness.verifier.verify({
      context: harness.verifierContext, presentation: issuerPresentation.presentation,
      requestId: issuerRequest.request.requestId,
    })).decision, 'allow');

    const statusRequest = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const statusPresentation = await harness.builder.create({ context: harness.holderContext, signedRequest: statusRequest });
    harness.credentialVerifier.setStatus('unknown');
    await assert.rejects(harness.verifier.verify({
      context: harness.verifierContext, presentation: statusPresentation.presentation,
      requestId: statusRequest.request.requestId,
    }), /vp_credential_status_unknown/);
    harness.credentialVerifier.setStatus();
    assert.equal((await harness.verifier.verify({
      context: harness.verifierContext, presentation: statusPresentation.presentation,
      requestId: statusRequest.request.requestId,
    })).decision, 'allow');
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: expired or excessively future-dated VP is rejected without consuming the request', async () => {
  const harness = await createPresentationHarness();
  try {
    await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did }),
      mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    const signedRequest = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const valid = await harness.builder.create({ context: harness.holderContext, signedRequest });
    const signer = await harness.holderKeys.resolve('holder-key', 'presentation');

    const expiring = structuredClone(valid.presentation);
    delete expiring.proof;
    expiring.presentationContext.expiresAt = new Date(Date.now() + 25).toISOString();
    const expired = await signVerifiablePresentation({
      presentation: expiring, request: signedRequest.request, signer,
      created: expiring.presentationContext.createdAt,
    });
    await new Promise(resolve => setTimeout(resolve, 40));
    await assert.rejects(harness.verifier.verify({
      context: harness.verifierContext, presentation: expired, requestId: signedRequest.request.requestId,
    }), /vp_request_expired/);

    const future = structuredClone(valid.presentation);
    delete future.proof;
    future.presentationContext.createdAt = new Date(Date.now() + 40_000).toISOString();
    const futureDated = await signVerifiablePresentation({
      presentation: future, request: signedRequest.request, signer,
      created: future.presentationContext.createdAt,
    });
    await assert.rejects(harness.verifier.verify({
      context: harness.verifierContext, presentation: futureDated, requestId: signedRequest.request.requestId,
    }), /vp_request_expired/);

    assert.equal((await harness.verifier.verify({
      context: harness.verifierContext, presentation: valid.presentation,
      requestId: signedRequest.request.requestId,
    })).decision, 'allow');
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: malformed VP is rejected before holder key or credential resolution', async () => {
  const harness = await createPresentationHarness();
  try {
    await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did }),
      mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    const signedRequest = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const valid = await harness.builder.create({ context: harness.holderContext, signedRequest });
    const malformed = structuredClone(valid.presentation);
    malformed['@context'] = ['https://attacker.invalid/context'] as never;
    await assert.rejects(harness.verifier.verify({
      context: harness.verifierContext, presentation: malformed, requestId: signedRequest.request.requestId,
    }), /vp_profile_unsupported/);
    assert.equal(harness.holderKeysResolver.calls, 0);
    assert.equal((await harness.verifier.verify({
      context: harness.verifierContext, presentation: valid.presentation,
      requestId: signedRequest.request.requestId,
    })).decision, 'allow');
    assert.equal(harness.holderKeysResolver.calls, 1);
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: a signed-request domain outside the OAN verifier domain is rejected locally', async () => {
  const harness = await createPresentationHarness();
  try {
    const signedRequest = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const altered = structuredClone(signedRequest);
    altered.request.domain = 'https://other-service.invalid';
    await assert.rejects(
      harness.holderRequestManager.verify(harness.holderContext, altered), /vp_audience_mismatch/,
    );
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: credential verifier outages use a stable fail-closed code without leaking backend errors', async () => {
  const harness = await createPresentationHarness();
  try {
    await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did }),
      mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    const signedRequest = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const valid = await harness.builder.create({ context: harness.holderContext, signedRequest });
    harness.credentialVerifier.setFailure(new Error('https://secret-status-host.invalid/token=secret'));
    await assert.rejects(harness.verifier.verify({
      context: harness.verifierContext, presentation: valid.presentation,
      requestId: signedRequest.request.requestId,
    }), /vp_credential_status_unknown/);
    assert.equal(JSON.stringify(harness.verifierAudit.list()).includes('secret-status-host'), false);
    harness.credentialVerifier.setFailure();
    assert.equal((await harness.verifier.verify({
      context: harness.verifierContext, presentation: valid.presentation,
      requestId: signedRequest.request.requestId,
    })).decision, 'allow');
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: expired VC and holder-subject mismatch are rejected without consuming the valid request', async () => {
  const harness = await createPresentationHarness();
  try {
    await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did }),
      mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    const signedRequest = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const valid = await harness.builder.create({ context: harness.holderContext, signedRequest });
    const signer = await harness.holderKeys.resolve('holder-key', 'presentation');

    const expiredCredential = JSON.parse(await signedCredential({
      issuer: harness.issuerIdentity, subject: harness.holderIdentity.did,
      validUntil: new Date(Date.now() - 1_000).toISOString(),
    }));
    const expiredPresentation = await createVerifiablePresentation({
      id: valid.presentation.id, request: signedRequest.request, holder: harness.holderIdentity.did,
      credentials: [expiredCredential], createdAt: valid.presentation.presentationContext.createdAt, signer,
    });
    await assert.rejects(harness.verifier.verify({
      context: harness.verifierContext, presentation: expiredPresentation,
      requestId: signedRequest.request.requestId,
    }), /vp_credential_expired/);

    const foreignSubjectCredential = JSON.parse(await signedCredential({
      issuer: harness.issuerIdentity, subject: 'did:oan:foreign-subject',
    }));
    const foreignSubjectPresentation = await createVerifiablePresentation({
      id: valid.presentation.id, request: signedRequest.request, holder: harness.holderIdentity.did,
      credentials: [foreignSubjectCredential], createdAt: valid.presentation.presentationContext.createdAt, signer,
    });
    await assert.rejects(harness.verifier.verify({
      context: harness.verifierContext, presentation: foreignSubjectPresentation,
      requestId: signedRequest.request.requestId,
    }), /vp_holder_relationship_invalid/);
    assert.equal((await harness.verifier.verify({
      context: harness.verifierContext, presentation: valid.presentation,
      requestId: signedRequest.request.requestId,
    })).decision, 'allow');
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: request tampering and unresolved holder key versions fail with stable errors', async () => {
  const harness = await createPresentationHarness();
  try {
    const signedRequest = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const tampered = structuredClone(signedRequest);
    tampered.request.challenge = `${tampered.request.challenge}x`;
    await assert.rejects(
      harness.holderRequestManager.verify(harness.holderContext, tampered), /vp_request_signature_invalid/,
    );
    const wrongAudience = structuredClone(signedRequest);
    wrongAudience.request.audience = 'did:oan:other-holder';
    const resolverCalls = harness.requestKeys.calls;
    await assert.rejects(
      harness.holderRequestManager.verify(harness.holderContext, wrongAudience), /vp_audience_mismatch/,
    );
    assert.equal(harness.requestKeys.calls, resolverCalls);

    await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did }),
      mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    const valid = await harness.builder.create({ context: harness.holderContext, signedRequest });
    harness.holderKeysResolver.failure = new Error('private_resolver_detail');
    await assert.rejects(harness.verifier.verify({
      context: harness.verifierContext, presentation: valid.presentation,
      requestId: signedRequest.request.requestId,
    }), /vp_holder_key_version_unknown/);
    assert.equal(JSON.stringify(harness.verifierAudit.list()).includes('private_resolver_detail'), false);
    harness.holderKeysResolver.failure = undefined;
    assert.equal((await harness.verifier.verify({
      context: harness.verifierContext, presentation: valid.presentation,
      requestId: signedRequest.request.requestId,
    })).decision, 'allow');
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});
