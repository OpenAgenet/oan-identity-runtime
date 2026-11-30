// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import assert from 'node:assert/strict';
import test from 'node:test';
import {
  assertSignerBinding,
  createPresentationHandler,
  PRESENTATION_HOST_FACTORY_VERSION,
} from '../src/index.js';
import { createPresentationHarness } from './presentation-test-helpers.js';

test('official presentation factory assembles actual capabilities and bounded self-check', async () => {
  const harness = await createPresentationHarness();
  try {
    const handler = await createPresentationHandler({
      factoryVersion: PRESENTATION_HOST_FACTORY_VERSION,
      dependencies: {
        catalog: harness.holderCatalog,
        keys: harness.holderKeys,
        sessions: harness.session,
        state: harness.holderState,
        credentialVerifier: harness.credentialVerifier,
        trustAdapter: { wrap: base => base },
        holderKeys: harness.holderKeysResolver,
        requestKeys: harness.requestKeys,
        holderRelationship: harness.holderRelationship,
        approval: harness.approval,
        policy: harness.policy,
        audit: harness.holderAudit,
      },
      trustedHostCallers: ['holder-host'],
      selfCheckIdentityRefs: ['holder'],
      trustedHostBindings: [{ callerId: 'holder-host', tenantId: 'tenant-a', identityRefs: ['holder'] }],
    });
    const capabilities = await handler({ callerId: 'holder-host', tenantId: 'tenant-a' }, {
      schemaVersion: '1', requestId: 'capabilities', operation: 'presentation.capabilities',
    });
    assert.equal(capabilities.decision, 'allow');
    assert.deepEqual((capabilities.result as any).store, {
      kind: 'sqlite', shared: false, transactional: true,
    });
    assert.deepEqual((capabilities.result as any).cryptosuites, ['eddsa-jcs-2022']);
    assert.match((capabilities.result as any).contractDigest, /^sha256:[0-9a-f]{64}$/);
    assert.equal((capabilities.result as any).contexts[0].url, 'https://www.openagenet.xyz/ns/credentials');
    assert.deepEqual((capabilities.result as any).mediaTypes, ['application/vc', 'application/vp']);
    assert.deepEqual((capabilities.result as any).representations, ['json-ld-data-integrity']);
    assert.equal((capabilities.result as any).operations.includes('identity.self-check'), true);
    const checked = await handler({ callerId: 'holder-host', tenantId: 'tenant-a' }, {
      schemaVersion: '1', requestId: 'self-check', operation: 'identity.self-check',
      input: { identityRef: 'holder' },
    });
    assert.equal(checked.decision, 'allow');
    assert.equal((checked.result as any).keyAvailable, true);
    assert.equal(JSON.stringify(checked).includes('keyRef'), false);
    assert.equal(JSON.stringify(checked).includes('privateKey'), false);
    const denied = await handler({ callerId: 'holder-host', tenantId: 'tenant-b' }, {
      schemaVersion: '1', requestId: 'wrong-tenant', operation: 'identity.self-check',
      input: { identityRef: 'holder' },
    });
    assert.equal(denied.decision, 'deny');
    assert.equal(JSON.stringify(denied).includes(String(harness.holderIdentity.privateKeyJwk.d)), false);
  } finally {
    harness.verifierState.close();
    harness.holderState.close();
  }
});

test('official presentation factory advertises self-check only when configured', async () => {
  const harness = await createPresentationHarness();
  try {
    const handler = await createPresentationHandler({
      factoryVersion: PRESENTATION_HOST_FACTORY_VERSION,
      dependencies: {
        catalog: harness.holderCatalog,
        keys: harness.holderKeys,
        sessions: harness.session,
        state: harness.holderState,
        credentialVerifier: harness.credentialVerifier,
        trustAdapter: { wrap: base => base },
        holderKeys: harness.holderKeysResolver,
        requestKeys: harness.requestKeys,
        holderRelationship: harness.holderRelationship,
        approval: harness.approval,
        policy: harness.policy,
        audit: harness.holderAudit,
      },
      trustedHostCallers: ['holder-host'],
    });
    const capabilities = await handler({ callerId: 'holder-host' }, {
      schemaVersion: '1', requestId: 'capabilities', operation: 'presentation.capabilities',
    });
    assert.equal((capabilities.result as any).operations.includes('identity.self-check'), false);
  } finally {
    harness.verifierState.close();
    harness.holderState.close();
  }
});

test('official presentation factory fails closed when a production dependency is missing', async () => {
  const harness = await createPresentationHarness();
  try {
    await assert.rejects(createPresentationHandler({
      factoryVersion: PRESENTATION_HOST_FACTORY_VERSION,
      dependencies: {
        catalog: harness.holderCatalog,
        keys: harness.holderKeys,
        sessions: harness.session,
        state: harness.holderState,
        credentialVerifier: harness.credentialVerifier,
        trustAdapter: undefined,
        holderKeys: harness.holderKeysResolver,
        requestKeys: harness.requestKeys,
        holderRelationship: harness.holderRelationship,
        approval: harness.approval,
        policy: harness.policy,
        audit: harness.holderAudit,
      } as any,
      trustedHostCallers: ['holder-host'],
    }), /vp_factory_dependency_missing/);
  } finally {
    harness.verifierState.close();
    harness.holderState.close();
  }
});

test('official presentation factory fails startup self-check for a key outside authentication', async () => {
  const harness = await createPresentationHarness();
  try {
    const catalog = {
      async get(identityRef: string) {
        const identity = await harness.holderCatalog.get(identityRef);
        return {
          ...identity,
          didDocument: { ...identity.didDocument, authentication: [] },
        };
      },
      async list() { return []; },
    };
    await assert.rejects(createPresentationHandler({
      factoryVersion: PRESENTATION_HOST_FACTORY_VERSION,
      dependencies: {
        catalog,
        keys: harness.holderKeys,
        sessions: harness.session,
        state: harness.holderState,
        credentialVerifier: harness.credentialVerifier,
        trustAdapter: { wrap: base => base },
        holderKeys: harness.holderKeysResolver,
        requestKeys: harness.requestKeys,
        holderRelationship: harness.holderRelationship,
        approval: harness.approval,
        policy: harness.policy,
        audit: harness.holderAudit,
      },
      trustedHostCallers: ['holder-host'],
      selfCheckIdentityRefs: ['holder'],
    }), /identity_key_binding_mismatch/);
  } finally {
    harness.verifierState.close();
    harness.holderState.close();
  }
});

test('presentation signer may use an authenticated multikey alias of the primary signing key', async () => {
  const harness = await createPresentationHarness();
  try {
    const identity = await harness.holderCatalog.get('holder');
    const primary = await harness.holderKeys.resolve('holder-key', 'presentation');
    const keyId = `${identity.did}#key-multikey`;
    identity.didDocument.verificationMethod ??= [];
    identity.didDocument.verificationMethod.push({
      id: keyId,
      type: 'Multikey',
      controller: identity.did,
      publicKeyMultibase: (await import('@openagenet/oan-sdk-ts')).ed25519PublicKeyMultibase(await primary.publicKey()),
    });
    identity.didDocument.authentication ??= [];
    identity.didDocument.authentication.push(keyId);
    await assertSignerBinding(identity, {
      algorithm: primary.algorithm,
      keyId,
      publicKey: () => primary.publicKey(),
      signPreparedInput: input => primary.signPreparedInput(input),
    });
  } finally {
    harness.verifierState.close();
    harness.holderState.close();
  }
});
