// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import assert from 'node:assert/strict';
import test from 'node:test';
import { createAgentIdentity, createJwkOanSigner, createMldsa44OanSigner } from '@openagenet/oan-sdk-ts';
import { bindRegisteredActorPresentationIdentity,
  selectRegisteredActorPresentationMethod } from '../src/host/registered-actor.js';
import { assertSignerBinding, selectIdentityKey } from '../src/index.js';

test('registered actor binds the default VP signer to its authenticated Multikey alias', async () => {
  const identity = await createAgentIdentity('VP binding test actor', 'agent_service');
  const verificationMethodId = `${identity.did}#key-multikey`;
  const record = bindRegisteredActorPresentationIdentity({
    id: 'actor',
    did: identity.did,
    kind: 'resource',
    status: 'registered',
    verificationMethodId: identity.verificationMethodId,
    keyRef: 'actor-key',
    didDocument: identity.didDocument,
    evidenceRefs: [],
  }, verificationMethodId);
  const primarySigner = await createJwkOanSigner(identity.verificationMethodId, identity.privateKeyJwk);
  const presentationSigner = {
    ...primarySigner,
    keyId: verificationMethodId,
  };

  assert.deepEqual(selectIdentityKey(record, 'presentation'), {
    keyRef: 'actor-key',
    verificationMethodId,
  });
  assert.deepEqual(selectIdentityKey(record, 'presentation-request', 'eddsa-jcs-2022'), {
    keyRef: 'actor-key',
    verificationMethodId,
  });
  await assertSignerBinding(record, presentationSigner);
});

test('registered actor rejects a VP alias outside DID authentication relationships', async () => {
  const identity = await createAgentIdentity('VP invalid binding test actor', 'agent_service');
  const verificationMethodId = `${identity.did}#key-multikey`;
  const document = structuredClone(identity.didDocument);
  document.authentication = document.authentication?.filter(value => value !== verificationMethodId);

  assert.throws(() => bindRegisteredActorPresentationIdentity({
    id: 'actor',
    did: identity.did,
    kind: 'resource',
    status: 'registered',
    verificationMethodId: identity.verificationMethodId,
    keyRef: 'actor-key',
    didDocument: document,
    evidenceRefs: [],
  }, verificationMethodId), /runtime_actor_presentation_key_binding_invalid/);
});

test('registered actor binds an ML-DSA-44 presentation key independently from its registration key', async () => {
  const identity = await createAgentIdentity('VP ML-DSA binding test actor', 'agent_service');
  const verificationMethodId = `${identity.did}#key-mldsa44`;
  const document = structuredClone(identity.didDocument);
  document.verificationMethod ??= [];
  document.verificationMethod.push({
    id: verificationMethodId,
    type: 'Multikey',
    controller: identity.did,
    publicKeyMultibase: `u${'A'.repeat(1752)}`,
  });
  document.authentication = [...new Set([...(document.authentication ?? []), verificationMethodId])];
  document.assertionMethod = [...new Set([...(document.assertionMethod ?? []), verificationMethodId])];
  const record = bindRegisteredActorPresentationIdentity({
    id: 'actor',
    did: identity.did,
    kind: 'resource',
    status: 'registered',
    verificationMethodId: identity.verificationMethodId,
    keyRef: 'actor-key',
    didDocument: document,
    evidenceRefs: [],
  }, verificationMethodId, 'mldsa44-jcs-2024', 'actor-key-mldsa44');

  assert.deepEqual(selectIdentityKey(record, 'presentation', 'mldsa44-jcs-2024'), {
    keyRef: 'actor-key-mldsa44',
    verificationMethodId,
  });
  assert.throws(() => selectIdentityKey(record, 'presentation', 'eddsa-jcs-2022'), /identity_key_binding_mismatch/);
});

test('registered actor selects ML-DSA-44 by bound public key instead of a fixed method suffix', async () => {
  const identity = await createAgentIdentity('VP ML-DSA custom method test actor', 'agent_service');
  const verificationMethodId = `${identity.did}#post-quantum-presentation`;
  const seed = new Uint8Array(32).fill(92);
  const signer = await createMldsa44OanSigner(verificationMethodId, { async loadSeed() { return seed; } });
  const publicKeyMultibase = String((await signer.publicKey()).publicKeyMultibase);
  const document = structuredClone(identity.didDocument);
  document.verificationMethod ??= [];
  document.verificationMethod.push({
    id: verificationMethodId,
    type: 'Multikey',
    controller: identity.did,
    publicKeyMultibase,
  });
  document.authentication = [...new Set([...(document.authentication ?? []), verificationMethodId])];
  document.assertionMethod = [...new Set([...(document.assertionMethod ?? []), verificationMethodId])];

  assert.equal(selectRegisteredActorPresentationMethod(
    document,
    identity.did,
    publicKeyMultibase,
  ).id, verificationMethodId);
  seed.fill(0);
});

test('registered actor rejects ML-DSA-44 methods without an unambiguous usable relationship', async () => {
  const identity = await createAgentIdentity('VP ML-DSA invalid method test actor', 'agent_service');
  const verificationMethodId = `${identity.did}#post-quantum-presentation`;
  const seed = new Uint8Array(32).fill(93);
  const signer = await createMldsa44OanSigner(verificationMethodId, { async loadSeed() { return seed; } });
  const publicKeyMultibase = String((await signer.publicKey()).publicKeyMultibase);
  const baseDocument = structuredClone(identity.didDocument);
  baseDocument.verificationMethod ??= [];
  baseDocument.verificationMethod.push({
    id: verificationMethodId,
    type: 'Multikey',
    controller: identity.did,
    publicKeyMultibase,
  });
  baseDocument.authentication = [...new Set([...(baseDocument.authentication ?? []), verificationMethodId])];
  baseDocument.assertionMethod = [...new Set([...(baseDocument.assertionMethod ?? []), verificationMethodId])];

  const invalidDocuments = [
    { ...structuredClone(baseDocument), authentication: [] },
    { ...structuredClone(baseDocument), assertionMethod: [] },
    structuredClone(baseDocument),
    structuredClone(baseDocument),
  ];
  invalidDocuments[2].verificationMethod!.find(value => value.id === verificationMethodId)!.controller = 'did:oan:other:controller';
  invalidDocuments[3].verificationMethod!.find(value => value.id === verificationMethodId)!.publicKeyJwk = { kty: 'OKP' };

  for (const invalidDocument of invalidDocuments) {
    assert.throws(() => selectRegisteredActorPresentationMethod(
      invalidDocument,
      identity.did,
      publicKeyMultibase,
    ), /runtime_actor_multikey_missing/);
  }
  seed.fill(0);
});
