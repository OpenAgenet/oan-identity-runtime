// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {mkdtempSync, readFileSync, rmSync} from 'node:fs';
import {connect} from 'node:net';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';

import {createMldsa44OanSigner, verifyPreparedMultibase} from '@openagenet/oan-sdk-ts';
import {createOanIdentityRecord} from '@openagenet/oan-sdk-ts';
import {
  createAuthenticatedRuntimeIpc,
  EncryptedKeyProvider,
  IdentityCatalog,
  MemoryKeyProvider,
  PresentationRuntime,
  selectIdentityKey,
} from '../src/index.js';
import {SqliteBlobStore} from '../src/store/sqlite.js';
import {createPresentationHarness, requestRequirements, signedCredential} from './presentation-test-helpers.js';

test('ML-DSA-44 providers bind the derived public key and recover after restart', async () => {
  const seed = new Uint8Array(32).fill(29);
  const method = 'did:oan:K7mQ9:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz#key-mldsa44';
  const expectedSigner = await createMldsa44OanSigner(method, {async loadSeed() { return new Uint8Array(seed); }});
  const expectedPublic = await expectedSigner.publicKey();

  const memory = new MemoryKeyProvider();
  await assert.rejects(
    memory.importMldsa44Seed('short', method, new Uint8Array(31), expectedPublic.publicKeyMultibase as string),
    /invalid_mldsa44_seed/,
  );
  await assert.rejects(memory.importMldsa44Seed('wrong', method, seed, 'uInvalid'), /identity_key_binding_mismatch/);
  await memory.importMldsa44Seed('memory-key', method, seed, expectedPublic.publicKeyMultibase as string);
  assert.equal((await memory.getSigner('memory-key')).algorithm, 'ML-DSA-44');

  const directory = mkdtempSync(join(tmpdir(), 'oan-mldsa44-runtime-'));
  const database = join(directory, 'vault.sqlite');
  const master = new Uint8Array(32).fill(41);
  const firstStore = new SqliteBlobStore(database);
  const first = new EncryptedKeyProvider(firstStore);
  first.unlock(master);
  await first.importMldsa44Seed('persistent-key', method, seed, expectedPublic.publicKeyMultibase as string);
  const prepared = new TextEncoder().encode('bounded-runtime-input');
  const firstSigner = await first.getSigner('persistent-key');
  const firstProof = await firstSigner.signPreparedInput(prepared);
  assert.equal(await verifyPreparedMultibase(
    'mldsa44-jcs-2024', prepared,
    (await import('@openagenet/oan-sdk-ts/protocol-types')).encodeMldsa44ProofValue(firstProof),
    expectedPublic,
  ), true);
  first.lock();
  await assert.rejects(first.getSigner('persistent-key'), /vault_locked/);
  firstStore.close();

  const secondStore = new SqliteBlobStore(database);
  const wrongKeyProvider = new EncryptedKeyProvider(secondStore);
  wrongKeyProvider.unlock(new Uint8Array(32).fill(42));
  await assert.rejects(wrongKeyProvider.getSigner('persistent-key'), error => {
    const message = String(error);
    assert.equal(message.includes(Buffer.from(seed).toString('base64')), false);
    assert.equal(message.includes(expectedPublic.publicKeyMultibase as string), false);
    return /encrypted_blob_authentication_failed/.test(message);
  });
  wrongKeyProvider.lock();
  const second = new EncryptedKeyProvider(secondStore);
  second.unlock(master);
  const restored = await second.getSigner('persistent-key');
  assert.equal(restored.algorithm, 'ML-DSA-44');
  assert.deepEqual(await restored.publicKey(), expectedPublic);
  assert.equal(readFileSync(database).includes(Buffer.from(seed)), false);
  second.lock();
  secondStore.close();
});

test('Runtime advertises ML-DSA-44 only when configured and bounds verification work', async () => {
  let release: (() => void) | undefined;
  const verifier = {verify: () => new Promise<Record<string, unknown>>(resolve => {
    release = () => resolve({receiptId: 'receipt-1'});
  })};
  const runtime = new PresentationRuntime({
    credentials: {} as never, requests: {} as never, builder: {} as never,
    verifier: verifier as never, receipts: {} as never,
    trustedHostCallers: ['host'], cryptosuites: ['eddsa-jcs-2022', 'mldsa44-jcs-2024'],
    maxConcurrentVerifications: 1, cryptoTimeoutMs: 5_000,
  });
  assert.deepEqual(runtime.capabilities.cryptosuites, ['eddsa-jcs-2022', 'mldsa44-jcs-2024']);
  const frame = {
    schemaVersion: '1', requestId: 'verify-1', operation: 'presentation.verify' as const,
    input: {context: {
      identityRef: 'local', peerDid: 'did:oan:peer', purpose: 'authentication', protocol: 'a2a',
      operation: 'message.send', sessionId: 'session-1',
    }, presentation: {}, presentationRequestId: 'request-1'},
  };
  const first = runtime.dispatch({callerId: 'host'}, frame);
  await new Promise(resolve => setImmediate(resolve));
  const denied = await runtime.dispatch({callerId: 'host'}, {...frame, requestId: 'verify-2'});
  assert.equal(denied.errorCode, 'vp_crypto_budget_exceeded');
  release?.();
  assert.equal((await first).decision, 'allow');

  const timeoutRuntime = new PresentationRuntime({
    credentials: {} as never, requests: {} as never, builder: {} as never,
    verifier: {verify: async () => new Promise(() => {})} as never, receipts: {} as never,
    trustedHostCallers: ['host'], cryptosuites: ['mldsa44-jcs-2024'], cryptoTimeoutMs: 100,
  });
  const timedOut = await timeoutRuntime.dispatch({callerId: 'host'}, frame);
  assert.equal(timedOut.errorCode, 'vp_crypto_timeout');
});

test('Runtime selects an explicitly requested suite by purpose without changing the legacy default', async () => {
  const identity = await createOanIdentityRecord({label: 'multi-key', resourceType: 'controller', kind: 'subject'});
  const mlSigner = await createMldsa44OanSigner(`${identity.did}#key-mldsa44`, {
    async loadSeed() { return new Uint8Array(32).fill(53); },
  });
  const mlPublic = await mlSigner.publicKey();
  const didDocument = structuredClone(identity.didDocument);
  didDocument.verificationMethod!.push({
    id: mlSigner.keyId, type: 'Multikey', controller: identity.did,
    publicKeyMultibase: mlPublic.publicKeyMultibase as string,
  });
  didDocument.authentication!.push(mlSigner.keyId);
  didDocument.assertionMethod!.push(mlSigner.keyId);
  const catalog = new IdentityCatalog();
  await catalog.add({
    id: 'multi-key', did: identity.did, kind: 'controller', status: 'registered',
    verificationMethodId: identity.verificationMethodId, keyRef: 'ed-key', didDocument, evidenceRefs: [],
    keyBindings: [{
      verificationMethodId: mlSigner.keyId, keyRef: 'ml-key', cryptosuite: 'mldsa44-jcs-2024',
      purposes: ['presentation-request', 'presentation'],
    }],
  });
  const record = await catalog.get('multi-key');
  assert.deepEqual(selectIdentityKey(record, 'presentation'), {
    keyRef: 'ed-key', verificationMethodId: identity.verificationMethodId,
  });
  assert.deepEqual(selectIdentityKey(record, 'presentation', 'eddsa-jcs-2022'), {
    keyRef: 'ed-key', verificationMethodId: identity.verificationMethodId,
  });
  assert.deepEqual(selectIdentityKey(record, 'presentation', 'mldsa44-jcs-2024'), {
    keyRef: 'ml-key', verificationMethodId: mlSigner.keyId,
  });
  assert.deepEqual(selectIdentityKey(record, 'presentation-request', 'mldsa44-jcs-2024'), {
    keyRef: 'ml-key', verificationMethodId: mlSigner.keyId,
  });
  assert.throws(() => selectIdentityKey(record, 'presentation', 'oan-sm2-sm3-jcs-2026'), /identity_key_binding_mismatch/);
  const ambiguous = new IdentityCatalog();
  await assert.rejects(ambiguous.add({
    id: 'ambiguous', did: identity.did, kind: 'controller', status: 'registered',
    verificationMethodId: identity.verificationMethodId, keyRef: 'ed-key', didDocument, evidenceRefs: [],
    keyBindings: [{
      verificationMethodId: mlSigner.keyId, keyRef: 'ml-key-a', cryptosuite: 'mldsa44-jcs-2024',
      purposes: ['presentation'],
    }, {
      verificationMethodId: mlSigner.keyId, keyRef: 'ml-key-b', cryptosuite: 'mldsa44-jcs-2024',
      purposes: ['presentation'],
    }],
  }), /identity_catalog_binding_mismatch/);

  const purposeCatalog = new IdentityCatalog();
  await purposeCatalog.add({
    id: 'purpose-only', did: identity.did, kind: 'controller', status: 'registered',
    verificationMethodId: identity.verificationMethodId, keyRef: 'ed-key', didDocument, evidenceRefs: [],
    keyBindings: [{
      verificationMethodId: mlSigner.keyId, keyRef: 'ml-key', cryptosuite: 'mldsa44-jcs-2024',
      purposes: ['presentation'],
    }],
  });
  await assert.rejects(async () => selectIdentityKey(
    await purposeCatalog.get('purpose-only'), 'presentation-request', 'mldsa44-jcs-2024',
  ), /identity_key_binding_mismatch/);
});

test('authenticated Runtime IPC creates a real ML-DSA-44 VP that the verifier accepts', async () => {
  const harness = await createPresentationHarness({mldsa44: true});
  const token = randomUUID() + randomUUID();
  const endpoint = process.platform === 'win32'
    ? `\\\\.\\pipe\\oan-mldsa44-vp-${randomUUID()}`
    : join(tmpdir(), `oan-mldsa44-vp-${randomUUID()}.sock`);
  const server = createAuthenticatedRuntimeIpc({
    token, callerId: 'holder-host', tenantId: 'tenant-a',
    verify: async input => ({
      audienceDid: input.audience, requestId: input.requestId, payloadDigest: input.payloadDigest,
    }),
    presentation: (caller, frame) => harness.runtime.dispatch(caller, frame as never),
  });
  const send = (frame: Record<string, unknown>) => new Promise<any>((resolve, reject) => {
    const socket = connect(endpoint);
    let output = '';
    socket.on('error', reject);
    socket.on('connect', () => socket.write(`${JSON.stringify({
      version: 'oan-runtime-ipc-v1', operation: 'presentation', bearer: token,
      expectedCallerId: 'holder-host', expectedTenantId: 'tenant-a', frame,
    })}\n`));
    socket.on('data', part => { output += part.toString('utf8'); });
    socket.on('end', () => resolve(JSON.parse(output)));
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(endpoint, resolve);
  });
  try {
    const capability = await send({
      schemaVersion: '1', requestId: 'ml-capability', operation: 'presentation.capabilities',
    });
    assert.deepEqual(capability.presentation.result.cryptosuites, ['eddsa-jcs-2022', 'mldsa44-jcs-2024']);
    const imported = await send({
      schemaVersion: '1', requestId: 'ml-credential', operation: 'credential.import',
      input: {
        identityRef: 'holder', mediaType: 'application/vc+ld+json', disclosure: 'public',
        rawJson: await signedCredential({issuer: harness.issuerIdentity, subject: harness.holderIdentity.did}),
      },
    });
    assert.equal(imported.presentation.decision, 'allow');
    const signedRequest = await harness.verifierRequestManager.create({
      context: harness.verifierContext,
      requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const created = await send({
      schemaVersion: '1', requestId: 'ml-presentation', operation: 'presentation.create',
      input: {context: harness.holderContext, signedRequest, cryptosuite: 'mldsa44-jcs-2024'},
    });
    assert.equal(created.presentation.decision, 'allow');
    assert.equal(created.presentation.result.presentation.proof.cryptosuite, 'mldsa44-jcs-2024');
    assert.equal(created.presentation.result.presentation.proof.verificationMethod, harness.holderMldsa44?.verificationMethodId);
    const verified = await harness.verifier.verify({
      context: harness.verifierContext,
      presentation: created.presentation.result.presentation,
      requestId: signedRequest.request.requestId,
    });
    assert.equal(verified.decision, 'allow');
    assert.equal(verified.presentation.holderProof, 'valid');
    assert.equal(verified.cryptosuite, 'mldsa44-jcs-2024');
    assert.equal(verified.credentials[0]?.cryptosuite, 'eddsa-jcs-2022');
    assert.equal(verified.credentials[0]?.verificationMethod, harness.issuerIdentity.verificationMethodId);
  } finally {
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    harness.verifierState.close();
    harness.holderState.close();
    rmSync(harness.directory, {recursive: true, force: true});
  }
});
