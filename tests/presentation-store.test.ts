// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes } from 'node:crypto';
import { SqlitePresentationStateStore } from '../src/index.js';
import { createPresentationHarness, requestRequirements, signedCredential } from './presentation-test-helpers.js';

test('S2: invalid credentials are rejected or quarantined and encrypted bytes do not expose VC claims', async () => {
  const harness = await createPresentationHarness();
  try {
    const raw = await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did });
    const damagedCredential = JSON.parse(raw) as {proof: {proofValue: string}};
    const originalProof = damagedCredential.proof.proofValue;
    damagedCredential.proof.proofValue = `${originalProof.slice(0, -1)}${originalProof.endsWith('1') ? '2' : '1'}`;
    const damaged = JSON.stringify(damagedCredential);
    await assert.rejects(harness.holderCredentialStore.importCredential({
      rawJson: damaged, mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    }), /vp_credential_invalid/);
    const quarantined = await harness.holderCredentialStore.importCredential({
      rawJson: damaged, mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder', quarantineInvalid: true,
    });
    assert.equal(quarantined.trust, 'quarantined');
    assert.equal((await harness.holderCredentialStore.eligible('holder')).length, 0);
    const databaseBytes = readFileSync(join(harness.directory, 'holder.sqlite'));
    assert.equal(databaseBytes.includes(Buffer.from(harness.holderIdentity.did, 'utf8')), true, 'minimal subject index remains queryable');
    assert.equal(databaseBytes.includes(Buffer.from(damaged, 'utf8')), false, 'complete VC remains encrypted');
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: request and consumed challenge survive store restart and remain atomic', async () => {
  const harness = await createPresentationHarness();
  const verifierPath = join(harness.directory, 'verifier.sqlite');
  try {
    const signed = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const requestId = signed.request.requestId;
    harness.verifierState.close();
    const restarted = new SqlitePresentationStateStore(verifierPath, harness.key);
    const loaded = await restarted.loadRequest(requestId);
    assert(loaded);
    const attempts = await Promise.allSettled([
      restarted.consumeChallenge(requestId, loaded.binding, Date.now(), 'urn:vp:one', `sha256:${'1'.repeat(64)}`),
      restarted.consumeChallenge(requestId, loaded.binding, Date.now(), 'urn:vp:one', `sha256:${'1'.repeat(64)}`),
    ]);
    assert.equal(attempts.filter(item => item.status === 'fulfilled').length, 1);
    restarted.close();
    const secondRestart = new SqlitePresentationStateStore(verifierPath, harness.key);
    const consumed = await secondRestart.loadRequest(requestId);
    assert(consumed?.binding.consumedAt);
    await assert.rejects(secondRestart.consumeChallenge(
      requestId, consumed!.binding, Date.now(), 'urn:vp:one', `sha256:${'1'.repeat(64)}`,
    ), /vp_replay_detected/);
    secondRestart.close();
  } finally {
    try { harness.verifierState.close(); } catch {}
    harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: presentation id and digest are consumed atomically with the challenge', async () => {
  const harness = await createPresentationHarness();
  try {
    const first = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const second = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const firstStored = await harness.verifierState.loadRequest(first.request.requestId);
    const secondStored = await harness.verifierState.loadRequest(second.request.requestId);
    assert(firstStored && secondStored);
    const digest = `sha256:${'a'.repeat(64)}`;
    await harness.verifierState.consumeChallenge(
      first.request.requestId, firstStored.binding, Date.now(), 'urn:vp:shared', digest,
    );
    await assert.rejects(harness.verifierState.consumeChallenge(
      second.request.requestId, secondStored.binding, Date.now(), 'urn:vp:shared', digest,
    ), /vp_replay_detected/);
    const untouched = await harness.verifierState.loadRequest(second.request.requestId);
    assert.equal(untouched?.binding.consumedAt, undefined);
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: receipt persistence failure rolls back challenge and presentation consumption', async () => {
  const harness = await createPresentationHarness();
  try {
    const first = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const second = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const firstStored = (await harness.verifierState.loadRequest(first.request.requestId))!;
    const secondStored = (await harness.verifierState.loadRequest(second.request.requestId))!;
    const receipt = (binding: typeof firstStored.binding, receiptId: string, digest: string) => ({
      receiptId, binding,
      result: { receiptId, requestId: binding.requestId, presentationDigest: digest, expiresAt: new Date(binding.expiresAt).toISOString() },
    }) as never;
    const firstDigest = `sha256:${'b'.repeat(64)}`;
    await harness.verifierState.consumeChallengeAndSaveReceipt(
      first.request.requestId, firstStored.binding, Date.now(), 'urn:vp:first', firstDigest,
      receipt(firstStored.binding, 'receipt-shared', firstDigest),
    );
    const secondDigest = `sha256:${'c'.repeat(64)}`;
    await assert.rejects(harness.verifierState.consumeChallengeAndSaveReceipt(
      second.request.requestId, secondStored.binding, Date.now(), 'urn:vp:second', secondDigest,
      receipt(secondStored.binding, 'receipt-shared', secondDigest),
    ));
    assert.equal((await harness.verifierState.loadRequest(second.request.requestId))?.binding.consumedAt, undefined);
    await harness.verifierState.consumeChallengeAndSaveReceipt(
      second.request.requestId, secondStored.binding, Date.now(), 'urn:vp:second', secondDigest,
      receipt(secondStored.binding, 'receipt-second', secondDigest),
    );
    assert(await harness.verifierState.loadReceipt('receipt-second'));
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: credential status refresh removes ineligible material and secure deletion removes the record', async () => {
  const harness = await createPresentationHarness();
  try {
    const metadata = await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did }),
      mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    harness.credentialVerifier.setStatus('revoked');
    const refreshed = await harness.holderCredentialStore.refresh(metadata.id);
    assert.equal(refreshed.status, 'revoked');
    assert.equal(refreshed.trust, 'quarantined');
    assert.equal('credential' in refreshed, false);
    assert.equal('rawJson' in refreshed, false);
    assert.equal((await harness.holderCredentialStore.eligible('holder')).length, 0);
    await assert.rejects(harness.holderCredentialStore.delete(metadata.id, 'other-identity'), /credential_not_found/);
    await harness.holderCredentialStore.delete(metadata.id, 'holder');
    await assert.rejects(harness.holderCredentialStore.load(metadata.id), /credential_not_found/);
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: a not-yet-valid credential is never marked trusted or eligible', async () => {
  const harness = await createPresentationHarness();
  try {
    const rawJson = await signedCredential({
      issuer: harness.issuerIdentity, subject: harness.holderIdentity.did,
      validFrom: new Date(Date.now() + 60_000).toISOString(),
    });
    await assert.rejects(harness.holderCredentialStore.importCredential({
      rawJson, mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    }), /vp_credential_status_unknown/);
    const quarantined = await harness.holderCredentialStore.importCredential({
      rawJson, mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
      quarantineInvalid: true,
    });
    assert.equal(quarantined.status, 'unknown');
    assert.equal(quarantined.trust, 'quarantined');
    assert.equal((await harness.holderCredentialStore.eligible('holder')).length, 0);
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: issuer authorization failure is rejected or quarantined with a stable reason', async () => {
  const harness = await createPresentationHarness();
  try {
    const rawJson = await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did });
    harness.credentialVerifier.setIssuerAuthorization('invalid');
    await assert.rejects(harness.holderCredentialStore.importCredential({
      rawJson, mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    }), /vp_issuer_untrusted/);
    const quarantined = await harness.holderCredentialStore.importCredential({
      rawJson, mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
      quarantineInvalid: true,
    });
    assert.equal(quarantined.trust, 'quarantined');
    assert.equal(quarantined.reasonCode, 'vp_issuer_untrusted');
    assert.equal((await harness.holderCredentialStore.eligible('holder')).length, 0);
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: schema migration is idempotent and unknown future versions fail closed', async () => {
  const harness = await createPresentationHarness();
  const verifierPath = join(harness.directory, 'verifier.sqlite');
  const futurePath = join(harness.directory, 'future.sqlite');
  const existingPath = join(harness.directory, 'existing-runtime.sqlite');
  try {
    harness.verifierState.close();
    new SqlitePresentationStateStore(verifierPath, harness.key).close();
    new SqlitePresentationStateStore(verifierPath, harness.key).close();

    const existing = new DatabaseSync(existingPath);
    existing.exec("CREATE TABLE existing_runtime_state (value TEXT NOT NULL); INSERT INTO existing_runtime_state(value) VALUES ('preserved');");
    existing.close();
    new SqlitePresentationStateStore(existingPath, harness.key).close();
    const inspected = new DatabaseSync(existingPath, { readOnly: true });
    assert.equal(inspected.prepare('SELECT value FROM existing_runtime_state').get()?.value, 'preserved');
    inspected.close();

    const future = new DatabaseSync(futurePath);
    future.exec('CREATE TABLE vp_schema_version (version INTEGER NOT NULL); INSERT INTO vp_schema_version(version) VALUES (3);');
    future.close();
    assert.throws(() => new SqlitePresentationStateStore(futurePath, harness.key), /vp_schema_version_unsupported/);
  } finally {
    try { harness.verifierState.close(); } catch {}
    harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: wrong encryption keys and corrupted credential records fail closed', async () => {
  const harness = await createPresentationHarness();
  const holderPath = join(harness.directory, 'holder.sqlite');
  let holderClosed = false;
  try {
    const metadata = await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did }),
      mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    harness.holderState.close(); holderClosed = true;

    const wrongKeyStore = new SqlitePresentationStateStore(holderPath, randomBytes(32));
    await assert.rejects(wrongKeyStore.loadCredential(metadata.id), /credential_record_corrupt/);
    wrongKeyStore.close();

    const database = new DatabaseSync(holderPath);
    database.prepare('UPDATE vp_credentials SET ciphertext=? WHERE id=?').run('corrupt', metadata.id);
    database.close();
    const reopened = new SqlitePresentationStateStore(holderPath, harness.key);
    await assert.rejects(reopened.loadCredential(metadata.id), /credential_record_corrupt/);
    reopened.close();
  } finally {
    harness.verifierState.close();
    if (!holderClosed) harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: plaintext index tampering cannot move credentials or rewrite request bindings', async () => {
  const harness = await createPresentationHarness();
  const holderPath = join(harness.directory, 'holder.sqlite');
  const verifierPath = join(harness.directory, 'verifier.sqlite');
  let closed = false;
  try {
    const metadata = await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did }),
      mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    const request = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    harness.holderState.close(); harness.verifierState.close(); closed = true;
    const holderDb = new DatabaseSync(holderPath);
    holderDb.prepare('UPDATE vp_credentials SET identity_ref=? WHERE id=?').run('other-identity', metadata.id);
    holderDb.close();
    const verifierDb = new DatabaseSync(verifierPath);
    verifierDb.prepare('UPDATE vp_requests SET purpose=? WHERE request_id=?').run('other-purpose', request.request.requestId);
    verifierDb.close();

    const holderStore = new SqlitePresentationStateStore(holderPath, harness.key);
    await assert.rejects(holderStore.loadCredential(metadata.id), /credential_record_corrupt/);
    holderStore.close();
    const verifierStore = new SqlitePresentationStateStore(verifierPath, harness.key);
    await assert.rejects(verifierStore.loadRequest(request.request.requestId), /vp_request_record_corrupt/);
    verifierStore.close();
  } finally {
    if (!closed) { harness.verifierState.close(); harness.holderState.close(); }
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: private key material is rejected before credential persistence', async () => {
  const harness = await createPresentationHarness();
  try {
    const credential = JSON.parse(await signedCredential({
      issuer: harness.issuerIdentity, subject: harness.holderIdentity.did,
    }));
    credential.credentialSubject.privateKeyJwk = harness.holderIdentity.privateKeyJwk;
    await assert.rejects(harness.holderCredentialStore.importCredential({
      rawJson: JSON.stringify(credential), mediaType: 'application/vc+ld+json',
      disclosure: 'prohibited', identityRef: 'holder',
    }), /secret_in_credential/);
    assert.equal((await harness.holderCredentialStore.listMetadata()).length, 0);
    const bytes = readFileSync(join(harness.directory, 'holder.sqlite'));
    assert.equal(bytes.includes(Buffer.from(String(harness.holderIdentity.privateKeyJwk.d), 'utf8')), false);
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('S2: expired request, replay and receipt rows are cleaned without touching credentials', async () => {
  const harness = await createPresentationHarness();
  try {
    const credential = await harness.holderCredentialStore.importCredential({
      rawJson: await signedCredential({ issuer: harness.issuerIdentity, subject: harness.holderIdentity.did }),
      mediaType: 'application/vc+ld+json', disclosure: 'public', identityRef: 'holder',
    });
    const signedRequest = await harness.verifierRequestManager.create({
      context: harness.verifierContext, requiredCredentials: requestRequirements(harness.issuerIdentity.did),
    });
    const { presentation } = await harness.builder.create({ context: harness.holderContext, signedRequest });
    const result = await harness.verifier.verify({
      context: harness.verifierContext, presentation, requestId: signedRequest.request.requestId,
    });
    const removed = await harness.verifierState.deleteExpired(Date.parse(result.expiresAt) + 1);
    assert.equal(removed, 1);
    assert.equal(await harness.verifierState.loadRequest(signedRequest.request.requestId), undefined);
    assert.equal(await harness.verifierState.loadReceipt(result.receiptId), undefined);
    assert(await harness.holderCredentialStore.load(credential.id));
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});
