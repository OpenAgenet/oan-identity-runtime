// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import test from 'node:test';
import assert from 'node:assert/strict';
import { rmSync } from 'node:fs';
import {
  archiveUnsupportedCredentials,
  assertExecutableCredentialStore,
  type CredentialArchiveRecord,
  type CredentialArchiveWriter,
} from '../src/index.js';
import { createPresentationHarness } from './presentation-test-helpers.js';

class MemoryArchive implements CredentialArchiveWriter {
  readonly records = new Map<string, CredentialArchiveRecord>();
  failWrite = false;
  failVerification = false;
  failOnId?: string;
  async putIfAbsent(record: CredentialArchiveRecord): Promise<void> {
    if (this.failWrite || record.id === this.failOnId) throw new Error('archive_unavailable');
    this.records.set(`${record.id}:${record.digest}`, structuredClone(record));
  }
  async has(id: string, digest: string): Promise<boolean> {
    return !this.failVerification && this.records.has(`${id}:${digest}`);
  }
}

test('historical credentials are archived idempotently before Runtime readiness', async () => {
  const harness = await createPresentationHarness();
  try {
    const now = new Date().toISOString();
    await harness.holderState.saveCredential({
      id: 'historical-1', identityRef: 'holder', digest: `sha256:${'a'.repeat(64)}`,
      type: 'ExampleCredential', issuer: harness.issuerIdentity.did,
      subject: harness.holderIdentity.did, status: 'active', trust: 'trusted', disclosure: 'public',
      claimCount: 1, importedAt: now, verifiedAt: now,
    }, JSON.stringify({
      type: ['VerifiableCredential', 'ExampleCredential'], issuer: harness.issuerIdentity.did,
      issuanceDate: now, credentialSubject: { id: harness.holderIdentity.did },
    }));
    await assert.rejects(assertExecutableCredentialStore(harness.holderState), /vp_credential_invalid/);
    const archive = new MemoryArchive();
    assert.deepEqual(await archiveUnsupportedCredentials(harness.holderState, archive), { scanned: 1, archived: 1 });
    assert.deepEqual(await archiveUnsupportedCredentials(harness.holderState, archive), { scanned: 0, archived: 0 });
    assert.equal(archive.records.size, 1);
    await assert.doesNotReject(assertExecutableCredentialStore(harness.holderState));
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('interrupted multi-identity migration resumes without cross-identity rewriting', async () => {
  const harness = await createPresentationHarness();
  try {
    const now = new Date().toISOString();
    for (const [id, identityRef, digest] of [
      ['historical-a', 'holder', `sha256:${'e'.repeat(64)}`],
      ['historical-b', 'secondary-holder', `sha256:${'f'.repeat(64)}`],
    ] as const) {
      await harness.holderState.saveCredential({
        id, identityRef, digest, type: 'ExampleCredential', issuer: harness.issuerIdentity.did,
        subject: harness.holderIdentity.did, status: 'active', trust: 'trusted', disclosure: 'public',
        claimCount: 1, importedAt: now, verifiedAt: now,
      }, JSON.stringify({
        type: ['VerifiableCredential', 'ExampleCredential'], issuer: harness.issuerIdentity.did,
        issuanceDate: now, credentialSubject: { id: harness.holderIdentity.did },
      }));
    }
    const archive = new MemoryArchive(); archive.failOnId = 'historical-b';
    await assert.rejects(archiveUnsupportedCredentials(harness.holderState, archive), /archive_unavailable/);
    assert.equal(await harness.holderState.loadCredential('historical-a'), undefined);
    assert.ok(await harness.holderState.loadCredential('historical-b'));
    assert.equal([...archive.records.values()][0]?.identityRef, 'holder');
    archive.failOnId = undefined;
    assert.deepEqual(await archiveUnsupportedCredentials(harness.holderState, archive), { scanned: 1, archived: 1 });
    assert.equal(archive.records.size, 2);
    assert.equal(
      [...archive.records.values()].find(record => record.id === 'historical-b')?.identityRef,
      'secondary-holder',
    );
    await assert.doesNotReject(assertExecutableCredentialStore(harness.holderState));
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('archive write failure leaves the executable store unchanged', async () => {
  const harness = await createPresentationHarness();
  try {
    const now = new Date().toISOString();
    await harness.holderState.saveCredential({
      id: 'historical-2', identityRef: 'holder', digest: `sha256:${'b'.repeat(64)}`,
      type: 'ExampleCredential', issuer: harness.issuerIdentity.did,
      subject: harness.holderIdentity.did, status: 'active', trust: 'trusted', disclosure: 'public',
      claimCount: 1, importedAt: now, verifiedAt: now,
    }, JSON.stringify({
      type: ['VerifiableCredential', 'ExampleCredential'], issuer: harness.issuerIdentity.did,
      issuanceDate: now, credentialSubject: { id: harness.holderIdentity.did },
    }));
    const archive = new MemoryArchive(); archive.failWrite = true;
    await assert.rejects(archiveUnsupportedCredentials(harness.holderState, archive), /archive_unavailable/);
    assert.ok(await harness.holderState.loadCredential('historical-2'));
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});

test('unclassified rows and unverified archive copies never leave the executable store', async () => {
  const harness = await createPresentationHarness();
  try {
    const now = new Date().toISOString();
    const metadata = {
      identityRef: 'holder', type: 'ExampleCredential', issuer: harness.issuerIdentity.did,
      subject: harness.holderIdentity.did, status: 'active' as const, trust: 'trusted' as const,
      disclosure: 'public' as const, claimCount: 1, importedAt: now, verifiedAt: now,
    };
    await harness.holderState.saveCredential({
      ...metadata, id: 'unknown-1', digest: `sha256:${'c'.repeat(64)}`,
    }, JSON.stringify({ issuer: harness.issuerIdentity.did }));
    await assert.rejects(
      archiveUnsupportedCredentials(harness.holderState, new MemoryArchive()),
      /vp_credential_invalid/,
    );
    assert.ok(await harness.holderState.loadCredential('unknown-1'));
    await harness.holderState.deleteCredential('unknown-1');
    await harness.holderState.saveCredential({
      ...metadata, id: 'historical-3', digest: `sha256:${'d'.repeat(64)}`,
    }, JSON.stringify({
      type: ['VerifiableCredential', 'ExampleCredential'], issuer: harness.issuerIdentity.did,
      issuanceDate: now, credentialSubject: { id: harness.holderIdentity.did },
    }));
    const unverifiable = new MemoryArchive(); unverifiable.failVerification = true;
    await assert.rejects(archiveUnsupportedCredentials(harness.holderState, unverifiable), /vp_credential_invalid/);
    assert.ok(await harness.holderState.loadCredential('historical-3'));
  } finally {
    harness.verifierState.close(); harness.holderState.close();
    rmSync(harness.directory, { recursive: true, force: true });
  }
});
