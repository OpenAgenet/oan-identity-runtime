// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createMldsa44OanSigner } from '@openagenet/oan-sdk-ts';
import { loadMldsa44RuntimeKey } from '../src/host/mldsa44-key-file.js';

const did = 'did:oan:K7mQ9:7YpQm9Kx2VnRb6Ts3WfHa4Cd5Ej8LgNz';
const method = `${did}#key-mldsa44`;

test('production admission host loads a bound ML-DSA-44 key file', async () => {
  const seed = new Uint8Array(32).fill(41);
  const signer = await createMldsa44OanSigner(method, { async loadSeed() { return seed; } });
  const publicKey = await signer.publicKey();
  const path = keyFile({ seed, publicKeyMultibase: String(publicKey.publicKeyMultibase) });
  const loaded = await loadMldsa44RuntimeKey(path, document(String(publicKey.publicKeyMultibase)));
  assert.equal(loaded.verificationMethodId, method);
  assert.deepEqual(loaded.seed, seed);
  loaded.seed.fill(0);
});

test('production admission host returns an isolated seed copy after public-key binding succeeds', async () => {
  const seed = new Uint8Array(32).fill(45);
  const signer = await createMldsa44OanSigner(method, { async loadSeed() { return seed; } });
  const publicKey = String((await signer.publicKey()).publicKeyMultibase);
  const path = keyFile({ seed, publicKeyMultibase: publicKey });

  const first = await loadMldsa44RuntimeKey(path, document(publicKey));
  first.seed.fill(0);
  const second = await loadMldsa44RuntimeKey(path, document(publicKey));

  assert.deepEqual(second.seed, seed);
  assert.notStrictEqual(first.seed, second.seed);
  second.seed.fill(0);
});

test('production admission host rejects a seed whose derived public key does not match without exposing key material', async () => {
  const declaredSeed = new Uint8Array(32).fill(46);
  const mismatchedSeed = new Uint8Array(32).fill(47);
  const signer = await createMldsa44OanSigner(method, { async loadSeed() { return declaredSeed; } });
  const publicKey = String((await signer.publicKey()).publicKeyMultibase);
  const encodedMismatchedSeed = Buffer.from(mismatchedSeed).toString('base64url');
  const path = keyFile({ seed: mismatchedSeed, publicKeyMultibase: publicKey });

  await assert.rejects(loadMldsa44RuntimeKey(path, document(publicKey)), (error: unknown) => {
    const diagnostic = String(error);
    assert.match(diagnostic, /runtime_host_mldsa44_key_binding_invalid/);
    assert.doesNotMatch(diagnostic, new RegExp(encodedMismatchedSeed));
    assert.doesNotMatch(diagnostic, new RegExp(publicKey));
    return true;
  });
});

test('production admission host rejects malformed, mismatched and unauthorized ML-DSA-44 keys', async () => {
  const seed = new Uint8Array(32).fill(42);
  const signer = await createMldsa44OanSigner(method, { async loadSeed() { return seed; } });
  const publicKey = String((await signer.publicKey()).publicKeyMultibase);
  await assert.rejects(loadMldsa44RuntimeKey(keyFile({ seed: seed.slice(1), publicKeyMultibase: publicKey }), document(publicKey)), /runtime_host_mldsa44_key_invalid/);
  await assert.rejects(loadMldsa44RuntimeKey(keyFile({ seed, publicKeyMultibase: `${publicKey}x` }), document(publicKey)), /runtime_host_mldsa44_key_binding_invalid/);
  const missingPurpose = document(publicKey);
  missingPurpose.authentication = [];
  await assert.rejects(loadMldsa44RuntimeKey(keyFile({ seed, publicKeyMultibase: publicKey }), missingPurpose), /runtime_host_mldsa44_key_binding_invalid/);
  await assert.rejects(loadMldsa44RuntimeKey(keyFile({
    seed, publicKeyMultibase: publicKey, extra: true,
  }), document(publicKey)), /runtime_host_mldsa44_key_invalid/);
  await assert.rejects(loadMldsa44RuntimeKey(keyFile({
    seed, publicKeyMultibase: publicKey, encodedSeed: `${Buffer.from(seed).toString('base64url')}=`,
  }), document(publicKey)), /runtime_host_mldsa44_key_invalid/);
});

test('production admission host rejects malformed algorithms and non-canonical seed encodings', async () => {
  const seed = new Uint8Array(32).fill(255);
  const signer = await createMldsa44OanSigner(method, { async loadSeed() { return seed; } });
  const publicKey = String((await signer.publicKey()).publicKeyMultibase);
  const directory = mkdtempSync(join(tmpdir(), 'oan-runtime-mldsa44-invalid-'));
  const malformedPath = join(directory, 'malformed.json');
  writeFileSync(malformedPath, '{', 'utf8');

  await assert.rejects(loadMldsa44RuntimeKey(malformedPath, document(publicKey)), /runtime_host_mldsa44_key_invalid/);
  await assert.rejects(loadMldsa44RuntimeKey(keyFile({
    seed, publicKeyMultibase: publicKey, algorithm: 'ML-DSA-65',
  }), document(publicKey)), /runtime_host_mldsa44_key_invalid/);
  await assert.rejects(loadMldsa44RuntimeKey(keyFile({
    seed, publicKeyMultibase: publicKey, encodedSeed: Buffer.from(seed).toString('base64'),
  }), document(publicKey)), /runtime_host_mldsa44_key_invalid/);
});

test('production admission host requires one matching Multikey in both signing relationships', async () => {
  const seed = new Uint8Array(32).fill(44);
  const signer = await createMldsa44OanSigner(method, { async loadSeed() { return seed; } });
  const publicKey = String((await signer.publicKey()).publicKeyMultibase);
  const path = keyFile({ seed, publicKeyMultibase: publicKey });
  const invalidDocuments = [
    { ...document(publicKey), assertionMethod: [] },
    { ...document(publicKey), authentication: [] },
    { ...document(publicKey), verificationMethod: [{
      id: method, type: 'JsonWebKey2020', controller: did, publicKeyMultibase: publicKey,
    }] },
    { ...document(publicKey), verificationMethod: [{
      id: method, type: 'Multikey', controller: 'did:oan:other:controller', publicKeyMultibase: publicKey,
    }] },
  ];

  for (const invalidDocument of invalidDocuments) {
    await assert.rejects(loadMldsa44RuntimeKey(path, invalidDocument), /runtime_host_mldsa44_key_binding_invalid/);
  }
});

test('production admission host accepts an explicitly bound non-default ML-DSA-44 method id', async () => {
  const seed = new Uint8Array(32).fill(43);
  const alternateMethod = `${did}#post-quantum-authentication`;
  const signer = await createMldsa44OanSigner(alternateMethod, { async loadSeed() { return seed; } });
  const publicKey = String((await signer.publicKey()).publicKeyMultibase);
  const path = keyFile({ seed, publicKeyMultibase: publicKey, verificationMethodId: alternateMethod });
  const alternateDocument = document(publicKey, alternateMethod);
  const loaded = await loadMldsa44RuntimeKey(path, alternateDocument);
  assert.equal(loaded.verificationMethodId, alternateMethod);
  loaded.seed.fill(0);
});

function document(publicKeyMultibase: string, verificationMethodId = method) {
  return {
    id: did,
    verificationMethod: [{ id: verificationMethodId, type: 'Multikey', controller: did, publicKeyMultibase }],
    authentication: [verificationMethodId],
    assertionMethod: [verificationMethodId],
  };
}

function keyFile(input: {
  seed: Uint8Array;
  publicKeyMultibase: string;
  verificationMethodId?: string;
  encodedSeed?: string;
  algorithm?: string;
  extra?: boolean;
}): string {
  const directory = mkdtempSync(join(tmpdir(), 'oan-runtime-mldsa44-'));
  const path = join(directory, 'key.json');
  writeFileSync(path, JSON.stringify({
    algorithm: input.algorithm ?? 'ML-DSA-44', verificationMethodId: input.verificationMethodId ?? method,
    seed: input.encodedSeed ?? Buffer.from(input.seed).toString('base64url'),
    publicKeyMultibase: input.publicKeyMultibase,
    ...(input.extra ? { extra: true } : {}),
  }), 'utf8');
  return path;
}
