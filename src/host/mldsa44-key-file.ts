// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { readFile } from 'node:fs/promises';
import { createMldsa44OanSigner } from '@openagenet/oan-sdk-ts';

interface DidVerificationMethod {
  id: string;
  type: string;
  controller: string;
  publicKeyMultibase?: string;
}

export interface Mldsa44IdentityDocument {
  id: string;
  verificationMethod?: DidVerificationMethod[];
  authentication?: string[];
  assertionMethod?: string[];
}

export interface Mldsa44RuntimeKey {
  verificationMethodId: string;
  seed: Uint8Array;
  publicKeyMultibase: string;
}

interface Mldsa44KeyFile {
  algorithm: string;
  verificationMethodId: string;
  seed: string;
  publicKeyMultibase: string;
}

export async function loadMldsa44RuntimeKey(
  path: string,
  document: Mldsa44IdentityDocument,
): Promise<Mldsa44RuntimeKey> {
  let value: Mldsa44KeyFile;
  try {
    const parsed: unknown = JSON.parse(await readFile(path, 'utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)
      || Object.keys(parsed).sort().join(',') !== 'algorithm,publicKeyMultibase,seed,verificationMethodId') {
      throw new Error('invalid_shape');
    }
    value = parsed as Mldsa44KeyFile;
  } catch {
    throw new Error('runtime_host_mldsa44_key_invalid');
  }
  if (value.algorithm !== 'ML-DSA-44'
    || typeof value.verificationMethodId !== 'string'
    || typeof value.seed !== 'string'
    || typeof value.publicKeyMultibase !== 'string') {
    throw new Error('runtime_host_mldsa44_key_invalid');
  }
  const seed = Buffer.from(value.seed, 'base64url');
  if (seed.length !== 32 || seed.toString('base64url') !== value.seed) {
    seed.fill(0);
    throw new Error('runtime_host_mldsa44_key_invalid');
  }
  const method = document.verificationMethod?.find(entry =>
    entry.id === value.verificationMethodId
    && entry.type === 'Multikey'
    && entry.controller === document.id
    && entry.publicKeyMultibase === value.publicKeyMultibase);
  if (!method || !document.authentication?.includes(method.id)
    || !document.assertionMethod?.includes(method.id)) {
    seed.fill(0);
    throw new Error('runtime_host_mldsa44_key_binding_invalid');
  }
  const exportedSeed = await (async () => {
    try {
      const signer = await createMldsa44OanSigner(method.id, {
        async loadSeed() { return new Uint8Array(seed); },
      });
      const publicKey = await signer.publicKey();
      if (publicKey.publicKeyMultibase !== value.publicKeyMultibase) {
        throw new Error('runtime_host_mldsa44_key_binding_invalid');
      }
      return new Uint8Array(seed);
    } finally {
      seed.fill(0);
    }
  })();
  return {
    verificationMethodId: method.id,
    seed: exportedSeed,
    publicKeyMultibase: value.publicKeyMultibase,
  };
}
