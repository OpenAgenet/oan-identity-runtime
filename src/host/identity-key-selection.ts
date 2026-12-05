// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { ed25519PublicKeyMultibase } from '@openagenet/oan-sdk-ts';

interface IdentityWithEd25519Key {
  did: string;
  verificationMethodId: string;
  privateKeyJwk: Record<string, unknown>;
  didDocument: {
    verificationMethod?: Array<{
      id: string;
      type?: string;
      controller?: string;
      publicKeyMultibase?: string;
      publicKeyJwk?: Record<string, unknown>;
    }>;
    authentication?: string[];
    assertionMethod?: string[];
  };
}

export function selectEd25519PresentationMethod(value: IdentityWithEd25519Key): string {
  const publicKey = publicEd25519Jwk(value.privateKeyJwk);
  const publicKeyMultibase = ed25519PublicKeyMultibase(publicKey);
  const candidates = value.didDocument.verificationMethod?.filter(method =>
    method.type === 'Multikey'
    && method.controller === value.did
    && method.publicKeyMultibase === publicKeyMultibase
    && method.publicKeyJwk === undefined
    && value.didDocument.authentication?.includes(method.id)
    && value.didDocument.assertionMethod?.includes(method.id)) ?? [];
  if (candidates.length !== 1) throw new Error('runtime_host_ed25519_multikey_invalid');
  return candidates[0]!.id;
}

export function publicEd25519Jwk(value: Record<string, unknown>): Record<string, unknown> {
  if (value.kty !== 'OKP' || value.crv !== 'Ed25519'
    || typeof value.x !== 'string' || typeof value.d !== 'string') {
    throw new Error('runtime_host_ed25519_key_invalid');
  }
  return { kty: 'OKP', crv: 'Ed25519', x: value.x };
}
