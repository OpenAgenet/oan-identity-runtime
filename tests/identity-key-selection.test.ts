// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import assert from 'node:assert/strict';
import test from 'node:test';
import { createOanIdentityRecord, ed25519PublicKeyMultibase } from '@openagenet/oan-sdk-ts';
import { selectEd25519PresentationMethod } from '../src/host/identity-key-selection.js';

test('runtime host selects the Ed25519 key by public binding when ML-DSA Multikey is listed first', async () => {
  const identity = await createOanIdentityRecord({ label: 'runtime-host', resourceType: 'skill', kind: 'agent' });
  const edMethod = `${identity.did}#key-ed25519-multikey`;
  const mlMethod = `${identity.did}#key-mldsa44`;
  const didDocument = structuredClone(identity.didDocument);
  didDocument.verificationMethod = [
    { id: mlMethod, type: 'Multikey', controller: identity.did, publicKeyMultibase: `u${'A'.repeat(1752)}` },
    {
      id: edMethod,
      type: 'Multikey',
      controller: identity.did,
      publicKeyMultibase: ed25519PublicKeyMultibase(identity.publicKeyJwk),
    },
  ];
  didDocument.authentication = [mlMethod, edMethod];
  didDocument.assertionMethod = [mlMethod, edMethod];
  assert.equal(selectEd25519PresentationMethod({
    did: identity.did,
    verificationMethodId: identity.verificationMethodId,
    privateKeyJwk: identity.privateKeyJwk,
    didDocument,
  }), edMethod);

  didDocument.verificationMethod.push({ ...didDocument.verificationMethod[1]!, id: `${identity.did}#duplicate` });
  didDocument.authentication.push(`${identity.did}#duplicate`);
  didDocument.assertionMethod.push(`${identity.did}#duplicate`);
  assert.throws(() => selectEd25519PresentationMethod({
    did: identity.did,
    verificationMethodId: identity.verificationMethodId,
    privateKeyJwk: identity.privateKeyJwk,
    didDocument,
  }), /runtime_host_ed25519_multikey_invalid/);
});
