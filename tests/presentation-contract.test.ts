// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { canonicalJson } from '@openagenet/oan-sdk-ts';
import { PRESENTATION_CONTRACT, PRESENTATION_CONTRACT_DIGEST } from '../src/index.js';

test('frozen Context, Schema and Runtime contract digests cannot drift independently', () => {
  const common = resolve(process.cwd(), '..', 'oan-protocol-common');
  const context = JSON.parse(readFileSync(resolve(common, 'schemas/vp/oan-vp-context.json'), 'utf8'));
  const contextDigest = createHash('sha256').update(canonicalJson(context), 'utf8').digest('hex');
  assert.equal(PRESENTATION_CONTRACT.contexts[0]?.digest, `sha256:${contextDigest}`);
  const files = new Map<string, string>([
    ['https://www.openagenet.xyz/schemas/credentials/credential-common.schema.json', 'schemas/credentials/credential-common.schema.json'],
    ['https://www.openagenet.xyz/schemas/credentials/OANAuditResultCredential.json', 'schemas/credentials/OANAuditResultCredential.json'],
    ['https://www.openagenet.xyz/schemas/credentials/OANBusinessFactCredential.json', 'schemas/credentials/OANBusinessFactCredential.json'],
    ['https://www.openagenet.xyz/schemas/credentials/OANInfrastructureAuthorizationCredential.json', 'schemas/credentials/OANInfrastructureAuthorizationCredential.json'],
    ['https://www.openagenet.xyz/schemas/credentials/OANQualificationCredential.json', 'schemas/credentials/OANQualificationCredential.json'],
    ['https://www.openagenet.xyz/schemas/credentials/OANResourceRegistrationCredential.json', 'schemas/credentials/OANResourceRegistrationCredential.json'],
    ['https://www.openagenet.xyz/schemas/credentials/OANSelfClaimedCapabilityCredential.json', 'schemas/credentials/OANSelfClaimedCapabilityCredential.json'],
    ['https://www.openagenet.xyz/schemas/infrastructure-admission/vc-issuer-authorization-credential', 'schemas/infrastructure-admission/vc-issuer-authorization-credential.schema.json'],
    ['https://www.openagenet.xyz/schemas/vp/presentation-request', 'schemas/vp/presentation-request.schema.json'],
    ['https://www.openagenet.xyz/schemas/vp/signed-presentation-request', 'schemas/vp/signed-presentation-request.schema.json'],
    ['https://www.openagenet.xyz/schemas/verifiable-presentation.json', 'schemas/vp/verifiable-presentation.schema.json'],
    ['https://www.openagenet.xyz/schemas/verification-result.json', 'schemas/vp/verification-result.schema.json'],
  ]);
  assert.equal(PRESENTATION_CONTRACT.schemas.length, files.size);
  for (const entry of PRESENTATION_CONTRACT.schemas) {
    const path = files.get(entry.url);
    assert.ok(path, `unexpected contract Schema URL: ${entry.url}`);
    const bytes = readFileSync(resolve(common, path));
    const digestInput = entry.url.includes('/schemas/credentials/')
      || entry.url.includes('/schemas/infrastructure-admission/')
      ? canonicalJson(JSON.parse(bytes.toString('utf8')))
      : bytes;
    assert.equal(entry?.digest, `sha256:${createHash('sha256').update(digestInput).digest('hex')}`);
  }
  assert.equal(PRESENTATION_CONTRACT_DIGEST, `sha256:${createHash('sha256')
    .update(canonicalJson(PRESENTATION_CONTRACT), 'utf8').digest('hex')}`);
});
