// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { createHash } from 'node:crypto';
import { canonicalJson } from '@openagenet/oan-sdk-ts';

export const PRESENTATION_CONTRACT = Object.freeze({
  profile: 'oan-vp',
  contexts: Object.freeze([{
    url: 'https://www.openagenet.xyz/ns/credentials',
    digest: 'sha256:1ecec7df262c587751aa97dc4fd4085d411f897039ff11f8445fb54a8d0609cb',
  }]),
  schemas: Object.freeze([
    {
      url: 'https://www.openagenet.xyz/schemas/credentials/credential-common.schema.json',
      digest: 'sha256:4331adaf583b8191b5e76fe0b6fc96ec1b71bc57f637642b306f7c29344e1bef',
    },
    {
      url: 'https://www.openagenet.xyz/schemas/credentials/OANAuditResultCredential.json',
      digest: 'sha256:f49abdc43c87d70e1805a8afa095e6ddb022090ebec7d02b7b44382d8bb25e13',
    },
    {
      url: 'https://www.openagenet.xyz/schemas/credentials/OANBusinessFactCredential.json',
      digest: 'sha256:c6e421cb19bbaa4b46928e4b229f5405dfa9340315aea3dc27f6bec147ba3ebe',
    },
    {
      url: 'https://www.openagenet.xyz/schemas/credentials/OANInfrastructureAuthorizationCredential.json',
      digest: 'sha256:0d4bbf519f9bde850a0d3bc30c7b59ae19eb1fe51f4b9f7a41e29fafcdbd1fb8',
    },
    {
      url: 'https://www.openagenet.xyz/schemas/credentials/OANQualificationCredential.json',
      digest: 'sha256:2803f6f43e770a5d8117779f645648da96e95757a503baef676a2129973745c5',
    },
    {
      url: 'https://www.openagenet.xyz/schemas/credentials/OANResourceRegistrationCredential.json',
      digest: 'sha256:765a7d01d66b8a98e51269fe3f80045fb22289bfa5158f53a07ffba9a9d84743',
    },
    {
      url: 'https://www.openagenet.xyz/schemas/credentials/OANSelfClaimedCapabilityCredential.json',
      digest: 'sha256:28caaeff19663f14c931a5df3328fcb76316cec2719d07c3260a9feb6274d925',
    },
    {
      url: 'https://www.openagenet.xyz/schemas/infrastructure-admission/vc-issuer-authorization-credential',
      digest: 'sha256:c94e34afea488f141cc1eb10ce5d7e6b510f8c0ca1fd5a04f5ddce5d39686e39',
    },
    {
      url: 'https://www.openagenet.xyz/schemas/vp/presentation-request',
      digest: 'sha256:75afdaf65b42e82e94da0efb4c716caef701c8c916401eb1327ff44438fc390c',
    },
    {
      url: 'https://www.openagenet.xyz/schemas/vp/signed-presentation-request',
      digest: 'sha256:8c7121d0108d74325284c8d1788879b1ad0e888f61474f4996e138815ee6063c',
    },
    {
      url: 'https://www.openagenet.xyz/schemas/verifiable-presentation.json',
      digest: 'sha256:d9484eb086c81150fbc29d19db5f048c9b4f6be2ca2f381167a535d9c336d8f7',
    },
    {
      url: 'https://www.openagenet.xyz/schemas/verification-result.json',
      digest: 'sha256:9ef2e549483ac56cc020839a48ade522037c7985bd3f5f2819eddd92cdbd2b2c',
    },
  ]),
  mediaTypes: Object.freeze(['application/vc', 'application/vp'] as const),
  representations: Object.freeze(['json-ld-data-integrity'] as const),
  cryptosuites: Object.freeze(['eddsa-jcs-2022', 'oan-sm2-sm3-jcs-2026', 'mldsa44-jcs-2024']),
});

export const PRESENTATION_CONTRACT_DIGEST = `sha256:${createHash('sha256')
  .update(canonicalJson(PRESENTATION_CONTRACT), 'utf8').digest('hex')}`;
