// Copyright (c) 2026 OpenAgenet contributors
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com
// Cross-language fixture: invoked by Gateway and Sidecar Windows connector tests.
import { createAuthenticatedRuntimeIpc, listenAuthenticatedRuntimeIpc } from '../dist/host/verify-ipc.js';

const [endpoint, token, callerId, tenantId] = process.argv.slice(2);
if (!endpoint || !token || !callerId) throw new Error('fixture_configuration_invalid');
const contractDigest = 'sha256:72e4ff7fdbeaf4719754c19988117d5e46c24b2758633ec81a31ad2f3fa64d50';
const server = createAuthenticatedRuntimeIpc({
  token, callerId, tenantId: tenantId === '-' ? undefined : tenantId,
  verify: async ({ audience, requestId, payloadDigest, callbackDid }) => ({
    subjectDid: 'did:oan:fixture', audienceDid: audience, requestId, payloadDigest,
    ...(callbackDid ? { callbackDid } : {}),
  }),
  sign: async intent => ({ fixtureSigned: true, intent }),
  presentation: async (caller, frame) => {
    if (frame?.schemaVersion !== '1' || typeof frame.requestId !== 'string') throw new Error('vp_profile_unsupported');
    if (frame.operation === 'presentation.capabilities') {
      return {
        schemaVersion: '1', requestId: frame.requestId, decision: 'allow',
        result: {
          schemaVersion: '1', contractDigest, profiles: ['oan-vp'], cryptosuites: ['eddsa-jcs-2022'],
          maxPresentationBytes: 196608, operations: ['presentation.verify'],
        },
      };
    }
    if (frame.operation !== 'presentation.verify') throw new Error('vp_profile_unsupported');
    const input = frame.input;
    const presentation = input?.presentation;
    const context = presentation?.presentationContext;
    if (!input || !presentation || !context || typeof input.presentationRequestId !== 'string') throw new Error('vp_malformed');
    const receiptId = `receipt-${frame.requestId}`;
    const result = {
      schemaVersion: '1', contractDigest, decision: 'allow', receiptId,
      requestId: input.presentationRequestId, cryptosuite: 'eddsa-jcs-2022', holder: presentation.holder,
      verifier: context.verifier, caller: caller.callerId, tenant: caller.tenantId ?? '',
      sessionId: context.sessionId, operation: context.operation,
      requestBindingDigest: context.requestBindingDigest,
      presentation: { structure: 'valid', holderProof: 'valid', requestBinding: 'valid', replay: 'fresh' },
      governance: { state: 'active', freshness: 'current' },
      credentials: [{
        type: 'AgentCredential', issuer: context.verifier, subject: presentation.holder,
        cryptosuite: 'eddsa-jcs-2022', verificationMethod: `${context.verifier}#key-1`,
        signature: 'valid', status: 'active', issuerAuthorization: 'valid', claimsPolicy: 'satisfied',
      }],
      effectiveClaims: { subjectDid: presentation.holder, credentialTypes: ['AgentCredential'] },
      expiresAt: '2099-01-01T00:00:00Z',
    };
    return { schemaVersion: '1', requestId: frame.requestId, decision: 'allow', receiptId, result };
  },
});
await listenAuthenticatedRuntimeIpc(server, endpoint);
process.stdout.write('READY\n');
