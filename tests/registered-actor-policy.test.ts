// Copyright (c) 2026 OpenAgenet contributors
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com
import test from 'node:test';
import assert from 'node:assert/strict';
import { registeredActorPolicy, registeredCredentialEvidence, resolveRegistrationCredentialLiveStatus } from '../src/host/registered-actor.js';
import type { PolicyRule, SignIntent } from '../src/policy/index.js';

const intent: SignIntent = { identityRef: 'actor', audienceDid: 'did:oan:test:peer', purpose: 'request', protocol: 'mcp', operation: 'tools/call', protocolVersion: '2025-11-25', serviceRef: 'service', sessionId: 'session', requestId: 'request', payload: {} };
test('registered actor preserves legacy caller, tenant and per-request policy defaults', async () => {
  const config = registeredActorPolicy({ identityRef: 'actor' });
  assert.deepEqual(config.caller, { callerId: 'actor', tenantId: 'oan-reference' });
  await config.forRequest(intent.audienceDid, 'mcp', 'tools/call').authorize(config.caller, intent);
});
test('registered actor trusted tenant and allowlist are isolated, snapshotted and fail closed', async () => {
  const rule: PolicyRule = { callerId: 'host', tenantId: 'team', identityRef: 'actor', audienceDid: intent.audienceDid, purpose: 'request', protocol: 'mcp', operation: 'tools/call' };
  const config = registeredActorPolicy({ identityRef: 'actor', callerId: 'host', tenantId: 'team', policyRules: [rule] });
  rule.operation = 'other';
  const policy = config.forRequest(intent.audienceDid, 'mcp', 'tools/call');
  await policy.authorize(config.caller, intent);
  await assert.rejects(policy.authorize({ ...config.caller, tenantId: 'other' }, intent), /policy_denied/);
  await assert.rejects(policy.authorize(config.caller, { ...intent, operation: 'other' }), /policy_denied/);
  await assert.rejects(policy.authorize(config.caller, { ...intent, audienceDid: 'did:oan:test:other' }), /policy_denied/);
  await assert.rejects(registeredActorPolicy({ identityRef: 'actor', policyRules: [] }).forRequest(intent.audienceDid, 'mcp', 'tools/call').authorize({ callerId: 'actor', tenantId: 'oan-reference' }, intent), /policy_denied/);
  assert.throws(() => registeredActorPolicy({ identityRef: 'actor', tenantId: ' ' }), /runtime_actor_context_invalid/);
  assert.throws(() => { (config.caller as { tenantId: string }).tenantId = 'other'; }, TypeError);
  for (const invalid of [null, {}, [null], [{ ...rule, operation: '' }], [{ ...rule, protocol: 'other' }]]) {
    assert.throws(() => registeredActorPolicy({ identityRef: 'actor', policyRules: invalid as any }), /runtime_actor_policy_invalid/);
  }
});

test('registered actor preserves live revoked, expired and unknown credential states', async () => {
  const now = Date.parse('2026-12-02T00:00:00Z');
  const credential = {
    id: 'urn:uuid:credential', issuer: 'did:oan:test:registrar',
    type: ['VerifiableCredential', 'OANResourceRegistrationCredential'],
    credentialSubject: { id: 'did:oan:test:actor' },
    credentialStatus: { id: 'https://registrar.example/credentials/status-1' },
  };
  const response = (state: string, overrides: Record<string, unknown> = {}) => new Response(JSON.stringify({
    issuerDid: credential.issuer, subjectDid: credential.credentialSubject.id,
    credentialId: credential.id, state, updatedAt: '2026-12-01T23:59:50Z',
    nextUpdate: '2026-12-02T00:00:30Z', ...overrides,
  }), { status: 200, headers: { 'content-type': 'application/json' } });
  const revoked = await resolveRegistrationCredentialLiveStatus(credential, {
    issuer: credential.issuer, subject: credential.credentialSubject.id, credentialId: credential.id, now,
    fetchImpl: (async () => response('revoked')) as typeof fetch,
  });
  assert.equal(revoked, 'revoked');
  assert.equal(await resolveRegistrationCredentialLiveStatus(credential, {
    issuer: credential.issuer, subject: credential.credentialSubject.id, credentialId: credential.id, now,
    fetchImpl: (async () => response('active')) as typeof fetch,
  }), 'active');
  assert.equal(await resolveRegistrationCredentialLiveStatus(credential, {
    issuer: credential.issuer, subject: credential.credentialSubject.id, credentialId: credential.id, now,
    fetchImpl: (async () => {
      await new Promise(resolve => setTimeout(resolve, 3_100));
      return response('active');
    }) as typeof fetch,
  }), 'active');
  assert.equal(await resolveRegistrationCredentialLiveStatus(credential, {
    issuer: credential.issuer, subject: credential.credentialSubject.id, credentialId: credential.id, now,
    fetchImpl: (async () => response('active', { credentialId: 'urn:uuid:other' })) as typeof fetch,
  }), 'unknown');
  assert.equal(await resolveRegistrationCredentialLiveStatus(credential, {
    issuer: credential.issuer, subject: credential.credentialSubject.id, credentialId: credential.id, now,
    fetchImpl: (async () => new Response(JSON.stringify({ state: 'revoked' }), {
      status: 200, headers: { 'content-type': 'text/plain' },
    })) as typeof fetch,
  }), 'unknown');
  assert.equal(await resolveRegistrationCredentialLiveStatus(credential, {
    issuer: credential.issuer, subject: credential.credentialSubject.id, credentialId: credential.id, now,
    fetchImpl: (async () => { throw new Error('timeout'); }) as typeof fetch,
  }), 'unknown');
  assert.equal(await resolveRegistrationCredentialLiveStatus(credential, {
    issuer: credential.issuer, subject: credential.credentialSubject.id, credentialId: credential.id, now,
    fetchImpl: (async () => response('active', { nextUpdate: '2026-12-01T23:59:59Z' })) as typeof fetch,
  }), 'unknown');
  assert.equal(await resolveRegistrationCredentialLiveStatus(credential, {
    issuer: credential.issuer, subject: credential.credentialSubject.id, credentialId: credential.id, now,
    fetchImpl: (async () => new Response('{}', { status: 200,
      headers: { 'content-type': 'application/json', 'content-length': '65537' } })) as typeof fetch,
  }), 'unknown');
  let expiredFetchCalled = false;
  assert.equal(await resolveRegistrationCredentialLiveStatus({ ...credential, validUntil: '2026-12-01T23:59:59Z' }, {
    issuer: credential.issuer, subject: credential.credentialSubject.id, credentialId: credential.id, now,
    fetchImpl: (async () => { expiredFetchCalled = true; return response('active'); }) as typeof fetch,
  }), 'expired');
  assert.equal(expiredFetchCalled, false);
  const report = { valid: false, checks: [
    { name: 'privateVc', status: 'passed' }, { name: 'registrationTrust', status: 'passed' },
    { name: 'registrationStatus', status: 'failed' },
  ] } as any;
  assert.deepEqual(registeredCredentialEvidence(credential, report, revoked), {
    valid: false, signature: 'valid', issuerAuthorization: 'valid', status: 'revoked',
    type: 'OANResourceRegistrationCredential', issuer: credential.issuer, subject: credential.credentialSubject.id,
    governance: { state: 'active', freshness: 'current' }, reasonCode: 'vp_credential_revoked',
  });
  assert.equal(registeredCredentialEvidence(credential, report, 'expired').reasonCode, 'vp_credential_expired');
  assert.equal(registeredCredentialEvidence(credential, report, 'unknown').reasonCode, 'vp_credential_status_unknown');
});
