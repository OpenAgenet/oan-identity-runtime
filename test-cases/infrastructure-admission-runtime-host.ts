// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { encode as base58Encode, decode as base58Decode } from 'base58-universal';
import {
  canonicalJson,
  createJwkOanSigner,
  oanNativeCredentialEnvelopeAdapter,
} from '@openagenet/oan-sdk-ts';
import {
  createAuthenticatedRuntimeIpc,
  listenAuthenticatedRuntimeIpc,
  IdentityCatalog,
  KeyProviderRegistry,
  MemoryAuditSink,
  MemoryKeyProvider,
  RuntimePresentationPolicy,
  SqlitePresentationStateStore,
  createPresentationHandler,
  infrastructureAdmissionPolicyRules,
} from '../src/index.js';

const [role, identityPath, peerIdentityPath, socketPath, token, statePath, endpoint] = process.argv.slice(2);
if (!role || !identityPath || !peerIdentityPath || !socketPath || !token || !statePath || !endpoint
  || !['root', 'registrar', 'discovery'].includes(role)) throw new Error('runtime_host_arguments_invalid');

const identity = JSON.parse(await readFile(identityPath, 'utf8'));
const peers = await Promise.all(peerIdentityPath.split('|').map(async value => JSON.parse(await readFile(value, 'utf8'))));
const peer = peers[0];
const identityRef = role;
const callerId = role === 'root' ? 'root-admission' : 'registrar-admission';
const effectiveCallerId = role === 'discovery' ? 'discovery-admission' : callerId;
const tenantId = 'infrastructure';
const roleForIdentity = (value: Record<string, any>): 'registrar' | 'discovery' =>
  value.didDocument?.oanMetadata?.resourceType === 'discovery_node' ? 'discovery' : 'registrar';
const catalog = new IdentityCatalog();
await catalog.add({
  id: identityRef,
  did: identity.did,
  kind: 'infrastructure',
  status: 'registered',
  verificationMethodId: identity.verificationMethodId,
  keyRef: `${identityRef}-key`,
  didDocument: identity.didDocument,
  evidenceRefs: [],
});
const keyProvider = new MemoryKeyProvider();
await keyProvider.importJwk(`${identityRef}-key`, identity.verificationMethodId, identity.privateKeyJwk);
const keys = new KeyProviderRegistry([keyProvider], [{
  id: `${identityRef}-key`,
  providerId: keyProvider.id,
  providerKeyId: `${identityRef}-key`,
  purposes: ['presentation-request', 'presentation'],
}]);
const sessions = {
  async requireAuthenticated(id: string, localDid: string, peerDid: string) {
    if (localDid !== identity.did || !peers.some(value => value.did === peerDid)) throw new Error('session_scope_mismatch');
    return {
      id,
      localDid,
      peerDid,
      state: 'authenticated' as const,
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
    };
  },
};
const credentialVerifier = {
  async verify(credential: Readonly<Record<string, unknown>>) {
    const issuer = typeof credential.issuer === 'string' ? credential.issuer : '';
    const subjectValue = credential.credentialSubject;
    const subject = subjectValue && typeof subjectValue === 'object' && !Array.isArray(subjectValue)
      ? subjectValue as Record<string, unknown> : {};
    const types = Array.isArray(credential.type) ? credential.type.filter((value): value is string => typeof value === 'string') : [];
    const type = types.find(value => value !== 'VerifiableCredential') ?? '';
    const proof = credential.proof as Record<string, unknown> | undefined;
    let signature: 'valid' | 'invalid' = 'invalid';
    try {
      if (issuer === (role === 'root' ? identity.did : peer.did)
        && proof?.verificationMethod === `${issuer}#key-1`
        && typeof proof.proofValue === 'string' && proof.proofValue.startsWith('z')) {
        const unsigned = structuredClone(credential) as Record<string, unknown>;
        delete unsigned.proof;
        const publicJwk = role === 'root' ? identity.publicKeyJwk : peer.publicKeyJwk;
        const key = await crypto.subtle.importKey('jwk', publicJwk as JsonWebKey, 'Ed25519', false, ['verify']);
        signature = await crypto.subtle.verify('Ed25519', key,
          new Uint8Array(base58Decode(String(proof.proofValue).slice(1))),
          new TextEncoder().encode(canonicalJson(unsigned))) ? 'valid' : 'invalid';
      }
    } catch { signature = 'invalid'; }
    const status = (credential.credentialStatus as Record<string, unknown> | undefined)?.status === 'active'
      ? 'active' as const : 'unknown' as const;
    const subjectDid = typeof subject.id === 'string' ? subject.id : '';
    const subjectIdentity = role === 'root' ? peers.find(value => value.did === subjectDid) : identity;
    const valid = type === 'OANInfrastructureAuthorizationCredential' && issuer === (role === 'root' ? identity.did : peer.did)
      && Boolean(subjectIdentity) && subjectDid === subjectIdentity?.did && signature === 'valid' && status === 'active';
    return {
      valid,
      signature,
      issuerAuthorization: valid ? 'valid' as const : 'invalid' as const,
      status,
      type,
      issuer,
      subject: subjectDid,
      validFrom: typeof credential.issuanceDate === 'string' ? credential.issuanceDate : undefined,
      validUntil: typeof credential.expirationDate === 'string' ? credential.expirationDate : undefined,
      governance: { state: valid ? 'active' as const : 'unknown' as const, freshness: valid ? 'current' as const : 'unknown' as const },
      ...(valid ? { effectiveClaims: {
        subjectDid,
        role: roleForIdentity(subjectIdentity),
        endpoint: typeof subject.endpoint === 'string' ? subject.endpoint : '',
        authorizedDomains: Array.isArray(subject.authorizedDomains) ? subject.authorizedDomains.map(String) : [],
        didDocumentStableHash: typeof subject.didDocumentHash === 'string' ? subject.didDocumentHash : '',
        governanceVersion: 'local-test',
      } } : { reasonCode: 'vp_credential_invalid' }),
    };
  },
};
const resolveKey = async (did: string, verificationMethod: string) => {
  const source = did === identity.did ? identity : peers.find(value => value.did === did);
  if (!source || verificationMethod !== `${did}#key-1`) throw new Error('key_unknown');
  return structuredClone(source.publicKeyJwk);
};
const state = new SqlitePresentationStateStore(statePath, createHash('sha256').update(token).digest());
const policy = new RuntimePresentationPolicy(infrastructureAdmissionPolicyRules(peers.map(value => ({
  callerId: effectiveCallerId,
  tenantId,
  identityRef,
  peerDid: value.did,
  protocol: 'oan-infrastructure-admission',
  role: role === 'root' ? roleForIdentity(value) : roleForIdentity(identity),
}))));
const handler = await createPresentationHandler({
  factoryVersion: '1',
  trustedHostCallers: [effectiveCallerId],
  trustedHostBindings: [{ callerId: effectiveCallerId, tenantId, identityRefs: [identityRef] }],
  selfCheckIdentityRefs: [identityRef],
  dependencies: {
    catalog,
    keys,
    sessions,
    state,
    credentialVerifier,
    trustAdapter: { wrap: base => base },
    representationAdapter: oanNativeCredentialEnvelopeAdapter,
    holderKeys: { resolve: input => resolveKey(input.holder, input.verificationMethod) },
    requestKeys: { resolve: input => resolveKey(input.verifier, input.verificationMethod) },
    holderRelationship: { async verify(input) { return input.holder === input.subject; } },
    approval: { async approve() { return true; } },
    policy,
    audit: new MemoryAuditSink(),
  },
});

if (role !== 'root') {
  const rootSigner = await createJwkOanSigner(peer.verificationMethodId, peer.privateKeyJwk);
  const issuedAt = new Date(Date.now() - 60_000).toISOString();
  const unsigned = {
    id: `urn:oan:local-test:${identity.did}`,
    '@context': ['https://www.w3.org/2018/credentials/v1', 'https://openagenet.xyz/did-oan-specs/v1'],
    type: ['VerifiableCredential', 'OANInfrastructureAuthorizationCredential'],
    issuer: peer.did,
    issuanceDate: issuedAt,
    expirationDate: new Date(Date.now() + 300_000).toISOString(),
    credentialSubject: {
      id: identity.did,
      role: roleForIdentity(identity),
      endpoint,
      authorizedDomains: identity.didDocument.oanMetadata?.authorizedDomains ?? ['*'],
      didDocumentHash: `sha256:${createHash('sha256').update(canonicalJson(identity.didDocument)).digest('hex')}`,
    },
    credentialStatus: { id: 'urn:oan:local-test:status', type: 'OANCredentialStatus', status: 'active' },
  };
  const signature = await rootSigner.signPreparedInput(new TextEncoder().encode(canonicalJson(unsigned)));
  const credential = { ...unsigned, proof: {
    type: 'DataIntegrityProof',
    cryptosuite: 'oan-eddsa-jcs-2026',
    verificationMethod: peer.verificationMethodId,
    proofPurpose: 'assertionMethod',
    proofValue: `z${base58Encode(new Uint8Array(signature))}`,
  } };
  const imported = await handler({ callerId: effectiveCallerId, tenantId }, {
    schemaVersion: '1',
    requestId: 'local-infrastructure-credential-import',
    operation: 'credential.import',
    input: { identityRef, rawJson: JSON.stringify(credential), mediaType: 'application/json', disclosure: 'public', quarantineInvalid: false },
  });
  if (imported.decision !== 'allow') throw new Error(imported.errorCode ?? 'credential_import_failed');
}

const server = createAuthenticatedRuntimeIpc({
  token,
  callerId: effectiveCallerId,
  tenantId,
  verify: async () => { throw new Error('verify_not_configured'); },
  presentation: async (caller, frame) => {
    try {
      const result = await handler(caller, frame as never);
      process.stderr.write(`${JSON.stringify({ code: 'local_admission_runtime_operation', role, operation: (frame as { operation?: string }).operation, decision: result.decision, errorCode: result.errorCode ?? null })}\n`);
      return result;
    } catch (error) {
      process.stderr.write(`${JSON.stringify({ code: 'local_admission_runtime_error', role, operation: (frame as { operation?: string }).operation, error: error instanceof Error ? error.message : 'unknown' })}\n`);
      throw error;
    }
  },
});
await listenAuthenticatedRuntimeIpc(server, socketPath);
process.stdout.write(`${JSON.stringify({ status: 'ready', role, pid: process.pid, socketPath, did: identity.did })}\n`);
await new Promise(() => {});
