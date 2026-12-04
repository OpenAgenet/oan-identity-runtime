// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import {
  createJwkOanSigner,
  createMldsa44OanSigner,
  signVerifiableCredential,
  verifyVerifiableCredentialWithDidDocument,
  type OanSigner,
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

const [
  role,
  identityPath,
  peerIdentityPath,
  socketPath,
  token,
  statePath,
  endpoint,
  didDocumentStableHash,
  presentationCryptosuite = 'eddsa-jcs-2022',
  authorizationCredentialCryptosuite = presentationCryptosuite,
] = process.argv.slice(2);
if (!role || !identityPath || !peerIdentityPath || !socketPath || !token || !statePath || !endpoint
  || !/^sha256:[0-9a-f]{64}$/.test(didDocumentStableHash)
  || !['eddsa-jcs-2022', 'mldsa44-jcs-2024'].includes(presentationCryptosuite)
  || !['eddsa-jcs-2022', 'mldsa44-jcs-2024'].includes(authorizationCredentialCryptosuite)
  || !['root', 'registrar', 'discovery', 'vc-issuer'].includes(role)) throw new Error('runtime_host_arguments_invalid');

const identity = JSON.parse(await readFile(identityPath, 'utf8'));
const peers = await Promise.all(peerIdentityPath.split('|').map(async value => JSON.parse(await readFile(value, 'utf8'))));
const peer = peers[0];
const identityRef = role;
const callerId = role === 'root' ? 'root-admission' : `${role}-admission`;
const effectiveCallerId = callerId;
const tenantId = 'infrastructure';
const infrastructureCredentialLifetimeMs = 24 * 60 * 60 * 1000;
const roleForIdentity = (value: Record<string, any>): 'registrar' | 'discovery' | 'vc_issuer' => {
  const resourceType = value.didDocument?.oanMetadata?.resourceType;
  if (resourceType === 'discovery_node') return 'discovery';
  if (resourceType === 'vc_issuer_node') return 'vc_issuer';
  return 'registrar';
};
const credentialMethod = (value: Record<string, any>) => {
  const method = value.didDocument?.verificationMethod?.find((entry: Record<string, unknown>) =>
    entry.type === 'Multikey' && entry.controller === value.did && entry.publicKeyJwk === undefined
    && typeof entry.publicKeyMultibase === 'string' && value.didDocument.assertionMethod?.includes(entry.id));
  if (!method) throw new Error('runtime_host_multikey_missing');
  return String(method.id);
};
const mldsa44Method = (value: Record<string, any>) => `${value.did}#key-mldsa44`;
const mldsa44Seed = (value: Record<string, any>) =>
  createHash('sha256').update(`oan-step3-admission:${value.did}`, 'utf8').digest();
const installMldsa44Method = async (value: Record<string, any>): Promise<OanSigner> => {
  const seed = mldsa44Seed(value);
  const signer = await createMldsa44OanSigner(mldsa44Method(value), {
    async loadSeed() { return new Uint8Array(seed); },
  });
  const publicKey = await signer.publicKey();
  const methodId = mldsa44Method(value);
  const methods = Array.isArray(value.didDocument.verificationMethod)
    ? value.didDocument.verificationMethod : [];
  if (!methods.some((entry: Record<string, unknown>) => entry.id === methodId)) {
    methods.push({
      id: methodId,
      type: 'Multikey',
      controller: value.did,
      publicKeyMultibase: publicKey.publicKeyMultibase,
    });
  }
  value.didDocument.verificationMethod = methods;
  for (const relationship of ['assertionMethod', 'authentication']) {
    const values = Array.isArray(value.didDocument[relationship]) ? value.didDocument[relationship] : [];
    if (!values.includes(methodId)) values.push(methodId);
    value.didDocument[relationship] = values;
  }
  return signer;
};
const localMldsa44Signer = await installMldsa44Method(identity);
const peerMldsa44Signers = new Map<string, OanSigner>();
for (const value of peers) peerMldsa44Signers.set(value.did, await installMldsa44Method(value));
const catalog = new IdentityCatalog();
await catalog.add({
  id: identityRef,
  did: identity.did,
  kind: 'infrastructure',
  status: 'registered',
  verificationMethodId: identity.verificationMethodId,
  keyRef: `${identityRef}-key`,
  keyBindings: [{
    cryptosuite: 'eddsa-jcs-2022',
    keyRef: `${identityRef}-key`,
    verificationMethodId: identity.verificationMethodId,
    purposes: ['presentation-request', 'presentation'],
  }, {
    cryptosuite: 'mldsa44-jcs-2024',
    keyRef: `${identityRef}-key-mldsa44`,
    verificationMethodId: mldsa44Method(identity),
    purposes: ['presentation-request', 'presentation'],
  }],
  didDocument: identity.didDocument,
  evidenceRefs: [],
});
const keyProvider = new MemoryKeyProvider();
await keyProvider.importJwk(`${identityRef}-key`, identity.verificationMethodId, identity.privateKeyJwk);
await keyProvider.importMldsa44Seed(
  `${identityRef}-key-mldsa44`,
  mldsa44Method(identity),
  mldsa44Seed(identity),
  String((await localMldsa44Signer.publicKey()).publicKeyMultibase),
);
const keys = new KeyProviderRegistry([keyProvider], [{
  id: `${identityRef}-key`,
  providerId: keyProvider.id,
  providerKeyId: `${identityRef}-key`,
  purposes: ['presentation-request', 'presentation'],
}, {
  id: `${identityRef}-key-mldsa44`,
  providerId: keyProvider.id,
  providerKeyId: `${identityRef}-key-mldsa44`,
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
    const subjectDid = typeof subject.id === 'string' ? subject.id : '';
    const subjectIdentity = role === 'root' ? peers.find(value => value.did === subjectDid) : identity;
    const expectedType = roleForIdentity(subjectIdentity ?? {}) === 'vc_issuer'
      ? 'OANVCIssuerAuthorizationCredential'
      : 'OANInfrastructureAuthorizationCredential';
    let signature: 'valid' | 'invalid' = 'invalid';
    const issuerIdentity = role === 'root' ? identity : peer;
    try {
      if (issuer === issuerIdentity.did && proof?.type === 'DataIntegrityProof'
        && proof.proofPurpose === 'assertionMethod') {
        await verifyVerifiableCredentialWithDidDocument(
          structuredClone(credential) as Record<string, unknown>,
          issuerIdentity.didDocument,
        );
        signature = 'valid';
      }
    } catch { signature = 'invalid'; }
    const status = credential.credentialStatus && typeof credential.credentialStatus === 'object'
      ? 'active' as const : 'unknown' as const;
    const valid = type === expectedType && issuer === (role === 'root' ? identity.did : peer.did)
      && Boolean(subjectIdentity) && subjectDid === subjectIdentity?.did && signature === 'valid' && status === 'active';
    return {
      valid,
      signature,
      issuerAuthorization: valid ? 'valid' as const : 'invalid' as const,
      status,
      type,
      cryptosuite: typeof proof?.cryptosuite === 'string' ? proof.cryptosuite : '',
      verificationMethod: typeof proof?.verificationMethod === 'string' ? proof.verificationMethod : '',
      issuer,
      subject: subjectDid,
      validFrom: typeof credential.validFrom === 'string' ? credential.validFrom : undefined,
      validUntil: typeof credential.validUntil === 'string' ? credential.validUntil : undefined,
      governance: { state: valid ? 'active' as const : 'unknown' as const, freshness: valid ? 'current' as const : 'unknown' as const },
      ...(valid ? { effectiveClaims: {
        subjectDid,
        role: roleForIdentity(subjectIdentity),
        endpoint: typeof subject.endpoint === 'string' ? subject.endpoint : '',
        authorizedDomains: Array.isArray(subject.authorizedDomains) ? subject.authorizedDomains.map(String) : [],
        ...(roleForIdentity(subjectIdentity) === 'vc_issuer' ? {
          authorizedCredentialTypes: Array.isArray(subject.authorizedCredentialTypes) ? subject.authorizedCredentialTypes.map(String) : [],
          credentialStatusEndpoint: typeof subject.credentialStatusEndpoint === 'string' ? subject.credentialStatusEndpoint : '',
          governancePolicyHash: typeof subject.governancePolicyHash === 'string' ? subject.governancePolicyHash : '',
        } : {}),
        didDocumentStableHash: typeof subject.didDocumentHash === 'string' ? subject.didDocumentHash : '',
        governanceVersion: 'local-test',
      } } : { reasonCode: 'vp_credential_invalid' }),
    };
  },
};
const resolveKey = async (did: string, verificationMethod: string) => {
  const source = did === identity.did ? identity : peers.find(value => value.did === did);
  const method = source?.didDocument?.verificationMethod?.find(
    (entry: Record<string, unknown>) => entry.id === verificationMethod && entry.controller === did,
  );
  if (!source || !method) throw new Error('key_unknown');
  if (verificationMethod === source.verificationMethodId) {
    return structuredClone(source.publicKeyJwk);
  }
  if (typeof method.publicKeyMultibase === 'string') {
    return { type: 'Multikey', publicKeyMultibase: method.publicKeyMultibase };
  }
  if (method.publicKeyJwk && typeof method.publicKeyJwk === 'object') {
    return structuredClone(method.publicKeyJwk);
  }
  throw new Error('key_unknown');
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
  cryptosuites: [...new Set([
    presentationCryptosuite,
    authorizationCredentialCryptosuite,
  ])] as ('eddsa-jcs-2022' | 'mldsa44-jcs-2024')[],
  selfCheckIdentityRefs: [identityRef],
  dependencies: {
    catalog,
    keys,
    sessions,
    state,
    credentialVerifier,
    trustAdapter: { wrap: base => base },
    holderKeys: { resolve: input => resolveKey(input.holder, input.verificationMethod) },
    requestKeys: { resolve: input => resolveKey(input.verifier, input.verificationMethod) },
    holderRelationship: { async verify(input) { return input.holder === input.subject; } },
    approval: { async approve() { return true; } },
    policy,
    audit: new MemoryAuditSink(),
  },
});

if (role !== 'root') {
  const rootSigner = authorizationCredentialCryptosuite === 'mldsa44-jcs-2024'
    ? peerMldsa44Signers.get(peer.did)
    : await createJwkOanSigner(credentialMethod(peer), peer.privateKeyJwk);
  if (!rootSigner) throw new Error('runtime_host_root_signer_missing');
  const issuedAt = new Date(Date.now() - 60_000).toISOString();
  const credentialId = `urn:oan:local-test:${identity.did}`;
  const nodeRole = roleForIdentity(identity);
  const credentialType = nodeRole === 'vc_issuer'
    ? 'OANVCIssuerAuthorizationCredential'
    : 'OANInfrastructureAuthorizationCredential';
  const unsigned = {
    id: credentialId,
    '@context': ['https://www.w3.org/ns/credentials/v2', 'https://www.openagenet.xyz/ns/credentials'],
    type: ['VerifiableCredential', credentialType],
    issuer: peer.did,
    validFrom: issuedAt,
    validUntil: new Date(Date.now() + infrastructureCredentialLifetimeMs).toISOString(),
    credentialSubject: {
      id: identity.did,
      role: roleForIdentity(identity),
      subjectType: 'infrastructure_node',
      resourceType: nodeRole === 'vc_issuer' ? 'vc_issuer_node' : `${nodeRole}_node`,
      endpoint,
      ...(nodeRole === 'vc_issuer' ? {
        authorizedDomains: [],
        authorizedCredentialTypes: identity.didDocument.oanMetadata?.authorizedCredentialTypes ?? ['OANAuditResultCredential'],
        credentialStatusEndpoint: identity.didDocument.oanMetadata?.credentialStatusEndpoint ?? `${endpoint.replace(/\/$/, '')}/credentials/status`,
        governancePolicyHash: identity.didDocument.oanMetadata?.governancePolicyHash ?? `sha256:${'a'.repeat(64)}`,
      } : { authorizedDomains: identity.didDocument.oanMetadata?.authorizedDomains ?? ['*'] }),
      didDocumentHash: didDocumentStableHash,
    },
    credentialStatus: {
      id: 'urn:oan:local-test:status',
      type: 'OANCredentialStatus',
      credentialId,
      subjectDid: identity.did,
      issuerDid: peer.did,
    },
    credentialSchema: {
      id: nodeRole === 'vc_issuer'
        ? 'https://www.openagenet.xyz/schemas/infrastructure-admission/vc-issuer-authorization-credential'
        : 'https://www.openagenet.xyz/schemas/credentials/OANInfrastructureAuthorizationCredential.json',
      type: 'JsonSchema',
    },
  };
  const credential = await signVerifiableCredential(unsigned, rootSigner, issuedAt);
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
