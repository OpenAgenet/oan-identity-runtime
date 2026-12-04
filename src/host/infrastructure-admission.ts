// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import {
  verifyVerifiableCredentialWithDidDocument,
} from '@openagenet/oan-sdk-ts';
import {
  createAuthenticatedRuntimeIpc,
  listenAuthenticatedRuntimeIpc,
} from './verify-ipc.js';
import { IdentityCatalog } from '../catalog/index.js';
import { KeyProviderRegistry } from '../key-provider/registry.js';
import { MemoryKeyProvider } from '../key-provider/memory.js';
import { MemoryAuditSink } from '../audit/index.js';
import { RuntimePresentationPolicy, infrastructureAdmissionPolicyRules } from '../presentation/policy.js';
import { SqlitePresentationStateStore } from '../presentation/sqlite-state.js';
import { createPresentationHandler } from '../presentation/host-factory.js';
import { OanTrustCredentialVerifier } from '../presentation/oan-trust.js';
import type { CredentialVerificationEvidence, InfrastructureAdmissionClaims } from '../presentation/types.js';
import { loadMldsa44RuntimeKey } from './mldsa44-key-file.js';

type Role = 'root' | 'registrar' | 'discovery' | 'vc_issuer';
type DidDocument = Parameters<typeof verifyVerifiableCredentialWithDidDocument>[1];

interface IdentityFile {
  did: string;
  verificationMethodId: string;
  privateKeyJwk: Record<string, unknown>;
  didDocument: DidDocument;
}

interface PeerConfig {
  role: Exclude<Role, 'root'>;
  identityPath: string;
  credentialPath?: string;
  endpoint: string;
}

interface HostConfig {
  role: Role;
  identityPath: string;
  rootIdentityPath: string;
  peers: PeerConfig[];
  credentialPath?: string;
  socketPath: string;
  token: string;
  statePath: string;
  rootBaseUrl: string;
  registrarBaseUrl: string;
  trustIndexerBaseUrl: string;
  callerId: string;
  tenantId: string;
  maxIndexerAgeMs?: number;
  requireRevocationCheck?: boolean;
  mldsa44KeyPath?: string;
}

const configPath = process.argv[2];
if (!configPath) throw new Error('runtime_host_config_required');
const config = JSON.parse(await readFile(configPath, 'utf8')) as HostConfig;
validateConfig(config);

const identity = await readIdentity(config.identityPath);
const rootIdentity = await readIdentity(config.rootIdentityPath);
const peers = await Promise.all(config.peers.map(async peer => ({
  ...peer,
  identity: await readIdentity(peer.identityPath),
})));
if (config.role === 'root' && identity.did !== rootIdentity.did) throw new Error('runtime_host_root_identity_mismatch');
if (config.role !== 'root' && !peers.some(peer => peer.identity.did === rootIdentity.did)) {
  peers.push({ role: 'registrar', identityPath: config.rootIdentityPath, endpoint: config.rootBaseUrl, identity: rootIdentity });
}

const identityRef = config.role;
const mldsa44Key = config.mldsa44KeyPath
  ? await loadMldsa44RuntimeKey(config.mldsa44KeyPath, identity.didDocument)
  : undefined;
const catalog = new IdentityCatalog();
await catalog.add({
  id: identityRef,
  did: identity.did,
  kind: 'resource',
  status: 'registered',
  verificationMethodId: multikeyMethod(identity),
  keyRef: `${identityRef}-key`,
  keyBindings: [{
    cryptosuite: 'eddsa-jcs-2022',
    keyRef: `${identityRef}-key`,
    verificationMethodId: multikeyMethod(identity),
    purposes: ['presentation-request', 'presentation'],
  }, ...(mldsa44Key ? [{
    cryptosuite: 'mldsa44-jcs-2024' as const,
    keyRef: `${identityRef}-key-mldsa44`,
    verificationMethodId: mldsa44Key.verificationMethodId,
    purposes: ['presentation-request' as const, 'presentation' as const],
  }] : [])],
  didDocument: identity.didDocument,
  evidenceRefs: [],
});
const keyProvider = new MemoryKeyProvider();
await keyProvider.importJwk(`${identityRef}-key`, multikeyMethod(identity), identity.privateKeyJwk);
if (mldsa44Key) {
  try {
    await keyProvider.importMldsa44Seed(
      `${identityRef}-key-mldsa44`,
      mldsa44Key.verificationMethodId,
      mldsa44Key.seed,
      mldsa44Key.publicKeyMultibase,
    );
  } finally {
    mldsa44Key.seed.fill(0);
  }
}
const keys = new KeyProviderRegistry([keyProvider], [{
  id: `${identityRef}-key`,
  providerId: keyProvider.id,
  providerKeyId: `${identityRef}-key`,
  purposes: ['presentation-request', 'presentation'],
}, ...(mldsa44Key ? [{
  id: `${identityRef}-key-mldsa44`,
  providerId: keyProvider.id,
  providerKeyId: `${identityRef}-key-mldsa44`,
  purposes: ['presentation-request' as const, 'presentation' as const],
}] : [])]);
const sessions = {
  async requireAuthenticated(id: string, localDid: string, peerDid: string) {
    if (localDid !== identity.did || !peers.some(peer => peer.identity.did === peerDid)) {
      throw new Error('session_scope_mismatch');
    }
    return { id, localDid, peerDid, state: 'authenticated' as const, expiresAt: new Date(Date.now() + 300_000).toISOString() };
  },
};
const baseCredentialVerifier = {
  async verify(credential: Readonly<Record<string, unknown>>): Promise<CredentialVerificationEvidence> {
    const issuer = typeof credential.issuer === 'string' ? credential.issuer : '';
    const issuerIdentity = [rootIdentity, identity, ...peers.map(peer => peer.identity)].find(value => value.did === issuer);
    const subjectValue = credential.credentialSubject;
    const subject = subjectValue && typeof subjectValue === 'object' && !Array.isArray(subjectValue)
      ? subjectValue as Record<string, unknown> : {};
    const types = Array.isArray(credential.type) ? credential.type.filter((value): value is string => typeof value === 'string') : [];
    const type = types.find(value => value !== 'VerifiableCredential') ?? '';
    const subjectDid = typeof subject.id === 'string' ? subject.id : '';
    let signature: 'valid' | 'invalid' = 'invalid';
    try {
      if (!issuerIdentity) throw new Error('issuer_unknown');
      await verifyVerifiableCredentialWithDidDocument(
        credential as Record<string, unknown>,
        issuerIdentity.didDocument,
      );
      signature = 'valid';
    } catch {
      signature = 'invalid';
    }
    const validFrom = typeof credential.validFrom === 'string' ? credential.validFrom : undefined;
    const validUntil = typeof credential.validUntil === 'string' ? credential.validUntil : undefined;
    const timeValid = (!validFrom || Date.parse(validFrom) <= Date.now())
      && (!validUntil || Date.parse(validUntil) > Date.now());
    const claims = infrastructureClaims(type, subject);
    const valid = signature === 'valid' && timeValid && Boolean(claims);
    return {
      valid,
      signature,
      issuerAuthorization: issuer === rootIdentity.did ? 'valid' : 'unknown',
      status: valid ? 'active' : timeValid ? 'unknown' : 'expired',
      type,
      issuer,
      subject: subjectDid,
      validFrom,
      validUntil,
      governance: { state: valid ? 'active' : 'unknown', freshness: valid ? 'current' : 'unknown' },
      ...(claims ? { effectiveClaims: claims } : {}),
      ...(!valid ? { reasonCode: signature === 'invalid' ? 'vp_credential_invalid' : 'vp_credential_expired' } : {}),
    };
  },
};
const trustVerifier = new OanTrustCredentialVerifier(baseCredentialVerifier, {
  registrarBaseUrl: config.registrarBaseUrl,
  rootBaseUrl: config.rootBaseUrl,
  trustIndexerBaseUrl: config.trustIndexerBaseUrl,
  rootDid: rootIdentity.did,
  issuerAuthorizationMode: 'current',
  maxIndexerAgeMs: config.maxIndexerAgeMs ?? 300_000,
  requireRevocationCheck: config.requireRevocationCheck === true,
  allowLoopbackHttp: true,
});
const resolveKey = async (did: string, verificationMethod: string) => {
  const source = [identity, rootIdentity, ...peers.map(peer => peer.identity)].find(value => value.did === did);
  if (!source) throw new Error('key_unknown');
  const method = source.didDocument.verificationMethod?.find(entry => entry.id === verificationMethod);
  if (!method) throw new Error('key_unknown');
  if (method.type === 'Multikey' && typeof method.publicKeyMultibase === 'string'
    && method.publicKeyMultibase.startsWith('u')) {
    return { type: 'Multikey', publicKeyMultibase: method.publicKeyMultibase };
  }
  if (verificationMethod !== multikeyMethod(source)) throw new Error('key_unknown');
  return publicJwk(source);
};
const state = new SqlitePresentationStateStore(config.statePath, createHash('sha256').update(config.token).digest());
const policyPeers = config.role === 'root'
  ? peers.filter(peer => peer.identity.did !== rootIdentity.did).map(peer => ({
      callerId: config.callerId,
      tenantId: config.tenantId,
      identityRef,
      peerDid: peer.identity.did,
      protocol: 'oan-infrastructure-admission' as const,
      role: peer.role,
    }))
  : [{
      callerId: config.callerId,
      tenantId: config.tenantId,
      identityRef,
      peerDid: rootIdentity.did,
      protocol: 'oan-infrastructure-admission' as const,
      role: config.role as Exclude<Role, 'root'>,
    }];
const handler = await createPresentationHandler({
  factoryVersion: '1',
  trustedHostCallers: [config.callerId],
  trustedHostBindings: [{ callerId: config.callerId, tenantId: config.tenantId, identityRefs: [identityRef] }],
  selfCheckIdentityRefs: [identityRef],
  cryptosuites: ['eddsa-jcs-2022', ...(mldsa44Key ? ['mldsa44-jcs-2024' as const] : [])],
  dependencies: {
    catalog,
    keys,
    sessions,
    state,
    credentialVerifier: baseCredentialVerifier,
    trustAdapter: { wrap: () => trustVerifier },
    holderKeys: { resolve: input => resolveKey(input.holder, input.verificationMethod) },
    requestKeys: { resolve: input => resolveKey(input.verifier, input.verificationMethod) },
    holderRelationship: { async verify(input) { return input.holder === input.subject; } },
    approval: { async approve() { return true; } },
    policy: new RuntimePresentationPolicy(infrastructureAdmissionPolicyRules(policyPeers)),
    audit: new MemoryAuditSink(),
  },
});

if (config.role !== 'root') {
  if (!config.credentialPath) throw new Error('runtime_host_credential_required');
  const credential = JSON.parse(await readFile(config.credentialPath, 'utf8'));
  const imported = await handler({ callerId: config.callerId, tenantId: config.tenantId }, {
    schemaVersion: '1',
    requestId: `credential-import-${createHash('sha256').update(identity.did).digest('hex').slice(0, 16)}`,
    operation: 'credential.import',
    input: {
      identityRef,
      rawJson: JSON.stringify(credential),
      mediaType: 'application/json',
      disclosure: 'public',
      quarantineInvalid: false,
    },
  });
  if (imported.decision !== 'allow') throw new Error(imported.errorCode ?? 'credential_import_failed');
}

const server = createAuthenticatedRuntimeIpc({
  token: config.token,
  callerId: config.callerId,
  tenantId: config.tenantId,
  verify: async () => { throw new Error('verify_not_configured'); },
  presentation: (caller, frame) => handler(caller, frame as never),
});
await listenAuthenticatedRuntimeIpc(server, config.socketPath);
process.stdout.write(`${JSON.stringify({ status: 'ready', role: config.role, pid: process.pid, socketPath: config.socketPath, did: identity.did })}\n`);
await new Promise(() => {});

async function readIdentity(path: string): Promise<IdentityFile> {
  const value = JSON.parse(await readFile(path, 'utf8')) as IdentityFile;
  if (!value.did || !value.didDocument || value.didDocument.id !== value.did || !value.privateKeyJwk) {
    throw new Error('runtime_host_identity_invalid');
  }
  multikeyMethod(value);
  return value;
}

function multikeyMethod(value: IdentityFile): string {
  const method = value.didDocument.verificationMethod?.find(entry =>
    entry.type === 'Multikey' && entry.controller === value.did
    && typeof entry.publicKeyMultibase === 'string' && entry.publicKeyJwk === undefined
    && value.didDocument.assertionMethod?.includes(entry.id));
  if (!method) throw new Error('runtime_host_multikey_missing');
  return String(method.id);
}

function publicJwk(value: IdentityFile): Record<string, unknown> {
  const { d: _private, ...publicKey } = value.privateKeyJwk;
  return publicKey;
}

function infrastructureClaims(type: string, subject: Record<string, unknown>): InfrastructureAdmissionClaims | undefined {
  if (!['OANInfrastructureAuthorizationCredential', 'OANVCIssuerAuthorizationCredential'].includes(type)
    || typeof subject.id !== 'string' || typeof subject.role !== 'string'
    || typeof subject.endpoint !== 'string' || typeof subject.didDocumentHash !== 'string') return undefined;
  return {
    subjectDid: subject.id,
    role: subject.role as InfrastructureAdmissionClaims['role'],
    endpoint: subject.endpoint,
    didDocumentStableHash: subject.didDocumentHash,
    governanceVersion: 'trust-indexer-current',
    ...(Array.isArray(subject.authorizedDomains) ? { authorizedDomains: subject.authorizedDomains.map(String) } : {}),
    ...(Array.isArray(subject.authorizedCredentialTypes) ? { authorizedCredentialTypes: subject.authorizedCredentialTypes.map(String) } : {}),
    ...(typeof subject.credentialStatusEndpoint === 'string' ? { credentialStatusEndpoint: subject.credentialStatusEndpoint } : {}),
    ...(typeof subject.governancePolicyHash === 'string' ? { governancePolicyHash: subject.governancePolicyHash } : {}),
  };
}

function validateConfig(value: HostConfig): void {
  if (!value || !['root', 'registrar', 'discovery', 'vc_issuer'].includes(value.role)
    || !value.identityPath || !value.rootIdentityPath || !Array.isArray(value.peers)
    || !value.socketPath || !value.statePath || !value.rootBaseUrl || !value.registrarBaseUrl
    || !value.trustIndexerBaseUrl || !value.callerId || !value.tenantId
    || typeof value.token !== 'string' || value.token.length < 32
    || value.requireRevocationCheck !== undefined && typeof value.requireRevocationCheck !== 'boolean'
    || value.mldsa44KeyPath !== undefined && (typeof value.mldsa44KeyPath !== 'string' || !value.mldsa44KeyPath)) {
    throw new Error('runtime_host_config_invalid');
  }
}
