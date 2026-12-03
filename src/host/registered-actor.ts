// Copyright (c) 2026 OpenAgenet contributors
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { readFile, mkdir } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { dirname } from 'node:path';
import { verifyIdentityEvidence, verifyPinnedRootPackage, canonicalJson, ed25519PublicKeyMultibase, type OanSigner } from '@openagenet/oan-sdk-ts';
import { EncryptedKeyProvider } from '../key-provider/encrypted.js';
import { SqliteBlobStore } from '../store/sqlite.js';
import { SqliteReplayStore } from '../session/index.js';
import { MutualHandshake, type HandshakeScope, type HandshakeMessage } from '../session/handshake.js';
import { LocalIdentityVault } from './vault.js';
import { importRegistrationFiles } from './import-registration.js';
import { PinnedRootEvidenceVerifier } from '../evidence/pinned-root.js';
import { MemoryAuditSink } from '../audit/index.js';
import { RuntimeHostVerifier, type RuntimeHostSessionProof } from './runtime-host.js';
import { IdentityRuntime } from '../runtime.js';
import { PolicyEngine, type PolicyRule } from '../policy/index.js';
import { snapshotRequestScope, requireNativeHttpBinding } from './request-context.js';
import { SqlitePresentationStateStore } from '../presentation/sqlite-state.js';
import { createPresentationHandler, type PresentationHandler } from '../presentation/host-factory.js';
import { RuntimePresentationPolicy, type PresentationPolicyRule } from '../presentation/policy.js';
import type { CredentialVerificationEvidence } from '../presentation/types.js';
import type { IdentityVerificationReport } from '@openagenet/oan-sdk-ts/protocol-types';

type RegistrationCredentialLiveStatus = 'active' | 'revoked' | 'expired' | 'unknown';

export function registeredCredentialEvidence(credential: Readonly<Record<string, unknown>>,
  report: IdentityVerificationReport, liveStatus: RegistrationCredentialLiveStatus): CredentialVerificationEvidence {
  const types = Array.isArray(credential.type) ? credential.type.filter((value): value is string => typeof value === 'string') : [];
  const type = types.find(value => value !== 'VerifiableCredential') ?? '';
  const issuer = typeof credential.issuer === 'string' ? credential.issuer : '';
  const subjectValue = credential.credentialSubject;
  const subject = subjectValue && typeof subjectValue === 'object' && !Array.isArray(subjectValue)
    && typeof (subjectValue as Record<string, unknown>).id === 'string' ? String((subjectValue as Record<string, unknown>).id) : '';
  const passed = (name: string) => report.checks.some(check => check.name === name && check.status === 'passed');
  const signature = passed('privateVc') ? 'valid' : 'invalid';
  const issuerAuthorization = passed('registrationTrust') ? 'valid' : 'invalid';
  const status = liveStatus;
  const valid = report.valid && signature === 'valid' && issuerAuthorization === 'valid' && status === 'active';
  const reasonCode = signature !== 'valid' ? 'vp_credential_invalid'
    : issuerAuthorization !== 'valid' ? 'vp_issuer_untrusted'
    : status === 'revoked' ? 'vp_credential_revoked'
    : status === 'expired' ? 'vp_credential_expired'
    : status !== 'active' ? 'vp_credential_status_unknown'
    : !report.valid ? 'vp_credential_invalid' : undefined;
  return { valid, signature, issuerAuthorization, status, type, issuer, subject,
    ...(typeof credential.validUntil === 'string' ? { validUntil: credential.validUntil } : {}),
    governance: { state: issuerAuthorization === 'valid' ? 'active' : 'unknown',
      freshness: issuerAuthorization === 'valid' ? 'current' : 'unknown' },
    ...(reasonCode ? { reasonCode } : {}) };
}

/** Snapshot trusted configuration before registration I/O or caller mutation. */
export function registeredActorPolicy(config: { identityRef: string; tenantId?: string; callerId?: string; policyRules?: readonly PolicyRule[] }) {
  const caller = Object.freeze({ callerId: config.callerId ?? config.identityRef, tenantId: config.tenantId ?? 'oan-reference' });
  if (typeof caller.callerId !== 'string' || !caller.callerId.trim() || typeof caller.tenantId !== 'string' || !caller.tenantId.trim()) throw new Error('runtime_actor_context_invalid');
  if (config.policyRules !== undefined && (!Array.isArray(config.policyRules) || config.policyRules.some(rule =>
    !rule || ['callerId', 'identityRef', 'audienceDid', 'operation'].some(key => typeof rule[key as keyof PolicyRule] !== 'string' || !(rule[key as keyof PolicyRule] as string).trim())
    || (rule.tenantId !== undefined && (typeof rule.tenantId !== 'string' || !rule.tenantId.trim()))
    || !['request', 'response', 'challenge', 'event'].includes(rule.purpose) || !['http', 'a2a', 'mcp'].includes(rule.protocol)))) throw new Error('runtime_actor_policy_invalid');
  const configured = config.policyRules === undefined ? undefined : new PolicyEngine(config.policyRules);
  const identityRef = config.identityRef;
  return { caller, forRequest: (audienceDid: string, protocol: PolicyRule['protocol'], operation: string) =>
    configured ?? new PolicyEngine([{ ...caller, identityRef, audienceDid, purpose: 'request', protocol, operation }]) };
}

/** Trusted actor-side composition. No network caller may supply paths, pins or keys. */
export async function openRegisteredActor(config: {
  identityRef: string; identityPath: string; didDocumentPath: string; registrationVcPath: string;
  resourcePackage: any; discoveryUrl: string; pins: any; vaultPath: string; masterKey: Uint8Array;
  resolvePackage(did: string): Promise<any>;
  /** Compatibility alias; new hosts should use requestContext. */
  runId?: string;
  /** Opaque application binding, snapshotted from trusted host configuration. */
  requestContext?: Readonly<Record<string, string>>;
  requireHttpBinding?: boolean;
  /** Host-only lease for a long multi-actor bootstrap. The secure default
   * remains five minutes; callers must opt in explicitly for registration
   * runs that can exceed that window. */
  unlockLeaseMs?: number;
  /** Host-only freshness window for a multi-actor registration run. */
  evidenceMaxAgeMs?: number;
  /** Trusted host configuration only. Omitted rules retain the existing
   * per-request policy; an explicit empty list denies every request. */
  tenantId?: string;
  callerId?: string;
  policyRules?: readonly PolicyRule[];
  credentialStatusFetch?: typeof fetch;
}) {
  config = { ...config };
  const policyConfig = registeredActorPolicy(config), caller = policyConfig.caller;
  const requestScope = snapshotRequestScope({ tenantId: caller.tenantId, runId: config.runId,
    requestContext: config.requestContext, requireHttpBinding: config.requireHttpBinding });
  const scoped = config.runId !== undefined || config.requestContext !== undefined || config.requireHttpBinding !== undefined;
  const evidenceMaxAgeMs = config.evidenceMaxAgeMs ?? 300_000;
  if (!Number.isInteger(evidenceMaxAgeMs) || evidenceMaxAgeMs < 60_000 || evidenceMaxAgeMs > 3_600_000) throw new Error("runtime_evidence_window_invalid");
  const read = async (path: string) => JSON.parse(await readFile(path, 'utf8'));
  const document = await read(config.didDocumentPath);
  await mkdir(dirname(config.vaultPath), { recursive: true, mode: 0o700 });
  const store = new SqliteBlobStore(config.vaultPath);
  const keys = new EncryptedKeyProvider(store);
  try {
  const unlockLeaseMs = config.unlockLeaseMs ?? 300_000;
  if (!Number.isInteger(unlockLeaseMs) || unlockLeaseMs < 60_000 || unlockLeaseMs > 3_600_000) throw new Error('runtime_unlock_lease_invalid');
  keys.unlock(config.masterKey, Date.now() + unlockLeaseMs);
  const vault = new LocalIdentityVault(keys, new MemoryAuditSink(), {
    rootDid: config.pins.anchor.rootDid,
    verifier: new PinnedRootEvidenceVerifier(config.pins.anchor, new Date().toISOString(), evidenceMaxAgeMs,
      { registrar: config.pins.registrar, requirePrivateVc: true }),
  });
  if (!(await vault.list()).some(item => item.id === config.identityRef)) await importRegistrationFiles({ ...config, vault, caller });
  const record = await vault.get(config.identityRef);
  if (record.did !== document.id) throw new Error('runtime_actor_did_mismatch');
  const signer: OanSigner = await keys.getSigner(record.keyRef);
  const signerPublicKey = await signer.publicKey();
  const presentationMethod = document.verificationMethod?.find((method: any) =>
    method.type === 'Multikey' && method.controller === record.did && method.publicKeyJwk === undefined
    && method.publicKeyMultibase === ed25519PublicKeyMultibase(signerPublicKey)
    && document.assertionMethod?.includes(method.id));
  if (!presentationMethod) throw new Error('runtime_actor_multikey_missing');
  const presentationSigner: OanSigner = {
    algorithm: signer.algorithm,
    keyId: presentationMethod.id,
    publicKey: () => signer.publicKey(),
    signPreparedInput: input => signer.signPreparedInput(input),
  };
  // Reopening a vault must validate current public evidence and key bindings,
  // rather than inheriting the previous process's import verdict.
  const verification = await new PinnedRootEvidenceVerifier(config.pins.anchor, new Date().toISOString(), evidenceMaxAgeMs,
    { registrar: config.pins.registrar, requirePrivateVc: true }).verifyRegistration({ didDocument: document, resourcePackage: config.resourcePackage,
      registrationVc: await read(config.registrationVcPath), expectedResourceDid: record.did, trustAnchor: { mode: 'pinned-root', rootDid: config.pins.anchor.rootDid } });
  if (!verification.valid || canonicalJson(record.didDocument) !== canonicalJson(document)
    || (await signer.publicKey()).x !== document.verificationMethod?.find((method: any) => method.id === signer.keyId)?.publicKeyJwk?.x) {
    throw new Error('runtime_actor_recovery_evidence_invalid');
  }
  const resolvePeer = async (did: string) => {
    const resourcePackage = did === record!.did ? config.resourcePackage : await config.resolvePackage(did);
    return { ...await verifyPinnedRootPackage({ resourcePackage, expectedDid: did, anchor: config.pins.anchor,
      observedAt: new Date().toISOString(), maxAgeMs: evidenceMaxAgeMs }), did };
  };
  const replay = new SqliteReplayStore(`${config.vaultPath}.replay`);
  const host = new RuntimeHostVerifier(record.did, signer, resolvePeer, replay, scoped ? requestScope : undefined);
  const handshake = new MutualHandshake(record.did, signer, resolvePeer);
  let presentationState: SqlitePresentationStateStore | undefined;
  let presentationHandler: PresentationHandler | undefined;
  return {
    did: record.did, tenantId: caller.tenantId, host, handshake, resolvePeer,
    async installSession(proof: RuntimeHostSessionProof) { return host.addVerifiedSession(proof); },
    async signRequest(proof: RuntimeHostSessionProof, requestId: string, rawBodyDigest: string, operation: string,
      httpBinding?: { method: string; target: string; mcpSessionId: string },
      vp?: { presentationRequestId: string; presentation: Record<string, unknown> }) {
      if (requestScope.requireHttpBinding) requireNativeHttpBinding(httpBinding);
      const session = await host.addVerifiedSession(proof);
      const policy = policyConfig.forRequest(session.peerDid, proof.scope.protocol, operation);
      const runtime = new IdentityRuntime({ catalog: vault, keys: { resolve: ref => keys.getSigner(ref) },
        policy, sessions: { requireAuthenticated: async (id, local, peer) => {
          if (id !== session.id || local !== session.localDid || peer !== session.peerDid) throw new Error('session_scope_mismatch');
          return session;
        } }, audit: new MemoryAuditSink() });
      return runtime.signIntent(caller, { identityRef: config.identityRef, audienceDid: session.peerDid,
        purpose: 'request', protocol: proof.scope.protocol, protocolVersion: proof.scope.protocolVersion,
        serviceRef: proof.scope.serviceRef, sessionId: session.id, requestId, operation, payload: { rawBodyDigest, ...(httpBinding ? { httpBinding } : {}),
          ...(vp ? { vp: structuredClone(vp) } : {}), ...requestScope.requestContext,
          ...(scoped ? { ...(requestScope.runId ? { runId: requestScope.runId } : {}), tenantId: caller.tenantId } : {}) } });
    },
    async openPresentationHost(options: { callerIds: readonly string[]; rules: readonly PresentationPolicyRule[] }) {
      if (presentationHandler) return presentationHandler;
      if (!Array.isArray(options.callerIds) || options.callerIds.length === 0 || !Array.isArray(options.rules) || options.rules.length === 0) {
        throw new Error('vp_factory_dependency_missing');
      }
      const stateKey = createHash('sha256').update(Buffer.from(config.masterKey)).update(record.did).digest();
      presentationState = new SqlitePresentationStateStore(`${config.vaultPath}.presentation`, stateKey);
      const audit = new MemoryAuditSink();
      const credentialVerifier = {
        async verify(credential: Readonly<Record<string, unknown>>, context: { purpose: 'import' | 'presentation'; now: number }): Promise<CredentialVerificationEvidence> {
          const types = Array.isArray(credential.type) ? credential.type.filter((value): value is string => typeof value === 'string') : [];
          const type = types.find(value => value !== 'VerifiableCredential') ?? '';
          const issuer = typeof credential.issuer === 'string' ? credential.issuer : '';
          const subjectValue = credential.credentialSubject;
          const subject = subjectValue && typeof subjectValue === 'object' && !Array.isArray(subjectValue)
            && typeof (subjectValue as Record<string, unknown>).id === 'string' ? String((subjectValue as Record<string, unknown>).id) : '';
          if (type !== 'OANResourceRegistrationCredential' || !issuer || !subject) return {
            valid: false, signature: 'invalid', issuerAuthorization: 'invalid', status: 'unknown', type, issuer, subject,
            reasonCode: 'vp_credential_invalid',
          };
          const resourcePackage = subject === record.did ? config.resourcePackage : await config.resolvePackage(subject);
          const report = await verifyIdentityEvidence({ expectedDid: subject, didDocument: resourcePackage.didDocument,
            resourcePackage, registrationVc: credential }, { anchor: config.pins.anchor, registrar: config.pins.registrar,
            observedAt: new Date(context.now).toISOString(), now: context.now, maxAgeMs: evidenceMaxAgeMs, requirePrivateVc: true });
          const liveStatus = await resolveRegistrationCredentialLiveStatus(credential, { issuer, subject,
            credentialId: typeof credential.id === 'string' ? credential.id : '', now: context.now,
            fetchImpl: config.credentialStatusFetch ?? fetch });
          return registeredCredentialEvidence(credential, report, liveStatus);
        },
      };
      const resolvePresentationKey = async (did: string, verificationMethod: string) => {
        const peer = await resolvePeer(did);
        const peerDocument = did === record.did ? document : (await config.resolvePackage(did)).didDocument;
        const method = peerDocument?.verificationMethod?.find((entry: any) => entry.id === verificationMethod);
        if (!method || method.type !== 'Multikey' || method.controller !== did || method.publicKeyJwk !== undefined
          || !peerDocument.assertionMethod?.includes(verificationMethod)
          || method.publicKeyMultibase !== ed25519PublicKeyMultibase(peer.publicKeyJwk as Record<string, unknown>)) {
          throw new Error('vp_holder_key_version_unknown');
        }
        return structuredClone(peer.publicKeyJwk) as Record<string, unknown>;
      };
      presentationHandler = await createPresentationHandler({ factoryVersion: '1', trustedHostCallers: [...options.callerIds],
        selfCheckIdentityRefs: [config.identityRef], trustedHostBindings: options.callerIds.map(callerId => ({ callerId, tenantId: caller.tenantId, identityRefs: [config.identityRef] })),
        dependencies: { catalog: vault, keys: { resolve: async () => presentationSigner }, sessions: host, state: presentationState,
          credentialVerifier, trustAdapter: { wrap: base => base },
          holderKeys: { resolve: input => resolvePresentationKey(input.holder, input.verificationMethod) },
          requestKeys: { resolve: input => resolvePresentationKey(input.verifier, input.verificationMethod) },
          holderRelationship: { async verify(input) { return input.holder === input.subject; } },
          approval: { async approve() { return true; } }, policy: new RuntimePresentationPolicy(options.rules), audit } });
      const imported = await presentationHandler({ callerId: options.callerIds[0]!, tenantId: caller.tenantId }, { schemaVersion: '1', requestId: `import-${createHash('sha256').update(record.did).digest('hex').slice(0, 24)}`,
        operation: 'credential.import', input: { identityRef: config.identityRef, rawJson: await readFile(config.registrationVcPath, 'utf8'),
          mediaType: 'application/json', disclosure: 'public', quarantineInvalid: false } });
      if (imported.decision !== 'allow') throw new Error(imported.errorCode ?? 'vp_credential_invalid');
      return presentationHandler;
    },
    close() { presentationState?.close(); keys.lock(); replay.close(); store.close(); },
  };
  } catch (error) { keys.lock(); store.close(); throw error; }
}

export async function resolveRegistrationCredentialLiveStatus(credential: Readonly<Record<string, unknown>>, input: {
  issuer: string; subject: string; credentialId: string; now: number; fetchImpl: typeof fetch;
}): Promise<RegistrationCredentialLiveStatus> {
  if (typeof credential.validUntil === 'string' && Date.parse(credential.validUntil) <= input.now) return 'expired';
  const value = credential.credentialStatus;
  const reference = value && typeof value === 'object' && !Array.isArray(value)
    && typeof (value as Record<string, unknown>).id === 'string' ? String((value as Record<string, unknown>).id) : '';
  if (!reference) return 'unknown';
  let target: URL;
  try { target = new URL(reference); } catch { return 'unknown'; }
  if (!['https:', 'http:'].includes(target.protocol) || target.username || target.password || target.hash) return 'unknown';
  try {
    const response = await input.fetchImpl(target, { redirect: 'error', signal: AbortSignal.timeout(10_000),
      headers: { accept: 'application/json' } });
    if (!response.ok || !response.headers.get('content-type')?.toLowerCase().includes('application/json')
      || Number(response.headers.get('content-length') ?? 0) > 65_536) return 'unknown';
    const raw = await response.text();
    if (Buffer.byteLength(raw, 'utf8') > 65_536) return 'unknown';
    const status = JSON.parse(raw) as Record<string, unknown>;
    if (status.issuerDid !== input.issuer || status.subjectDid !== input.subject
      || status.credentialId !== input.credentialId) return 'unknown';
    const updatedAt = Date.parse(String(status.updatedAt ?? ''));
    const nextUpdate = Date.parse(String(status.nextUpdate ?? ''));
    if (!Number.isFinite(updatedAt) || !Number.isFinite(nextUpdate)
      || updatedAt > input.now + 300_000 || updatedAt >= nextUpdate || nextUpdate <= input.now) return 'unknown';
    return ['active', 'revoked', 'expired'].includes(String(status.state))
      ? status.state as RegistrationCredentialLiveStatus : 'unknown';
  } catch { return 'unknown'; }
}

/** Transport-independent four-message exchange; callers transport only public messages. */
export async function establishActorSession(initiator: Awaited<ReturnType<typeof openRegisteredActor>>,
  scope: HandshakeScope, exchange: (phase: 'accept' | 'advance', message: HandshakeMessage) => Promise<HandshakeMessage>) {
  const hello = await initiator.handshake.begin(scope);
  const server = await exchange('accept', hello);
  const client = (await initiator.handshake.advance(hello.body.sessionId, server)).reply!;
  const confirmed = await exchange('advance', client);
  await initiator.handshake.advance(hello.body.sessionId, confirmed);
  const proof: RuntimeHostSessionProof = { scope, transcript: [hello, server, client, confirmed] };
  await initiator.installSession(proof);
  return proof;
}
