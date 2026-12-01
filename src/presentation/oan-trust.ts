// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import type {
  CredentialVerificationEvidence,
  CredentialVerifier,
  InfrastructureAdmissionClaims,
} from './types.js';
import { credentialIdDigest } from '@openagenet/oan-sdk-ts/governance';

export type IssuerAuthorizationMode = 'at-issuance' | 'current' | 'both';

export interface OanTrustStateConfig {
  registrarBaseUrl: string;
  rootBaseUrl: string;
  trustIndexerBaseUrl: string;
  rootDid: string;
  issuerAuthorizationMode?: IssuerAuthorizationMode;
  timeoutMs?: number;
  maxResponseBytes?: number;
  maxIndexerAgeMs?: number;
  requireRevocationCheck?: boolean;
  allowLoopbackHttp?: boolean;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

interface StatusResult { state?: string; status?: string; subjectDid?: string; issuerDid?: string; credentialId?: string; updatedAt?: string; nextUpdate?: string }
interface GovernanceResult { authorized?: boolean; governance_active?: boolean; status?: string; reason?: string; updated_at_ms?: number }
interface RevocationResult {
  enabled?: boolean;
  revoked?: boolean;
  status?: string;
  issuerDid?: string;
  credentialIdDigest?: string;
  issuerStateId?: string;
  issuerSequence?: number;
  checkpoint?: number;
  transactionDigest?: string;
  streamHealth?: string;
}

export class OanTrustCredentialVerifier implements CredentialVerifier {
  private readonly fetchImpl: typeof fetch;
  private readonly now: () => number;
  private readonly timeoutMs: number;
  private readonly maxResponseBytes: number;
  private readonly maxIndexerAgeMs: number;
  private readonly mode: IssuerAuthorizationMode;
  private readonly requireRevocationCheck: boolean;
  private readonly bases: { registrar: URL; root: URL; indexer: URL };

  constructor(private readonly base: CredentialVerifier, private readonly config: OanTrustStateConfig) {
    this.fetchImpl = config.fetchImpl ?? fetch;
    this.now = config.now ?? Date.now;
    this.timeoutMs = bounded(config.timeoutMs ?? 3_000, 100, 30_000, 'vp_trust_timeout_invalid');
    this.maxResponseBytes = bounded(config.maxResponseBytes ?? 64 * 1024, 1_024, 1024 * 1024, 'vp_trust_response_limit_invalid');
    this.maxIndexerAgeMs = bounded(config.maxIndexerAgeMs ?? 60_000, 1_000, 86_400_000, 'vp_trust_freshness_invalid');
    this.mode = config.issuerAuthorizationMode ?? 'both';
    this.requireRevocationCheck = config.requireRevocationCheck === true;
    if (!['at-issuance', 'current', 'both'].includes(this.mode) || !config.rootDid) throw new Error('vp_trust_config_invalid');
    this.bases = {
      registrar: trustedBase(config.registrarBaseUrl, config.allowLoopbackHttp === true),
      root: trustedBase(config.rootBaseUrl, config.allowLoopbackHttp === true),
      indexer: trustedBase(config.trustIndexerBaseUrl, config.allowLoopbackHttp === true),
    };
  }

  async verify(credential: Readonly<Record<string, unknown>>, context: {purpose:'import'|'presentation';now:number}): Promise<CredentialVerificationEvidence> {
    const cryptographic = await this.base.verify(credential, context);
    if (!cryptographic.valid || cryptographic.signature !== 'valid') return cryptographic;
    const type = credentialTypes(credential);
    const id = optionalString(credential.id);
    const subject = cryptographic.subject;
    const issuer = cryptographic.issuer;
    const issuedAt = credentialTime(credential);
    const statusReference = credentialStatusReference(credential);

    const [freshness, status, issuerAuthorization, revocation] = await Promise.all([
      this.indexerFreshness(),
      type.includes('OANResourceRegistrationCredential')
        ? statusReference
          ? this.statusByReference(this.bases.registrar, statusReference, subject, issuer, id)
          : this.registrationStatus(subject, issuer, id)
        : type.some(value => ['OANInfrastructureAuthorizationCredential', 'OANVCIssuerAuthorizationCredential'].includes(value))
          ? statusReference
            ? this.statusByReference(this.bases.root, statusReference, subject, this.config.rootDid, id)
            : this.rootCredentialStatus(subject, id)
          : Promise.resolve<StatusResult>({ status: cryptographic.status }),
      this.issuerAuthorization(issuer, type, issuedAt),
      this.requireRevocationCheck
        ? this.revocationStatus(issuer, id)
        : Promise.resolve<RevocationResult>({ enabled:false, revoked:false, status:'not_enabled', streamHealth:'not_enabled' }),
    ]);
    const state = normalizeStatus(status.state ?? status.status ?? "unknown");
    const authorized = issuerAuthorization.authorized;
    const current = freshness === 'current';
    const revocationCurrent = revocation.enabled !== true
      || revocation.status === 'not_observed' && revocation.revoked === false && revocation.streamHealth === 'complete';
    const revoked = revocation.enabled === true && revocation.revoked === true && revocation.status === 'revoked';
    const valid = cryptographic.valid && state === 'active' && authorized && current && revocationCurrent && !revoked;
    return {
      ...cryptographic,
      valid,
      status: revoked ? 'revoked' : revocation.enabled === true && !revocationCurrent ? 'unknown' : state,
      issuerAuthorization: authorized ? 'valid' : issuerAuthorization.known ? 'invalid' : 'unknown',
      governance: {
        state: !current ? 'stale' : authorized ? 'active' : issuerAuthorization.state,
        freshness,
      },
      revocation: {
        enabled: revocation.enabled === true,
        revoked,
        health: revocationHealth(revocation.streamHealth),
        ...(revocation.issuerStateId ? { issuerStateId:revocation.issuerStateId } : {}),
        ...(revocation.checkpoint !== undefined ? { checkpoint:revocation.checkpoint } : {}),
      },
      ...(!valid ? { reasonCode: revoked ? 'vp_credential_revoked'
        : revocation.enabled === true && !revocationCurrent ? 'vp_credential_status_unknown'
        : !current ? 'vp_governance_rejected'
        : state !== 'active' ? statusReason(state)
        : issuerAuthorization.reason } : {}),
    };
  }

  private async revocationStatus(issuer: string, credentialId?: string): Promise<RevocationResult> {
    const digest = credentialId ? await credentialIdDigest(issuer, credentialId) : '0'.repeat(64);
    const query = new URLSearchParams({ issuer_did:issuer, credential_id_digest:digest });
    try {
      const value = await this.readJson<RevocationResult>(this.bases.indexer, `v1/revocations/check?${query}`);
      if (value.issuerDid !== issuer || value.credentialIdDigest !== digest
        || typeof value.enabled !== 'boolean' || typeof value.revoked !== 'boolean') {
        throw new Error('vp_trust_revocation_response_invalid');
      }
      if (value.enabled !== true) {
        if (value.revoked || value.status !== 'not_enabled' || value.streamHealth !== 'not_enabled') {
          throw new Error('vp_trust_revocation_response_invalid');
        }
        return value;
      }
      if (!credentialId) return { ...value, revoked:false, status:'unknown', streamHealth:'incomplete' };
      if (value.revoked === true && (value.status !== 'revoked' || !value.issuerStateId
        || !Number.isSafeInteger(value.issuerSequence) || !Number.isSafeInteger(value.checkpoint))) {
        throw new Error('vp_trust_revocation_response_invalid');
      }
      if (value.revoked === false && value.status === 'not_observed' && value.streamHealth !== 'complete') {
        throw new Error('vp_trust_revocation_response_invalid');
      }
      if (!['revoked','not_observed','unknown'].includes(value.status ?? '')
        || !['complete','incomplete','gap','stale'].includes(value.streamHealth ?? '')) {
        throw new Error('vp_trust_revocation_response_invalid');
      }
      return value;
    } catch {
      return { enabled:true, revoked:false, status:'unknown', issuerDid:issuer,
        credentialIdDigest:digest, streamHealth:'incomplete' };
    }
  }

  private async registrationStatus(subject: string, issuer: string, credentialId?: string): Promise<StatusResult> {
    const result = await this.readJson<StatusResult>(this.bases.registrar, `resources/${encodeURIComponent(subject)}/status`);
    if (result.subjectDid !== subject || result.issuerDid !== issuer || (credentialId && result.credentialId !== credentialId)) {
      return { status: 'unknown' };
    }
    if (result.status === 'resource-verified-and-queued') result.status = 'active';
    return result;
  }

  private async rootCredentialStatus(subject: string, credentialId?: string): Promise<StatusResult> {
    const query = new URLSearchParams({ subject_did: subject });
    if (credentialId) query.set('credential_id', credentialId);
    const result = await this.readJson<StatusResult>(this.bases.root, `v1/credentials/status?${query}`);
    return result.subjectDid === subject ? result : { status: 'unknown' };
  }

  private async statusByReference(base: URL, reference: string, subject: string, issuer: string,
    credentialId?: string): Promise<StatusResult> {
    const target = new URL(reference);
    if (target.origin !== base.origin || !target.pathname.startsWith(base.pathname)
      || target.username || target.password || target.hash) throw new Error('vp_trust_url_escape');
    const result = await this.readJson<StatusResult>(base, target.toString());
    const updatedAt = Date.parse(result.updatedAt ?? '');
    const nextUpdate = Date.parse(result.nextUpdate ?? '');
    return result.subjectDid === subject && result.issuerDid === issuer
      && (!credentialId || result.credentialId === credentialId)
      && Number.isFinite(updatedAt) && Number.isFinite(nextUpdate)
      && updatedAt <= this.now() + 300_000 && updatedAt < nextUpdate && nextUpdate > this.now()
      ? result : { state: 'unknown' };
  }

  private async indexerFreshness(): Promise<'current'|'stale'|'unknown'> {
    try {
      const health = await this.readJson<Record<string, unknown>>(this.bases.indexer, 'health');
      if (health.healthy !== true || health.sequence_gap_detected === true || health.digest_gap_detected === true) return 'stale';
      const last = numberValue(health.last_sync_at_ms);
      return last !== undefined && this.now() - last <= this.maxIndexerAgeMs ? 'current' : 'stale';
    } catch { return 'unknown'; }
  }

  private async issuerAuthorization(issuer: string, types: string[], issuedAt: number | undefined): Promise<{authorized:boolean;known:boolean;state:'active'|'suspended'|'revoked'|'unknown';reason:string}> {
    if (issuer === this.config.rootDid) return { authorized: true, known: true, state: 'active', reason: '' };
    const subjectType = types.includes('OANResourceRegistrationCredential') ? 1 : 3;
    let current: {authorized:boolean;known:boolean;state:'active'|'suspended'|'revoked'|'unknown';reason:string} | undefined;
    let historical: typeof current;
    if (this.mode !== 'at-issuance') {
      const value = await this.readJson<GovernanceResult>(this.bases.indexer, `v1/subjects/${subjectType}/${encodeURIComponent(issuer)}/governance-active`);
      const active = value.authorized === true || value.governance_active === true;
      const state = governanceState(value.status);
      current = { authorized: active, known: value.status !== undefined, state, reason: active ? '' : 'vp_issuer_untrusted' };
    }
    if (this.mode !== 'current') historical = issuedAt === undefined
      ? { authorized:false, known:false, state:'unknown', reason:'vp_issuer_authorization_time_invalid' }
      : await this.authorizationAt(subjectType, issuer, issuedAt);
    const selected = [current, historical].filter((value): value is NonNullable<typeof value> => value !== undefined);
    return selected.every(value => value.authorized)
      ? { authorized: true, known: true, state: 'active', reason: '' }
      : selected.find(value => !value.authorized) ?? { authorized: false, known: false, state: 'unknown', reason: 'vp_issuer_authorization_time_invalid' };
  }

  private async authorizationAt(subjectType: number, issuer: string, at: number): Promise<{authorized:boolean;known:boolean;state:'active'|'suspended'|'revoked'|'unknown';reason:string}> {
    const query = new URLSearchParams({ at_ms: String(at) });
    const event = await this.readJson<GovernanceResult>(this.bases.indexer,
      `v1/subjects/${subjectType}/${encodeURIComponent(issuer)}/governance-at?${query}`);
    const state = governanceState(optionalString(event.status));
    const authorized = event.authorized === true;
    return { authorized, known: state !== 'unknown', state,
      reason: authorized ? '' : 'vp_issuer_authorization_time_invalid' };
  }

  private async readJson<T>(base: URL, relative: string): Promise<T> {
    const url = new URL(relative, base);
    if (url.origin !== base.origin || !url.pathname.startsWith(base.pathname)) throw new Error('vp_trust_url_escape');
    const controller = new AbortController(); const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const response = await this.fetchImpl(url, { method:'GET', redirect:'manual', signal:controller.signal, headers:{accept:'application/json'} });
      if (!response.ok || response.status >= 300 && response.status < 400) throw new Error('vp_trust_http_error');
      const declared = Number(response.headers.get('content-length'));
      if (Number.isFinite(declared) && declared > this.maxResponseBytes) throw new Error('vp_trust_response_too_large');
      if (!response.body) throw new Error('vp_trust_response_missing');
      const reader = response.body.getReader(); const chunks:Uint8Array[]=[]; let total=0;
      while (true) { const {done,value}=await reader.read(); if(done)break; total+=value.byteLength;
        if(total>this.maxResponseBytes){await reader.cancel();throw new Error('vp_trust_response_too_large')} chunks.push(value); }
      const bytes=new Uint8Array(total);let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.byteLength}
      return JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(bytes)) as T;
    } finally { clearTimeout(timer); }
  }
}

export interface LocalRootCredentialStateAdapter {
  verifyInfrastructureAuthorization(input: {
    credentialId?: string;
    issuer: string;
    subject: string;
    credentialDigestInput: Readonly<Record<string, unknown>>;
    now: number;
  }): Promise<{
    active: boolean;
    current: boolean;
    governanceVersion: string;
    claims: InfrastructureAdmissionClaims;
  }>;
}

export class LocalRootTrustCredentialVerifier implements CredentialVerifier {
  constructor(
    private readonly base: CredentialVerifier,
    private readonly rootDid: string,
    private readonly adapter: LocalRootCredentialStateAdapter,
  ) {
    if (!rootDid || !adapter) throw new Error('vp_trust_config_invalid');
  }

  async verify(
    credential: Readonly<Record<string, unknown>>,
    context: { purpose: 'import' | 'presentation'; now: number },
  ): Promise<CredentialVerificationEvidence> {
    const cryptographic = await this.base.verify(credential, context);
    if (!['OANInfrastructureAuthorizationCredential', 'OANVCIssuerAuthorizationCredential']
      .includes(cryptographic.type)) return cryptographic;
    if (!cryptographic.valid || cryptographic.signature !== 'valid'
      || cryptographic.issuer !== this.rootDid) return {
      ...cryptographic, valid: false, issuerAuthorization: 'invalid',
      reasonCode: 'vp_issuer_untrusted',
    };
    const local = await this.adapter.verifyInfrastructureAuthorization({
      ...(typeof credential.id === 'string' ? { credentialId: credential.id } : {}),
      issuer: cryptographic.issuer,
      subject: cryptographic.subject,
      credentialDigestInput: structuredClone(credential),
      now: context.now,
    });
    const claims = validateInfrastructureClaims(
      local.claims,
      cryptographic.subject,
      cryptographic.type,
    );
    const active = local.active && local.current;
    return {
      ...cryptographic,
      valid: cryptographic.valid && active,
      issuerAuthorization: local.active ? 'valid' : 'invalid',
      status: local.active ? cryptographic.status : 'revoked',
      governance: {
        state: local.active ? 'active' : 'revoked',
        freshness: local.current ? 'current' : 'stale',
      },
      effectiveClaims: { ...claims, governanceVersion: local.governanceVersion },
      ...(!active ? { reasonCode: local.current ? 'vp_credential_revoked' : 'vp_governance_rejected' } : {}),
    };
  }
}

function validateInfrastructureClaims(
  claims: InfrastructureAdmissionClaims,
  subject: string,
  credentialType: string,
): InfrastructureAdmissionClaims {
  const issuerCredential = credentialType === 'OANVCIssuerAuthorizationCredential';
  const domainsValid = Array.isArray(claims?.authorizedDomains)
    && claims.authorizedDomains.every(value => typeof value === 'string' && value.length > 0)
    && new Set(claims.authorizedDomains).size === claims.authorizedDomains.length;
  const typesValid = Array.isArray(claims?.authorizedCredentialTypes)
    && claims.authorizedCredentialTypes.length > 0
    && claims.authorizedCredentialTypes.length <= 64
    && claims.authorizedCredentialTypes.every((value, index) => typeof value === 'string'
      && value === value.trim() && value.length <= 256
      && (index === 0 || claims.authorizedCredentialTypes![index - 1] < value));
  const commonValid = claims?.subjectDid === subject
    && typeof claims.endpoint === 'string' && validHttpsUrl(claims.endpoint, false)
    && typeof claims.didDocumentStableHash === 'string'
    && /^sha256:[0-9a-f]{64}$/.test(claims.didDocumentStableHash);
  const issuerValid = claims?.role === 'vc_issuer'
    && typesValid
    && typeof claims.credentialStatusEndpoint === 'string'
    && validHttpsUrl(claims.credentialStatusEndpoint, true)
    && typeof claims.governancePolicyHash === 'string'
    && /^sha256:[0-9a-f]{64}$/.test(claims.governancePolicyHash)
    && (claims.authorizedDomains === undefined || claims.authorizedDomains.length === 0);
  const infrastructureValid = ['registrar', 'discovery'].includes(claims?.role ?? '')
    && domainsValid
    && claims.authorizedCredentialTypes === undefined
    && claims.credentialStatusEndpoint === undefined
    && claims.governancePolicyHash === undefined;
  if (!commonValid || (issuerCredential ? !issuerValid : !infrastructureValid)) {
    throw new Error('vp_trust_adapter_invalid');
  }
  return structuredClone(claims);
}

function validHttpsUrl(value: string, canonical: boolean): boolean {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && Boolean(url.hostname) && !url.username && !url.password
      && !url.search && !url.hash && (!canonical || url.toString() === value);
  } catch {
    return false;
  }
}

function trustedBase(value:string, allowLoopbackHttp:boolean):URL { const url=new URL(value.endsWith('/')?value:`${value}/`);
  const loopback=['127.0.0.1','::1','localhost'].includes(url.hostname); if (url.username||url.password||url.hash||url.search
    || (url.protocol!=='https:' && !(allowLoopbackHttp&&url.protocol==='http:'&&loopback))) throw new Error('vp_trust_config_invalid'); return url; }
function bounded(value:number,min:number,max:number,code:string):number { if(!Number.isInteger(value)||value<min||value>max)throw new Error(code);return value; }
function optionalString(value:unknown):string|undefined{return typeof value==='string'&&value?value:undefined}
function credentialStatusReference(value:Readonly<Record<string,unknown>>):string|undefined{
  const status=value.credentialStatus;
  return status&&typeof status==='object'&&!Array.isArray(status)?optionalString((status as Record<string,unknown>).id):undefined;
}
function numberValue(value:unknown):number|undefined{return typeof value==='number'&&Number.isFinite(value)?value:undefined}
function credentialTypes(value:Readonly<Record<string,unknown>>):string[]{return Array.isArray(value.type)?value.type.filter((v):v is string=>typeof v==='string'):[]}
function credentialTime(value:Readonly<Record<string,unknown>>):number|undefined{const proof=value.proof;
  const proofCreated=proof&&typeof proof==='object'&&!Array.isArray(proof)?optionalString((proof as Record<string,unknown>).created):undefined;
  for(const raw of [proofCreated, optionalString(value.validFrom)]){
    if(raw){const parsed=Date.parse(raw);if(Number.isFinite(parsed))return parsed}}
  return undefined}
function normalizeStatus(value:string):CredentialVerificationEvidence['status']{return ['active','suspended','revoked','expired'].includes(value)?value as CredentialVerificationEvidence['status']:'unknown'}
function governanceState(value:string|undefined):'active'|'suspended'|'revoked'|'unknown'{return ['active','suspended','revoked'].includes(value??'')?value as 'active'|'suspended'|'revoked':'unknown'}
function statusReason(status:CredentialVerificationEvidence['status']):string{return status==='revoked'?'vp_credential_revoked':status==='expired'?'vp_credential_expired':'vp_credential_status_unknown'}
function revocationHealth(value:string|undefined):'complete'|'incomplete'|'gap'|'stale'|'not_enabled'{
  return ['complete','incomplete','gap','stale','not_enabled'].includes(value??'')
    ? value as 'complete'|'incomplete'|'gap'|'stale'|'not_enabled' : 'incomplete';
}
