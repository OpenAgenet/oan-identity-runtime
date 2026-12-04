// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import type { CallerContext } from '../policy/index.js';
import { RuntimeError } from '../errors.js';
import { RuntimeCredentialStore } from '../credential-store/index.js';
import { PresentationBuilder } from './builder.js';
import { PresentationReceiptInspector } from './receipt.js';
import { PresentationRequestManager } from './request-manager.js';
import { PresentationVerifier } from './verifier.js';
import type {
  PresentationOperationContext,
  PresentationRuntimeOperation,
  PresentationRuntimeCapabilities,
  PresentationRuntimeResponse,
  SignedPresentationRequest,
} from './types.js';
import { RUNTIME_MAX_PRESENTATION_BYTES } from './runtime-limits.js';
import { FixedWindowPresentationRateLimiter, type PresentationRateLimiter } from './rate-limit.js';
import { PRESENTATION_CONTRACT, PRESENTATION_CONTRACT_DIGEST } from './contract.js';

export class PresentationRuntime {
  private readonly rateLimiter: PresentationRateLimiter;
  private activeVerifications = 0;
  readonly capabilities: PresentationRuntimeCapabilities;

  constructor(private readonly deps: {
    credentials: RuntimeCredentialStore;
    requests: PresentationRequestManager;
    builder: PresentationBuilder;
    verifier: PresentationVerifier;
    receipts: PresentationReceiptInspector;
    trustedHostCallers: readonly string[];
    trustedHostIdentities?: readonly {
      callerId: string;
      tenantId?: string;
      identityRefs: readonly string[];
    }[];
    rateLimiter?: PresentationRateLimiter;
    cryptosuites?: readonly string[];
    storeCapabilities?: PresentationRuntimeCapabilities['store'];
    selfCheck?: (identityRef: string) => Promise<Record<string, unknown>>;
    maxPresentationBytes?: number;
    maxConcurrentVerifications?: number;
    cryptoTimeoutMs?: number;
  }) {
    this.rateLimiter = deps.rateLimiter ?? new FixedWindowPresentationRateLimiter();
    const operations: PresentationRuntimeOperation[] = [
      'presentation.capabilities', 'presentation.request.create', 'presentation.request.verify', 'presentation.create',
      'presentation.verify', 'presentation.receipt.inspect', 'credential.list-metadata', 'credential.import',
      'credential.replace',
    ];
    if (deps.selfCheck) operations.push('identity.self-check');
    const cryptosuites = [...new Set(deps.cryptosuites ?? ['eddsa-jcs-2022'])];
    if (cryptosuites.length === 0 || cryptosuites.some(value => !['eddsa-jcs-2022', 'oan-sm2-sm3-jcs-2026', 'mldsa44-jcs-2024'].includes(value))) {
      throw new RuntimeError('vp_profile_unsupported');
    }
    const maxPresentationBytes = deps.maxPresentationBytes ?? RUNTIME_MAX_PRESENTATION_BYTES;
    if (!Number.isInteger(maxPresentationBytes) || maxPresentationBytes < 1024
      || maxPresentationBytes > RUNTIME_MAX_PRESENTATION_BYTES) throw new RuntimeError('vp_too_large');
    const store: PresentationRuntimeCapabilities['store'] = deps.storeCapabilities
      ? structuredClone(deps.storeCapabilities)
      : { kind: 'custom', shared: false, transactional: true };
    this.capabilities = Object.freeze({
      schemaVersion: '1', apiVersion: '1.0', profiles: ['oan-vp'] as const,
      contractDigest: PRESENTATION_CONTRACT_DIGEST,
      contexts: PRESENTATION_CONTRACT.contexts,
      schemas: PRESENTATION_CONTRACT.schemas,
      mediaTypes: PRESENTATION_CONTRACT.mediaTypes,
      representations: PRESENTATION_CONTRACT.representations,
      cryptosuites: Object.freeze(cryptosuites),
      maxPresentationBytes,
      operations: Object.freeze(operations),
      store,
    });
  }

  async dispatch(caller: CallerContext, frame: {
    schemaVersion: string;
    requestId: string;
    operation: PresentationRuntimeOperation;
    input?: unknown;
  }): Promise<PresentationRuntimeResponse> {
    const requestId = typeof frame?.requestId === 'string' ? frame.requestId : '';
    if (frame?.schemaVersion !== '1' || !requestId || requestId.length > 128) {
      return { schemaVersion: '1', requestId, decision: 'deny', errorCode: 'vp_profile_unsupported' };
    }
    try {
      if (frame.operation === 'presentation.capabilities') {
        return { schemaVersion: '1', requestId, decision: 'allow', result: structuredClone(this.capabilities) };
      }
      if (!(this.capabilities.operations as readonly string[]).includes(frame.operation)) {
        return { schemaVersion: '1', requestId, decision: 'unsupported', errorCode: 'vp_profile_unsupported' };
      }
      const input = record(frame.input);
      switch (frame.operation) {
        case 'credential.import': {
          this.requireTrustedIdentity(caller, string(input.identityRef));
          const metadata = await this.deps.credentials.importCredential({
            rawJson: utf8String(input.rawJson, RUNTIME_MAX_PRESENTATION_BYTES), mediaType: string(input.mediaType),
            disclosure: enumValue(input.disclosure, ['public', 'restricted', 'prohibited']),
            identityRef: string(input.identityRef), quarantineInvalid: input.quarantineInvalid === true,
          });
          return { schemaVersion: '1', requestId, decision: metadata.trust === 'trusted' ? 'allow' : 'deny', result: metadata };
        }
        case 'credential.replace': {
          const identityRef = string(input.identityRef);
          this.requireTrustedIdentity(caller, identityRef);
          const metadata = await this.deps.credentials.importCredential({
            rawJson: utf8String(input.rawJson, RUNTIME_MAX_PRESENTATION_BYTES),
            mediaType: string(input.mediaType),
            disclosure: enumValue(input.disclosure, ['public', 'restricted', 'prohibited']),
            identityRef,
            replaceCredentialId: string(input.replaceCredentialId),
          });
          return { schemaVersion: '1', requestId, decision: 'allow', result: metadata };
        }
        case 'credential.list-metadata': {
          const identityRef = string(input.identityRef);
          this.requireTrustedIdentity(caller, identityRef);
          return { schemaVersion: '1', requestId, decision: 'allow', result: await this.deps.credentials.listMetadata({ identityRef }) };
        }
        case 'identity.self-check': {
          this.requireTrustedIdentity(caller, string(input.identityRef));
          if (!this.deps.selfCheck) return { schemaVersion: '1', requestId, decision: 'unsupported', errorCode: 'vp_profile_unsupported' };
          return { schemaVersion: '1', requestId, decision: 'allow', result: await this.deps.selfCheck(string(input.identityRef)) };
        }
        case 'presentation.request.create': {
          const context = operationContext(caller, input.context);
          this.requireRateLimit(context, frame.operation);
          const signed = await this.deps.requests.create({
            context,
            requiredCredentials: array(input.requiredCredentials) as never,
            optionalCredentials: input.optionalCredentials === undefined ? [] : array(input.optionalCredentials) as never,
            requestBinding: input.requestBinding as never,
            ...(input.lifetimeMs === undefined ? {} : { lifetimeMs: number(input.lifetimeMs) }),
            ...(input.idempotencyKey === undefined ? {} : { idempotencyKey: string(input.idempotencyKey) }),
            ...(input.policyVersion === undefined ? {} : { policyVersion: string(input.policyVersion) }),
            ...(input.cryptosuite === undefined ? {} : { cryptosuite: enumValue(input.cryptosuite, ['eddsa-jcs-2022', 'oan-sm2-sm3-jcs-2026', 'mldsa44-jcs-2024'] as const) }),
          });
          return { schemaVersion: '1', requestId, decision: 'allow', result: signed };
        }
        case 'presentation.request.verify': {
          const context = operationContext(caller, input.context);
          const signed = await this.deps.requests.verify(context, input.signedRequest as SignedPresentationRequest);
          return { schemaVersion: '1', requestId, decision: 'allow', result: signed };
        }
        case 'presentation.create': {
          const context = operationContext(caller, input.context);
          const created = await this.deps.builder.create({
            context, signedRequest: input.signedRequest as SignedPresentationRequest,
            ...(input.cryptosuite === undefined ? {} : {cryptosuite: enumValue(input.cryptosuite, ['eddsa-jcs-2022', 'oan-sm2-sm3-jcs-2026', 'mldsa44-jcs-2024'] as const)}),
          });
          return { schemaVersion: '1', requestId, decision: 'allow', receiptId: created.receipt.receiptId, result: created };
        }
        case 'presentation.verify': {
          const context = operationContext(caller, input.context);
          this.requireRateLimit(context, frame.operation);
          const result = await this.verifyWithinBudget(() =>
            this.deps.verifier.verify({ context, presentation: input.presentation as never, requestId: string(input.presentationRequestId) }),
          );
          return { schemaVersion: '1', requestId, decision: 'allow', receiptId: result.receiptId, result };
        }
        case 'presentation.receipt.inspect': {
          const context = operationContext(caller, input.context);
          const result = await this.deps.receipts.inspect(string(input.receiptId), context, string(input.requestDigest));
          return { schemaVersion: '1', requestId, decision: 'allow', receiptId: result.receiptId, result };
        }
        default:
          return { schemaVersion: '1', requestId, decision: 'unsupported', errorCode: 'vp_profile_unsupported' };
      }
    } catch (error) {
      return { schemaVersion: '1', requestId, decision: error instanceof RuntimeError && error.code === 'vp_consent_required' ? 'pending' : 'deny', errorCode: safeCode(error) };
    }
  }

  private requireTrustedHost(caller: CallerContext): void {
    if (!this.deps.trustedHostCallers.includes(caller.callerId)) throw new RuntimeError('vp_policy_denied');
  }

  private requireTrustedIdentity(caller: CallerContext, identityRef: string): void {
    this.requireTrustedHost(caller);
    if (!this.deps.trustedHostIdentities) return;
    const binding = this.deps.trustedHostIdentities.find(value => value.callerId === caller.callerId
      && value.tenantId === caller.tenantId);
    if (!binding || !binding.identityRefs.includes(identityRef)) throw new RuntimeError('vp_policy_denied');
  }

  private requireRateLimit(context: PresentationOperationContext, operation: PresentationRuntimeOperation): void {
    if (!this.rateLimiter.consume(context, operation)) throw new RuntimeError('vp_policy_denied');
  }

  private async verifyWithinBudget<T>(operation: () => Promise<T>): Promise<T> {
    const limit = this.deps.maxConcurrentVerifications ?? 4;
    if (!Number.isInteger(limit) || limit < 1 || limit > 64 || this.activeVerifications >= limit) {
      throw new RuntimeError('vp_crypto_budget_exceeded');
    }
    const timeoutMs = this.deps.cryptoTimeoutMs ?? 15_000;
    if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 120_000) {
      throw new RuntimeError('vp_crypto_budget_exceeded');
    }
    this.activeVerifications += 1;
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      return await Promise.race([
        operation(),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new RuntimeError('vp_crypto_timeout')), timeoutMs);
        }),
      ]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      this.activeVerifications -= 1;
    }
  }
}

function operationContext(caller: CallerContext, value: unknown): PresentationOperationContext {
  const input = record(value);
  return {
    caller: structuredClone(caller), identityRef: string(input.identityRef), peerDid: string(input.peerDid),
    purpose: string(input.purpose), protocol: enumValue(input.protocol, ['http', 'mcp', 'a2a', 'oan-infrastructure-admission']),
    ...(input.protocolVersion === undefined ? {} : { protocolVersion: string(input.protocolVersion) }),
    operation: string(input.operation), sessionId: string(input.sessionId),
  };
}

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new RuntimeError('vp_malformed');
  return value as Record<string, unknown>;
}
function string(value: unknown): string {
  if (typeof value !== 'string' || !value || value.length > 4096) throw new RuntimeError('vp_malformed');
  return value;
}
function utf8String(value: unknown, maxBytes: number): string {
  if (typeof value !== 'string' || !value) throw new RuntimeError('vp_malformed');
  if (new TextEncoder().encode(value).byteLength > maxBytes) throw new RuntimeError('vp_too_large');
  return value;
}
function number(value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) throw new RuntimeError('vp_malformed');
  return value;
}
function array(value: unknown): unknown[] {
  if (!Array.isArray(value)) throw new RuntimeError('vp_malformed');
  return structuredClone(value);
}
function enumValue<T extends string>(value: unknown, allowed: readonly T[]): T {
  if (typeof value !== 'string' || !allowed.includes(value as T)) throw new RuntimeError('vp_malformed');
  return value as T;
}
function safeCode(error: unknown): string {
  if (error instanceof RuntimeError && /^[a-z0-9_:.-]{1,96}$/.test(error.code)) return error.code;
  const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : '';
  return /^vp_[a-z0-9_]+$/.test(code) ? code : 'vp_malformed';
}
