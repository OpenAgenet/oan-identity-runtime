// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import type { AuditSink } from '../audit/index.js';
import type { IdentityRepository } from '../catalog/index.js';
import { RuntimeCredentialStore } from '../credential-store/index.js';
import { assertExecutableCredentialStore } from '../credential-store/archive.js';
import type { SigningKeyResolver } from '../key-provider/index.js';
import type { CallerContext } from '../policy/index.js';
import type { SessionManager } from '../session/index.js';
import { RuntimeError } from '../errors.js';
import { PresentationBuilder } from './builder.js';
import { PresentationReceiptInspector } from './receipt.js';
import { PresentationRequestManager, assertSignerBinding } from './request-manager.js';
import { PresentationRuntime } from './runtime.js';
import { RuntimePresentationPolicy } from './policy.js';
import { PresentationVerifier } from './verifier.js';
import type {
  CredentialVerifier,
  HolderRelationshipVerifier,
  PresentationApproval,
  PresentationHolderKeyResolver,
  PresentationRequestKeyResolver,
  PresentationRuntimeOperation,
  PresentationRuntimeResponse,
  PresentationStateStore,
} from './types.js';

export const PRESENTATION_HOST_FACTORY_VERSION = '1' as const;

export interface CredentialTrustAdapter {
  wrap(base: CredentialVerifier): CredentialVerifier;
}

export interface PresentationHostDependencies {
  catalog: IdentityRepository;
  keys: SigningKeyResolver;
  sessions: SessionManager;
  state: PresentationStateStore;
  credentialVerifier: CredentialVerifier;
  trustAdapter: CredentialTrustAdapter;
  holderKeys: PresentationHolderKeyResolver;
  requestKeys: PresentationRequestKeyResolver;
  holderRelationship: HolderRelationshipVerifier;
  approval: PresentationApproval;
  policy: RuntimePresentationPolicy;
  audit: AuditSink;
}

export interface PresentationHostFactoryConfig {
  factoryVersion: '1';
  dependencies: PresentationHostDependencies;
  trustedHostCallers: readonly string[];
  cryptosuites?: readonly ('eddsa-jcs-2022' | 'oan-sm2-sm3-jcs-2026' | 'mldsa44-jcs-2024')[];
  maxPresentationBytes?: number;
  maxConcurrentVerifications?: number;
  cryptoTimeoutMs?: number;
  selfCheckIdentityRefs?: readonly string[];
  trustedHostBindings?: readonly {
    callerId: string;
    tenantId?: string;
    identityRefs: readonly string[];
  }[];
}

export type PresentationHandler = (
  caller: CallerContext,
  frame: {
    schemaVersion: string;
    requestId: string;
    operation: PresentationRuntimeOperation;
    input?: unknown;
  },
) => Promise<PresentationRuntimeResponse>;

export async function createPresentationHandler(
  config: PresentationHostFactoryConfig,
): Promise<PresentationHandler> {
  assertFactoryConfig(config);
  const deps = config.dependencies;
  await assertExecutableCredentialStore(deps.state);
  const credentialVerifier = deps.trustAdapter.wrap(deps.credentialVerifier);
  if (!credentialVerifier || typeof credentialVerifier.verify !== 'function') {
    throw new RuntimeError('vp_factory_dependency_missing');
  }
  const credentials = new RuntimeCredentialStore(deps.state, credentialVerifier, deps.audit);
  const requests = new PresentationRequestManager({
    catalog: deps.catalog,
    keys: deps.keys,
    sessions: deps.sessions,
    state: deps.state,
    policy: deps.policy,
    audit: deps.audit,
    requestKeys: deps.requestKeys,
  });
  const builder = new PresentationBuilder({
    catalog: deps.catalog,
    keys: deps.keys,
    sessions: deps.sessions,
    credentials,
    requests,
    policy: deps.policy,
    approval: deps.approval,
    holderRelationship: deps.holderRelationship,
    audit: deps.audit,
    ...(config.maxPresentationBytes === undefined
      ? {}
      : { maxPresentationBytes: config.maxPresentationBytes }),
  });
  const verifier = new PresentationVerifier({
    catalog: deps.catalog,
    sessions: deps.sessions,
    state: deps.state,
    policy: deps.policy,
    credentials: credentialVerifier,
    holderKeys: deps.holderKeys,
    holderRelationship: deps.holderRelationship,
    audit: deps.audit,
    ...(config.maxPresentationBytes === undefined
      ? {}
      : { maxPresentationBytes: config.maxPresentationBytes }),
  });
  const allowedSelfChecks = new Set(config.selfCheckIdentityRefs ?? []);
  const checkIdentity = async (identityRef: string) => {
    try {
      const identity = await deps.catalog.get(identityRef);
      const signer = await deps.keys.resolve(identity.keyRef, 'presentation');
      await assertSignerBinding(identity, signer);
      return {
        schemaVersion: '1' as const, identityRef, did: identity.did,
        verificationMethodId: identity.verificationMethodId, keyAvailable: true,
      };
    } catch {
      throw new RuntimeError('identity_key_binding_mismatch');
    }
  };
  for (const identityRef of allowedSelfChecks) await checkIdentity(identityRef);
  const runtime = new PresentationRuntime({
    credentials,
    requests,
    builder,
    verifier,
    receipts: new PresentationReceiptInspector(deps.state),
    trustedHostCallers: [...config.trustedHostCallers],
    trustedHostIdentities: config.trustedHostBindings ?? config.trustedHostCallers.map(callerId => ({
      callerId, identityRefs: [...allowedSelfChecks],
    })),
    cryptosuites: config.cryptosuites ?? ['eddsa-jcs-2022'],
    storeCapabilities: deps.state.capabilities ?? {
      kind: 'custom', shared: false, transactional: true,
    },
    ...(config.maxPresentationBytes === undefined
      ? {} : { maxPresentationBytes: config.maxPresentationBytes }),
    ...(config.maxConcurrentVerifications === undefined
      ? {} : {maxConcurrentVerifications: config.maxConcurrentVerifications}),
    ...(config.cryptoTimeoutMs === undefined ? {} : {cryptoTimeoutMs: config.cryptoTimeoutMs}),
    ...(allowedSelfChecks.size === 0 ? {} : { selfCheck: async (identityRef: string) => {
      if (!allowedSelfChecks.has(identityRef)) throw new RuntimeError('vp_policy_denied');
      return checkIdentity(identityRef);
    } }),
  });
  return async (caller, frame) => runtime.dispatch(caller, frame);
}

function assertFactoryConfig(config: PresentationHostFactoryConfig): void {
  if (!config || config.factoryVersion !== PRESENTATION_HOST_FACTORY_VERSION
    || !Array.isArray(config.trustedHostCallers) || config.trustedHostCallers.length === 0
    || config.trustedHostCallers.some(value => typeof value !== 'string' || !value)
    || !config.dependencies || !config.dependencies.catalog || !config.dependencies.keys
    || !config.dependencies.sessions || !config.dependencies.state
    || !config.dependencies.credentialVerifier || !config.dependencies.trustAdapter
    || !config.dependencies.holderKeys || !config.dependencies.requestKeys
    || !config.dependencies.holderRelationship || !config.dependencies.approval
    || !config.dependencies.policy || !config.dependencies.audit) {
    throw new RuntimeError('vp_factory_dependency_missing');
  }
  if (config.maxPresentationBytes !== undefined
    && (!Number.isInteger(config.maxPresentationBytes)
      || config.maxPresentationBytes < 1024 || config.maxPresentationBytes > 192 * 1024)) {
    throw new RuntimeError('vp_too_large');
  }
  if (config.maxConcurrentVerifications !== undefined
    && (!Number.isInteger(config.maxConcurrentVerifications)
      || config.maxConcurrentVerifications < 1 || config.maxConcurrentVerifications > 64)) {
    throw new RuntimeError('vp_crypto_budget_exceeded');
  }
  if (config.cryptoTimeoutMs !== undefined
    && (!Number.isInteger(config.cryptoTimeoutMs) || config.cryptoTimeoutMs < 100 || config.cryptoTimeoutMs > 120_000)) {
    throw new RuntimeError('vp_crypto_budget_exceeded');
  }
}
