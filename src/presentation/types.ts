// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import type {
  OanPresentationRequest,
  OanPresentationVerificationResult,
  OanRequestBinding,
  OanSignedPresentationRequest,
  OanVerifiablePresentation,
} from '@openagenet/oan-sdk-ts/protocol-types';
import type { CallerContext } from '../policy/index.js';

export const PRESENTATION_RUNTIME_SCHEMA_VERSION = '1' as const;

export type CredentialDisclosure = 'public' | 'restricted' | 'prohibited';
export type CredentialTrustState = 'trusted' | 'quarantined';
export type RuntimeCredentialStatus = 'active' | 'suspended' | 'revoked' | 'expired' | 'unknown';

export interface CredentialVerificationEvidence {
  valid: boolean;
  signature: 'valid' | 'invalid' | 'unknown';
  issuerAuthorization: 'valid' | 'invalid' | 'unknown';
  status: RuntimeCredentialStatus;
  type: string;
  issuer: string;
  subject: string;
  validFrom?: string;
  validUntil?: string;
  reasonCode?: string;
  governance?: {
    state: 'active' | 'suspended' | 'revoked' | 'unknown' | 'stale';
    freshness: 'current' | 'stale' | 'unknown';
  };
  revocation?: {
    enabled: boolean;
    revoked: boolean;
    health: 'complete' | 'incomplete' | 'gap' | 'stale' | 'not_enabled';
    issuerStateId?: string;
    checkpoint?: number;
  };
  effectiveClaims?: InfrastructureAdmissionClaims;
}

export interface InfrastructureAdmissionClaims {
  subjectDid: string;
  role?: 'registrar' | 'discovery' | 'vc_issuer';
  endpoint?: string;
  authorizedDomains?: string[];
  didDocumentStableHash?: string;
  authorizedCredentialTypes?: string[];
  credentialStatusEndpoint?: string;
  governancePolicyHash?: string;
  governanceVersion?: string;
}

export interface CredentialVerifier {
  verify(credential: Readonly<Record<string, unknown>>, context: {
    purpose: 'import' | 'presentation';
    now: number;
  }): Promise<CredentialVerificationEvidence>;
}

export interface CredentialMetadata {
  id: string;
  identityRef: string;
  digest: string;
  type: string;
  issuer: string;
  subject: string;
  status: RuntimeCredentialStatus;
  trust: CredentialTrustState;
  disclosure: CredentialDisclosure;
  validFrom?: string;
  validUntil?: string;
  claimCount: number;
  importedAt: string;
  verifiedAt: string;
  reasonCode?: string;
}

export interface StoredCredential extends CredentialMetadata {
  rawJson: string;
  credential: Record<string, unknown>;
}

export type SignedPresentationRequest = OanSignedPresentationRequest;

export interface PresentationOperationContext {
  caller: CallerContext;
  identityRef: string;
  peerDid: string;
  purpose: string;
  protocol: 'http' | 'mcp' | 'a2a' | 'oan-infrastructure-admission';
  protocolVersion?: string;
  operation: string;
  sessionId: string;
}

export interface StoredPresentationRequestBinding extends PresentationOperationContext {
  requestId: string;
  requestDigest: string;
  challengeHash: string;
  expiresAt: number;
  consumedAt?: number;
  idempotencyKey?: string;
  creationDigest?: string;
  cryptosuite?: string;
  policyVersion?: string;
}

export interface PresentationGenerationReceipt {
  schemaVersion: '1';
  receiptId: string;
  requestId: string;
  holder: string;
  verifier: string;
  credentialDigests: string[];
  presentationDigest: string;
  generatedAt: string;
}

export interface PersistedVerificationReceipt {
  receiptId: string;
  binding: StoredPresentationRequestBinding;
  result: OanPresentationVerificationResult;
}

export interface PresentationStateStore {
  readonly capabilities?: {
    kind: 'sqlite' | 'postgresql' | 'custom';
    shared: boolean;
    transactional: boolean;
  };
  saveCredential(metadata: CredentialMetadata, rawJson: string): Promise<void>;
  replaceCredential(previousId: string, metadata: CredentialMetadata, rawJson: string): Promise<void>;
  updateCredentialMetadata(metadata: CredentialMetadata): Promise<void>;
  listCredentialMetadata(): Promise<CredentialMetadata[]>;
  loadCredential(id: string): Promise<StoredCredential | undefined>;
  deleteCredential(id: string): Promise<void>;
  saveRequest(binding: StoredPresentationRequestBinding, signed: SignedPresentationRequest): Promise<void>;
  loadRequest(requestId: string): Promise<{ binding: StoredPresentationRequestBinding; signed: SignedPresentationRequest } | undefined>;
  loadRequestByIdempotency(callerId: string, tenantId: string | undefined, idempotencyKey: string): Promise<{
    binding: StoredPresentationRequestBinding;
    signed: SignedPresentationRequest;
  } | undefined>;
  consumeChallenge(requestId: string, expected: StoredPresentationRequestBinding, now: number,
    presentationId: string, presentationDigest: string): Promise<void>;
  consumeChallengeAndSaveReceipt(requestId: string, expected: StoredPresentationRequestBinding, now: number,
    presentationId: string, presentationDigest: string, receipt: PersistedVerificationReceipt): Promise<void>;
  deleteExpired(now: number): Promise<number>;
  loadReceipt(receiptId: string): Promise<PersistedVerificationReceipt | undefined>;
  close(): void | Promise<void>;
}

export interface PresentationApproval {
  approve(input: {
    context: PresentationOperationContext;
    request: Omit<OanPresentationRequest, 'challenge'>;
    credentials: readonly CredentialMetadata[];
  }): Promise<boolean>;
}

export interface HolderRelationshipVerifier {
  verify(input: {
    holder: string;
    credential: Readonly<Record<string, unknown>>;
    subject: string;
    purpose: string;
    operation?: string;
    verifier?: string;
    requestBinding?: Readonly<OanRequestBinding>;
    presentationCredentials?: readonly Readonly<Record<string, unknown>>[];
  }): Promise<boolean>;
}

export interface PresentationHolderKeyResolver {
  resolve(input: { holder: string; verificationMethod: string }): Promise<Record<string, unknown>>;
}

export interface PresentationRequestKeyResolver {
  resolve(input: { verifier: string; verificationMethod: string }): Promise<Record<string, unknown>>;
}

export interface PresentationRuntimeResponse<T = unknown> {
  schemaVersion: '1';
  requestId: string;
  decision: 'allow' | 'deny' | 'pending' | 'unsupported';
  errorCode?: string;
  receiptId?: string;
  result?: T;
}

export interface PresentationRuntimeCapabilities {
  schemaVersion: '1';
  apiVersion: '1.0';
  profiles: readonly ['oan-vp'];
  contractDigest: string;
  contexts: readonly { url: string; digest: string }[];
  schemas: readonly { url: string; digest: string }[];
  mediaTypes: readonly ['application/vc', 'application/vp'];
  representations: readonly ['json-ld-data-integrity'];
  cryptosuites: readonly string[];
  maxPresentationBytes: number;
  operations: readonly PresentationRuntimeOperation[];
  store: {
    kind: 'sqlite' | 'postgresql' | 'custom';
    shared: boolean;
    transactional: boolean;
  };
}

export type PresentationRuntimeOperation =
  | 'presentation.capabilities'
  | 'credential.import'
  | 'credential.replace'
  | 'credential.list-metadata'
  | 'identity.self-check'
  | 'presentation.request.create'
  | 'presentation.request.verify'
  | 'presentation.create'
  | 'presentation.verify'
  | 'presentation.receipt.inspect';

export interface PresentationVerifyInput {
  context: PresentationOperationContext;
  presentation: OanVerifiablePresentation;
  requestId: string;
}
