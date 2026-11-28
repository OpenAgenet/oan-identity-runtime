// Copyright (c) 2026 OpenAgenet contributors

import type {
  OanPresentationRequest,
  OanPresentationVerificationResult,
  OanRequestBinding,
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
  /** Populated by the production OAN trust adapter in step 3. Older/custom
   * verifiers may omit it and retain the step-2 `not_checked` result. */
  governance?: {
    state: 'active' | 'suspended' | 'revoked' | 'unknown' | 'stale';
    freshness: 'current' | 'stale' | 'unknown';
  };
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

export interface SignedPresentationRequest {
  request: OanPresentationRequest;
  signature: {
    type: 'DataIntegrityProof';
    cryptosuite: 'oan-eddsa-jcs-2026';
    verificationMethod: string;
    proofPurpose: 'authentication';
    proofValue: string;
  };
}

export interface PresentationOperationContext {
  caller: CallerContext;
  identityRef: string;
  peerDid: string;
  purpose: string;
  protocol: 'http' | 'mcp' | 'a2a';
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
  saveCredential(metadata: CredentialMetadata, rawJson: string): Promise<void>;
  updateCredentialMetadata(metadata: CredentialMetadata): Promise<void>;
  listCredentialMetadata(): Promise<CredentialMetadata[]>;
  loadCredential(id: string): Promise<StoredCredential | undefined>;
  deleteCredential(id: string): Promise<void>;
  saveRequest(binding: StoredPresentationRequestBinding, signed: SignedPresentationRequest): Promise<void>;
  loadRequest(requestId: string): Promise<{ binding: StoredPresentationRequestBinding; signed: SignedPresentationRequest } | undefined>;
  consumeChallenge(requestId: string, expected: StoredPresentationRequestBinding, now: number,
    presentationId: string, presentationDigest: string): Promise<void>;
  consumeChallengeAndSaveReceipt(requestId: string, expected: StoredPresentationRequestBinding, now: number,
    presentationId: string, presentationDigest: string, receipt: PersistedVerificationReceipt): Promise<void>;
  deleteExpired(now: number): Promise<number>;
  loadReceipt(receiptId: string): Promise<PersistedVerificationReceipt | undefined>;
  close(): void;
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
    /** Step-3 execution scope. Implementations that validate delegation chains
     * use these values to prevent operation or resource-scope expansion. */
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

export type PresentationRuntimeOperation =
  | 'presentation.capabilities'
  | 'credential.import'
  | 'credential.list-metadata'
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
