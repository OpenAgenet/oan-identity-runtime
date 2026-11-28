// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import type { OanCredentialRequirementItem, OanPresentationRequest } from '@openagenet/oan-sdk-ts/protocol-types';
import { RuntimeError } from '../errors.js';
import type { CredentialMetadata, PresentationOperationContext } from './types.js';

export interface PresentationCredentialRule {
  type: string;
  allowedClaims: string[];
  mode: 'automatic' | 'approval' | 'deny';
}

export interface PresentationPolicyRule {
  callerId: string;
  tenantId?: string;
  identityRef: string;
  peerDid: string;
  purpose: string;
  protocol: PresentationOperationContext['protocol'];
  operation: string;
  credentials: PresentationCredentialRule[];
}

export interface PresentationPolicyDecision {
  approvalRequired: boolean;
  allowedTypes: string[];
}

export class RuntimePresentationPolicy {
  private readonly rules: PresentationPolicyRule[];
  constructor(rules: readonly PresentationPolicyRule[]) {
    this.rules = structuredClone([...rules]);
  }

  authorize(context: PresentationOperationContext, request: OanPresentationRequest, localDid: string): PresentationPolicyDecision {
    const rule = this.rules.find(candidate => candidate.callerId === context.caller.callerId
      && candidate.tenantId === context.caller.tenantId && candidate.identityRef === context.identityRef
      && candidate.peerDid === context.peerDid && candidate.purpose === context.purpose
      && candidate.protocol === context.protocol && candidate.operation === context.operation);
    const localIsVerifier = request.verifier === localDid && request.expectedHolder === context.peerDid;
    const localIsHolder = request.expectedHolder === localDid && request.verifier === context.peerDid;
    if (!rule || (!localIsVerifier && !localIsHolder)
      || request.purpose !== context.purpose || request.protocol !== context.protocol
      || request.operation !== context.operation || request.sessionId !== context.sessionId) {
      throw new RuntimeError('vp_policy_denied');
    }
    let approvalRequired = false;
    const allowedTypes = new Set<string>();
    for (const item of [...request.requiredCredentials, ...request.optionalCredentials]) {
      for (const requirement of alternatives(item)) {
        const credentialRule = rule.credentials.find(candidate => candidate.type === requirement.type);
        if (!credentialRule || credentialRule.mode === 'deny'
          || requirement.requiredClaims.some(claim => !credentialRule.allowedClaims.includes(claim))) {
          throw new RuntimeError('vp_policy_denied');
        }
        allowedTypes.add(requirement.type);
        approvalRequired ||= credentialRule.mode === 'approval';
      }
    }
    return { approvalRequired, allowedTypes: [...allowedTypes].sort() };
  }

  requireSelectedCredentials(
    context: PresentationOperationContext,
    request: OanPresentationRequest,
    localDid: string,
    selected: readonly CredentialMetadata[],
  ): PresentationPolicyDecision {
    const decision = this.authorize(context, request, localDid);
    if (selected.some(item => !decision.allowedTypes.includes(item.type) || item.disclosure === 'prohibited')) {
      throw new RuntimeError('vp_policy_denied');
    }
    return {
      ...decision,
      approvalRequired: decision.approvalRequired || selected.some(item => item.disclosure === 'restricted'),
    };
  }
}

function alternatives(item: OanCredentialRequirementItem) {
  return 'oneOf' in item ? item.oneOf : [item];
}
