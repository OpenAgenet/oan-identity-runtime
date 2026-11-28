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
  requiredCredentialTypes?: string[];
  requiredCredentialClaims?: Record<string, string[]>;
  nonInteractive?: boolean;
  infrastructureRole?: InfrastructureNodeRole;
}

export interface PresentationPolicyDecision {
  approvalRequired: boolean;
  allowedTypes: string[];
  nonInteractive?: boolean;
  infrastructureRole?: InfrastructureNodeRole;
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
    for (const type of rule.requiredCredentialTypes ?? []) {
      const requirement = request.requiredCredentials
        .map(item => alternatives(item))
        .find(values => values.length === 1 && values[0]?.type === type)?.[0];
      if (!requirement) throw new RuntimeError('vp_credential_missing');
      const requiredClaims = rule.requiredCredentialClaims?.[type] ?? [];
      if (requiredClaims.some(claim => !requirement.requiredClaims.includes(claim))) {
        throw new RuntimeError('vp_credential_missing');
      }
    }
    if (rule.nonInteractive) approvalRequired = false;
    return {
      approvalRequired,
      allowedTypes: [...allowedTypes].sort(),
      ...(rule.nonInteractive ? { nonInteractive: true } : {}),
      ...(rule.infrastructureRole ? { infrastructureRole: rule.infrastructureRole } : {}),
    };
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
      approvalRequired: decision.nonInteractive
        ? false : decision.approvalRequired || selected.some(item => item.disclosure === 'restricted'),
    };
  }
}

export type InfrastructureNodeRole = 'registrar' | 'discovery' | 'vc-issuer';

export interface InfrastructurePolicyBinding {
  callerId: string;
  tenantId?: string;
  identityRef: string;
  peerDid: string;
  protocol: PresentationOperationContext['protocol'];
  role: InfrastructureNodeRole;
}

export function infrastructureAdmissionPolicyRules(
  bindings: readonly InfrastructurePolicyBinding[],
): PresentationPolicyRule[] {
  return bindings.flatMap(binding => [
    ['infrastructure-node-admission', 'infrastructure.admission.connect'],
    ['infrastructure-node-reauthentication', 'infrastructure.admission.reauthenticate'],
  ].map(([purpose, operation]) => ({
    callerId: binding.callerId,
    ...(binding.tenantId === undefined ? {} : { tenantId: binding.tenantId }),
    identityRef: binding.identityRef,
    peerDid: binding.peerDid,
    purpose,
    protocol: binding.protocol,
    operation,
    requiredCredentialTypes: [binding.role === 'vc-issuer'
      ? 'OANVCIssuerAuthorizationCredential' : 'OANInfrastructureAuthorizationCredential'],
    requiredCredentialClaims: {
      OANInfrastructureAuthorizationCredential: [
        '/credentialSubject/id', '/credentialSubject/role', '/credentialSubject/endpoint',
        '/credentialSubject/authorizedDomains', '/credentialSubject/didDocumentHash',
        ...(binding.role === 'vc-issuer' ? ['/credentialSubject/authorizedCredentialTypes'] : []),
      ],
      OANVCIssuerAuthorizationCredential: [
        '/credentialSubject/id', '/credentialSubject/role', '/credentialSubject/endpoint',
        '/credentialSubject/didDocumentHash',
        '/credentialSubject/authorizedCredentialTypes',
        '/credentialSubject/credentialStatusEndpoint',
        '/credentialSubject/governancePolicyHash',
      ],
    },
    nonInteractive: true,
    infrastructureRole: binding.role,
    credentials: [
      {
        type: binding.role === 'vc-issuer'
          ? 'OANVCIssuerAuthorizationCredential' : 'OANInfrastructureAuthorizationCredential',
        allowedClaims: [
          '/credentialSubject/id', '/credentialSubject/role', '/credentialSubject/endpoint',
          '/credentialSubject/authorizedDomains', '/credentialSubject/didDocumentHash',
          ...(binding.role === 'vc-issuer' ? ['/credentialSubject/authorizedCredentialTypes'] : []),
          ...(binding.role === 'vc-issuer' ? [
            '/credentialSubject/credentialStatusEndpoint',
            '/credentialSubject/governancePolicyHash',
          ] : []),
        ],
        mode: 'automatic' as const,
      },
    ],
  })));
}

function alternatives(item: OanCredentialRequirementItem) {
  return 'oneOf' in item ? item.oneOf : [item];
}
