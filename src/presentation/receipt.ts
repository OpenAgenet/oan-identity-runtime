// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { RuntimeError } from '../errors.js';
import type { PresentationOperationContext, PresentationStateStore } from './types.js';

export class PresentationReceiptInspector {
  constructor(private readonly state: PresentationStateStore, private readonly now = Date.now) {}

  async inspect(receiptId: string, context: PresentationOperationContext, requestDigest: string) {
    const receipt = await this.state.loadReceipt(receiptId);
    if (!receipt) throw new RuntimeError('vp_receipt_unknown');
    const binding = receipt.binding;
    if (binding.caller.callerId !== context.caller.callerId
      || binding.caller.tenantId !== context.caller.tenantId
      || binding.identityRef !== context.identityRef || binding.peerDid !== context.peerDid
      || binding.sessionId !== context.sessionId || binding.operation !== context.operation
      || binding.protocol !== context.protocol || binding.protocolVersion !== context.protocolVersion
      || binding.purpose !== context.purpose
      || binding.requestDigest !== requestDigest) throw new RuntimeError('vp_receipt_binding_mismatch');
    if (Date.parse(receipt.result.expiresAt) <= this.now()) throw new RuntimeError('vp_receipt_expired');
    return structuredClone(receipt.result);
  }
}
