// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { RuntimeError } from '../errors.js';
import type { PresentationOperationContext, PresentationRuntimeOperation } from './types.js';

export interface PresentationRateLimiter {
  consume(context: PresentationOperationContext, operation: PresentationRuntimeOperation): boolean;
}

export class FixedWindowPresentationRateLimiter implements PresentationRateLimiter {
  private readonly entries = new Map<string, { window: number; count: number }>();

  constructor(private readonly options: {
    limit?: number;
    windowMs?: number;
    maxKeys?: number;
    now?: () => number;
  } = {}) {
    if (!Number.isInteger(this.limit) || this.limit < 1 || !Number.isInteger(this.windowMs)
      || this.windowMs < 1_000 || !Number.isInteger(this.maxKeys) || this.maxKeys < 1) {
      throw new RuntimeError('vp_policy_denied');
    }
  }

  consume(context: PresentationOperationContext, operation: PresentationRuntimeOperation): boolean {
    const now = (this.options.now ?? Date.now)();
    const window = Math.floor(now / this.windowMs);
    const key = JSON.stringify([
      context.caller.callerId, context.caller.tenantId ?? '', context.identityRef,
      context.peerDid, context.purpose, context.protocol, context.operation, operation,
    ]);
    const current = this.entries.get(key);
    if (current?.window === window) {
      if (current.count >= this.limit) return false;
      current.count += 1;
      return true;
    }
    if (this.entries.size >= this.maxKeys) {
      for (const [candidate, entry] of this.entries) if (entry.window !== window) this.entries.delete(candidate);
      if (this.entries.size >= this.maxKeys && !this.entries.has(key)) return false;
    }
    this.entries.set(key, { window, count: 1 });
    return true;
  }

  private get limit(): number { return this.options.limit ?? 120; }
  private get windowMs(): number { return this.options.windowMs ?? 60_000; }
  private get maxKeys(): number { return this.options.maxKeys ?? 4_096; }
}
