// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

declare module 'base58-universal' {
  export function encode(value: Uint8Array): string;
  export function decode(value: string): Uint8Array;
}
