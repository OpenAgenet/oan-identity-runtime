declare module 'base58-universal' {
  export function encode(value: Uint8Array): string;
  export function decode(value: string): Uint8Array;
}
