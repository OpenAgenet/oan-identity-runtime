// Copyright (c) 2026 OpenAgenet contributors
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com
import { createJwkOanSigner, createMldsa44OanSigner, type OanSigner } from '@openagenet/oan-sdk-ts';
import { sealBlob, openBlob } from '../store/encryption.js';
import type { EncryptedBlobStore } from '../store/index.js';
import type { KeyProvider } from './index.js';
import { RuntimeError } from '../errors.js';
/** Host-only vault API. No key or decrypted record operation is exposed as a tool. */
export class EncryptedKeyProvider implements KeyProvider {
  readonly id = 'encrypted';
  private key?: Uint8Array;
  private generation = 0;
  private expiresAt = 0;
  constructor(private readonly store: EncryptedBlobStore, private readonly now = Date.now) {}
  unlock(key: Uint8Array, expiresAt = this.now() + 300_000): void {
    if (key.length !== 32 || !Number.isFinite(expiresAt) || expiresAt <= this.now()) throw new RuntimeError('invalid_unlock_lease');
    this.lock(); this.key = new Uint8Array(key); this.expiresAt = expiresAt;
  }
  lock(): void { this.key?.fill(0); this.key = undefined; this.generation++; this.expiresAt = 0; }
  private check(generation = this.generation): Uint8Array {
    if (this.now() >= this.expiresAt) this.lock();
    if (!this.key || generation !== this.generation) throw new RuntimeError('vault_locked');
    return this.key;
  }
  async readRecord<T>(id: string): Promise<{ generation: number; value: T } | undefined> {
    const epoch = this.generation; this.check(epoch);
    const row = await this.store.load(id);
    const key = this.check(epoch);
    return row ? {generation: row.generation, value: JSON.parse(openBlob(row.ciphertext, key, id, row.generation)) as T} : undefined;
  }
  async commitRecords(records: readonly {id: string; expectedGeneration: number; value: unknown}[]): Promise<void> {
    const epoch = this.generation, key = this.check(epoch);
    const mutations = records.map(r => ({id:r.id, expectedGeneration:r.expectedGeneration,
      ciphertext:sealBlob(JSON.stringify(r.value), key, r.id, r.expectedGeneration + 1)}));
    this.check(epoch);
    await this.store.commit(mutations); this.check(epoch);
  }
  async importJwk(ref: string, method: string, privateJwk: JsonWebKey): Promise<void> {
    const epoch = this.generation; this.check(epoch);
    const snapshot = structuredClone({algorithm:'Ed25519' as const, method, privateJwk});
    await createJwkOanSigner(snapshot.method, snapshot.privateJwk); this.check(epoch);
    await this.commitRecords([{id:ref, expectedGeneration:0, value:snapshot}]);
  }
  async importMldsa44Seed(ref: string, method: string, seed: Uint8Array, expectedPublicKeyMultibase?: string): Promise<void> {
    const epoch = this.generation; this.check(epoch);
    if (seed.length !== 32) throw new RuntimeError('invalid_mldsa44_seed');
    const snapshot = new Uint8Array(seed);
    try {
      const signer = await createMldsa44OanSigner(method, {async loadSeed() { return new Uint8Array(snapshot); }});
      const publicKey = await signer.publicKey();
      if (expectedPublicKeyMultibase !== undefined && publicKey.publicKeyMultibase !== expectedPublicKeyMultibase) {
        throw new RuntimeError('identity_key_binding_mismatch');
      }
      this.check(epoch);
      await this.commitRecords([{id:ref, expectedGeneration:0, value:{
        algorithm:'ML-DSA-44', method, seed:Buffer.from(snapshot).toString('base64url'),
        publicKeyMultibase:publicKey.publicKeyMultibase,
      }}]);
    } finally {
      snapshot.fill(0);
    }
  }
  async getSigner(ref: string): Promise<OanSigner> {
    const epoch = this.generation; this.check(epoch);
    const row = await this.readRecord<
      {algorithm?:'Ed25519'; method:string; privateJwk:JsonWebKey}
      | {algorithm:'ML-DSA-44'; method:string; seed:string; publicKeyMultibase:string}
    >(ref);
    if (!row) throw new RuntimeError('key_missing');
    const signer = row.value.algorithm === 'ML-DSA-44'
      ? await this.mldsa44Signer(row.value)
      : await createJwkOanSigner(row.value.method, row.value.privateJwk);
    this.check(epoch);
    const check = () => { this.check(epoch); };
    return {keyId:signer.keyId, algorithm:signer.algorithm, publicKey:async()=>{check(); const result=await signer.publicKey(); check(); return result;},
      signPreparedInput:async bytes=>{check(); const result=await signer.signPreparedInput(bytes); check(); return result;}};
  }
  private async mldsa44Signer(record: {method:string; seed:string; publicKeyMultibase:string}): Promise<OanSigner> {
    const seed = new Uint8Array(Buffer.from(record.seed, 'base64url'));
    try {
      const signer = await createMldsa44OanSigner(record.method, {async loadSeed() { return new Uint8Array(seed); }});
      const publicKey = await signer.publicKey();
      if (publicKey.publicKeyMultibase !== record.publicKeyMultibase) throw new RuntimeError('identity_key_binding_mismatch');
      return signer;
    } finally {
      seed.fill(0);
    }
  }
}
