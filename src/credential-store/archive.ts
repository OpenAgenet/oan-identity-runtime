// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import { parsePreservedCredential, validateCurrentCredentialStructure, validateOanCredentialSchemaBindings } from '@openagenet/oan-sdk-ts';
import { RuntimeError } from '../errors.js';
import type { PresentationStateStore, StoredCredential } from '../presentation/types.js';

export interface CredentialArchiveRecord {
  id: string;
  digest: string;
  identityRef: string;
  archivedAt: string;
  reason: 'unsupported_credential_format';
  rawJson: string;
}

export interface CredentialArchiveWriter {
  putIfAbsent(record: CredentialArchiveRecord): Promise<void>;
  has(id: string, digest: string): Promise<boolean>;
}

export async function assertExecutableCredentialStore(state: PresentationStateStore): Promise<void> {
  for (const metadata of await state.listCredentialMetadata()) {
    const stored = await state.loadCredential(metadata.id);
    if (!stored || classifyCredential(stored) !== 'current') throw new RuntimeError('vp_credential_invalid');
  }
}

export async function archiveUnsupportedCredentials(
  state: PresentationStateStore,
  archive: CredentialArchiveWriter,
  now = Date.now,
): Promise<{ scanned: number; archived: number }> {
  const entries = await state.listCredentialMetadata();
  let archived = 0;
  for (const metadata of entries) {
    const stored = await state.loadCredential(metadata.id);
    if (!stored) throw new RuntimeError('vp_credential_invalid');
    const classification = classifyCredential(stored);
    if (classification === 'current') continue;
    if (classification === 'unknown') throw new RuntimeError('vp_credential_invalid');
    const exists = await archive.has(stored.id, stored.digest);
    if (!exists) {
      await archive.putIfAbsent({
        id: stored.id,
        digest: stored.digest,
        identityRef: stored.identityRef,
        archivedAt: new Date(now()).toISOString(),
        reason: 'unsupported_credential_format',
        rawJson: stored.rawJson,
      });
    }
    if (!await archive.has(stored.id, stored.digest)) throw new RuntimeError('vp_credential_invalid');
    await state.deleteCredential(stored.id);
    archived += 1;
  }
  return { scanned: entries.length, archived };
}

function classifyCredential(stored: StoredCredential): 'current' | 'historical' | 'unknown' {
  try {
    const preserved = parsePreservedCredential(stored.rawJson, 'application/vc');
    if (preserved.representation !== 'unsupported') {
      try {
        validateCurrentCredentialStructure(preserved.parsed);
        validateOanCredentialSchemaBindings(preserved.parsed);
        return 'current';
      } catch {}
    }
    const contexts = Array.isArray(preserved.parsed['@context']) ? preserved.parsed['@context'] : [];
    const types = Array.isArray(preserved.parsed.type) ? preserved.parsed.type : [];
    if (contexts.includes('https://www.w3.org/2018/credentials/v1')
      || 'issuanceDate' in preserved.parsed || 'expirationDate' in preserved.parsed
      || types.some(value => typeof value === 'string' && value.startsWith('OAN'))) return 'historical';
    return 'unknown';
  } catch {
    return 'unknown';
  }
}
