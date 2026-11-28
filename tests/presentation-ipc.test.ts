// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import test from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createAuthenticatedRuntimeIpc } from '../src/index.js';

test('S2: authenticated IPC binds presentation calls to configured caller and tenant', async () => {
  const token = randomUUID() + randomUUID();
  const endpoint = process.platform === 'win32' ? `\\\\.\\pipe\\oan-vp-${randomUUID()}` : join(tmpdir(), `oan-vp-${randomUUID()}.sock`);
  let calls = 0;
  const server = createAuthenticatedRuntimeIpc({
    token, callerId: 'gateway-a', tenantId: 'tenant-a',
    verify: async input => ({ audienceDid: input.audience, requestId: input.requestId, payloadDigest: input.payloadDigest }),
    presentation: async (caller, frame) => {
      calls += 1;
      if ((frame as { requestId?: string }).requestId === 'explode') throw new Error('secret_backend_detail');
      return { caller, frame, decision: 'allow' };
    },
  });
  await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(endpoint, resolve); });
  const send = (changes: Record<string, unknown> = {}) => new Promise<any>((resolve, reject) => {
    const socket = connect(endpoint); let output = '';
    socket.on('error', reject);
    socket.on('connect', () => socket.write(JSON.stringify({
      version: 'oan-runtime-ipc-v1', operation: 'presentation', bearer: token,
      expectedCallerId: 'gateway-a', expectedTenantId: 'tenant-a',
      frame: { schemaVersion: '1', requestId: 'capability-1', operation: 'presentation.capabilities' },
      ...changes,
    }) + '\n'));
    socket.on('data', part => output += part.toString('utf8'));
    socket.on('end', () => resolve(JSON.parse(output)));
  });
  try {
    const result = await send();
    assert.equal(result.presentation.decision, 'allow');
    assert.deepEqual(result.presentation.caller, { callerId: 'gateway-a', tenantId: 'tenant-a' });
    assert.equal(calls, 1);
    assert.equal((await send({ expectedCallerId: 'forged' })).code, 'ipc_schema_invalid');
    assert.equal((await send({ expectedTenantId: 'tenant-b' })).code, 'ipc_schema_invalid');
    const redacted = await send({
      frame: { schemaVersion: '1', requestId: 'explode', operation: 'presentation.capabilities', proofValue: 'must-not-echo' },
    });
    assert.equal(redacted.code, 'runtime_verification_failed');
    assert.equal(JSON.stringify(redacted).includes('secret_backend_detail'), false);
    assert.equal(JSON.stringify(redacted).includes('must-not-echo'), false);
    assert.equal(calls, 2);
  } finally {
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }
});

test('S2: old Runtime without presentation handler reports unsupported IPC operation', async () => {
  const token = randomUUID() + randomUUID();
  const endpoint = process.platform === 'win32' ? `\\\\.\\pipe\\oan-vp-old-${randomUUID()}` : join(tmpdir(), `oan-vp-old-${randomUUID()}.sock`);
  const server = createAuthenticatedRuntimeIpc({
    token, callerId: 'gateway-a',
    verify: async input => ({ audienceDid: input.audience, requestId: input.requestId, payloadDigest: input.payloadDigest }),
  });
  await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(endpoint, resolve); });
  try {
    const result = await new Promise<any>((resolve, reject) => {
      const socket = connect(endpoint); let output = '';
      socket.on('error', reject);
      socket.on('connect', () => socket.write(JSON.stringify({
        version: 'oan-runtime-ipc-v1', operation: 'presentation', bearer: token,
        expectedCallerId: 'gateway-a', expectedTenantId: null,
        frame: { schemaVersion: '1', requestId: 'capability-1', operation: 'presentation.capabilities' },
      }) + '\n'));
      socket.on('data', part => output += part.toString('utf8'));
      socket.on('end', () => resolve(JSON.parse(output)));
    });
    assert.equal(result.code, 'ipc_operation_unsupported');
  } finally {
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }
});
