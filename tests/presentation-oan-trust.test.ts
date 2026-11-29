// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

import assert from 'node:assert/strict';
import test from 'node:test';
import { OanTrustCredentialVerifier, type CredentialVerifier } from '../src/index.js';

const now = Date.parse('2026-11-28T08:00:00.000Z');
const issuer = 'did:oan:INRG:11111111111111111111111111111111';
const subject = 'did:oan:AGNT:22222222222222222222222222222222';
const credentialId = 'urn:oan:credential:resource-registration:test';
const credential = {
  id: credentialId,
  type: ['VerifiableCredential', 'OANResourceRegistrationCredential'],
  issuer,
  validFrom: '2026-11-28T07:00:00.000Z',
  credentialSubject: { id: subject },
  credentialStatus: { id: 'https://registrar.example/credentials/status-resource/status', type: 'OANCredentialStatus' },
};
const base: CredentialVerifier = { async verify() { return {
  valid:true, signature:'valid', issuerAuthorization:'unknown', status:'unknown',
  type:'OANResourceRegistrationCredential', issuer, subject,
}; } };

function verifier(overrides: { health?:Record<string,unknown>; status?:Record<string,unknown>; current?:Record<string,unknown>; events?:Record<string,unknown>[] } = {},
  issuerAuthorizationMode:'at-issuance'|'current'|'both'='both') {
  const calls:string[]=[];
  const fetchImpl: typeof fetch = async input => {
    const url = new URL(String(input)); calls.push(url.toString());
    let body: unknown;
    if (url.pathname.endsWith('/health')) body = overrides.health ?? {healthy:true,sequence_gap_detected:false,digest_gap_detected:false,last_sync_at_ms:now-1_000};
    else if (url.pathname.endsWith('/status')) body = {
      updatedAt:new Date(now-1_000).toISOString(),nextUpdate:new Date(now+30_000).toISOString(),
      ...(overrides.status ?? {issuerDid:issuer,credentialId,subjectDid:subject,status:'active'}),
    };
    else if (url.pathname.endsWith('/governance-active')) body = overrides.current ?? {authorized:true,status:'active'};
    else if (url.pathname.endsWith('/governance-at')) {const event=overrides.events?.[0]; body=event
      ? {authorized:event.subject_status_label==='active',status:event.subject_status_label}
      : overrides.events ? {authorized:false,status:'unknown',reason:'historical_state_not_found'} : {authorized:true,status:'active'};}
    else throw new Error(`unexpected_url:${url}`);
    return new Response(JSON.stringify(body), {status:200,headers:{'content-type':'application/json'}});
  };
  return { calls, instance:new OanTrustCredentialVerifier(base, {
    registrarBaseUrl:'https://registrar.example/', rootBaseUrl:'https://root.example/', trustIndexerBaseUrl:'https://indexer.example/',
    rootDid:'did:oan:ROOT:33333333333333333333333333333333', fetchImpl, now:()=>now, issuerAuthorizationMode,
  }) };
}

test('S3: live Registrar status and current/historical governance produce active current evidence', async()=>{
  const {instance,calls}=verifier({status:{issuerDid:issuer,credentialId,subjectDid:subject,state:'active',
    updatedAt:new Date(now-1_000).toISOString(),nextUpdate:new Date(now+30_000).toISOString()}});
  const result=await instance.verify(credential,{purpose:'presentation',now});
  assert.equal(result.valid,true); assert.equal(result.status,'active'); assert.equal(result.issuerAuthorization,'valid');
  assert.deepEqual(result.governance,{state:'active',freshness:'current'});
  assert.equal(calls.some(value=>value.includes('/credentials/status-resource/status')),true);
  assert.equal(calls.some(value=>value.includes(`/v1/subjects/1/${encodeURIComponent(issuer)}/governance-at?at_ms=`)),true);
});

test('S3: stale indexer fails closed even when credential and issuer are otherwise active', async()=>{
  const {instance}=verifier({health:{healthy:true,sequence_gap_detected:false,digest_gap_detected:false,last_sync_at_ms:now-120_000}});
  const result=await instance.verify(credential,{purpose:'presentation',now});
  assert.equal(result.valid,false); assert.deepEqual(result.governance,{state:'stale',freshness:'stale'});
  assert.equal(result.reasonCode,'vp_governance_rejected');
});

test('S3: Registrar status binding mismatch is unknown and never active', async()=>{
  const {instance}=verifier({status:{issuerDid:issuer,credentialId,subjectDid:'did:oan:AGNT:other',status:'active'}});
  const result=await instance.verify(credential,{purpose:'presentation',now});
  assert.equal(result.valid,false); assert.equal(result.status,'unknown'); assert.equal(result.reasonCode,'vp_credential_status_unknown');
});

test('S3: expired independently referenced credential status fails closed', async()=>{
  const {instance}=verifier({status:{issuerDid:issuer,credentialId,subjectDid:subject,state:'active',
    updatedAt:new Date(now-60_000).toISOString(),nextUpdate:new Date(now-1).toISOString()}});
  const result=await instance.verify(credential,{purpose:'presentation',now});
  assert.equal(result.valid,false);assert.equal(result.status,'unknown');
  assert.equal(result.reasonCode,'vp_credential_status_unknown');
});

test('S3: issuer missing authorization at issuance is rejected despite current authorization', async()=>{
  const {instance}=verifier({events:[]}); const result=await instance.verify(credential,{purpose:'presentation',now});
  assert.equal(result.valid,false); assert.equal(result.issuerAuthorization,'unknown');
  assert.equal(result.reasonCode,'vp_issuer_authorization_time_invalid');
});

test('S3: missing issuance evidence is never replaced by the current clock', async()=>{
  const withoutIssuance={...credential};delete (withoutIssuance as Partial<typeof credential>).validFrom;
  const historical=await verifier({},'both').instance.verify(withoutIssuance,{purpose:'presentation',now});
  assert.equal(historical.valid,false);assert.equal(historical.issuerAuthorization,'unknown');
  assert.equal(historical.reasonCode,'vp_issuer_authorization_time_invalid');
  const current=await verifier({},'current').instance.verify(withoutIssuance,{purpose:'presentation',now});
  assert.equal(current.valid,true);
});

test('S3: issuer authorization modes distinguish issuance-time and current qualification', async()=>{
  const historicalOnly=verifier({current:{authorized:false,status:'revoked'}},'at-issuance').instance;
  assert.equal((await historicalOnly.verify(credential,{purpose:'presentation',now})).valid,true);
  const currentOnly=verifier({events:[]},'current').instance;
  assert.equal((await currentOnly.verify(credential,{purpose:'presentation',now})).valid,true);
  const both=verifier({current:{authorized:false,status:'revoked'}},'both').instance;
  const rejected=await both.verify(credential,{purpose:'presentation',now});
  assert.equal(rejected.valid,false);assert.equal(rejected.issuerAuthorization,'invalid');assert.equal(rejected.governance?.state,'revoked');
});

test('S3: suspended and revoked registration credentials retain explicit lifecycle states', async()=>{
  for(const state of ['suspended','revoked'] as const){const result=await verifier({status:{issuerDid:issuer,credentialId,subjectDid:subject,status:state}}).instance
    .verify(credential,{purpose:'presentation',now});assert.equal(result.valid,false);assert.equal(result.status,state);}
});

test('S3: indexer sequence or digest gaps are stale governance, never active', async()=>{
  for(const gap of ['sequence_gap_detected','digest_gap_detected'] as const){const result=await verifier({health:{healthy:false,
    sequence_gap_detected:gap==='sequence_gap_detected',digest_gap_detected:gap==='digest_gap_detected',last_sync_at_ms:now}}).instance
    .verify(credential,{purpose:'presentation',now});assert.equal(result.valid,false);assert.deepEqual(result.governance,{state:'stale',freshness:'stale'});}
});

test('S3: Root authorization credential uses Root status and the pinned Root issuer', async()=>{
  const rootDid='did:oan:ROOT:33333333333333333333333333333333';const registrar='did:oan:INRG:44444444444444444444444444444444';let rootStatusCalls=0;
  const infraBase:CredentialVerifier={async verify(){return{valid:true,signature:'valid',issuerAuthorization:'unknown',status:'unknown',
    type:'OANInfrastructureAuthorizationCredential',issuer:rootDid,subject:registrar}}};
  const fetchImpl:typeof fetch=async input=>{const url=new URL(String(input));let body:unknown;
    if(url.pathname.endsWith('/health'))body={healthy:true,sequence_gap_detected:false,digest_gap_detected:false,last_sync_at_ms:now-1000};
    else if(url.pathname.endsWith('/credentials/status-root/status')){rootStatusCalls+=1;body={issuerDid:rootDid,subjectDid:registrar,state:'active',
      updatedAt:new Date(now-1_000).toISOString(),nextUpdate:new Date(now+30_000).toISOString()}}
    else throw new Error(`unexpected_url:${url}`);return new Response(JSON.stringify(body),{status:200});};
  const instance=new OanTrustCredentialVerifier(infraBase,{registrarBaseUrl:'https://registrar.example/',rootBaseUrl:'https://root.example/',
    trustIndexerBaseUrl:'https://indexer.example/',rootDid,fetchImpl,now:()=>now,issuerAuthorizationMode:'both'});
  const result=await instance.verify({type:['VerifiableCredential','OANInfrastructureAuthorizationCredential'],issuer:rootDid,
    credentialSubject:{id:registrar},validFrom:'2026-11-28T07:00:00Z',
    credentialStatus:{id:'https://root.example/credentials/status-root/status',type:'OANCredentialStatus'}},{purpose:'presentation',now});
  assert.equal(result.valid,true);assert.equal(rootStatusCalls,1);assert.deepEqual(result.governance,{state:'active',freshness:'current'});
});

test('S3: Root status for a different subject cannot authorize an infrastructure VC',async()=>{
  const rootDid='did:oan:ROOT:33333333333333333333333333333333';const registrar='did:oan:INRG:44444444444444444444444444444444';
  const infraBase:CredentialVerifier={async verify(){return{valid:true,signature:'valid',issuerAuthorization:'unknown',status:'unknown',
    type:'OANInfrastructureAuthorizationCredential',issuer:rootDid,subject:registrar}}};
  const fetchImpl:typeof fetch=async input=>{const url=new URL(String(input));const body=url.pathname.endsWith('/health')
    ? {healthy:true,sequence_gap_detected:false,digest_gap_detected:false,last_sync_at_ms:now-1000}
    : {issuerDid:rootDid,subjectDid:'did:oan:INRG:other',status:'active'};
    return new Response(JSON.stringify(body),{status:200});};
  const instance=new OanTrustCredentialVerifier(infraBase,{registrarBaseUrl:'https://registrar.example/',rootBaseUrl:'https://root.example/',
    trustIndexerBaseUrl:'https://indexer.example/',rootDid,fetchImpl,now:()=>now});
  const result=await instance.verify({type:['VerifiableCredential','OANInfrastructureAuthorizationCredential'],issuer:rootDid,
    credentialSubject:{id:registrar},validFrom:'2026-11-28T07:00:00Z'},{purpose:'presentation',now});
  assert.equal(result.valid,false);assert.equal(result.status,'unknown');
});

test('S3: business and delegation credentials retain their dedicated status adapter',async()=>{
  let statusEndpointCalls=0;const businessBase:CredentialVerifier={async verify(){return{valid:true,signature:'valid',
    issuerAuthorization:'unknown',status:'active',type:'OANDelegationCredential',issuer,subject}}};
  const fetchImpl:typeof fetch=async input=>{const url=new URL(String(input));let body:unknown;
    if(url.pathname.endsWith('/health'))body={healthy:true,sequence_gap_detected:false,digest_gap_detected:false,last_sync_at_ms:now-1000};
    else if(url.pathname.endsWith('/governance-active'))body={authorized:true,status:'active'};
    else if(url.pathname.endsWith('/governance-at'))body={authorized:true,status:'active'};
    else{statusEndpointCalls+=1;throw new Error(`unexpected_status_url:${url}`)}
    return new Response(JSON.stringify(body),{status:200});};
  const instance=new OanTrustCredentialVerifier(businessBase,{registrarBaseUrl:'https://registrar.example/',rootBaseUrl:'https://root.example/',
    trustIndexerBaseUrl:'https://indexer.example/',rootDid:'did:oan:ROOT:test',fetchImpl,now:()=>now});
  const result=await instance.verify({type:['VerifiableCredential','OANDelegationCredential'],issuer,validFrom:'2026-11-28T07:00:00Z'},
    {purpose:'presentation',now});
  assert.equal(result.valid,true);assert.equal(result.status,'active');assert.equal(statusEndpointCalls,0);
});

test('S3: untrusted HTTP trust source is rejected unless explicitly loopback',()=>{
  assert.throws(()=>new OanTrustCredentialVerifier(base,{registrarBaseUrl:'http://registrar.example/',rootBaseUrl:'https://root.example/',
    trustIndexerBaseUrl:'https://indexer.example/',rootDid:'did:oan:ROOT:test'}),/vp_trust_config_invalid/);
});

test('S3: redirect and oversized trust responses fail closed without being followed', async()=>{
  let calls=0; const redirecting:typeof fetch=async()=>{calls+=1;return new Response(null,{status:302,headers:{location:'https://attacker.example/'}})};
  const redirected=new OanTrustCredentialVerifier(base,{registrarBaseUrl:'https://registrar.example/',rootBaseUrl:'https://root.example/',
    trustIndexerBaseUrl:'https://indexer.example/',rootDid:'did:oan:ROOT:test',fetchImpl:redirecting,now:()=>now,issuerAuthorizationMode:'current'});
  await assert.rejects(redirected.verify(credential,{purpose:'presentation',now}),/vp_trust_http_error/);assert.equal(calls,3);
  const oversized:typeof fetch=async()=>new Response('x'.repeat(2048),{status:200,headers:{'content-length':'2048'}});
  const bounded=new OanTrustCredentialVerifier(base,{registrarBaseUrl:'https://registrar.example/',rootBaseUrl:'https://root.example/',
    trustIndexerBaseUrl:'https://indexer.example/',rootDid:'did:oan:ROOT:test',fetchImpl:oversized,now:()=>now,maxResponseBytes:1024,issuerAuthorizationMode:'current'});
  await assert.rejects(bounded.verify(credential,{purpose:'presentation',now}),/vp_trust_response_too_large/);
});

test('S3: unavailable indexer health never becomes current governance',async()=>{
  const fetchImpl:typeof fetch=async input=>{const url=new URL(String(input));
    if(url.pathname.endsWith('/health'))throw new Error('indexer_unavailable_secret');
    const body=url.pathname.endsWith('/status')?{issuerDid:issuer,credentialId,subjectDid:subject,status:'active'}
      : {authorized:true,status:'active'};
    return new Response(JSON.stringify(body),{status:200});};
  const instance=new OanTrustCredentialVerifier(base,{registrarBaseUrl:'https://registrar.example/',rootBaseUrl:'https://root.example/',
    trustIndexerBaseUrl:'https://indexer.example/',rootDid:'did:oan:ROOT:test',fetchImpl,now:()=>now});
  const result=await instance.verify(credential,{purpose:'presentation',now});
  assert.equal(result.valid,false);assert.deepEqual(result.governance,{state:'stale',freshness:'unknown'});
  assert.equal(result.reasonCode,'vp_governance_rejected');
});
