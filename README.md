<!-- Copyright (c) 2026 OpenAgenet contributors -->
<!--
Initial author: JINLIANG XU
Email: jlxufly@gmail.com
-->

# OAN Identity Runtime

[English](README.md) | [简体中文](README.zh-CN.md)

`oan-identity-runtime` is the stateful identity execution component for
OpenAgenet (OAN) agents, assistants, controllers, and resource services. It
manages local identity material, controlled signing, credential storage,
Verifiable Presentation workflows, peer verification, replay protection, and
auditable security decisions.

Runtime is the point where OAN protocol objects become stateful identity
operations. It owns the relationship between a local identity, its key
references, stored credentials, trusted issuers, peer sessions, challenges,
policies, and verification receipts. This prevents each agent framework or
proxy from inventing its own credential wallet and security state machine.

The component can be embedded as a library, exposed through its authenticated
local host, or placed behind Gateway and Sidecar. It supports individual
assistants, resource services, multi-identity agent hosts, and replicated
enterprise deployments while keeping the same presentation and verification
contract.

Typical users are application developers that need controlled local signing,
platform teams that operate identities for several agents, and security teams
that want one auditable verification engine at the traffic boundary. Public
registration and discovery remain available without Runtime; it is introduced
when the deployment needs local custody, mutual verification, VP, or protected
invocation.

The Runtime is designed to run in a user- or enterprise-controlled environment.
Applications, Gateway, and Sidecar call it through controlled APIs instead of
reading long-term private keys or implementing DID, VC, and VP verification
independently.

## Current Capabilities

- encrypted multi-identity storage and key references
- local Key Provider interfaces for Ed25519, SM2, and ML-DSA-44 identities
- purpose-, audience-, operation-, tenant-, and session-bound signing intents
- DID Document, registration VC, ResourcePackage, Root, and governance evidence
  verification
- W3C VC/VP creation and verification with complete embedded credentials
- presentation requests, credential selection, policy evaluation, and
  delegation-chain validation
- Ed25519, SM2, and ML-DSA-44 presentation proofs
- durable challenge consumption, replay prevention, and verification receipts
- SQLite state for a single Runtime and PostgreSQL state for multiple replicas
- authenticated IPC over Unix sockets and Windows named pipes
- protected HTTP, MCP, and A2A request/response bindings
- native response-proof verification and bounded SSE terminal-proof handling
- registration publication recovery and lifecycle inspection
- structured audit events with credential and proof redaction

Identity custody is separated into the catalog, encrypted state, and Key
Provider. The catalog records public DID and credential relationships; the
encrypted stores retain sensitive credential and receipt payloads; and the Key
Provider performs signing without exporting long-term private keys to models,
plugins, business handlers, Gateway, or Sidecar.

The policy and session engine turns a signing request into an explicit
`SignIntent`. It evaluates caller, tenant, identity, peer, protocol, purpose,
operation, audience, time window, payload digest, and optional approval before
allowing a signature. Durable nonces and operation receipts prevent a repeated
message or a new nonce for the same operation from causing duplicate effects.

The verification engine composes DID resolution, Data Integrity verification,
credential status, issuer qualification, Root authorization, historical and
current governance, holder binding, and request binding. It emits a bounded
decision and opaque receipt rather than returning complete credentials or proof
values to downstream business code.

The presentation engine supports both holder and verifier roles. It stores
credentials per local identity, creates signed requests, selects the smallest
eligible complete-credential set, creates a VP with the configured suite,
atomically consumes challenges, and persists context-bound receipts. SQLite is
optimized for one local Runtime; PostgreSQL supplies the same contract for
multiple replicas.

Native protocol adapters apply these decisions to real HTTP, MCP, A2A, and SSE
objects. They preserve protocol payloads and correlation while binding the
cryptographic result to the exact method, target, session, operation, and body.
This makes mutual verification useful for actual calls rather than a detached
identity handshake.

Selective disclosure is not part of the current OAN VP profile. The Runtime
selects the minimum eligible set of complete credentials and applies local
policy before creating a presentation.

## Architecture

```text
Application / Agent / Skill
            |
            | authenticated local API
            v
    OAN Identity Runtime
      |       |       |
      |       |       +-- policy, sessions, nonces, receipts
      |       +---------- credential and trust verification
      +------------------ encrypted store and Key Provider
            |
            +-- Registrar / Root / Trust Indexer evidence
```

The Runtime owns identity state and cryptographic execution. The Identity
Sidecar applies Runtime decisions beside one workload, while the Identity
Gateway applies them at a shared routing boundary. Registration and discovery
remain SDK or Community Skill workflows.

## Verifiable Presentation Flow

1. The verifier creates a signed, short-lived Presentation Request.
2. The holder verifies the request and selects eligible credentials.
3. The Runtime signs a VP with the holder's configured cryptosuite.
4. The verifier checks the holder proof, every embedded VC, request binding,
   status, issuer qualification, and holder relationship.
5. The challenge is consumed atomically and a context-bound receipt is issued.

The receipt is bound to caller, tenant, identity, peer, session, protocol,
purpose, operation, and request digest. It is not a bearer credential.

Infrastructure-node admission uses the same VP engine with a dedicated policy:
the node presents a Root authorization credential, the verifier checks current
and issuance-time trust evidence, and the admission result is bound to the
connection attempt.

## Native Protocol Integration

The Runtime provides protected boundaries for:

- ordinary HTTP requests and responses
- MCP stdio and Streamable HTTP objects
- synchronous A2A messages and task objects
- bounded SSE responses with a terminal proof

Use `createActorNativeHttpFetch()` for a registered actor that needs a verified
HTTP/A2A/MCP fetch boundary. The trusted host supplies the peer identity,
allowed methods and operations, policy, and evidence resolver. Business
authorization remains an application responsibility.

## Storage and Key Handling

- `SqlitePresentationStateStore` is the default single-instance presentation
  store.
- `PostgresPresentationStateStore` supports multiple Runtime replicas with
  transactional challenge consumption.
- credential, request, and receipt payloads are encrypted with AES-256-GCM;
  only bounded lookup metadata is indexed.
- private keys stay behind the configured Key Provider and are never returned
  through presentation or diagnostic APIs.

## Development

Requirements:

- Node.js 22.13 or newer
- a sibling checkout of `oan-sdk-ts`

```powershell
npm ci
npm run typecheck
npm run build
npm test
```

Run the CLI or standalone Runtime host after building:

```powershell
npm run start -- --help
npm run runtime-host
```

Lab integration cases are available through:

```powershell
npm run test:lab
```

## Integration Components

- [`oan-sdk-ts`](https://github.com/OpenAgenet/oan-sdk-ts): stateless protocol,
  VC/VP, and client helpers
- [`oan-identity-sidecar`](https://github.com/OpenAgenet/oan-identity-sidecar):
  workload-local traffic enforcement
- [`oan-identity-gateway`](https://github.com/OpenAgenet/oan-identity-gateway):
  shared and multi-tenant traffic enforcement
- [`oan-community-skill`](https://github.com/OpenAgenet/oan-community-skill):
  registration, discovery, and guided identity workflows

## License

This repository is licensed under `Apache-2.0`.
