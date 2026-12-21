# KeyChain • Authority that can be inspected and withdrawn

A cooperative member asks a software agent to summarize a proposal. The agent can read the public record. It should have no power to vote, enroll members or extend its own authority. The user should be able to see which grant was used and withdraw it before the next access.

KeyChain is the trust and authorization protocol shared by human controllers, agents and services. The issuer of a credential, the principal delegating an action, the actor performing it and the relying party accepting it may all differ. Recording those distinctions makes a contested action explainable.

## Three independent questions

1. **Who presented the request?** Verify an issuer-bound subject or workload identity, its audience and current status.
2. **What may the actor do?** Evaluate an explicit mandate over resources, operations, polity, duration and delegation depth. Missing scope means deny.
3. **What actually happened?** The relying party persists a single effect and a private receipt. A valid grant alone gives no evidence of execution.

HumanKey supplies controller evidence. An admission service supplies standing. GovernChain owns constitutional rules. KeyChain must never infer citizenship from an agent certificate or elevate authentication into consent.

## Reconciling the two repository directions

The [agent identity work](https://github.com/lehelkovach/key-chain-network/tree/patronus) describes registration, issuer chains and ACP integration. The [consent design](https://github.com/lehelkovach/key-chain-network/tree/agent/keychain-2-kickstart) describes conspicuous usage and ephemeral authorization. Use the first to identify the workload and the second to bound its authority. Neither branch should be merged wholesale as part of this design.

The original ambition of conspicuous usage is best served by a comprehensible activity history. Prompt for consequential actions. For repeated low-impact reads, provide a bounded grant, a visible usage count, expiry and an immediate revocation control. Measure whether users can name an agent's current permissions. Endless approval prompts can train people to consent without reading.

## Delegation example

A member permits assistant A to read public explanations for cooperative A until 17:00 UTC with no onward delegation. A may request one explanation at 16:30. It cannot inspect private receipts, switch cooperatives, act after 17:00 or give the authority to assistant B. Future child grants must be strictly contained in their parent, resolve to an active root and respect the remaining depth. Reject cycles, missing parents and unknown policy vocabulary. Start at depth zero.

## Trust and cost

The first deployment trusts configured issuers and a shared transactional status service. A compromised issuer can misrepresent status. An unavailable status store can stop consequential work. Preserve a documented manual review route without silently bypassing authorization. A distributed event log may later help independent witnesses detect inconsistent histories. It does not establish human intent, ensure availability or make private activity safe to publish.

Evaluate denied unauthorized requests, delay between revocation and enforcement, duplicate effects, decision latency and audit comprehension. Demonstrate utility with one successful delegated read and a correctly denied vote before adding cross-domain federation.

## Design record

21 December 2026 • Proposal for review. [Implementation plan](BUILD-HANDOFF.md) · [Shared lab contract](https://github.com/lehelkovach/key-chain-network/blob/741eee771a89d28a665d9941d0d3a0f1b06b6082/docs/INTEGRATION-PROFILE.md)

