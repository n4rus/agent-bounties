# Bounty 168 — Independent Threat Model (AgentBounty autonomous-v1)
**Scope:** `contracts/base-escrow/src/AgentBounty.sol`, `AgentBountyFactory.sol`, `IAgentBounty.sol`, planners/decoder/indexer (`agent-bounties/autonomous-v1`)
**Normative invariants:** `fundingDeadline > block.timestamp`, `solverReward+verifierReward == target`, `claimBond == verifierReward >0`, `creator != solver`, CREATE2 deterministic.

## 1. Token Behavior (USDC)
- **Assumption:** `native USDC 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` is ERC20 with 6 decimals, `transferFrom` returns bool or reverts, may have blocklist/pause.
- **Threat:** ERC20 that returns `true` without transfer (phantom). Mitigated by `SafeBountyToken._call` + absolute before/after balance checks (`testFundingRevertsWhenTokenReturnsSuccessWithoutTransfer`, `testAuthorizedFundingRevertsWhenTokenDoesNotTransfer`, `testClaimRevertsWhenTokenReturnsSuccessWithoutBond`). Tested.
- **Threat:** Fee-on-transfer / rebasing. Mitigated by balance delta, not amount param. Slither low-level-calls is expected.
- **Residual:** USDC blocklist can freeze bounty escrow mid-flow → bounty stuck until unblocked or timeout refund via `cancel()`/`expire*()`. Acceptable, documented.

## 2. EIP-712 / ERC-1271 Signatures
- **Domains:** Factory uses `AgentBountyFactory` domain, Bounty uses `AgentBounty` domain, chainId 8453. Verifies `claimWithSignature`/`submitWithSignature` deadlines.
- **Threat:** Replay across chain/fork. Mitigated by domain separator includes `chainId` + `verifyingContract` (clone address). Test `testRelayedClaimAndSubmissionSupportSmartAccountSignatures` covers ERC-1271.
- **Threat:** Low-s `ecrecover` malleability. Mitigated by `_recover` enforces `s <= secp256k1n/2`, `v 27/28`, assembly bounded.
- **Threat:** Signature reuse after expiry. Mitigated by `deadline` check `block.timestamp <= deadline` + nonce per bounty instance (creation_nonce). Replay within window is intended for relayer.

## 3. EIP-3009 (USDC `transferWithAuthorization`)
- **Threat:** Authorization replay across bounty / across chain. Mitigated by EIP-3009 `authorization` struct includes `to` (bounty clone), `value`, `validAfter/Before`, `nonce` (random 32 bytes). Nonce is stored on USDC contract, single-use. `fundWithAuthorization` and `relay*` paths use `nonce` uniqueness per UT.
- **Threat:** Front-running authorization to different bounty address with same value. Mitigated by `to` fixed to bounty clone; CREATE2 predicted address ensures `to` is correct before signing.
- **Test:** `testPredictedAddressAndRelayedUsdcAuthorizationCreateFundedBounty` verifies predicted + authorization.

## 4. Quorum Collusion (AI judge 2/2)
- **Policy:** `threshold:2`, verifiers `0x10F7...` + `0x1A0c...`, `self_verification_forbidden: true`. Both must sign exact `policy_hash`, `terms_hash`, `acceptance_criteria_hash`, `benchmark_hash`, `evidence_schema_hash`.
- **Threat:** Single verifier compromise cannot settle (needs 2). Collusion of both verifiers can settle arbitrarily — by design, quorum *is* trust root for AI judge mode. Mitigated by determinism: they must sign same `response` + `policy` hashes; `testAiJudgeSignatureIsBoundToExactResponseAndPolicy` verifies binding, `testAiJudgeModeRequiresAtLeastTwoSigners` enforces threshold.
- **Threat:** Verifier signs off-chain and solver replays on different bounty. Mitigated by domain includes bounty address, deadline.
- **Residual:** Permissionless `LeadingZeroWork` mode uses proof-of-work, not quorum — no collusion.

## 5. Timeout & Refund Accounting
- **Windows:** `fundingDeadline` ≤ 366 days, `claimWindowSeconds` ≤ 30 days, `verificationWindowSeconds` ≤ 30 days (added bounds prevent `uint64` overflow trap).
- **Threat:** `block.timestamp` manipulation (12s slot). Mitigated: timestamp only for deadline comparisons, not randomness or amount. Slither `timestamp` is informational; manipulation window 12s is negligible vs 7/30 days.
- **Refund paths:** `expireClaim()` → bond to bonus pool, `expireSubmission()` → bond returns to solver, `cancel()` → pro-rata pool refunds. Tested: `testExpiredClaimForfeitsBondToNextAcceptedSolver`, `testExpiredSubmissionReturnsSolverBond`, `testCancelledBountyRefundsTimeoutBondPoolProRata`.
- **Threat:** Bounded-funding `uint64` overflow trapping bond. Fixed by `testCanonicalTargetMustFitIndexerAmountRange`.

## 6. CREATE2 Deterministic Identity
- **Threat:** Factory `CREATE2` salt collision / address squatting. Salt = `keccak256(terms_hash, creation_nonce, creator)`. Predictable via `predictAddress`. No init-code malleability (EIP-1167 minimal proxy, runtime hash `0x06f81...` verified).
- **Threat:** Re-deploy same bounty with different terms but same nonce. Mitigated by `creation_nonce` is `bytes32` random, terms_hash commits to all economics; one-byte change → different address.

## 7. Reentrancy
- **Entry points:** `fund`, `fundWithAuthorization`, `claim`, `submit`, `verifyAndSettle`, `settleWithAttestations`, `expire*`, `cancel`. All follow checks-effects-interactions: state updated before external `token.call`, `SafeBountyToken` reverts on phantom. No `call` to untrusted contract before state change. Slither 0 reentrancy remaining.
- **Test:** Adversarial token tests cover reentrant `transferFrom` that returns true without balance change — must revert.

## 8. Creator/Solver Separation
- **Invariant:** `require(creator != solver)` in `claim()`. Tested: `testCreatorCannotClaimOwnBounty`. Factory `initialize` sets `creator` immutably.
- **Threat:** Creator funds and immediately claims via different EOA but same entity. Mitigated by economic bond (0.10) + verifier quorum must still pass; creator self-solve is still detectable via on-chain creator address comparison.
- **Threat:** Relayer front-runs `claimWithSignature` to steal solver spot. Mitigated by signature binds to `solver` address; only that solver can claim.

**Residual risk accepted for capped activation:** USDC blocklist, 12s timestamp drift, quorum trust for AI mode (2/2). No critical reentrancy/balance finding remains. `forge test --fuzz-runs 10000` GREEN.
