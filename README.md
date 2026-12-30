# Groundmark Protocol

Groundmark lets an autonomous agent sign HTTP requests and present credentials that a relying party can verify.

> [!IMPORTANT]
> **[Read the canonical working draft](spec/groundmark-protocol.md)**. This is the November 2026 baseline under review. It takes precedence over the Internet-Drafts and proof of concept in this repository. It is still subject to change. See §19 for open decisions and Appendix D for items awaiting verification.

## Before implementing key discovery

**D8 is pending.** In this draft, a relying party reads the agent's public key from `_agentid` and discovers the identity service provider (IDSP) through `_idsp`. Under the planned D8 change, DNS will identify only the IDSP for the agent. The IDSP will provide the agent key. The delivery mechanism and Level 0 self-issuance rules are still under review.

If you are building an integration, pin the Git commit you use and keep key discovery separate from request verification. Wait for the follow-up specification before implementing D8.

## Other material

- The [core](draft-noss-jeftovic-groundmark-core-00.md) and [attestation](draft-noss-jeftovic-groundmark-attestation-00.md) Internet-Drafts preserve the original submissions. The IETF revision number and the `gm1` DNS marker do not identify a Groundmark release.
- The [archive](archive/README.md) preserves superseded working texts.
- The [proof of concept](poc/README.md) and [verification library](poc/lib/README.md) exercise the earlier protocol. Passing their tests does not establish conformance with the working draft.
