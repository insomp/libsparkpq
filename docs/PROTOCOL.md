# Protocol implementation contract

**Research notes, not a cryptographic specification.** The supplied LRS abstract is the only source for claims about the proposed LRS. Original BLOOM research provides context, not the missing extension algorithms.

## 1. Abstract-derived facts vs prototype choices

| Item | Source status | In this code |
|---|---|---|
| Binary secret `s` | Specified at high level | Explicit 0/1 byte input; no key generator |
| Tag `u = B*s mod p` | Specified at high level | Reference arithmetic in a configurable illustrative ring |
| Public key map | Not specified in abstract | Optional `model_public_key(A,s)` is an assumption, not KeyGen |
| Ring/field, modulus, dimensions, exact public parameters | Not specified | Reference arithmetic supports `Z_p[X]/(X^d+1)` and bounded dimensions; no recommended set |
| Membership relation is not sign-invariant | Stated | Required backend property; not implemented |
| Same-witness membership + tag proof | Stated | Backend receives both the ordered ring and tag as one statement; proof not implemented |
| Per-signature sign-parity commitment | Stated | Proof backend must implement; no guessed scheme |
| Bimodal rejection sampling | Stated | Not implemented; sampler details/parameters absent |
| Module-SIS, knapsack Module-LWE on `[A; B]`, Extended-MLWE | Named assumptions | No concrete hardness analysis or reductions implemented |
| Classical ROM security; estimates at classical 128-bit security | Stated | No security level claimed |
| Public key/tag encoding (256 bytes each estimated) | Size only | Prototype encodings unrelated to final wire format |
| Fiat-Shamir, proof serialization, padding | Not specified | Research statement/envelope only; no hash or challenge distribution selected |

The tag calculation is not itself an LRS. A valid proof must bind the exact same secret to both the selected public key and the tag, without revealing the index or secret. The library cannot infer whether this relation is sound from a tag alone.

## 2. Exact details required from the authors

1. Setup and KeyGen: algebraic domain, modulus, ring rank, matrix dimensions and distributions, generation/domain separation for A and B, whether and how public keys use A, key generation distribution, required nonzero/weight conditions, and whether keys must be one-time.
2. Statement and relation: binary witness encoding, exact membership relation, constraints preventing sign invariance, ring size and padding rules, public-key validation, duplicate and rogue-key behavior, and the shared relation for the tag.
3. Proof system: base case and recursion, all commitments, sign-parity commitment, challenge schedule/distributions, responses, rejection sampling algorithm and acceptance probability, bounds, failure/retry limits, and complete verifier equations. Establish how parity is constrained and how it interacts with extraction; do not merely add a public parity flag.
4. Fiat-Shamir: exact transcript, canonical encodings and domain separators, hash/XOF and challenge expansion; confirm whether and under what assumptions the transformation is secure in the quantum random-oracle model (QROM). A classical-ROM proof does not automatically establish that.
5. Parameter sets: security estimates for relevant Module-SIS/MLWE variants (classical and quantum), correctness failure probability, key/tag/proof bytes, supported ring sizes, and reference known-answer vectors. Confirm security against linkability failure, forgery, framing and anonymity attacks, including maliciously generated keys.
6. Engineering: any deterministic signing requirements, RNG contract, constant-time arithmetic/sampling, side-channel analysis, consensus resource limits, exact key/tag encoding, and independent test vectors for every supported ring size.

## 3. Backend contract

The backend receives a `Statement` containing the entire immutable profile, chain identifier, ordered ring, public transaction message and tag. `derive_tag()` is called without the ring or message, so the tag interface does not encourage message-dependent nullifiers. `prove()` takes a binary witness and selected index; `verify()` takes no secret or index. A single verified proof must enforce the full specified relation, not separate unrelated proofs of membership and tag knowledge. Bind all public fields to the actual paper's transcript or an independently reviewed adaptation for Firo.

`supports()` must check the entire profile against a locally pinned suite; the supplied ID is not independently calculated by the scaffold. The parameter identifier should commit to A, B, key/tag/proof encodings, algebra, proof version, and all other cryptographic parameters. The caller must pin a chain identifier and parameters from local consensus, never accept a peer-chosen profile or dynamically selected verifier. Canonical key/tag validation and all witness conditions beyond byte-level binary checks are backend responsibilities. Proof canonicality, proof size, response bounds, rejection of malformed algebraic inputs, and refusal of alternative encodings are required. The backend must use cryptographically appropriate randomness, avoid secret-dependent side channels, and implement safe secret handling and zeroization; `ByteView` does not own or erase memory. Implementations must be thread-safe or externally synchronized. The engine's sign-side verification is an extra prototype check, not a proof of security.

`Engine` returns an explicit `Status` and no accepted tag/signature on error. The library does not supply a real backend. Never accept an envelope or the raw tag as a valid spend without a proof. The test backend only validates plumbing by comparing public bytes; it is trivially forgeable and must never be compiled into another target.

## 4. Research encoding (not proposed consensus bytes)

All fixed-width integers are little-endian; identifiers are raw 32-byte arrays with no implicit byte reversal. Public key order must be preserved. No hash is selected. `write_research_statement` streams the following byte sequence, with no null terminator on the domain string:

```text
ASCII "Firo/libsparkpq/research/statement/v1"
parameter_id[32] | chain_id[32]
key_width:u32 | ring_count:u32 | ordered_keys[key_width * ring_count]
message_length:u32 | message[message_length]
tag_length:u32 | tag[tag_length]
```

The reader must not treat these bytes as the LRS challenge transcript; they exist to exercise explicit framing only. The envelope is:

```text
magic[4] = ASCII "SPQR" | version:u8 = 1
parameter_id[32] | chain_id[32] | proof_length:u32
tag[profile.tag_bytes] | proof[proof_length]
```

The fixed overhead is 73 bytes. Empty proofs, unknown versions, incorrect IDs, wrong sizes, trailing data and excessive lengths are rejected. The parser does not verify tag canonicality or proof validity. Experimental coefficient representation is a separate fixed 4-byte LE encoding of each residue `0 <= c < p`, not the paper's claimed compact encoding. Production wire formats should use independently reviewed canonical serialization and exact scheme parameters, with limits before allocation.

## 5. Resource limits and omissions

The research profile caps ring count at 2^24 and individual proof/message/witness bytes at 1 MiB (key and tag widths at 65,536 bytes), but it does not declare these acceptable consensus limits. It borrows a contiguous ring, does not copy it, and validates every key in an O(N) pass. This is not a streaming ring-provider or scalable verifier implementation; callers must bound total ring bytes, expensive proof work and concurrency. Reaching the ring-count cap with small synthetic keys is not evidence of large-ring feasibility. On 32-bit hosts the 4 GiB ring will not fit in the API's contiguous address space.

Reference multiplication is naive O(rows * cols * degree^2), non-constant-time, non-hardened, and subject to explicit work/size caps. No NTT, SIMD, GPU, batch verification, or discrete Gaussian sampler is supplied. Do not use real wallet keys in this implementation. The caller owns all inputs; there is no wallet RNG or secure allocator here. No cryptographic testing beyond arithmetic is possible without a genuine proof backend. No public ledger, encryption, range proofs, amount commitments, KEM, or migration are implemented.
