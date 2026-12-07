# Exact 2^24 packed synthetic ring benchmark

Research only. Still the insecure public linear tag; not a complete private spend or a Firo node. One input, one output, offline suite dimensions; synthetic decoys are distinct canonical coefficient columns, not actual minted notes. The selected witness uses separate recipient and mask seeds. No smaller ring, repeated columns, extrapolation, or mock verification. The packed entry point is benchmark-only and assumes its digest is computed from the immutable ring by the caller; it must not become a consensus interface. Packed transcript is domain-separated from the existing wrapper and does not include real chain records.

Depth k=6 gives 64*8^6=16,777,216 members. Four 64-coefficient rows at 2 bytes each cost exactly 8 GiB. First fold adds 256 MiB; the new byte-identical streaming SHAKE128 ring digest avoids another 8 GiB copy. It is checked against the previous serializer on a 64-member smoke test. LabPool caps remain unchanged. This changes recursion-depth support but supplies no new security estimate.

Run on a >=16 GiB RAM 64-bit host (32 GiB recommended):
```
build/experiments/native_bloom/sparkpq_bloom_packed_scale 6 4 12
```
Arguments: depth, fold threads, process allocation planning budget GiB. The budget is not an RSS limit. CI preflight refuses insufficient memory. Results include actual proof bytes, tag bytes, ring construction, digest, cached prover and verifier, cold verification estimate (cached verification plus independent full rehash), and peak RSS from GNU time. Single exact run, not a median. No actual result is claimed until verification succeeds. Tests reject modified public amount and truncated proof. No production use.
