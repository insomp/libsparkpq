# Measuring the resident rank-8 verifier

The native driver constructs its ring in an owning vector. Each column has 256 little-endian unsigned 16-bit coefficients. It computes each member's SHAKE128-derived binary inputs at ring construction, packs them, then computes a reusable digest. The proof verifier subsequently consumes that authenticated prepared ring and digest.

On an Intel Xeon Platinum 8573C, AVX-512, four fold threads, the stock driver at 2,097,152 members used 1,073,741,824 raw bytes. It accepted a 33,452-byte encoded proof with a separate 64-byte rounded output. Proving took 340.926 ms, decoding 2.844 ms and one verification 231.770 ms. Initial ring preparation took 23.656 s and digesting 5.495 s. The process high-water mark was 1,109,828 KiB. These timings exclude wallet processing.

An independent build of the same driver interposed two GNU linker wrappers while leaving the real proof code intact. The prepared ring had an empty file-mapped span, a null expansion callback and 262,145 of 262,145 memory pages covering its 1 GiB resident before the repeated verifications. A heap allocation need not start or end at a page boundary. Three real verifications of one proof accepted. Each pass made zero packed-input-domain SHAKE constructor calls and 24 ordinary byte-span SHAKE constructor calls. Each pass incurred zero Linux process storage-read bytes and zero major faults. Those verification times were 221.374, 224.485 and 199.111 ms. The 2,097,155 packed-input calls observed before those passes serve as a positive control: the hook sees both the 2,097,152 setup expansions and the few selected-witness setup/check calls. Other SHAKE constructor overloads, CPU cache behavior, decoding, hashing an untrusted replacement set and filesystem-level chain operations fall outside this per-verification counter.

The original uninstrumented CSV and process counters are in original.csv and original_resource.json. The instrumented pass counters are in repeat/verify.log. The stock CSV emitted by the wrapper includes the elapsed time for all three verifier invocations and should not be used as a single verification time.

## Reproduce

On x86-64 Linux use GCC/libstdc++, GNU ld, a C++20 compiler, Boost headers and the upstream native Release build. The two linker symbols follow the x86-64 GNU C++ ABI. The audited first-party packed driver file at 8c5885de51ee6616772f61934f8b07ee5652a56e is identical to the driver in the local release checkout bc92dd970b1fea990976df864e597e8185201818. The upstream manifest verifies the BLOOM input files at build time.

```sh
cmake -S "$LIBSPARKPQ" -B "$BUILD" -DCMAKE_BUILD_TYPE=Release \
    -DSPARKPQ_BUILD_NATIVE_BLOOM=ON -DSPARKPQ_BUILD_DURABLE_STATE=OFF \
    -DSPARKPQ_BUILD_PQ_WALLET=OFF -DSPARKPQ_BLOOM_SOURCE_DIR="$BLOOM"
cmake --build "$BUILD" --target sparkpq_bloom_packed_module --parallel 2
native="$BUILD/experiments/native_bloom"
"$native/sparkpq_bloom_packed_module" 5 4 3 8
bash reproduce.sh "$LIBSPARKPQ" "$native" ./new-repeat-data
```

The instrument works on covers of at least 262,144 members. To repeat the instrumented run at exactly 16,777,216 members on a sufficiently large Linux host, append `6 12 4` to the final command. The upstream CI full-size job requires at least 11 GiB of available RAM. For the local run reported here, the 9.73 GiB machine had approximately 5.9 GiB available and no swap. The verified smaller ring is the largest supported power-of-eight step below that budget.

Original full-size resident [CI workflow and benchmark](https://github.com/insomp/libsparkpq/actions/runs/47878299958/job/146835850572). The local repeated measurements above describe the smaller ring.

## Replay the offline payments

On Linux with GNU ld, the companion script builds the instrumented packed payment verifier from the same pinned source and public proof driver. Supply a checkout at commit 8c5885de51ee6616772f61934f8b07ee5652a56e, the matching compiled native_bloom directory and the public result directory saved by the parent reproduction script. The recursion level must match the signed proofs.

```sh
bash verify_payments.sh "$PACKED_CHECKOUT" "$NATIVE_BLOOM_BUILD" "$PUBLIC_RESULTS" 5 4
```

At level 5, all four accepted offline spend proofs were verified three times. All twelve measured verifications operated on 1 GiB of resident ring data and made zero per-member SHAKE expansions, recorded zero disk-read bytes and incurred zero major faults. The source emits ordinary transcript hashes independently. See ../measurements/offline-2p21-shake-counters.log.
