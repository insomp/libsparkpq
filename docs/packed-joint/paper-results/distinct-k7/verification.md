# Replaying the same JFS2 spend at 2²⁴ distinct headers

A fresh process for each worker setting verified the same 103,721-byte AB frame from the public funded-cover fixture. The frame's SHA-256 was `631e547fad84a3ab59718668f55eb40b4ee72b32c8def1e0984032c6c258e9af`. Both schedules returned the same verification result. Separate deterministic tests compare proof bytes and verify across the serial and parallel schedules.

| Workers for later dense folds | Cold decode and verify | Warm median, 3 verifies |
| ---: | ---: | ---: |
| 1 | 33.997 s | 3.426 s |
| 4 | 32.448 s | 2.348 s |

The first synthetic fold and cold lookup generation used up to four workers in both processes. Only the later recursive fold schedule changed. The cold timing includes constructing the public 1 GiB lookup and verifying the frame. The warm medians used the in-process lookup. This run measured a 31.4% reduction in warm verification latency. Each cold timing is a single observation on the shared AMD EPYC 9V74 host. The CSV reports the initial suite setup separately, along with peak RSS and total process CPU for all four verifications in each process. [Raw replay timings](verifier-profile.csv)

The funded node path keeps its existing fold schedule. To replay newly generated public evidence, run the following commands from the repository root on Linux with the Release build.

```sh
bench=build/experiments/native_bloom/sparkpq_packed_threshold_bench
profile=build/experiments/native_bloom/sparkpq_packed_verify_profile
python3 experiments/native_bloom/threshold_bench.py --packed --proof-version 2 \
  --cover distinct --recursion 7 --save-public-case --bin "$bench" --results proof-run
for workers in 1 4; do
  "$profile" proof-run/public-AB-v2 7 "$workers" 3
done
```
