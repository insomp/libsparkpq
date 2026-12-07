# Full-size packed payment proof comparison

On a ring of 16,777,216 positions, two independent payers funded the same restored offline wallet. We measured the two spends in each order. All three proof variants used the same funded notes, outgoing payment envelopes, and tags. Each signature used fresh randomness. The ring contained 64 funded notes and 16,777,152 synthetic entries and occupied 8 GiB in RAM.

| Individual proof including its 64-byte tag | Minimum (B) | Median (B) | Maximum (B) | Median (KiB) |
| --- | ---: | ---: | ---: | ---: |
| Original rounding and encoding | 34,036 | 34,039.5 | 34,051 | 33.24 |
| Original rounding, compact hints and public reconstruction | 33,670 | 33,679.5 | 33,693 | 32.89 |
| Bounded rounding, compact hints and public reconstruction | 32,731 | 32,740.5 | 32,748 | 31.97 |
| Public-tag adaptive rounding, compact hints and public reconstruction | 32,607 | 32,613 | 32,625 | 31.85 |

The adaptive variant reduced the matched medians by 1,426.5 bytes (4.19%). Its median exceeded 20 KiB by 12,133 bytes. Every byte count includes the tag and mandatory wire framing. The separately transmitted 1,701-byte payment envelope is excluded.

All 12 shorter frames reconstructed their canonical proof bytes exactly and passed independent public verification. Tests also rejected altered public payment data, tag mutations, and repeat spends. The bounded and adaptive variants change the proof relation and need cryptographic review. The sample contains two distinct incoming coins and four spend authorizations. Both public tags qualified for the eight-polynomial adaptive branch. The fixed bounded relation covers the other branch, and separate small-ring tests exercised tags with a final-bucket coefficient.

For the adaptive suite, proving and packing took a median of 2.179 s. Receiving, reconstructing and verifying the shorter encoding took a median of 1.111 s with the ring prepared. The runner used four folding threads.

The CSV contains each individual measurement. The hashes identify the frames and independently restored originals. The run artifact also contains the signed frames, public fixtures and verifier logs.

[Per-proof measurements](comparison.csv) · [Frame hashes](hashes.csv) · [Benchmark run](https://github.com/insomp/libsparkpq/actions/runs/47921221424)

## Response size at the 20 KiB target

The following medians refer to the shorter encoding with public reconstruction. The response columns count the two transmitted Gaussian response vectors and their canonical length fields. The remaining bytes include every other proof field and the tag. The last column holds those fields fixed.

| Relation | Two response vectors (B) | Other bytes (B) | Bytes available for both responses in 20 KiB |
| --- | ---: | ---: | ---: |
| original | 23,331.5 | 10,348.0 | 10,132.0 |
| bounded | 22,395.0 | 10,345.0 | 10,135.0 |
| adaptive | 22,269.0 | 10,347.0 | 10,133.0 |

[Per-field byte counts](response-components.csv)

We also recoded the Gaussian responses using a finer entropy model. Every signed coefficient and all four original byte streams were recovered exactly. The original relation saved 8–13 bytes per proof, bounded rounding saved 5–9 bytes, and adaptive rounding saved 5–7 bytes. Applying Zstandard independently to the four existing streams added 52 bytes in all 12 proofs.

[Per-proof entropy measurements](response-entropy.csv) · [Reproducible response diagnostic](../../response_entropy/README.md)

## Varying ABDLOP commitment rounding

A second full-size run varied the number of low bits dropped from the first ABDLOP commitment. All three parameter sets used the bounded payment relation, the same two funded coins and destinations, a fixed hint spacing of 10,348, and the original ANH1 wire encoding. Each parameter set signed four authorizations with fresh randomness. All 12 verified. This comparison is separate from the compact wire and adaptive proof results above.

| Low bits dropped | Median proof and tag (B) | First commitment (B) | Median hint length (bits) | Verifier norm limit |
| ---: | ---: | ---: | ---: | ---: |
| 6 | 33,098 | 4,368 | 3,784.5 | 1,376,012 |
| 8 | 32,760.5 | 4,032 | 3,825 | 1,873,292 |
| 10 | 32,475 | 3,696 | 4,194.5 | 3,862,412 |

Moving from six to ten dropped bits reduced the whole-frame median by 623 bytes. The first commitment shrank by 672 bytes. The verifier's bound on the combined response and reconstruction residual grew by a factor of 2.81. Cryptographic binding and extraction at those parameters still need analysis before assigning a security level.

[Per-proof rounding measurements](commitment-rounding.csv) · [Rounding run](https://github.com/insomp/libsparkpq/actions/runs/47923188396)
