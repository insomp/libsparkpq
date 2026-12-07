# Gaussian response compression diagnostic

This diagnostic reads the four public ANH1 blobs carrying the two response vectors in the packed rank-8 payment experiment. Both sides of the comparison use the same unsigned base-128 lengths as the compact payment framing. Each number counts the two byte streams and their two length fields for that vector. The 64-byte public tag, commitment polynomials, correction hints and other proof fields are outside the reported response subtotal.

On four original and four bounded two-note spends at 2²¹ members, a finer Gaussian coder saved 8–10 B on the original relation and 4–7 B on the bounded relation. The bounded response subtotal started at 22,108–22,160 B. Zstandard increased the total by 52 B on each frame when applied separately to the four existing payloads. These observations apply to these eight signed spends. The full-frame SHA-256 values in `k5-results.csv` identify the precise samples.

## Running the measurement

Provide the hosted payment-size Actions artifact ZIP, or an extracted directory containing `frames/{suite}/legacy/world{world}-slot{slot}.proof`. The program uses Python 3.8 or newer and the `zstd` CLI. The recorded Zstandard measurements used version 1.5.7. The shown command processes four signed spends for each selected suite.

```sh
python3 response_entropy.py /path/to/payment-size-results.zip --k 6 --suite original bounded adaptive > k6-results.csv
```

Use `--k 5` for the 2²¹ configuration. The 2²⁴ artifact uses `--k 6`. Each encoded bank of responses depends on the public relation, round count and tag. For adaptive frames the script selects the public shape from the transmitted tag.

## Coding experiment

The existing codec splits coefficient magnitudes into low literal bits and upper buckets. It encodes the upper buckets with a 12-bit rANS frequency table, then packs low bits and a sign bit for each nonzero magnitude into a second stream. The experiment moves two extra bits from the literals into the modelled buckets and uses a 16-bit rANS table. Its public, frozen integer frequencies reside in `tables.json`. The new model bins a half-Gaussian according to the public width, up to approximately 5.2 standard deviations, with a distinct escape for larger magnitudes. A codebook is shared for the given public parameters. The subtotal assumes the scheme selects that codebook in advance.

For each vector the program decodes the native blobs, encodes and decodes the finer representation, and re-encodes the recovered coefficients with the native codec. It requires exact equality of the signed coefficients and both original blobs, including every padding bit, before printing a row. The final column records that comparison. The script performs a wire-format diagnostic. Signature verification, proving time, verification time and cryptographic parameter evaluation belong to the underlying benchmark.

The `zstd_extra_B` column measures four independent Zstandard frames at compression level 19, including their compressor headers, against the four native payloads. The `saved_B` column measures only the finer rANS replacement with matched length framing. Larger savings or different results with other distributions and proof relations require separate measurements.
