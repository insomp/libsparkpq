"""Verify the field and counting facts for the ideal two-row address-mask lemma."""
from math import isqrt, log2

P = 65_437
DEGREE = 64
MASK_POLYS = 40
ROWS = 2
SEED_BITS = 256

assert all(P % d != 0 for d in range(2, isqrt(P) + 1)), "p must be prime"
order = next(i for i in range(1, 129) if pow(P, i, 128) == 1)
assert order == 32
roots = [i for i in range(P) if i * i % P == P - 1]
assert roots == [572, P - 572]
for root in roots:
    residues = {(lo + root * hi) % P for lo in (0, 1) for hi in (0, 1)}
    assert len(residues) == 4
    # Each coefficient in either reduced polynomial uniquely recovers both bits.
    assert all((d0 + root * d1) % P != 0
               for d0 in (-1, 0, 1) for d1 in (-1, 0, 1) if d0 or d1)
mask_bits = DEGREE * MASK_POLYS
output_size = P ** (DEGREE * ROWS)
ideal_exponent = 1 + (mask_bits - log2(output_size)) / 2
# This integer inequality implies TV < 2^-257, without rounding logarithms.
assert output_size < 2 ** (mask_bits - 512)
print(f"p={P}, ord_128(p)={order}, sqrt(-1)={roots}, binary pair residues distinct in both factors")
print(f"ideal domain=2^{mask_bits}, codomain=p^{ROWS*DEGREE}, log2(codomain)={log2(output_size):.6f}")
print(f"ideal joint TV <= 0.5 * sqrt(p^128 / 2^2560) = 2^-{ideal_exponent:.6f}")
print(f"real 256-bit seed: TV from uniform given setup and public address >= 1 - 2^-{log2(output_size)-SEED_BITS:.6f}")
