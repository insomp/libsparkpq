"""Verify the exact eight-bit rounding relation on all canonical field elements."""
from collections import Counter


MODULUS = 65_437
BUCKET = 256
HALF = 128
FINAL = (MODULUS - 1) // BUCKET
SHORTFALL = BUCKET - MODULUS % BUCKET


def main():
    duplicate_private_openings = 0
    for tag in range(FINAL + 1):
        weight = HALF - SHORTFALL if tag == FINAL else HALF
        start = tag * BUCKET
        stop = min(start + BUCKET, MODULUS)
        reachable = Counter(start + low + high * weight
                            for low in range(HALF) for high in (0, 1))
        assert set(reachable) == set(range(start, stop))
        for value, count in reachable.items():
            r = value - start
            high = int(r >= HALF)
            low = r - high * weight
            correction = high if tag == FINAL else 0
            assert count in (1, 2) and 0 <= low < HALF
            assert start + low + HALF * high - SHORTFALL * correction == value
            duplicate_private_openings += count == 2
    assert duplicate_private_openings == 99
    print("residues=65437 quotient_unique=true bounded_final=157 "
          "residues_with_two_private_openings=99")


if __name__ == "__main__":
    main()
