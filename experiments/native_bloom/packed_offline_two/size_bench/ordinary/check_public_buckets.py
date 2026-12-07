"""Exhaust the coefficient relations for the public-tag-selected rounding profiles."""
from itertools import product

MODULUS = 65437
B = 256


def acceptable_remainders(ordinary_profile, bucket):
    special = bucket == 255
    if ordinary_profile and special:
        return set()
    result = set()
    for bits in product((0, 1), repeat=8):
        raw = sum(b << i for i, b in enumerate(bits))
        correction = bits[7] if special else 0
        result.add(raw - 99 * correction)
    return result


def main():
    field_values = set()
    for y in range(256):
        expected = set(range(min(B, MODULUS - y * B)))
        for ordinary in (False, True):
            actual = acceptable_remainders(ordinary, y)
            assert actual == (set() if y == 255 and ordinary else expected)
        field_values.update(y * B + r for r in expected)
    assert field_values == set(range(MODULUS))
    print("ordinary_buckets=255 last_bucket_width=157 field_values_checked=65437")
    print("both_allowed_profiles_match_exact_floor=true ordinary_rejects_final_bucket=true")


if __name__ == "__main__":
    main()
