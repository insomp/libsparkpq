"""Compare the funded member's parameters with Lemma 1 of the supplied soundness draft.

Execute with Python 3.9 or later. Stored thresholds are integer modulus cutoffs.
"""
import csv
import math
import sys
from fractions import Fraction

DEGREE = 64
KEY_PRIME = 65_437
SECOND_PRIME = 65_629
MODULUS = KEY_PRIME * SECOND_PRIME
PROJECTION_ROWS = 256
BASE_KEY = 16
MASK = 40
BLINDS = 24
TAG_RANK = 8
OWNER_KEY = BASE_KEY + MASK
ROLE_MASKS = 4 * MASK

# The tag uses eight input polynomials. The last group below contains its
# rounding witness. The original suite also carries the public value and
# the 24 public refresh blinds in the membership witness. The optimized
# profile retains one binary polynomial constrained to the public constant 1.
PROFILES = {
    "packed-v4": OWNER_KEY + 1 + 2 * BLINDS + TAG_RANK + 16 + ROLE_MASKS,
    "fixed-weighted": OWNER_KEY + 1 + BLINDS + TAG_RANK + 9 + ROLE_MASKS,
}


def floor_sqrt(rational):
    return math.isqrt(rational.numerator // rational.denominator)


def ceil_sqrt(rational):
    lower = floor_sqrt(rational)
    return lower if lower * lower == rational else lower + 1


def smallest_q2_modulus(bound_squared, coordinates):
    # q > B'^2 + sqrt(B'^2 * N). Round upwards with exact rational
    # arithmetic, respecting the strict inequality even at an integer.
    radical = bound_squared * coordinates
    candidate = int(bound_squared) + floor_sqrt(radical) + 1
    difference = candidate - bound_squared
    if difference <= 0 or difference**2 <= radical:
        candidate += 1
    return candidate


def conditions(width, depth):
    ajtai_width = width + depth + 1
    # The code appends one extra projected sign coordinate. The draft counts
    # the sign inside its Ajtai vector. Emit both the literal substitution and
    # the larger actual vector length so neither convention is implicit.
    paper_coordinates = ajtai_width * DEGREE
    actual_coordinates = paper_coordinates + 1
    sigma_squared = 337 * (width * DEGREE + depth + 2)
    be_squared = Fraction(41, 25)**2 * PROJECTION_ROWS * sigma_squared
    bound_squared = Fraction(4, 26) * be_squared
    q1_paper = ceil_sqrt((41 * paper_coordinates)**2 * bound_squared)
    q1_actual = ceil_sqrt((41 * actual_coordinates)**2 * bound_squared)
    q2_actual = smallest_q2_modulus(bound_squared, actual_coordinates)
    return (width, depth, ajtai_width, actual_coordinates, MODULUS,
            q1_paper, q1_actual, int(MODULUS >= q1_actual),
            q2_actual, int(MODULUS >= q2_actual))


def main():
    output = csv.writer(sys.stdout, lineterminator="\n")
    output.writerow(("profile", "witness_polys", "depth", "ajtai_polys",
                     "range_coordinates", "implemented_q", "q1_min_draft_N",
                     "q1_min_actual_N", "q1_holds", "q2_min_actual_N",
                     "q2_holds"))
    for profile, width in PROFILES.items():
        for depth in (0, 6, 7):
            output.writerow((profile, *conditions(width, depth)))


if __name__ == "__main__":
    main()
