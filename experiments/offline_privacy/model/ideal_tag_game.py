"""Exhaustively compare the two challenge distributions in a reduced ideal PRF game.

The payer's address, retained coins/notes and any incoming-view data are fixed in
both worlds. The only varying observation here is a table of ideal PRF outputs.
This program does not model KMAC, encryption, proof transcripts or actual attacks.
"""
from collections import Counter
from fractions import Fraction
from itertools import product


def transcript(table, selected):
    # All five inputs are different. Both challenge inputs are kept out of the
    # labeled queries. The final labeled query can depend on what the payer saw.
    before = table[0]
    challenge = table[1 + selected]
    after_id = 3 + ((before + challenge) % 2)
    return before, challenge, after_id, table[after_id]


def compare(alphabet=8):
    observations = [Counter(), Counter()]
    for table in product(range(alphabet), repeat=5):
        for world in (0, 1):
            observations[world][transcript(table, world)] += 1
    left, right = observations
    possible_tables = alphabet**5
    variation = Fraction(sum(abs(left[o] - right[o]) for o in left.keys() | right.keys()), 2 * possible_tables)
    assert sum(left.values()) == sum(right.values()) == possible_tables
    assert variation == 0
    print(f"tables={possible_tables} distinct_transcripts={len(left)} per_world")
    print(f"exact_total_variation={variation} optimal_guess_probability={(1 + variation) / 2}")


if __name__ == "__main__":
    compare()
