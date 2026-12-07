"""Compute wire budgets from measured proof frames and explicit wallet sizes."""
import csv
from pathlib import Path
from statistics import median

BASE = Path(__file__).resolve().parents[1] / "measurements" / "2p24"
TARGET_BYTES = 20 * 1024
PACKED_MEMBER_BYTES = 512
NOTE_BYTES = 1701


def read_rows(file_name):
    with (BASE / file_name).open() as stream:
        return list(csv.DictReader(stream))


def frame_key(row):
    return row["world"], row["slot"]


def opening_budget():
    components = {
        frame_key(row): int(row["compact_response_total_B"])
        for row in read_rows("response-components.csv")
        if row["suite"] == "adaptive"
    }
    budgets = []
    for row in read_rows("comparison.csv"):
        if row["relation"] != "adaptive":
            continue
        proof_size = int(row["relation_compact_public_reconstruction_B"])
        other_bytes = proof_size - components[frame_key(row)]
        budgets.append(TARGET_BYTES - other_bytes)
    assert len(budgets) == len(components) == 4
    print("Adaptive per-proof replacement budget for both response vectors")
    print("Per observed frame (B):", *budgets)
    print("Median (B):", median(budgets))


def fixed_fields():
    print("\nRaw ledger bytes, assuming 512 bytes per position")
    for exponent in (24, 25, 26, 27):
        positions = 2 ** exponent
        print(exponent, positions, positions * PACKED_MEMBER_BYTES)
    print("\nProof budgets after per-input tags only, before any other proof fields")
    print("inputs  64-byte tag  256-byte tag")
    for count in (1, 2, 4, 16, 100):
        print(count, TARGET_BYTES - 64 * count, TARGET_BYTES - 256 * count)
    print("\nSeparate wallet-output envelope bytes at the current wire format")
    for outputs in (1, 2, 16):
        print(outputs, outputs * NOTE_BYTES)


if __name__ == "__main__":
    opening_budget()
    fixed_fields()
