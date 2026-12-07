"""Validate 12 signed payment frame measurements and emit the public CSV."""
import csv
from math import sqrt
from pathlib import Path
import re
from statistics import median
import sys


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main(base, level):
    require(0 <= level <= 6, "recursion level must be 0 through 6")
    columns = (
        "drop gamma world slot level members ring_B frame_B commitment_B hint_bits "
        "raw_proof_B actual_combined_norm_squared verifier_combined_norm_limit"
    ).split()
    with (base / "measurements.csv").open("w", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(columns)
        for drop in (6, 8, 10):
            folder = base / f"d{drop}"
            lines = (folder / "norm.log").read_text().splitlines()
            require(len(lines) == 4, "expected four accepted proofs per profile")
            result = re.findall(
                r"^PASS members=(\d+) funded=(\d+) ring_bytes=(\d+) proofs=4 "
                r"public_verifications=4 fresh_reuse_rejections=4 altered_spend_controls=3$",
                (folder / "verify.log").read_text(), re.MULTILINE)
            require(len(result) == 1, "public verifier or controls failed")
            members, funded, ring_bytes = map(int, result[0])
            require(members == 64 << (3 * level) and funded == 64, "wrong public ring size")
            require(ring_bytes == members * 512, "unexpected packed memory layout")
            sizes, norms = [], []
            for i, line in enumerate(lines):
                fields = {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", line)}
                require(fields["drop"] == drop and fields["gamma"] == 10348, "unexpected hint profile")
                world, slot = divmod(i, 2)
                name = f"world{world}-slot{slot}.proof"
                frame = (folder / name).read_bytes()
                reference = (base / "d6" / name).read_bytes()
                require(len(frame) > 64 and frame[:64] == reference[:64], "public tag differs")
                require(fields["actual_norm2"] <= fields["bound"] ** 2, "reconstruction exceeds bound")
                sizes.append(len(frame))
                norms.append(sqrt(fields["actual_norm2"]))
                writer.writerow([drop, 10348, world, slot, level, members, ring_bytes, len(frame), fields["tA_B"],
                                 fields["hint_bits"], fields["raw_B"], fields["actual_norm2"],
                                 fields["bound"]])
            print(f"drop={drop} members={members} ring_bytes={ring_bytes} median_frame_bytes={median(sizes)} median_observed_norm={median(norms):.1f}")


if __name__ == "__main__":
    main(Path(sys.argv[1]), int(sys.argv[2]))
