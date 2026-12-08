#!/usr/bin/env python3
"""Measure wire fields of verified k=0 JAL public fixtures. This is not a verifier."""
import argparse
import csv
import sys
from pathlib import Path


class Bits:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def skip(self, count):
        if count > len(self.data) * 8 - self.pos:
            raise ValueError("truncated field")
        self.pos += count

    def read(self, count):
        at = self.pos
        self.skip(count)
        part = self.data[at // 8:(self.pos + 7) // 8]
        return (int.from_bytes(part, "little") >> (at % 8)) & ((1 << count) - 1)

    def rice(self, count, k):
        for _ in range(count):
            nonzero = False
            while self.read(1):
                nonzero = True
            low = self.read(k)
            if low or nonzero:
                self.skip(1)

    def ans(self):
        # Each response has a framed rANS stream and a framed remainder stream.
        for _ in range(2):
            self.skip(self.read(32) * 8)


def fields(statement, proof, hinted):
    layouts = {1: (1324, 166), 2: (1324, 142), 3: (1708, 232)}
    if len(statement) < 4 or statement[:3] != b"JAL" or statement[3] not in layouts:
        raise ValueError("unsupported statement")
    length, width = layouts[statement[3]]
    if len(statement) != length:
        raise ValueError("invalid statement length")
    d, ncm, m2 = 64, 21, 61
    b = Bits(proof)
    if hinted and b.read(32) != 0x31484E41:
        raise ValueError("wrong hinted marker")
    b.skip(ncm * d * (26 if hinted else 32) + 5 * d * 32)
    k3 = ((337 * (width * d + 2)).bit_length() - 1) // 2
    b.rice(256, k3)
    b.skip((4 * d + 4 * (d - 2) + 2 * d) * 32 + 256)
    prefix = b.pos
    if hinted:
        b.ans()
        end1 = b.pos
        b.ans()
    else:
        def k12(n):
            return ((36 * 140**2 * n // 25).bit_length() - 1) // 2
        b.rice((width + 1) * d, k12(width * d + 1))
        end1 = b.pos
        b.rice(m2 * d, k12(m2 * d))
    end2 = b.pos
    if hinted:
        b.rice(ncm * d, 1)
    payload = b.pos
    padding = (-payload) % 8
    if b.read(padding) or b.pos != len(proof) * 8:
        raise ValueError("noncanonical end")
    return prefix, end1 - prefix, end2 - end1, payload - end2, padding


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("codec", choices=("native", "hinted"))
    parser.add_argument("fixtures", type=Path)
    args = parser.parse_args()
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(("sample", "version", "proof_bytes", "prefix_bits", "z1_bits",
                     "z2_bits", "hint_bits", "pad_bits"))
    for path in sorted(args.fixtures.glob("statement-*.bin"), key=lambda p: int(p.stem.split("-")[1])):
        sample = path.stem.split("-")[1]
        statement = path.read_bytes()
        proof = (args.fixtures / f"proof-{sample}.bin").read_bytes()
        sizes = fields(statement, proof, args.codec == "hinted")
        writer.writerow((sample, statement[3], len(proof), *sizes))


if __name__ == "__main__":
    main()
