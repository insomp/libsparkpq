"""Compare the shorter encoding independently on every canonical public frame."""
import argparse
import csv
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile


def codec(binary, op, k, m, src, dst, *, expect=True):
    proc = subprocess.run([binary, op, str(k), str(m), src, dst], capture_output=True)
    if (proc.returncode == 0) != expect:
        raise RuntimeError(f"{op} returned {proc.returncode} on {src}: {proc.stderr!r}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path)
    parser.add_argument("suite", choices=("original", "bounded", "adaptive"))
    parser.add_argument("k", type=int, choices=range(7))
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    (args.root/"codec").mkdir()
    (args.root/"restored").mkdir()
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(("world", "slot", "witness_polys", "legacy_bytes", "codec_bytes", "legacy_sha256", "restored_sha256"))
    for world in range(2):
        for slot in range(2):
            name = f"world{world}-slot{slot}.proof"
            paths = [args.root/part/name for part in ("legacy", "codec", "restored")]
            original = paths[0].read_bytes()
            m = {"original":131, "bounded":124, "adaptive":123 + int(255 in original[:64])}[args.suite]
            codec(args.tool,"encode",args.k,m,paths[0],paths[1])
            codec(args.tool,"decode",args.k,m,paths[1],paths[2])
            short, restored = paths[1].read_bytes(), paths[2].read_bytes()
            if original != restored or short[:64] != original[:64]:
                raise ValueError("canonical proof or public tag changed")
            writer.writerow((world, slot, m, len(original), len(short), hashlib.sha256(original).hexdigest(),
                             hashlib.sha256(restored).hexdigest()))
    with tempfile.TemporaryDirectory() as tmp:
        # Mutations affecting the wire encoding itself. The algebraic verifier
        # separately checks changes that are still valid encodings.
        for malformed in (short[:-1], short+b"\0", short[:64]+bytes(4)+short[68:], short[:64], bytes(131137)):
            src, dst = Path(tmp)/"bad", Path(tmp)/"out"
            src.write_bytes(malformed)
            codec(args.tool,"decode",args.k,m,src,dst,expect=False)


if __name__ == "__main__":
    main()
