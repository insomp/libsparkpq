"""Run one OS process per public verification and retain matching measurements."""
import csv
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

CASES = (("valid", True), ("valid_max", True), ("valid_zero", True),
         ("invalid_mod_p", False), ("invalid_carry", False),
         ("invalid_commitment", False), ("invalid_wrap64", False))


def main():
    exe, output = map(Path, sys.argv[1:])
    exe = exe.resolve()
    frames = output / "frames"
    run = subprocess.run([exe, "prove", frames], text=True, capture_output=True, check=True)
    (output / "prove.csv").write_text(run.stdout)
    samples = {r["case"]: r for r in csv.DictReader(run.stdout.splitlines())}
    check_rows = []
    for name, expected in CASES:
        pub, proof = (frames / f"{name}.{ext}" for ext in ("public", "proof"))
        checked = subprocess.run([exe, "verify", pub, proof], text=True, capture_output=True)
        if checked.returncode != int(not expected):
            raise RuntimeError(f"{name}: {checked.returncode} {checked.stderr}")
        values = checked.stdout.strip().split(",")
        if values[:2] != [name, str(int(expected))]:
            raise ValueError(f"unexpected verification record {values}")
        row = samples[name]
        if len(pub.read_bytes()) != int(row["public_B"]) or len(proof.read_bytes()) != int(row["proof_B"]):
            raise ValueError("recorded lengths differ from actual file sizes")
        check_rows.append((*values, hashlib.sha256(pub.read_bytes()).hexdigest(),
                           hashlib.sha256(proof.read_bytes()).hexdigest()))
    with (output / "verify.csv").open("w") as f:
        data = csv.writer(f, lineterminator="\n")
        data.writerow(("case", "accepted", "public_setup_ms", "decode_verify_ms", "public_sha256", "proof_sha256"))
        data.writerows(check_rows)
    with tempfile.TemporaryDirectory() as path:
        tmp = Path(path)
        pub = (frames / "valid.public").read_bytes()
        proof = (frames / "valid.proof").read_bytes()
        commit = bytearray(pub)
        commit[12] ^= 1
        fee = bytearray(pub)
        fee[4] ^= 1
        noncanonical = bytearray(pub)
        noncanonical[12:14] = b"\xff\xff"
        for name, statement, wire in (
            ("other_commitment", commit, proof), ("other_fee", fee, proof),
            ("field_out_of_range", noncanonical, proof), ("long_statement", pub + b"\0", proof),
            ("cut_proof", pub, proof[:-1]), ("long_proof", pub, proof + b"\0"),
        ):
            (tmp / "test.public").write_bytes(statement)
            (tmp / "test.proof").write_bytes(wire)
            result = subprocess.run([exe, "verify", tmp / "test.public", tmp / "test.proof"], capture_output=True)
            if result.returncode not in (1, 2):
                raise RuntimeError(f"malformed input {name}: {result.returncode}")
    print("accepted=3 signed_false_statements_rejected=4 altered_encodings_or_statements_rejected=6")


if __name__ == "__main__":
    main()
