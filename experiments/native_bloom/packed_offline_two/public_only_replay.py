"""Repeat verification from a fresh working directory containing only public records."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

FIELD_MODULUS = 65437
HEADER_BYTES = 384
PUBLIC_SIZES = {
    "chain.pub": 32, "suite.pub": 32, "matrix.bin": 17536,
    "ring.bin": 64 * HEADER_BYTES, "out0.pub": 1701, "out1.pub": 1701,
    "native-funding-root.pub": 32,
}
PROOFS = [f"world{world}-slot{slot}.proof" for world in range(2) for slot in range(2)]


def run(executable, cwd, expected_error=None):
    result = subprocess.run([str(executable), "verify", "public", "proofs"], cwd=cwd,
                            capture_output=True, text=True, check=False)
    if expected_error is None:
        if result.returncode or "public_verifications=4" not in result.stdout:
            raise RuntimeError(f"honest public replay failed: {result.stderr[-500:]}")
    elif result.returncode == 0 or expected_error not in result.stderr:
        raise RuntimeError(f"unexpected result: {result.returncode}, {result.stderr[-500:]}")


def modified_byte(data, offset):
    changed = bytearray(data)
    changed[offset] ^= 1
    return bytes(changed)


def change_field(data, offset):
    changed = bytearray(data)
    value = int.from_bytes(changed[offset:offset+2], "little")
    if value >= FIELD_MODULUS:
        raise ValueError("noncanonical original public coefficient")
    changed[offset:offset+2] = ((value+1) % FIELD_MODULUS).to_bytes(2, "little")
    return bytes(changed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("verifier", type=Path)
    parser.add_argument("public_input", type=Path)
    parser.add_argument("proof_input", type=Path)
    parser.add_argument("--funding-verifier", type=Path,
                        help="check the native funding history using its public records")
    args = parser.parse_args()
    verifier = args.verifier.resolve(strict=True)
    with tempfile.TemporaryDirectory() as work:
        cwd = Path(work)
        pub, proofs = cwd/"public", cwd/"proofs"
        pub.mkdir()
        proofs.mkdir()
        for name, width in PUBLIC_SIZES.items():
            source = args.public_input/name
            if source.stat().st_size != width:
                raise ValueError(f"wrong {name} size")
            shutil.copyfile(source, pub/name)
        for name in PROOFS:
            source = args.proof_input/name
            if not 64 < source.stat().st_size < 1 << 20:
                raise ValueError("unexpected proof size")
            shutil.copyfile(source, proofs/name)
        funding_checked = False
        if args.funding_verifier:
            native = args.funding_verifier.resolve(strict=True)
            shutil.copyfile(args.public_input/"funding.public", pub/"funding.public")
            funding = subprocess.run([str(native), "public-check", "public"], cwd=cwd,
                                     capture_output=True, text=True, check=True)
            if "wallet_free_mints_verified=64" not in funding.stdout:
                raise RuntimeError("funding verifier did not confirm 64 mints")
            funding_checked = True
        run(verifier, cwd)
        checks = []
        def rejects(label, path, transform, reason="public proof verification failed"):
            original = path.read_bytes()
            path.write_bytes(transform(original))
            try:
                run(verifier, cwd, reason)
            finally:
                path.write_bytes(original)
            checks.append(label)
        rejects("chain", pub/"chain.pub", lambda x: modified_byte(x, 0))
        rejects("suite", pub/"suite.pub", lambda x: modified_byte(x, 0))
        rejects("funding_checkpoint", pub/"native-funding-root.pub", lambda x: modified_byte(x, 0))
        rejects("output_public_key", pub/"out0.pub", lambda x: change_field(x, 0))
        rejects("output_commitment", pub/"out0.pub", lambda x: change_field(x, 256))
        rejects("output_ciphertext", pub/"out0.pub", lambda x: modified_byte(x, -1))
        rejects("output_delivery_slot", pub/"out0.pub", lambda _: (pub/"out1.pub").read_bytes())
        rejects("public_tag", proofs/PROOFS[0], lambda x: modified_byte(x, 0))
        rejects("cover_order", pub/"ring.bin",
                lambda x: x[HEADER_BYTES:2*HEADER_BYTES] + x[:HEADER_BYTES] + x[2*HEADER_BYTES:])
        rejects("duplicate_cover_identity", pub/"ring.bin",
                lambda x: x[:HEADER_BYTES] * 2 + x[2*HEADER_BYTES:], "duplicate admitted coin")
        rejects("noncanonical_cover_field", pub/"ring.bin",
                lambda x: b"\xff\xff" + x[2:], "noncanonical public coefficient")
        run(verifier, cwd)
        print(json.dumps({"public_inputs_copied": sorted(p.name for p in pub.iterdir()),
                          "native_funding_mints_verified": 64 if funding_checked else None,
                          "private_inputs_copied": 0, "proofs_checked_per_honest_run": len(PROOFS),
                          "fresh_process_honest_runs": 2, "rejected_public_record_changes": checks},
                         indent=2))


if __name__ == "__main__":
    main()
