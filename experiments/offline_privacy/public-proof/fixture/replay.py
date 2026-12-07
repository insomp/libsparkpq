"""Verify in an isolated, fresh process with no wallet or circuit witness as input."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from public_fixture import public_inputs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("zkprove", type=Path)
    ap.add_argument("public_directory", type=Path)
    args = ap.parse_args()
    public_dir = args.public_directory.resolve()
    fixture = json.loads((public_dir / "public_fixture.json").read_text())
    public = (public_dir / "public.bin").read_bytes()
    if public != public_inputs(fixture):
        raise ValueError("external public statement does not match the public fixture")
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        shutil.copy2(args.zkprove, d / "zkprove")
        (d / "public.bin").write_bytes(public)
        shutil.copyfile(public_dir / "proof.bin", d / "proof.bin")
        print("standalone verifier directory contains only:", ", ".join(sorted(x.name for x in d.iterdir())), flush=True)
        command = ["./zkprove", "verify", "public.bin", "proof.bin"]
        result = subprocess.run(command, cwd=d, text=True, capture_output=True,
                                env={"PATH": os.defpath, "HOME": str(d), "LC_ALL": "C"})
        if result.returncode:
            raise RuntimeError(f"standalone verifier failed: {result.stderr} {result.stdout}")
        print(result.stdout.strip())
        print("accepted_original_statement=true")
        changed = dict(fixture)
        old = bytes.fromhex(changed["destination"])
        changed["destination"] = bytes([old[0] ^ 1]).hex() + old[1:].hex()
        new_public = public_inputs(changed)
        if public[:-48] != new_public[:-48] or public[-48:] == new_public[-48:]:
            raise RuntimeError("context variation changed unexpected fields")
        (d / "public.bin").write_bytes(new_public)
        changed_result = subprocess.run(command, cwd=d, text=True, capture_output=True,
                                        env={"PATH": os.defpath, "HOME": str(d), "LC_ALL": "C"})
        if changed_result.returncode == 0:
            raise RuntimeError("proof verified against unrelated external destination")
        print("rejected_changed_public_destination=true")
        print("public_statement_sha256=" + hashlib.sha256(public).hexdigest())
        with (d / "proof.bin").open("rb") as stream:
            print("proof_sha256=" + hashlib.file_digest(stream, "sha256").hexdigest())


if __name__ == "__main__":
    main()
