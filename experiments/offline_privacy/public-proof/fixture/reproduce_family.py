"""Generate three independent proofs. Only one representative public sample survives."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from public_fixture import public_inputs


def run():
    ap=argparse.ArgumentParser()
    ap.add_argument("zkprove", type=Path)
    ap.add_argument("wallet_source", type=Path)
    ap.add_argument("new_output_directory", type=Path)
    args=ap.parse_args()
    exe, wallet, out = args.zkprove.resolve(), args.wallet_source.resolve(), args.new_output_directory.resolve()
    out.mkdir(parents=True, exist_ok=False)
    here=Path(__file__).resolve().parent

    with tempfile.TemporaryDirectory(prefix="sparkpq-ephemeral-") as directory:
        work=Path(directory)
        family=work/"fixtures"
        subprocess.run([sys.executable, here/"make_fixture.py", wallet, family, work/"witness.bin", "--related"],check=True)
        cases = (("initial", family, "witness.bin"),
                 ("same-coin", family/"same-coin", "same-coin.witness"),
                 ("other-coin", family/"other-coin", "other-coin.witness"))
        with (out/"proof-replay.log").open("w", buffering=1) as log:
            for label,p,secret in cases:
                start = time.monotonic()
                sub = subprocess.run([exe,"prove",p/"public.bin",work/secret,p/"proof.bin"],
                                     check=True, capture_output=True, text=True)
                print(label,"prove_seconds",round(time.monotonic()-start,4),file=log)
                print(sub.stdout.strip(),file=log)
                check = subprocess.run([sys.executable,here/"replay.py",exe,p],check=True,capture_output=True,text=True)
                print(label,"replay",file=log)
                print(check.stdout.strip(),file=log)
                if label == "initial":
                    sample=out/"public"
                    sample.mkdir()
                    for name in ("public.bin","proof.bin","public_fixture.json"):
                        shutil.copyfile(p/name,sample/name)
                (p/"proof.bin").unlink()
            metadata = [json.loads((p/"public_fixture.json").read_text()) for _,p,_ in cases]
            pub = [public_inputs(m) for m in metadata]
            ra,rb,rc = (s[33:81] for s in pub)
            na,nb,nc = (s[81:129] for s in pub)
            if not (ra != rb and ra == rc and na == nb and na != nc and pub[0][-48:] != pub[1][-48:]):
                raise RuntimeError("external nullifier/root/context comparison failed")
            print("three_independent_proofs_verified=true same_coin_changed_root_context_stable_nullifier=true "
                  "distinct_coin_same_recipient_distinct_nullifier=true",file=log)
    print("Wrote the public proof, ledger inputs, public statement and run log to",out)


if __name__ == "__main__":
    run()
