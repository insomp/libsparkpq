#!/usr/bin/env python3
"""Run the native funded-threshold proof experiment against a local spent-tag model.

The separate Firo regtest authenticates deposits and consumes the real carrier
UTXO. This runner measures the same public proof implementation on two note
records. Private device/coordinator state is confined to a temporary directory.
"""
import argparse
import csv
import hashlib
import io
import os
from pathlib import Path
import struct
import subprocess
import tempfile

PRINCIPAL = 100_000_000
FEE = 10_000


def h(label, *items):
    hsh = hashlib.sha256(label.encode("ascii"))
    for b in items:
        hsh.update(len(b).to_bytes(8, "little"))
        hsh.update(b)
    return hsh.digest()


def context(chain, root, prevout, script, packed=False):
    magic = b"T4CT" if packed else b"T3CT"
    return (magic + chain + root + b"\x01" + prevout +
            struct.pack("<QQI", PRINCIPAL, FEE, len(script)) + script)


def write_csv(path, rows):
    with path.open("x", newline="") as f:
        out = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        out.writeheader()
        out.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--packed", action="store_true", help="run the packed joint proof suite")
    parser.add_argument("--recursion", type=int, choices=range(8), default=0,
                        help="packed cost benchmark only, log base eight of repeated 64-column blocks")
    parser.add_argument("--cover", choices=("periodic", "distinct"), default="periodic",
                        help="use distinct synthetic decoy headers for the large-ring benchmark")
    parser.add_argument("--proof-version", type=int, choices=(1, 2), default=2,
                        help="packed joint proof format (default 2)")
    parser.add_argument("--mixed-versions", action="store_true",
                        help="use the same two notes to test both proof-version replay directions")
    parser.add_argument("--save-public-case", action="store_true",
                        help="retain the public AB context, coins, and proof for independent verification")
    args = parser.parse_args()
    if (args.mixed_versions or args.proof_version != 2 or args.save_public_case) and not args.packed:
        parser.error("packed proof options require --packed")
    if args.cover == "distinct" and not args.recursion:
        parser.error("--cover distinct requires nonzero --recursion")
    if args.recursion and not args.packed:
        parser.error("--recursion requires --packed")
    env = os.environ.copy()
    env["SPARKPQ_BENCH_RECURSION"] = str(args.recursion)
    env["SPARKPQ_BENCH_COVER"] = args.cover
    env["SPARKPQ_PROOF_VERSION"] = str(args.proof_version)
    tool = args.bin.resolve()
    results = args.results.resolve()
    results.mkdir()
    pay_rows, spends = [], []

    with tempfile.TemporaryDirectory(prefix="sparkpq-threshold-") as temp:
        path = Path(temp)
        def run(*cmd, expect=True, diagnostic=None):
            p = subprocess.run([str(tool), *map(str, cmd)], cwd=path, capture_output=True,
                               text=True, timeout=1800, env=env)
            if (p.returncode == 0) != expect:
                raise RuntimeError(f"{cmd[0]} unexpected return {p.returncode}: {p.stderr.strip()}")
            if diagnostic is not None and diagnostic not in p.stderr:
                raise RuntimeError(f"{cmd[0]} unexpected diagnostic: {p.stderr.strip()}")
            return p.stdout

        def row(*cmd):
            rows = list(csv.DictReader(io.StringIO(run(*cmd))))
            if len(rows) != 1:
                raise RuntimeError("missing or repeated benchmark result")
            return rows[0]

        chain = os.urandom(32)
        run("init", chain.hex(), "keys", "address")
        # Payers receive only the exported address. Keep all signer and tracker
        # state unavailable at the expected receiver path during both payments.
        (path / "keys").rename(path / "offline")
        coins = []
        mint_ids = []
        for i in range(2):
            coin = path / f"coin-{i}.bin"
            coins.append(coin)
            payment = row("pay", chain.hex(), "address", coin)
            pay_rows.append({"receipt": i + 1, **payment})
            mint_ids.append(os.urandom(32))
        (path / "offline").rename(path / "keys")
        if coins[0].read_bytes() == coins[1].read_bytes() or mint_ids[0] == mint_ids[1]:
            raise RuntimeError("independent offline payments must differ")
        cases = [(0, "AB", (0, 1), True), (0, "AC_retry", (0, 2), False),
                 (1, "BC", (1, 2), True)]
        # Identical deposit set, recipients and fees allow matched version
        # comparisons. The second spend uses its history's real predecessor.
        scripts = {label: b"\x76\xa9\x14" + os.urandom(20) + b"\x88\xac" for _, label, _, _ in cases}
        first_history_tags = None
        versions = (1, 2) if args.mixed_versions else (args.proof_version,)
        for initial_version in versions:
            pool_root = h("threshold-bench/deposits", *mint_ids, *(c.read_bytes() for c in coins))
            prevout = h("threshold-bench/carrier", pool_root)
            tags = set()
            history_tags = []
            balance = 2 * PRINCIPAL

            # Retry AC before spending coin 2. The pool can still cover the payout.
            # Both deposits persist in the pool ring throughout these transitions.
            for receipt, label, slots, accept in cases:
                version = 3 - initial_version if args.mixed_versions and label == "AC_retry" else initial_version
                env["SPARKPQ_PROOF_VERSION"] = str(version)
                if label == "BC":
                    # Simulate losing only the coordinator's tracking root. An explicit
                    # recovery uses the available B and C devices' tracking backups.
                    # Their independent signing roots remain inside their respective devices.
                    (path / "keys" / "tracking.seed").unlink()
                    run("recover-tracker", chain.hex(), "keys", 1, 1, expect=False)
                    run("recover-tracker", chain.hex(), "keys", *slots, expect=False)
                    for slot in slots:
                        run("approve-recovery", path / "keys" / f"device-{slot}", "address")
                    run("recover-tracker", chain.hex(), "keys", *slots)
                script = scripts[label]
                ctx = path / f"context-{initial_version}-{label}.bin"
                ctx.write_bytes(context(chain, pool_root, prevout, script, args.packed))
                tx = path / f"spend-{initial_version}-{label}.bin"
                if label == "AB":
                    # Every public spend entry point must reach the same signer-side
                    # approval check before generating a publishable package.
                    if args.packed:
                        run("spendctx-reviewed", ctx, "keys", slots[0], slots[0], receipt, tx, *coins,
                            expect=False, diagnostic="two distinct devices required")
                        if tx.exists():
                            raise RuntimeError("one device using two slots emitted a joint proof")
                    for cmd in [
                        ("spend", chain.hex(), "keys", *slots, receipt, pool_root.hex(),
                         FEE, script.hex(), tx, prevout.hex(), *coins),
                        ("spendctx", ctx, "keys", *slots, receipt, tx, *coins),
                        ("spendctx-reviewed", ctx, "keys", *slots, receipt, tx, *coins),
                    ]:
                        run(*cmd, expect=False, diagnostic="device has no approved spend context")
                        if tx.exists():
                            raise RuntimeError(f"{cmd[0]} produced an unapproved spend")
                for slot in slots:
                    device = path / "keys" / f"device-{slot}"
                    if label == "AB" and slot == 0:
                        run("approve-context", device, ctx, script.hex(), FEE + 1, expect=False)
                    run("approve-context", device, ctx, script.hex(), FEE)
                    if args.packed and label == "AB" and slot == 0:
                        run("spendctx-reviewed", ctx, "keys", *slots, receipt, tx, *coins,
                            expect=False, diagnostic="device has no approved spend context")
                        if tx.exists():
                            raise RuntimeError("one device emitted a joint proof")
                if args.packed and label == "AB":
                    # Both operators reviewed this spend and version. A coordinator
                    # selecting the other proof format must obtain fresh approvals.
                    env["SPARKPQ_PROOF_VERSION"] = str(3 - version)
                    run("spendctx-reviewed", ctx, "keys", *slots, receipt, tx, *coins,
                        expect=False, diagnostic="device has not approved this proof version")
                    if tx.exists():
                        raise RuntimeError("a device approved a different proof version")
                    env["SPARKPQ_PROOF_VERSION"] = str(version)
                result = row("spendctx-reviewed", ctx, "keys", *slots, receipt, tx, *coins)
                for slot in slots:
                    (path / "keys" / f"device-{slot}" / "approved-context.bin").unlink()
                tag = run("inspect", tx).strip()
                if args.packed:
                    if (int(result["proof_version"]) != version or result["cover"] != args.cover
                            or int(result["column_positions"]) != 64 * 8**args.recursion
                            or int(result["ring_notes"]) != 2):
                        raise RuntimeError("benchmark cover dimensions differ from the requested fixture")
                    body_bytes = sum(int(result[x]) for x in ("member_body_bytes", "device0_body_bytes",
                                                              "device1_body_bytes"))
                    if body_bytes + 48 != int(result["proof_bytes"]):
                        raise RuntimeError("joint proof breakdown disagrees with framing")
                    if tx.stat().st_size != int(result["wire_bytes"]):
                        raise RuntimeError("reported spend size differs from serialized bytes")
                    if int(result["attempts"]) < 1 or not 0 < int(result["proof_bytes"]) < tx.stat().st_size:
                        raise RuntimeError("invalid joint proof size or attempt count")
                if tag != result["tag"] or len(bytes.fromhex(tag)) != (64 if args.packed else 32):
                    raise RuntimeError("serialized spend tag mismatch")
                if balance < PRINCIPAL:
                    raise RuntimeError("fixture would reject for insufficient public funding")
                eligible = tag not in tags
                if eligible != accept:
                    raise RuntimeError("unexpected spent-tag admission")
                if eligible:
                    tags.add(tag)
                    balance -= PRINCIPAL
                    pool_root = h("threshold-bench/spent", pool_root, bytes.fromhex(tag))
                    prevout = h("threshold-bench/next-carrier", prevout, tx.read_bytes())
                if label == "AB":
                    run("controls", ctx, tx, *coins)
                    if args.save_public_case:
                        public = results / f"public-AB-v{version}"
                        public.mkdir()
                        for prefix, source in [("context", ctx), ("spend", tx), ("note-0", coins[0]), ("note-1", coins[1])]:
                            (public / f"{prefix}.bin").write_bytes(source.read_bytes())
                history_tags.append(tag)
                history = {"initial_proof_version": initial_version} if args.mixed_versions else {}
                spends.append({**history, "case": label, "receipt": receipt + 1,
                               "admission": "accepted" if accept else "duplicate_tag", **result})
                # Emit only the public row as soon as each potentially slow proof completes.
                print(f"{label}: {spends[-1]['admission']}, {result['wire_bytes']} bytes", flush=True)
            if balance != 0 or len(tags) != 2 or not (history_tags[0] == history_tags[1] != history_tags[2]):
                raise RuntimeError("wrong final balance or nullifier count")

            if first_history_tags is None:
                first_history_tags = history_tags
            elif first_history_tags != history_tags:
                raise RuntimeError("same-funded-note tag changed between independently spent histories")

    write_csv(results / "payments.csv", pay_rows)
    write_csv(results / "spends.csv", spends)
    (results / "controls.txt").write_text(
        "Two public-only senders paid the same offline address. Independent signer processes recomputed each spend digest.\n"
        "AB accepted for receipt 1. AC generated a valid proof at the current root for receipt 1; spent-tag model rejected it with enough balance remaining. BC accepted for receipt 2.\n"
        "B and C restored the descriptor-matched tracking root after coordinator loss, then separately signed for receipt 2.\n"
        "All three spend commands rejected missing operator-approved context before emitting a package.\n"
        + ("Both replay directions rejected the other proof version at the current pool root and the same note retained its tag across histories.\n"
           if args.mixed_versions else "")
        + ("Wrong operator-approved fee, missing second signer, changed challenge, mutated or duplicated responses, "
           "identical verification key, changed tag, root and exit rejected.\n" if args.packed else
           "Wrong operator-approved fee, missing approval, repeated approval, identical verification key, changed root and changed exit rejected.\n")
        +
        "The host-funded Firo consensus regression is separate from this local state-model benchmark.\n")


if __name__ == "__main__":
    main()
