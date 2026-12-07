"""Generate a new honest four-note test case. Private inputs go only to the explicit temporary file."""
import argparse
import json
import os
from pathlib import Path
import secrets
import sys

from public_fixture import public_inputs


def main():
    p = argparse.ArgumentParser()
    p.add_argument("wallet_source", type=Path)
    p.add_argument("public_directory", type=Path)
    p.add_argument("temporary_witness", type=Path)
    p.add_argument("--related", action="store_true", help="generate two companion statements and transient witnesses")
    args = p.parse_args()
    sys.path.insert(0, str(args.wallet_source.resolve()))
    from reference import Spending, Tree, check_witness, mint, nf, scan, u

    chain = secrets.token_bytes(32)
    recipients = [Spending.generate(chain), Spending.generate(chain)]
    public_addresses = [s.full.incoming.address.encode() for s in recipients]
    # Only public addresses are passed into the payer API.
    owners = [0, 0, 1, 1]
    secrets.SystemRandom().shuffle(owners)
    value, fee = 50000, 3
    txid = secrets.token_bytes(32)
    wires = [mint(public_addresses[who], value) for who in owners]
    records = [(u(txid, i), wire[1:49]) for i, wire in enumerate(wires)]
    index = secrets.randbelow(4)
    spender = recipients[owners[index]]

    def emit(directory, witness_path, tree_records, chosen, charge):
        tree = Tree(chain, tree_records)
        opening = scan(spender.full.incoming, wires[chosen])
        if not opening or opening.amount != value:
            raise RuntimeError("recipient could not recover its own minted note")
        uid = tree_records[chosen][0]
        nullifier = nf(spender.full.nk, chain, uid)
        path = tree.witness(chosen)
        if not check_witness(tree.root, nullifier, spender, uid, opening, path, value-charge, charge):
            raise RuntimeError("wallet witness check failed")
        fixture = {
            "suite": "SparkPQ/independent/v1/public-withdrawal/depth2",
            "chain": chain.hex(), "expected_root": tree.root.hex(),
            "mint_records": [{"outpoint": opaque.hex(), "commitment": c.hex()} for opaque,c in tree_records],
            "withdrawal": value-charge, "fee": charge, "destination": secrets.token_bytes(32).hex(),
            "nullifier": nullifier.hex(),
        }
        statement = public_inputs(fixture)
        direction = sum(bit << i for i,(bit, _) in enumerate(path))
        witness = b"".join([spender.ask, spender.full.nk, spender.full.incoming.address.pk, opening.salt,
                            uid, path[0][1], path[1][1], bytes([direction])])
        if len(witness) != 1413:
            raise RuntimeError("private circuit input width mismatch")
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "public_fixture.json").write_text(json.dumps(fixture, indent=2) + "\n")
        (directory / "public.bin").write_bytes(statement)
        fd = os.open(witness_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as private_file:
            private_file.write(witness)
        return tree.root, nullifier

    root, first_nf = emit(args.public_directory, args.temporary_witness, records, index, fee)
    if args.related:
        same_owner = next(j for j in range(4) if j != index and owners[j] == owners[index])
        different_owner = next(j for j in range(4) if owners[j] != owners[index])
        # Alternate accepted ledger fixture retains the same immutable outpoint under a
        # different root. The new public destination and fee also vary independently.
        other_records = records.copy()
        other_mint = mint(public_addresses[owners[different_owner]], value)
        other_records[different_owner] = (u(secrets.token_bytes(32), 0), other_mint[1:49])
        root2, repeat_nf = emit(args.public_directory / "same-coin",
              args.temporary_witness.with_name("same-coin.witness"), other_records, index, fee+1)
        root3, independent_nf = emit(args.public_directory / "other-coin",
              args.temporary_witness.with_name("other-coin.witness"), records, same_owner, fee)
        if root == root2 or first_nf != repeat_nf or first_nf == independent_nf or root != root3:
            raise RuntimeError("unexpected related-wallet relation")
        print("same-coin alternate root and context / second coin to same reusable address generated and checked")
    print("4 real encrypted equal-value test mints, two reused addresses, recipient scan and local witness check passed")
    print("public_bytes=193 private_input_bytes=1413 (private inputs omitted from public directory)")


if __name__ == "__main__":
    main()
