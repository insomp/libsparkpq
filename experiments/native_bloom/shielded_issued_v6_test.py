#!/usr/bin/env python3
"""Exercise actual v6 issued-index records, viewing snapshots and proof input selection."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def exercise(work, wallet, transfer):
    chain = "41" * 32
    directory = work/"receiver"

    def run(exe, *args, accept=True):
        result = subprocess.run([exe, *map(str,args)], cwd=work, capture_output=True, text=True, timeout=60)
        if (result.returncode == 0) != accept:
            raise AssertionError(f"{args[0]} unexpected status {result.returncode}: {result.stderr}")
        return result.stdout

    def issue(index):
        return run(wallet, "address", chain, directory, index, f"child-{index}")

    def pay(address, name, asset=0, amount=100):
        run(wallet, "pay", chain, address, asset, amount, name, str(name)+".opening")

    def check_view(view, note, index=None):
        response = run(wallet, "scan", chain, view, note, accept=index is not None)
        if index is not None:
            assert json.loads(response)["address_index"] == index

    run(wallet, "init", chain, directory, "default")
    # A clone knows the same key material and can form a cryptographically valid
    # payment to child 6. This wallet has never issued that child.
    shutil.copytree(directory,work/"independent")
    run(wallet,"address",chain,"independent",6,"unissued")
    pay("unissued","gap")
    run(wallet,"open",chain,directory,"gap","should-not-exist",accept=False)
    assert not (work/"should-not-exist").exists()
    for kind in ("ivk","fvk"):
        run(wallet,"export-"+kind,chain,directory,"old-"+kind)
        check_view("old-"+kind,"gap")

    ledger=work/"ledger"
    outputs=work/"outputs"
    ledger.mkdir()
    outputs.mkdir()
    for i in range(3):
        run(wallet,"pay",chain,"unissued" if i==0 else "default",i,100,ledger/f"note-{i}.bin",work/f"input-{i}")
    for i,(asset,value) in enumerate(((0,99),(1,50),(1,50),(2,100))):
        run(wallet,"pay",chain,"default",asset,value,outputs/f"output-{i}.bin",outputs/f"opening-{i}.bin")
    draft=(chain,"42"*32,"43"*32,1,directory,0,1,"0,1,2",ledger,outputs)
    run(transfer,"draft",*draft,"rejected-draft",accept=False)
    assert not (work/"rejected-draft").exists()

    children=[2,7,37,1000,2**20-1]
    with ThreadPoolExecutor(max_workers=len(children)) as executor:
        list(executor.map(issue,children))
    for i in children:
        pay(f"child-{i}",f"note-{i}")
        r=run(wallet,"open",chain,directory,f"note-{i}",f"opened-{i}")
        assert json.loads(r)["address_index"]==i
    for kind,raw_size in (("ivk",1157),("fvk",1221)):
        current=work/("current-"+kind)
        run(wallet,"export-"+kind,chain,directory,current)
        assert len(current.read_bytes())==raw_size+41+3*(1+len(children))
        for i in children:
            check_view("old-"+kind,f"note-{i}")
            check_view(current,f"note-{i}",i)
        check_view(current,"gap")
        bare=work/("legacy-"+kind)
        bare.write_bytes(current.read_bytes()[:raw_size])
        pay("default","zero-"+kind)
        check_view(bare,"zero-"+kind)
        damaged=work/("damaged-"+kind)
        encoded=bytearray(current.read_bytes())
        encoded[-1]^=1
        damaged.write_bytes(encoded)
        check_view(damaged,f"note-{children[0]}")
    # Reissuing the saved index restores a usable receipt; old exported snapshots
    # continue to reject it until replaced.
    run(wallet,"address",chain,directory,6,"default",accept=False)
    run(wallet,"open",chain,directory,"gap","failed-export-gap",accept=False)
    issue(6)
    assert (work/"child-6").read_bytes()==(work/"unissued").read_bytes()
    run(transfer,"draft",*draft,"now-allowed")
    run(wallet,"open",chain,directory,"gap","real-opening")
    assert (work/"real-opening").read_bytes()==(work/"gap.opening").read_bytes()
    for kind in ("ivk","fvk"):
        check_view("current-"+kind,"gap")
        run(wallet,"export-"+kind,chain,directory,"new-"+kind)
        check_view("new-"+kind,"gap",6)

    # An initialized pre-registry directory has evidence only for the default
    # address. Re-exporting an explicit child changes its future scan set.
    legacy=work/"old-directory"
    shutil.copytree(directory,legacy)
    record=legacy/"issued-indices.v1"
    assert record.stat().st_mode & 0o777==0o600
    record.unlink()
    run(wallet,"open",chain,legacy,"zero-ivk","legacy-default")
    run(wallet,"open",chain,legacy,"gap","legacy-gap",accept=False)
    run(wallet,"address",chain,legacy,6,"legacy-six")
    run(wallet,"open",chain,legacy,"gap","migrated-six")
    run(wallet,"open",chain,legacy,"note-7","legacy-seven",accept=False)

    # An unrelated issued-index registry must fail closed even if both wallets
    # published the same integer indices.
    run(wallet,"init",chain,"unrelated","unrelated-default")
    shutil.copyfile(work/"unrelated"/"issued-indices.v1",record)
    run(wallet,"open",chain,legacy,"zero-ivk","swapped",accept=False)
    print("PASS sparse issuance, concurrent writers, snapshots, legacy migration, and proof selection")


if __name__=="__main__":
    with tempfile.TemporaryDirectory(prefix="sparkpq-issued-") as folder:
        exercise(Path(folder),Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
