"""Exercise the one-input fee at the wallet, transfer and public verifier boundaries."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def exercise(directory, wallet, transfer):
    def run(exe, *args, rejected=False):
        child = subprocess.run([exe, *map(str, args)], cwd=directory, capture_output=True,
                               text=True, timeout=600)
        if child.returncode != int(rejected):
            raise RuntimeError(f"{args[0]} returned {child.returncode}: {child.stderr}")
        return child.stdout.strip()

    chain, root, prevout = (f"{x:02x}" * 32 for x in (3, 7, 12))
    ledger = directory / "ledger"
    ledger.mkdir()
    run(wallet, "init", chain, "sender", "sender.addr")
    run(wallet, "init", chain, "payee", "payee.addr")
    run(wallet, "address", chain, "payee", 7, "payee.addr7")
    run(wallet, "issue", chain, "sender.addr", 1, 17, ledger / "note-0.bin", "issued")
    # The payee's address can be used with its wallet unavailable.
    (directory / "payee").rename(directory / "offline-payee")

    def outputs(label, values):
        out = directory / label
        out.mkdir()
        for i, (asset, amount) in enumerate(values):
            run(wallet, "pay", chain, "sender.addr" if i else "payee.addr7", asset, amount,
                out / f"output-{i}.bin", out / f"opening-{i}.bin")
        return out

    valid = outputs("valid", [(1, 16), (1, 0)])
    wrong_change = outputs("wrong-change", [(1, 16), (2, 0)])
    overflow = outputs("overflow", [(1, 2**64-1), (1, 1)])

    def plan(asset=1, fee=1, slots=(0, 2), directory=valid, private="plan", index="0"):
        return (chain, root, prevout, asset, fee, "sender", *slots, index, ledger, directory, private)

    for n, overrides in enumerate((
        {"asset": 0}, {"asset": 2}, {"asset": 257}, {"fee": 0}, {"fee": 18},
        {"fee": 2**64}, {"slots": (2, 2)}, {"index": "0,0"},
        {"directory": wrong_change}, {"directory": overflow},
    )):
        draft = f"invalid-{n}"
        run(transfer, "draft", *plan(private=draft, **overrides), rejected=True)
        if (directory / draft).exists():
            raise AssertionError("invalid payment created a private draft")

    intent = run(transfer, "draft", *plan())
    if len(intent) != 64 or run(transfer, "review", *plan()) != intent:
        raise AssertionError("review did not reproduce the payment intent")
    run(transfer, "approve", directory / "sender/device-0", intent)
    run(transfer, "sign", *plan(), "only-one.frame", rejected=True)
    if (directory / "only-one.frame").exists():
        raise AssertionError("one device signed a transfer")
    run(transfer, "approve", directory / "sender/device-2", intent)
    # A separately balanced fee change needs fresh approvals from both devices.
    revised = plan(fee=2, directory=outputs("revised", [(1, 15), (1, 0)]), private="revised.plan")
    if run(transfer, "draft", *revised) == intent:
        raise AssertionError("balanced fee change retained the old approval digest")
    run(transfer, "sign", *revised, "replayed.frame", rejected=True)
    if (directory / "replayed.frame").exists():
        raise AssertionError("approvals were reused for a different payment")
    stats = json.loads(run(transfer, "sign", *plan(), "accepted.frame"))
    encoded = (directory / "accepted.frame").read_bytes()
    if encoded[:5] != b"S1T8\x01" or stats["frame_bytes"] != len(encoded):
        raise AssertionError("wrong canonical transfer prefix or length")
    fields = json.loads(run(transfer, "inspect", "accepted.frame"))
    if fields["fee_asset"] != 1 or fields["fee"] != 1 or len(fields["tags"]) != 1:
        raise AssertionError("wrong fee currency, amount, or input count")
    (directory / "sender").rename(directory / "offline-sender")
    run(transfer, "verify", chain, root, prevout, ledger, "accepted.frame")
    run(transfer, "verify", chain, "09"*32, prevout, ledger, "accepted.frame", rejected=True)
    run(transfer, "verify", chain, root, "09"*32, ledger, "accepted.frame", rejected=True)
    for name, pos, new in [("asset", 4, 2), ("amount", 5, 2), ("zero-fee", 5, 0)]:
        variant = bytearray(encoded)
        variant[pos] = new
        bad = directory / f"{name}.frame"
        bad.write_bytes(variant)
        run(transfer, "verify", chain, root, prevout, ledger, bad, rejected=True)
    print("PASS one funded test USDC input, same-asset fee, zero change, independent signers and public verification")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: shielded_transfer_v8_test.py WALLET_V6 TRANSFER_V8")
    with tempfile.TemporaryDirectory() as temp:
        exercise(Path(temp), *(str(Path(name).resolve()) for name in sys.argv[1:]))
