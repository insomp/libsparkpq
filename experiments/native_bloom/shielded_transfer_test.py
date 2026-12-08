#!/usr/bin/env python3
"""Two actual device workers, public-only replay, and transfer transcript checks."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def exercise(directory, wallet_tool, transfer_tool):
    def run(exe, *args, wanted=True):
        process = subprocess.run([exe, *map(str, args)], cwd=directory, text=True,
                                 capture_output=True, timeout=240)
        if (process.returncode == 0) != wanted:
            raise RuntimeError(f"{args[0]} unexpected status {process.returncode}: {process.stderr}")
        return process.stdout.strip()

    chain, root, prevout = (f"{i:02x}" * 32 for i in (1, 2, 3))
    ledger, outputs = directory/"ledger", directory/"outputs"
    ledger.mkdir()
    outputs.mkdir()
    for name in ("sender", "receiver"):
        run(wallet_tool, "init", chain, name, name+".pub")
    for i, n in enumerate((100_000_000, 100_000_000, 80_000_000)):
        run(wallet_tool, "issue", chain, "sender.pub", i, n, ledger/f"note-{i}.bin", f"issue-{i}")
    for i, (asset, n) in enumerate(((0, 99_000_000), (1, 60_000_000), (1, 40_000_000), (2, 80_000_000))):
        address = "sender.pub" if i == 2 else "receiver.pub"
        run(wallet_tool, "pay", chain, address, asset, n, outputs/f"output-{i}.bin", outputs/f"opening-{i}.bin")

    frames = []
    for pair in [(0, 1), (0, 2)]:
        a, b = pair
        label = f"{a}{b}"
        args = (chain, root, prevout, 1_000_000, "sender", a, b, "0,1,2", ledger, outputs, "draft-"+label)
        reviewed = run(transfer_tool, "draft", *args)
        if reviewed != run(transfer_tool, "review", *args):
            raise RuntimeError("review digest differs from the durable draft")
        run(transfer_tool, "approve", f"sender/device-{a}", reviewed)
        if pair == (0, 1):
            run(transfer_tool, "sign", *args, "single.frame", wanted=False)
            if (directory/"single.frame").exists():
                raise RuntimeError("one device produced a transfer")
        run(transfer_tool, "approve", f"sender/device-{b}", reviewed)
        output = directory/("signed-"+label)
        run(transfer_tool, "sign", *args, output)
        frames.append(output)

    # The verifier is given only the public predecessor, ledger and frame.
    (directory/"sender").rename(directory/"sender-offline")
    (directory/"receiver").rename(directory/"receiver-offline")
    tags = [json.loads(run(transfer_tool, "inspect", f))["tags"] for f in frames]
    if tags[0] != tags[1] or len(set(tags[0])) != 3 or frames[0].read_bytes() == frames[1].read_bytes():
        raise RuntimeError("stable nullifier or fresh pair authorization regression")
    for f in frames:
        run(transfer_tool, "verify", chain, root, prevout, ledger, f)
    run(transfer_tool, "verify", chain, root, "09"*32, ledger, frames[0], wanted=False)
    run(transfer_tool, "verify", chain, "09"*32, prevout, ledger, frames[0], wanted=False)

    # Parse exactly the public S3T1 framing to exercise component reordering.
    def fields(data):
        if data[:4] == b"S3T2":
            prefix_bytes = 4+8 + 3*(48+256) + 2*256 + 4*(outputs/"output-0.bin").stat().st_size
        elif data[:4] == b"S3T1":
            prefix_bytes = 4+8 + 3*(64+128) + 2*256 + 4*2473
        else:
            raise ValueError("unknown shielded frame version")
        offset = prefix_bytes
        def field():
            nonlocal offset
            n = int.from_bytes(data[offset:offset+4], "little")
            b = data[offset:offset+4+n]
            offset += len(b)
            if len(b) != 4+n:
                raise ValueError("incomplete field")
            return b
        members = [field() for _ in range(3)]
        common = data[offset:offset+32]
        offset += 32
        responses = [field() for _ in range(3)]
        if offset != len(data):
            raise ValueError("trailing frame bytes")
        return data[:prefix_bytes], members, common, responses

    header, members, seed, replies = fields(frames[0].read_bytes())
    _, other_members, _, other_replies = fields(frames[1].read_bytes())
    def changed(data, offset):
        out = bytearray(data)
        out[offset] ^= 1
        return bytes(out)
    def framed(head, parts, common, responses):
        return head+b"".join(parts)+common+b"".join(responses)
    for sample in (
        framed(header, [members[1], members[0], members[2]], seed, replies),
        framed(header, [members[0], other_members[1], members[2]], seed, replies),
        framed(header, members, seed, [replies[0], replies[2], replies[1]]),
        framed(header, members, seed, [replies[0], replies[1], other_replies[2]]),
        framed(header, members, changed(seed, 0), replies),
        framed(changed(header, 4), members, seed, replies),
        framed(changed(header, -1), members, seed, replies),
        frames[0].read_bytes()+b"\x00",
    ):
        bad = directory/"invalid"
        bad.write_bytes(sample)
        run(transfer_tool, "verify", chain, root, prevout, ledger, bad, wanted=False)
    print("PASS two independent pairs, three stable tags, one-device rejection, encrypted output and proof-component binding")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: shielded_transfer_test.py WALLET_TOOL TRANSFER_TOOL")
    with tempfile.TemporaryDirectory() as temp:
        exercise(Path(temp), *(str(Path(tool).resolve()) for tool in sys.argv[1:]))
