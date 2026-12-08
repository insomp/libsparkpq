#!/usr/bin/env python3
"""Exercise S3T3 payment binding and S3T2 compatibility with fresh wallet notes."""
import json
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path


@dataclass(frozen=True)
class Frame:
    prefix: bytes
    membership: bytes
    common: bytes
    replies: tuple

    def encode(self):
        def field(data):
            return len(data).to_bytes(4, "little") + data

        return self.prefix + field(self.membership) + self.common + b"".join(map(field, self.replies))

    @classmethod
    def read(cls, raw, outputs):
        # Fee, three tag/refresh pairs, two authorization keys, four SPN2 notes.
        first_output = 4 + 8 + 3*(48 + 256) + 2*256
        end = first_output + sum(map(len, outputs))
        prefix = raw[:end]
        if prefix[:4] != b"S3T3" or prefix[first_output:] != b"".join(outputs):
            raise ValueError("unexpected S3T3 public fields")
        pos = end

        def field():
            nonlocal pos
            size = int.from_bytes(raw[pos:pos+4], "little")
            pos += 4
            if not size or pos + size > len(raw):
                raise ValueError("empty or truncated proof field")
            pos += size
            return raw[pos-size:pos]

        membership = field()
        common = raw[pos:pos+32]
        pos += 32
        result = cls(prefix, membership, common, tuple(field() for _ in range(3)))
        if pos != len(raw) or result.encode() != raw:
            raise ValueError("unconsumed payment data")
        return result


def run(directory, wallet, v7, v6):
    rejected = []

    def invoke(tool, *args, reject=None):
        p = subprocess.run([tool, *map(str, args)], cwd=directory, capture_output=True,
                           text=True, timeout=600)
        if p.returncode != (1 if reject else 0):
            raise RuntimeError(f"{reject or args[0]} returned {p.returncode}: {p.stderr}")
        if reject:
            rejected.append(reject)
        return p.stdout.strip()

    chain, root, prevout = (f"{i:02x}" * 32 for i in (1, 2, 3))
    owner, ledger, outputs = (directory/name for name in ("owner", "ledger", "outputs"))
    ledger.mkdir()
    outputs.mkdir()
    invoke(wallet, "init", chain, owner, "owner.pub")
    invoke(wallet, "init", chain, "payee", "payee.pub")
    invoke(wallet, "address", chain, "payee", 7, "payee-7.pub")
    for asset, amount in enumerate((123456789, 123456789, 7000013)):
        invoke(wallet, "issue", chain, "owner.pub", asset, amount, ledger/f"note-{asset}.bin",
               f"issued-{asset}.bin")
    # Nine real wallet headers force a recursive proof (the unrecursed set fits eight).
    for i in range(3, 9):
        invoke(wallet, "pay", chain, "payee.pub", i % 3, i+1, ledger/f"note-{i}.bin",
               f"cover-opening-{i}.bin")
    terms = [(0, 122456789), (1, 123456788), (1, 1), (2, 7000013)]
    for i, ((asset, amount), address) in enumerate(zip(terms, ("payee.pub", "payee-7.pub", "owner.pub", "payee.pub"))):
        invoke(wallet, "pay", chain, address, asset, amount,
               outputs/f"output-{i}.bin", outputs/f"opening-{i}.bin")

    fee = 1000000
    def plan(a, b, label, output_dir=outputs, fee_atoms=fee):
        return (chain, root, prevout, fee_atoms, owner, a, b, "0,1,2",
                ledger, output_dir, directory/("draft-" + label))

    # An asset substitution preserves the scalar sum but violates both token balances.
    wrong_outputs = directory/"wrong-outputs"
    shutil.copytree(outputs, wrong_outputs)
    for file in ("output-2.bin", "opening-2.bin"):
        (wrong_outputs/file).unlink()
    invoke(wallet, "pay", chain, "owner.pub", 2, 1, wrong_outputs/"output-2.bin", wrong_outputs/"opening-2.bin")
    invoke(v7, "draft", *plan(0, 1, "substitution", wrong_outputs), reject="one atom moved from USDC to USDT")
    invoke(v7, "draft", *plan(0, 1, "fee", fee_atoms=fee+1), reject="one extra FIRO fee atom")
    invoke(v7, "draft", *plan(0, 0, "duplicate-slot"), reject="same signer slot twice")

    def signed(tool, a, b, label, signer_controls=False):
        args = plan(a, b, label)
        intent = invoke(tool, "draft", *args)
        if invoke(tool, "review", *args) != intent:
            raise RuntimeError("signer review changed the proposed intent")
        invoke(tool, "approve", owner/f"device-{a}", intent)
        frame = directory/(label+".bin")
        if signer_controls:
            invoke(tool, "sign", *args, frame, reject="only one signer approved")
            if frame.exists():
                raise RuntimeError("one signer produced a frame")
        invoke(tool, "approve", owner/f"device-{b}", intent)
        if signer_controls:
            # Both review records exist, but only device A's private key is available.
            key_b = owner/f"device-{b}"/"master.seed"
            original = key_b.read_bytes()
            if original == (owner/f"device-{a}"/"master.seed").read_bytes():
                raise RuntimeError("wallet created equal signer secrets")
            try:
                key_b.write_bytes((owner/f"device-{a}"/"master.seed").read_bytes())
                invoke(tool, "sign", *args, frame, reject="one signing key occupies both slots")
                if frame.exists():
                    raise RuntimeError("one signing key produced a frame")
            finally:
                key_b.write_bytes(original)
        invoke(tool, "sign", *args, frame)
        return frame

    ab = signed(v7, 0, 1, "ab", signer_controls=True)
    ac = signed(v7, 0, 2, "ac")
    historical = signed(v6, 0, 1, "legacy")
    # All remaining verification launches have only the public ledger and frames.
    owner.rename(directory/"owner-offline")
    (directory/"payee").rename(directory/"payee-offline")
    verify = ("verify", chain, root, prevout, ledger)
    all_tags = []
    for tool, path in ((v7, ab), (v7, ac), (v6, historical)):
        invoke(tool, *verify, path)
        all_tags.append(json.loads(invoke(tool, "inspect", path))["tags"])
    if len(set(all_tags[0])) != 3 or not all(tag_list == all_tags[0] for tag_list in all_tags):
        raise RuntimeError("the two pairs and the legacy verifier disagree on the three nullifiers")
    invoke(v7, "verify", chain, "09"*32, prevout, ledger, ab, reject="changed chain root")
    invoke(v7, "verify", chain, root, "09"*32, ledger, ab, reject="changed funding outpoint")
    invoke(v6, *verify, ab, reject="v7 payment passed to v6 verifier")
    invoke(v7, *verify, historical, reject="v6 payment passed to v7 verifier")

    notes = [(outputs/f"output-{i}.bin").read_bytes() for i in range(4)]
    first, second = (Frame.read(path.read_bytes(), notes) for path in (ab, ac))
    def rewrite(data, off, replacement):
        return data[:off] + replacement + data[off+len(replacement):]
    # Choose the next canonical coefficient in the second row (R_p with p=65437).
    def next_coefficient(data, off):
        x = int.from_bytes(data[off:off+2], "little")
        return rewrite(data, off, ((x+1) % 65437).to_bytes(2, "little"))
    start_roles = 4 + 8 + 3*(48+256)
    public = first.prefix
    # MFS7 carries three ordered responses without per-lane challenges. Keep
    # all outer fields fixed when checking that the shared rounds bind each lane.
    def member_lanes(data):
        if data[:4] != b"MFS\x07":
            raise ValueError("unknown shared membership encoding")
        lengths = [int.from_bytes(data[j:j+4], "little") for j in (4, 8, 12)]
        at = 16
        lanes = []
        for n in lengths:
            if n == 0 or n > len(data)-at:
                raise ValueError("invalid membership response length")
            lanes.append(data[at:at+n])
            at += n
        if at != len(data):
            raise ValueError("trailing membership data")
        return lanes
    def join_lanes(lanes):
        return b"MFS\x07" + b"".join(len(x).to_bytes(4, "little") for x in lanes) + b"".join(lanes)
    lanes = member_lanes(first.membership)
    other_lanes = member_lanes(second.membership)
    value, signer_a, signer_b = first.replies
    invalid = directory/"invalid.bin"
    checks = {
        "changed common challenge": replace(first, common=bytes([first.common[0]^1])+first.common[1:]),
        "one nullifier used twice": replace(first, prefix=rewrite(public, 12+48+256, public[12:12+48])),
        "changed FIRO fee": replace(first, prefix=rewrite(public, 4, (fee+1).to_bytes(8, "little"))),
        "changed second refreshed commitment row": replace(first, prefix=next_coefficient(public, 12+48+128)),
        "changed second output commitment row": replace(first, prefix=next_coefficient(public, start_roles+512+4+256+128)),
        "swapped public signer roles": replace(first, prefix=rewrite(public, start_roles,
            public[start_roles+256:start_roles+512]+public[start_roles:start_roles+256])),
        "swapped shared-fold input lanes": replace(first, membership=join_lanes((lanes[1], lanes[0], lanes[2]))),
        "one shared-fold lane from another spend": replace(first, membership=join_lanes((lanes[0], other_lanes[1], lanes[2]))),
        "other proof's membership body": replace(first, membership=second.membership),
        "other proof's value response": replace(first, replies=(second.replies[0], signer_a, signer_b)),
        "other pair's signer response": replace(first, replies=(value, signer_a, second.replies[2])),
        "one signer response twice": replace(first, replies=(value, signer_a, signer_a)),
        "swapped signer responses": replace(first, replies=(value, signer_b, signer_a)),
    }
    for label, candidate in checks.items():
        data = candidate.encode()
        if data == first.encode():
            raise RuntimeError(f"control did not alter the frame: {label}")
        invalid.write_bytes(data)
        invoke(v7, *verify, invalid, reject=label)
    invalid.write_bytes(first.encode()+b"\0")
    invoke(v7, *verify, invalid, reject="trailing proof byte")
    invalid.write_bytes(b"S3T2" + first.encode()[4:])
    invoke(v6, *verify, invalid, reject="v7 body relabeled as v6")
    print(json.dumps({"suite": "S3T3", "v7_pairs_verified": ["AB", "AC"], "wallet_headers": 9,
                      "two_device_intents_reviewed": True, "matching_nullifiers_in_v6_and_v7": all_tags[0],
                      "rejected_controls": rejected}, indent=2))


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit("usage: shielded_v7_controls.py WALLET_V6_TOOL TRANSFER_V7_TOOL TRANSFER_V6_TOOL")
    with tempfile.TemporaryDirectory() as where:
        run(Path(where), *(str(Path(tool).resolve()) for tool in sys.argv[1:]))
