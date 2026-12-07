"""Reconstruct the external four-note root and exact spend statement using public fields only."""
import argparse
import hashlib
import json
from pathlib import Path
import struct


def frame(*parts):
    return b"".join(struct.pack(">I", len(x)) + x for x in parts)


def digest(label, *parts):
    return hashlib.sha3_384(frame(b"SparkPQ/independent/v1", label, *parts)).digest()


def decode_hex(s, width):
    data = bytes.fromhex(s)
    if len(data) != width or data.hex() != s:
        raise ValueError("noncanonical hexadecimal field")
    return data


def encode_u64(v):
    if type(v) is not int or not 0 <= v < 2**63:
        raise ValueError("amount not in range")
    return struct.pack(">Q", v)


def public_inputs(fixture):
    if fixture["suite"] != "SparkPQ/independent/v1/public-withdrawal/depth2":
        raise ValueError("incorrect suite")
    chain = decode_hex(fixture["chain"], 32)
    records = [(decode_hex(r["outpoint"], 36), decode_hex(r["commitment"], 48))
               for r in fixture["mint_records"]]
    if len(records) != 4 or len({r[0] for r in records}) != 4:
        raise ValueError("expected four distinct outpoints")
    leaves = [digest(b"leaf", chain, u, c) for u, c in records]
    root = digest(b"node", digest(b"node", *leaves[:2]), digest(b"node", *leaves[2:]))
    if decode_hex(fixture["expected_root"], 48) != root:
        raise ValueError("wrong external ledger root")
    amount, fee = fixture["withdrawal"], fixture["fee"]
    if amount <= 0 or amount + fee >= 2**63:
        raise ValueError("out-of-range withdrawal")
    dest = decode_hex(fixture["destination"], 32)
    # A reproducible external transaction context with a public, synthetic destination.
    context = digest(b"withdrawal-intent", chain, dest, encode_u64(amount), encode_u64(fee))
    nullifier = decode_hex(fixture["nullifier"], 48)
    statement = b"\x01" + chain + root + nullifier + encode_u64(amount) + encode_u64(fee) + context
    if len(statement) != 193:
        raise ValueError("public input length")
    return statement


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("metadata", type=Path)
    p.add_argument("statement", type=Path)
    args = p.parse_args()
    statement = public_inputs(json.loads(args.metadata.read_text()))
    if args.statement.read_bytes() != statement:
        raise SystemExit("public statement differs from the ledger and payment intent")
    print("public ledger root, nullifier and transaction intent match (4 records, 193 statement bytes)")
