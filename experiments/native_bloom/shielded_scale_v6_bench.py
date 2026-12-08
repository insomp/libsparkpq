"""Make fresh offline notes, sign the shielded three-asset frame, then independently verify it."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import time


def field_sizes(frame, output_notes, version=6):
    # The public prefix carries three 48-byte rounded tags and two-row
    # refreshed commitments, two role keys and four serialized output notes.
    offset = 4 + 8 + 3*(48+256) + 2*256
    if len(output_notes) != 4 or frame[:4] != {6: b"S3T2", 7: b"S3T3"}[version]:
        raise ValueError("invalid shielded frame magic")
    for note in output_notes:
        if frame[offset:offset+len(note)] != note:
            raise ValueError("serialized frame output differs from the wallet record")
        offset += len(note)
    result = {}
    members = ("member_0", "member_1", "member_2") if version == 6 else ("shared_membership",)
    for name in (*members, "value", "device_0", "device_1"):
        if name == "value":
            result["common_challenge"] = 32
            offset += 32
        size, = struct.unpack_from("<I", frame, offset)
        if size == 0 or size > len(frame) - offset - 4:
            raise ValueError(f"invalid {name} field length")
        result[name] = size
        offset += 4 + size
    if offset != len(frame):
        raise ValueError("invalid field lengths")
    return result


def binary_hashes(tools):
    hashes = {}
    for tool in tools:
        content = tool.read_bytes()
        if not content:
            raise ValueError(f"empty executable: {tool}")
        hashes[tool.name] = hashlib.sha256(content).hexdigest()
    return hashes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--population", type=int, default=1 << 24)
    parser.add_argument("--result", required=True, type=Path)
    parser.add_argument("--proof-version", type=int, choices=(6, 7), default=6,
                        help="select the separate-membership or shared-fold transfer proof")
    parser.add_argument("--funding-atoms", type=int, nargs=3, metavar=("FIRO", "USDC", "USDT"),
                        help="positive input amounts in atomic units; omission reproduces the historical wallet fixture")
    parser.add_argument("--native-fee-atoms", type=int, default=1_000_000)
    parser.add_argument("--usdc-change-atoms", type=int, help="USDC returned to the sender (default: 40 percent)")
    args = parser.parse_args()
    if args.proof_version == 7 and args.funding_atoms is None:
        args.funding_atoms = [123456789, 123456789, 7000013]
    funding = args.funding_atoms or [100_000_000, 100_000_000, 80_000_000]
    if any(amount <= 0 or amount >= 2**64 for amount in funding):
        parser.error("each issuance must be positive and fit in a uint64")
    change = funding[1]*2//5 if args.usdc_change_atoms is None else args.usdc_change_atoms
    fee = args.native_fee_atoms
    if not 0 <= fee <= funding[0] or not 0 <= change <= funding[1]:
        parser.error("the native fee and USDC change must fit their respective input balances")
    output_terms = [(0, funding[0]-fee), (1, funding[1]-change), (1, change), (2, funding[2])]
    wallet = args.bin_dir.resolve() / "sparkpq_shielded_wallet_v6_tool"
    transfer = args.bin_dir.resolve() / f"sparkpq_shielded_transfer_v{args.proof_version}_tool"
    population = ("--population", args.population)
    data = {"suite": "S3T3" if args.proof_version == 7 else "S3T2",
            "membership_rows": 16, "Hc_rows": 8, "population_workers": 4,
            "headers": args.population, "wallet_issued_notes": 3,
            "derived_headers": args.population - 3, "pair_columns": 8 * args.population,
            "target_bytes": 20 * 1024}
    data["amounts"] = {"asset_order": ["FIRO", "test USDC", "test USDT"], "decimals": [8, 6, 6],
                      "input_atoms": funding, "native_fee_atoms": fee,
                      "output_asset_ids": [asset for asset, _ in output_terms],
                      "output_atoms": [amount for _, amount in output_terms]}
    if args.result.exists():
        parser.error("result file already exists")
    data["binary_sha256"] = binary_hashes((wallet, transfer))

    def run(*argv, timed=None, expected_error=None):
        start = time.perf_counter()
        with tempfile.TemporaryFile() as out:
            p = subprocess.Popen([str(x) for x in argv], stdout=out, stderr=out)
            _, status, usage = os.wait4(p.pid, 0)
            p.returncode = os.waitstatus_to_exitcode(status)
            out.seek(0)
            text = out.read().decode().strip()
        if expected_error is not None:
            if p.returncode != 1 or text != expected_error:
                raise RuntimeError(f"{argv[1]} returned {p.returncode}: {text}")
            return text
        if p.returncode:
            raise RuntimeError(f"{argv[1]} failed: {text}")
        if timed:
            data[timed] = {"elapsed_s": time.perf_counter()-start,
                           "peak_rss_kib": usage.ru_maxrss,
                           "cpu_user_s": usage.ru_utime, "cpu_sys_s": usage.ru_stime}
            print(timed, json.dumps(data[timed]), flush=True)
        return text

    chain, root, prevout = [f"{x:02x}"*32 for x in (11,22,33)]
    with tempfile.TemporaryDirectory() as public_directory:
        ledger = Path(public_directory)/"ledger"
        frame = Path(public_directory)/"frame"
        ledger.mkdir()
        # All signing state expires before the independent verifier is started.
        with tempfile.TemporaryDirectory() as private_directory:
            tmp = Path(private_directory)
            owner, address = tmp/"owner", tmp/"address"
            outputs = tmp/"outputs"
            outputs.mkdir()
            run(wallet, "init", chain, owner, address)
            destinations = [address]*4
            if args.funding_atoms is not None:
                recipient, primary, child = tmp/"recipient", tmp/"recipient.addr", tmp/"recipient-7.addr"
                run(wallet, "init", chain, recipient, primary)
                run(wallet, "address", chain, recipient, 7, child)
                destinations = [primary, child, address, primary]
                data["issuance_checks"] = []
            for asset, amount in enumerate(funding):
                note = ledger/f"note-{asset}.bin"
                run(wallet, "issue", chain, address, asset, amount, note, tmp/f"iw-{asset}")
                if args.funding_atoms is not None:
                    run(wallet, "verify-issuance", chain, note, asset, amount)
                    wrong = amount+1 if amount < 2**64-1 else amount-1
                    reason = run(wallet, "verify-issuance", chain, note, asset, wrong,
                                 expected_error="bootstrap commitment mismatch")
                    data["issuance_checks"].append({"asset_id": asset, "verified_atoms": amount,
                                                    "rejected_atoms": wrong, "reason": reason})
            for i, (asset, amount) in enumerate(output_terms):
                run(wallet, "pay", chain, destinations[i], asset, amount,
                    outputs/f"output-{i}.bin", outputs/f"opening-{i}.bin")
            plan = (chain,root,prevout,fee,owner,0,1,"0,1,2",ledger,outputs,tmp/"draft")
            intent = run(transfer, "draft", *plan, *population, timed="draft")
            for device in (0,1):
                run(transfer, "approve", owner/f"device-{device}", intent)
            data["sign_output"] = json.loads(run(transfer, "sign", *plan, frame, *population, timed="sign"))
            if frame.stat().st_size != data["sign_output"]["frame_bytes"]:
                raise ValueError("serialized frame size differs from prover report")
            public = frame.read_bytes()
            data["frame_sha256"] = hashlib.sha256(public).hexdigest()
            output_notes = [(outputs/f"output-{i}.bin").read_bytes() for i in range(4)]
            data["field_bytes"] = field_sizes(public, output_notes, args.proof_version)
            proof = sum(data["field_bytes"].values())
            if proof != data["sign_output"]["proof_body_bytes"]:
                raise ValueError("proof field sizes differ from prover report")
            data["proof_over_target_bytes"] = proof - data["target_bytes"]
            data["frame_over_target_bytes"] = len(public) - data["target_bytes"]
            if args.proof_version == 7:
                public_prefix = 4 + 8 + 3*(48+256) + 2*256 + sum(map(len, output_notes))
                serialized_proof = len(public) - public_prefix
                if serialized_proof != proof + 4*4:
                    raise ValueError("invalid shared proof framing")
                data["serialized_proof_bytes"] = serialized_proof
                data["serialized_proof_over_target_bytes"] = serialized_proof - data["target_bytes"]
            if args.funding_atoms is not None:
                data["recovered_outputs"] = []
                for i, (asset, amount) in enumerate(output_terms):
                    account = owner if i == 2 else recipient
                    receipt = json.loads(run(wallet, "open", chain, account,
                                             outputs/f"output-{i}.bin", tmp/f"recovered-{i}"))
                    expected = {"address_index": 7 if i == 1 else 0, "asset": asset, "amount": amount}
                    if receipt != expected:
                        raise ValueError(f"unexpected recovered output {i}: {receipt}")
                    data["recovered_outputs"].append({"wallet": "sender" if i == 2 else "recipient", **receipt})
        verified = run(transfer, "verify", chain, root, prevout, ledger, frame, *population, timed="verify")
        data["verify_output"] = json.loads(verified)
        if args.proof_version == 7:
            depth = (args.population.bit_length() - 4) // 3
            expected = {"shared_first_passes": int(depth > 0), "shared_fold_levels": depth,
                        "shared_first_columns": 8 * args.population if depth else 0}
            for key, value in expected.items():
                if data["verify_output"].get(key) != value:
                    raise ValueError(f"shared verifier counter {key} must be {value}")
        data["fresh_process_verified"] = True
        if data["binary_sha256"] != binary_hashes((wallet, transfer)):
            raise RuntimeError("benchmark executable changed during the run")
        with args.result.open("x") as result:
            result.write(json.dumps(data, indent=2)+"\n")
        print(json.dumps(data, indent=2),flush=True)


if __name__ == "__main__":
    main()
