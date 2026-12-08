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


def field_sizes(frame):
    # S3T1: fixed public fields contain three input tags/commitments, two
    # session keys, and four SPN1 records with ML-KEM/AES-GCM ciphertexts.
    offset = 4 + 8 + 3*(64+128) + 2*256 + 4*2473
    if frame[:4] != b"S3T1":
        raise ValueError("invalid shielded frame magic")
    result = {}
    for name in ("member_0", "member_1", "member_2", "value", "device_0", "device_1"):
        if name == "value":
            result["common_challenge"] = 32
            offset += 32
        size, = struct.unpack_from("<I", frame, offset)
        result[name] = size
        offset += 4 + size
    if offset != len(frame):
        raise ValueError("invalid field lengths")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--population", type=int, default=1 << 24)
    parser.add_argument("--result", required=True, type=Path)
    args = parser.parse_args()
    wallet = args.bin_dir.resolve() / "sparkpq_shielded_wallet_tool"
    transfer = args.bin_dir.resolve() / "sparkpq_shielded_transfer_tool"
    population = ("--population", args.population)
    data = {"headers": args.population, "wallet_issued_notes": 3,
            "derived_headers": args.population - 3, "pair_columns": 8 * args.population,
            "target_bytes": 20 * 1024}
    if args.result.exists():
        parser.error("result file already exists")

    def run(*argv, timed=None):
        start = time.perf_counter()
        with tempfile.TemporaryFile() as out:
            p = subprocess.Popen([str(x) for x in argv], stdout=out, stderr=out)
            _, status, usage = os.wait4(p.pid, 0)
            p.returncode = os.waitstatus_to_exitcode(status)
            out.seek(0)
            text = out.read().decode().strip()
        if p.returncode:
            raise RuntimeError(f"{argv[1]} failed: {text}")
        if timed:
            data[timed] = {"elapsed_s": time.perf_counter()-start,
                           "peak_rss_kib": usage.ru_maxrss,
                           "cpu_user_s": usage.ru_utime, "cpu_sys_s": usage.ru_stime}
            print(timed, json.dumps(data[timed]), flush=True)
        return text

    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        chain, root, prevout = [f"{x:02x}"*32 for x in (11,22,33)]
        owner, address = tmp/"owner", tmp/"address"
        ledger, outputs = tmp/"ledger", tmp/"outputs"
        ledger.mkdir()
        outputs.mkdir()
        run(wallet, "init", chain, owner, address)
        for asset, amount in enumerate((100_000_000,100_000_000,80_000_000)):
            run(wallet, "issue", chain, address, asset, amount, ledger/f"note-{asset}.bin", tmp/f"iw-{asset}")
        for i, (asset, amount) in enumerate(((0,99_000_000),(1,60_000_000),(1,40_000_000),(2,80_000_000))):
            run(wallet, "pay", chain, address, asset, amount, outputs/f"output-{i}.bin", outputs/f"opening-{i}.bin")
        plan = (chain,root,prevout,1_000_000,owner,0,1,"0,1,2",ledger,outputs,tmp/"draft")
        frame = tmp/"frame"
        intent = run(transfer, "draft", *plan, *population, timed="draft")
        for device in (0,1):
            run(transfer, "approve", owner/f"device-{device}", intent)
        data["sign_output"] = json.loads(run(transfer, "sign", *plan, frame, *population, timed="sign"))
        assert frame.stat().st_size == data["sign_output"]["frame_bytes"]
        public = frame.read_bytes()
        data["frame_sha256"] = hashlib.sha256(public).hexdigest()
        data["field_bytes"] = field_sizes(public)
        assert sum(data["field_bytes"].values()) == data["sign_output"]["proof_body_bytes"]
        verified = run(transfer, "verify", chain, root, prevout, ledger, frame, *population, timed="verify")
        if verified:
            data["verify_output"] = json.loads(verified)
        data["fresh_process_verified"] = True
        args.result.write_text(json.dumps(data, indent=2)+"\n")
        print(json.dumps(data, indent=2),flush=True)


if __name__ == "__main__":
    main()
