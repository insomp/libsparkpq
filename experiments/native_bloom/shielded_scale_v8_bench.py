"""Measure a funded single-asset 2-of-3 payment with one input and two outputs."""
import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import tempfile
import time

from shielded_scale_v6_bench import binary_hashes


@dataclass(frozen=True)
class Payment:
    symbol: str
    asset: int
    decimals: int
    funded: int
    sent: int
    fee: int
    signers: tuple

    @property
    def change(self):
        return self.funded - self.sent - self.fee


CASES = {
    "FIRO": Payment("FIRO", 0, 8, 123456789, 120000037, 1000000, (0, 1)),
    "USDC": Payment("test USDC", 1, 6, 234567891, 234567000, 317, (0, 2)),
    "USDT": Payment("test USDT", 2, 6, 7000013, 6123456, 347, (1, 2)),
}
TARGET_BYTES = 20 * 1024
CHALLENGE_BYTES = 32
NOTE_BYTES = 2447


def measure(name, metrics, command):
    start = time.perf_counter()
    with tempfile.TemporaryFile() as output:
        with subprocess.Popen([str(x) for x in command], stdout=output, stderr=output) as child:
            _, status, usage = os.wait4(child.pid, 0)
            child.returncode = os.waitstatus_to_exitcode(status)
            elapsed = time.perf_counter() - start
            output.seek(0)
            text = output.read().decode().strip()
            if child.returncode != 0:
                raise RuntimeError(f"{command[1]} failed ({child.returncode}): {text}")
    if name is not None:
        metrics[name] = {"elapsed_s": elapsed, "peak_rss_kib": usage.ru_maxrss,
                         "cpu_user_s": usage.ru_utime, "cpu_sys_s": usage.ru_stime}
        print(name, json.dumps(metrics[name]), flush=True)
    return text


def packet_sizes(frame, notes, payment, stats, inspected):
    if frame[:4] != b"S1T8" or frame[4] != payment.asset or struct.unpack_from("<Q", frame, 5)[0] != payment.fee:
        raise ValueError("unexpected suite or public fee in payment frame")
    if inspected["fee_asset"] != payment.asset or inspected["fee"] != payment.fee or len(inspected["tags"]) != 1:
        raise ValueError("decoded fee policy or number of nullifiers changed")
    offset = 4 + 1 + 8 + 48 + 256 + 2 * 256
    for note in notes:
        if len(note) != NOTE_BYTES or frame[offset:offset+len(note)] != note:
            raise ValueError("output note differs from signed payment")
        offset += len(note)
    prefix_bytes = offset
    fields = {}
    for field in ("membership", "value", "device_0", "device_1"):
        if field == "value":
            fields["common_challenge"] = CHALLENGE_BYTES
            offset += CHALLENGE_BYTES
        size, = struct.unpack_from("<I", frame, offset)
        offset += 4
        if size == 0 or offset + size > len(frame):
            raise ValueError(f"invalid {field} length")
        fields[field] = size
        offset += size
    body = sum(fields.values())
    proof = len(frame) - prefix_bytes
    if offset != len(frame) or proof != body + 16:
        raise ValueError("unused bytes or incorrect proof framing")
    expected = {"frame_bytes": len(frame), "proof_body_bytes": body,
                "membership_body_bytes": fields["membership"], "value_body_bytes": fields["value"],
                "approval_body_bytes": fields["device_0"] + fields["device_1"]}
    if any(stats.get(k) != v for k, v in expected.items()) or stats.get("joint_attempts", 0) < 1:
        raise ValueError("prover metrics disagree with independent serialization parser")
    return {"field_bytes": fields, "proof_body_bytes": body, "proof_length_prefix_bytes": 16,
            "serialized_proof_bytes": proof, "public_prefix_bytes": prefix_bytes, "frame_bytes": len(frame),
            "serialized_proof_over_target_bytes": proof - TARGET_BYTES}


def benchmark(tools, payment, population):
    wallet, transfer = tools
    hashes = binary_hashes(tools)
    chain, root, prevout = [f"{x:02x}" * 32 for x in (11, 22, 33)]
    metrics = {}

    def run(*command, timed=None):
        return measure(timed, metrics, command)

    with tempfile.TemporaryDirectory(prefix="v8-benchmark-public-") as public:
        public = Path(public)
        ledger, frame = public/"ledger", public/"frame"
        ledger.mkdir()
        with tempfile.TemporaryDirectory(prefix="v8-benchmark-private-") as private_name:
            private = Path(private_name)
            sender, recipient = private/"sender", private/"recipient"
            sender_address, recipient_default, receive = private/"sender.bin", private/"recipient.bin", private/"child.bin"
            outputs = private/"outputs"
            outputs.mkdir()
            run(wallet, "init", chain, sender, sender_address)
            run(wallet, "init", chain, recipient, recipient_default)
            run(wallet, "address", chain, recipient, 7, receive)
            funded_note = ledger/"note-0.bin"
            run(wallet, "issue", chain, sender_address, payment.asset, payment.funded, funded_note, private/"issuance.opening")
            run(wallet, "verify-issuance", chain, funded_note, payment.asset, payment.funded)
            recipients = ((receive, recipient, 7, payment.sent), (sender_address, sender, 0, payment.change))
            output_notes = []
            for i, (address, _, _, amount) in enumerate(recipients):
                note = outputs/f"output-{i}.bin"
                run(wallet, "pay", chain, address, payment.asset, amount, note, outputs/f"opening-{i}.bin")
                output_notes.append(note.read_bytes())
            plan = (chain, root, prevout, payment.asset, payment.fee, sender, *payment.signers,
                    0, ledger, outputs, private/"draft")
            cover = ("--population", population)
            intent = run(transfer, "draft", *plan, *cover, timed="draft")
            for signer in payment.signers:
                run(transfer, "approve", sender/f"device-{signer}", intent)
            stats = json.loads(run(transfer, "sign", *plan, frame, *cover, timed="sign"))
            wire = frame.read_bytes()
            inspected = json.loads(run(transfer, "inspect", frame))
            sizes = packet_sizes(wire, output_notes, payment, stats, inspected)
            recovered = []
            for i, (_, wallet_dir, issued_index, amount) in enumerate(recipients):
                receipt = json.loads(run(wallet, "open", chain, wallet_dir, outputs/f"output-{i}.bin",
                                         private/f"recovered-{i}"))
                if receipt != {"address_index": issued_index, "asset": payment.asset, "amount": amount}:
                    raise ValueError("wrong recovered asset, amount or diversified address")
                recovered.append(receipt)

        if private.exists() or list(ledger.iterdir()) != [funded_note]:
            raise RuntimeError("unexpected retained signing state or public ledger inputs")
        verification = json.loads(run(transfer, "verify", chain, root, prevout, ledger, frame, *cover, timed="verify"))
        if verification["verify_ms"] <= 0 or verification["population_ms"] <= 0:
            raise ValueError("missing fresh-process verifier timings")
        has_stream = int(population > 8)
        if verification["first_passes"] != has_stream or verification["first_columns"] != has_stream * 8 * population:
            raise ValueError("fresh verifier did not traverse the exact membership population")
        if stats["first_passes"] < has_stream or stats["first_columns"] != 8 * population * stats["first_passes"]:
            raise ValueError("prover did not report the complete membership population on every first pass")
        note_hash = hashlib.sha256(funded_note.read_bytes()).hexdigest()
    if hashes != binary_hashes(tools):
        raise RuntimeError("benchmark executable changed during trial")
    cpu = next((line.partition(":")[2].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                if line.startswith("model name")), platform.machine())
    return {
        "suite": "S1T8", "asset": payment.symbol, "asset_id": payment.asset, "decimals": payment.decimals,
        "input_notes": 1, "output_notes": 2, "inputs_atoms": [payment.funded],
        "outputs_atoms": [payment.sent, payment.change], "fee_asset_id": payment.asset, "fee_atoms": payment.fee,
        "signer_slots": list(payment.signers), "headers": population, "wallet_issued_notes": 1,
        "derived_headers": population - 1, "pair_columns": 8 * population, "population_workers": 4,
        "target_bytes": TARGET_BYTES, **sizes, "metrics": metrics, "sign_output": stats,
        "verify_output": verification, "fresh_process_verified": True, "recovered_outputs": recovered,
        "funded_note_sha256": note_hash, "frame_sha256": hashlib.sha256(wire).hexdigest(),
        "binary_sha256": hashes, "machine": {"cpu": cpu, "kernel": platform.release(), "arch": platform.machine(),
                                            "cpu_affinity": sorted(os.sched_getaffinity(0))},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--population", type=int, default=2**24,
                        help="number of distinct wallet and synthetic headers")
    parser.add_argument("--asset", choices=CASES, required=True)
    parser.add_argument("--result", type=Path, required=True, help="new trial JSON file")
    args = parser.parse_args()
    if args.population not in [8**i for i in range(1, 9)]:
        parser.error("population must be a power of eight from 8 through 2^24")
    if args.result.exists() or not args.result.parent.is_dir():
        parser.error("result must name a new file in an existing directory")
    tools = [args.bin_dir.resolve()/name for name in ("sparkpq_shielded_wallet_v6_tool",
                                                      "sparkpq_shielded_transfer_v8_tool")]
    result = benchmark(tools, CASES[args.asset], args.population)
    with args.result.open("x") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    print(f"{result['asset']} at {args.population}: {result['serialized_proof_bytes']} serialized proof bytes", flush=True)


if __name__ == "__main__":
    main()
