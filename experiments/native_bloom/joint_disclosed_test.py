#!/usr/bin/env python3
"""Funded JAL3 public-opening and pre-funded policy regression (test assets)."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def exercise(tool, directory):
    def run(*args, valid=True):
        result = subprocess.run([tool, *args], cwd=directory, capture_output=True, text=True, timeout=120)
        if (result.returncode == 0) != valid:
            raise RuntimeError(f"{args[0]}: unexpected result ({result.returncode}): {result.stderr}")
        return result.stdout.strip()

    digest = os.urandom(32).hex()
    assets = ["FIRO:100000000", "USDC:100000000", "USDT:80000000",
              "FIRO:99000000", "USDC:60000000", "USDC:40000000", "USDT:80000000"]
    pin = run("init-funded3-policy", "policy")
    other = run("init-funded3-policy", "other-policy")
    if len(bytes.fromhex(pin)) != 32 or pin == other:
        raise RuntimeError("invalid policy identity")
    run("init-funded3-policy", "policy", valid=False)
    run("prove-funded3", digest, "st", "proof", "open", "policy")
    run("prove-funded3", digest, "st2", "proof2", "open2", "other-policy")
    run("prove-funded3", digest, "st3", "proof3", "open3", "policy")

    def verify(suffix="", *, ctx=digest, ledger=assets, expected=pin, disclosure=None, valid=True):
        return run("verify-funded3", ctx, "st"+suffix, "proof"+suffix, disclosure or "open"+suffix,
                   *ledger, expected, valid=valid)

    verify()
    verify("2", expected=other)
    verify("3")
    if run("funded3-roster", "st") != pin or run("funded3-roster", "st2") != other:
        raise RuntimeError("proof and pre-funded roster fingerprints disagree")
    if (directory/"open").read_bytes() == (directory/"open3").read_bytes():
        raise RuntimeError("policy reuse reused note blinders")
    verify("2", expected=pin, valid=False)
    verify(expected=other, valid=False)
    verify(ctx=os.urandom(32).hex(), valid=False)
    for i, original in enumerate(assets):
        token, n = original.split(":")
        altered = assets.copy()
        altered[i] = f"{token}:{int(n)+1}"
        verify(ledger=altered, valid=False)
        altered[i] = f"{'FIRO' if token != 'FIRO' else 'USDC'}:{n}"
        verify(ledger=altered, valid=False)
    verify(disclosure="open3", valid=False)
    raw = (directory/"open").read_bytes()
    if len(raw) != 1348:
        raise RuntimeError("unexpected disclosure size")
    for blob in (raw[:-1], raw+b"\x00", b"JDO\x02"+raw[4:], raw[:-1]+bytes([raw[-1]^1])):
        (directory/"badopen").write_bytes(blob)
        verify(disclosure="badopen", valid=False)
    for value in ("ETH:100000000", "FIRO:-1", "FIRO:18446744073709551616", "FIRO:01"):
        verify(ledger=[value]+assets[1:], valid=False)
    run("prove-funded3", "00", "shorttx", "unused", "disclosure", "policy", valid=False)
    # Refusing to overwrite the old proof must also clean up the new first output.
    run("prove-funded3", digest, "should-rollback", "proof", "unused", "policy", valid=False)
    if (directory/"should-rollback").exists():
        raise RuntimeError("partial fixture left after error")
    print("PASS seven external values and types, fresh openings, wrong context, malformed disclosure, and a separately valid but unregistered roster")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: joint_disclosed_test.py JOINT_TOOL")
    with tempfile.TemporaryDirectory() as temp:
        exercise(str(Path(sys.argv[1]).resolve()), Path(temp))
