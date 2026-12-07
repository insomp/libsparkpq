"""Join matched measurements from fixed public statements and actual transmitted frames."""
import csv
import hashlib
from pathlib import Path
import re
import statistics
import sys


def digest(b):
    return hashlib.sha256(b).hexdigest()


def measurements(path, metric, kind):
    matches = re.findall(
        rf"^{kind} world=(\d+) slot=(\d+) [^\n]*?{metric}=([\d.]+)", path.read_text(), re.M)
    result = {(int(world),int(slot)):float(value) for world,slot,value in matches}
    if len(result) != 4:
        raise ValueError(f"missing proof measurements in {path}")
    return result


def rows(path):
    with path.open() as f:
        table = list(csv.DictReader(f))
    if len(table) != 4:
        raise ValueError(f"expected four proofs: {path}")
    return {(int(x['world']),int(x['slot'])): x for x in table}


def main():
    result = Path(sys.argv[1])
    level = int(sys.argv[2])
    manifest = []
    sizes = []
    suites = ("original", "bounded", "adaptive")
    for suite in suites:
        root = result/"frames"/suite
        encoded = rows(result/f"codec-{suite}.csv")
        derived = rows(result/f"derived-{suite}.log")
        timings = measurements(result/f"prove-{suite}.log","prove_pack_ms","proved")
        verify = measurements(result/f"verify-{suite}.log","decode_verify_ms","verified")
        for world in range(2):
            for slot in range(2):
                key = world,slot
                name = f"world{world}-slot{slot}.proof"
                raw = (root/"legacy"/name).read_bytes()
                compact = (root/"codec"/name).read_bytes()
                canonical = (root/"restored"/name).read_bytes()
                original = (result/"frames"/"original"/"legacy"/name).read_bytes()
                e = encoded[key]
                if canonical != raw or raw[:64]!=original[:64] or len(compact)!=int(e["codec_bytes"]):
                    raise ValueError(f"mismatched tag, codec length, or reconstruction for {suite} {name}")
                frame = (root/"derived"/"contextual"/name).read_bytes()
                if (root/"derived"/"compact"/name).read_bytes() != compact:
                    raise ValueError("contextual encoder used a different compact frame")
                d = derived[key]
                if not (int(d["byte_identical"]) == int(d["verified"]) == 1 and
                        int(d["baseline_B"]) == len(raw) and int(d["compact_B"]) == len(compact) and
                        int(d["contextual_B"]) == len(frame) == len(compact)-256 and frame[:64] == raw[:64]):
                    raise ValueError(f"mismatched public reconstruction for {suite} {name}")
                final_size,final_digest,context_time = len(frame),digest(frame),d["contextual_receive_ms"]
                emitted = root/"derived"/"restored"/name
                if emitted.read_bytes()!=raw:
                    raise ValueError("publicly restored canonical frame differs")
                sizes.append((level,64*8**level,64,world,slot,suite,int(e["witness_polys"]),len(original),len(raw),
                              len(compact),final_size,timings[key],verify[key],context_time))
                manifest.append((suite,world,slot,digest(raw),digest(compact),final_digest,digest(canonical)))
    with (result/"comparison.csv").open("w") as f:
        w = csv.writer(f,lineterminator="\n")
        w.writerow(("level","positions","funded_mints","world","slot","relation","witness_polys","same_spend_baseline_B",
                    "relation_legacy_B","relation_compact_B","relation_compact_public_reconstruction_B",
                    "prove_pack_ms","legacy_decode_verify_ms","compact_public_receive_ms"))
        w.writerows(sizes)
    with (result/"hashes.csv").open("w") as f:
        w = csv.writer(f,lineterminator="\n")
        w.writerow(("relation","world","slot","canonical_sha256","compact_sha256","contextual_sha256","restored_sha256"))
        w.writerows(manifest)
    for suite in suites:
        selection = [x for x in sizes if x[5]==suite]
        print(suite,"median legacy",statistics.median(x[8] for x in selection),"compact",statistics.median(x[9] for x in selection),
              "public reconstruction",statistics.median(x[10] for x in selection))

if __name__=="__main__":
    main()
