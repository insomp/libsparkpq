"""Measure complete frames and exercise reversible framing on an existing proof set."""
import argparse
import csv
from pathlib import Path
import subprocess
import sys
import tempfile


def call(tool,mode,level,m,source,target,*,ok=True):
    result=subprocess.run([tool,mode,str(level),str(m),source,target],capture_output=True)
    if (result.returncode==0)!=ok:
        raise RuntimeError(f"unexpected {mode} result on {source}: {result.stderr!r}")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool",type=Path)
    parser.add_argument("level",type=int)
    parser.add_argument("m",type=int,choices=(131,124))
    parser.add_argument("source",type=Path)
    parser.add_argument("restored",type=Path,help="new directory for public verifier input")
    args=parser.parse_args()
    tool=args.tool.resolve()
    args.restored.mkdir()
    writer=csv.writer(sys.stdout,lineterminator="\n")
    writer.writerow(["frame","k","witness_polys","original_tag_plus_proof_B","compact_tag_plus_proof_B","saved_B"])
    paths=sorted(args.source.glob("*.proof"))
    if not paths: raise RuntimeError("no proof files")
    with tempfile.TemporaryDirectory() as temp:
        work=Path(temp)
        for src in paths:
            original=src.read_bytes()
            compact=work/"compact";restored=args.restored/src.name
            call(tool,"encode",args.level,args.m,src,compact)
            call(tool,"decode",args.level,args.m,compact,restored)
            short=compact.read_bytes()
            if short[:64]!=original[:64] or restored.read_bytes()!=original:
                raise RuntimeError("tag or legacy proof changed")
            writer.writerow([src.name,args.level,args.m,len(original),len(short),len(original)-len(short)])
        # These are encoding failures. Other syntactically valid replacements
        # of public fields are rejected by the external algebraic verifier.
        malformed=[short[:-1],short+b"\0",short[:64]+bytes(4)+short[68:],short[:64],bytes(131137)]
        for i,data in enumerate(malformed):
            src=work/f"bad{i}"
            src.write_bytes(data)
            call(tool,"decode",args.level,args.m,src,work/"rejected",ok=False)
    print(f"checked {len(paths)} round trips and {len(malformed)} invalid frames",file=sys.stderr)


if __name__=="__main__":
    main()
