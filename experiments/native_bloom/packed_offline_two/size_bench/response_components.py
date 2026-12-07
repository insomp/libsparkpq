"""Measure the four ANH1 response-blob lengths from the public payment ZIP or directory."""
import argparse
import csv
from pathlib import Path
import sys
import zipfile

D=64
TAG=64
MAX_FRAME=131072+TAG
SUITES=("original","bounded","adaptive")


def require(condition, message):
    if not condition:
        raise ValueError(message)


class BitReader:
    def __init__(self, data):
        self.data=data
        self.pos=0

    def get(self, count):
        require(self.pos+count <= 8*len(self.data), "truncated frame")
        start,shift=divmod(self.pos,8)
        n=(count+shift+7)//8
        self.pos+=count
        return (int.from_bytes(self.data[start:start+n],"little")>>shift) & ((1<<count)-1)

    def skip(self, n):
        require(0<=n<=8*len(self.data)-self.pos, "truncated body")
        self.pos+=n

    def rice(self, k):
        q=0
        while self.get(1):
            q+=1
            require(q<=48,"invalid Golomb quotient")
        mag=(q<<k)|self.get(k)
        return -mag if mag and self.get(1) else mag


def split(buf, k, shape):
    require(TAG+4<=len(buf)<=MAX_FRAME,"invalid frame size")
    require(buf[TAG:TAG+4] == b"ANH1","expected tag plus native ANH1 encoding")
    w=BitReader(buf)
    w.skip((TAG+4)*8)
    # ncm=21, HINT_DROP=6, NY=4, NG=4, RP=256 for these three profiles.
    w.skip(21*D*26 + 5*D*32)
    sigma2=337*(shape*D+k+2)
    z3_k=(sigma2.bit_length()-1)//2
    for _ in range(256):
        w.rice(z3_k)
    w.skip((k*D+4*D+4*(D-2)+2*D)*32+32*8)
    prefix_bits=w.pos-512
    streams=[]
    for _ in range(4):
        n=w.get(32)
        require(n<=131072,"invalid Gaussian blob length")
        w.skip(8*n)
        streams.append(n+4) # native uint32 byte-length prefix belongs to this blob
    hint_start=w.pos
    for _ in range(21*D):
        require(-16<=w.rice(1)<=16,"invalid correction hint")
    hints=w.pos-hint_start
    pad=len(buf)*8-w.pos
    require(pad<8 and w.get(pad)==0,"invalid trailing bits")
    z1,z2=sum(streams[:2]),sum(streams[2:])
    require(512+prefix_bits+8*(z1+z2)+hints+pad==len(buf)*8,"accounting mismatch")
    # R8C1 (and its R8T1 context-coded variant) keep the four payload blobs
    # byte-for-byte, each preceded by a canonical base-128 unsigned length.
    payloads=[n-4 for n in streams]
    compact_sizes=[n+max(1,(n.bit_length()+6)//7) for n in payloads]
    cz1,cz2=sum(compact_sizes[:2]),sum(compact_sizes[2:])
    return [len(buf),*streams,z1,z2,z1+z2,cz1,cz2,cz1+cz2,prefix_bits,hints,pad]


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source",type=Path,help="Actions ZIP, or an extracted size-results directory")
    p.add_argument("k",type=int,choices=range(7))
    args=p.parse_args()
    def group(root, read):
        out=csv.writer(sys.stdout,lineterminator="\n")
        out.writerow(("suite","world","slot","m","frame_B","z1_ans_B","z1_literals_B","z2_ans_B","z2_literals_B","z1_B","z2_B","response_total_B","compact_z1_B","compact_z2_B","compact_response_total_B","prefix_including_marker_bits","hint_bits","pad_bits"))
        for suite in SUITES:
            for world in range(2):
                for slot in range(2):
                    fname=f"frames/{suite}/legacy/world{world}-slot{slot}.proof"
                    buf=read(root+fname)
                    m={"original":131,"bounded":124,"adaptive":123+int(255 in buf[:64])}[suite]
                    out.writerow([suite,world,slot,m,*split(buf,args.k,m)])

    if args.source.is_dir():
        def read(path):
            f=args.source/path
            require(f.stat().st_size<=MAX_FRAME,"frame too large")
            return f.read_bytes()
        group("",read)
    else:
        with zipfile.ZipFile(args.source) as z:
            suffix="frames/original/legacy/world0-slot0.proof"
            matches=[p for p in z.namelist() if p.endswith(suffix)]
            require(len(matches)==1,"could not locate a unique measurement set")
            def read(name):
                entry=z.getinfo(name)
                require(entry.file_size<=MAX_FRAME,"oversize frame")
                return z.read(entry)
            group(matches[0][:-len(suffix)],read)


if __name__=="__main__": main()
