"""Crosscheck the C++ Keccak circuit at all four positions with fresh OpenSSL wallet data."""
import argparse
from pathlib import Path
import secrets
import struct
import subprocess
import sys
import tempfile

ap=argparse.ArgumentParser()
ap.add_argument('wallet_dir')
ap.add_argument('clear_checker')
args=ap.parse_args()
sys.path.insert(0,str(Path(args.wallet_dir).resolve()))
from reference import Spending, Tree, h, mint, nf, scan, u

chain=secrets.token_bytes(32)
recipient=Spending.generate(chain)
full=recipient.full
a=full.incoming.address
ids=[u(secrets.token_bytes(32),i) for i in range(4)]
notes=[mint(a.encode(),12345) for _ in ids]
tree=Tree(chain,[(uid,w[1:49]) for uid,w in zip(ids,notes)])
with tempfile.TemporaryDirectory() as d:
    pubfile=Path(d)/'public'
    privfile=Path(d)/'wallet-witness'
    for i,(uid,note) in enumerate(zip(ids,notes)):
        op=scan(full.incoming,note)
        path=tree.witness(i)
        w=recipient.ask+full.nk+a.pk+op.salt+uid+path[0][1]+path[1][1]+bytes([i])
        p=b'\x01'+chain+tree.root+nf(full.nk,chain,uid)+struct.pack('>QQ',12339,6)+h(b'context',b'fixed')
        pubfile.write_bytes(p);privfile.write_bytes(w)
        out=subprocess.check_output([str(Path(args.clear_checker).resolve()),pubfile,privfile],text=True)
        print('position',i,out.strip())
