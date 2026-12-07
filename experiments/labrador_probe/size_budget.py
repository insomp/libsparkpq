#!/usr/bin/env python3
"""Budget based on actual native fixture encoding. No security/size prediction."""
import sys
from pathlib import Path
p=Path(sys.argv[1])
n1,n2,nh,prefix,b1,b2,bh=map(int,p.read_text().splitlines()[0].split())
total=prefix+b1+b2+bh
print("component,coefficients,bits,bytes")
for name,n,b in [("prefix",0,prefix),("z1",n1,b1),("z2",n2,b2),("hints",nh,bh)]:
    print(f"{name},{n},{b},{b/8:.3f}")
print(f"total,0,{total},{(total+7)//8}")
for label,retained in [("replace_z1",prefix+b2+bh),("replace_z1_z2",prefix+bh)]:
    for target in (20*1024,15*1024):
        budget=target*8-retained
        print(f"BUDGET {label} target={target} bytes retained={retained/8:.3f} bytes max_replacement={budget/8:.3f} bytes before bridge/nullifier/metadata")
