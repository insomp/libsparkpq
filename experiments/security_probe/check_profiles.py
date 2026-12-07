#!/usr/bin/env python3
"""Synthetic fixture-only security checks. No real wallets, keys or blockchain access."""
import json, math, sys, time
from pathlib import Path
import numpy as np
from fpylll import IntegerMatrix, LLL, BKZ, FPLLL

def matrix(polys,p):
    """Exact flattened negacyclic convolution, one row block per ring row."""
    d=len(polys[0][0])
    return np.array([[int(a[(i-j)%d])*(1 if i>=j else -1)%p
        for a in row for j in range(d)] for row in polys for i in range(d)], dtype=np.int64)

def flat(x): return np.array(x,dtype=np.int64).reshape(-1)
def center(x,p): return (x+p//2)%p-p//2
def norm(x): return sum(int(v)**2 for v in x)
def rref(A,b,p):
    M=np.column_stack((A.copy(),b.copy()))%p
    rows,n=A.shape; piv=[]; rank=0
    for j in range(n):
        ix=np.flatnonzero(M[rank:,j])
        if not len(ix):continue
        i=rank+int(ix[0]); M[[rank,i]]=M[[i,rank]]
        M[rank]=(M[rank]*pow(int(M[rank,j]),-1,p))%p
        fac=M[:,j].copy();fac[rank]=0
        M=(M-fac[:,None]*M[rank])%p
        piv.append(j);rank+=1
        if rank==rows:break
    if np.any(M[rank:,-1]):raise ValueError("inconsistent equation")
    return M[:rank],piv

def homogeneous_basis(A,p):
    rows,n=A.shape; R,piv=rref(A,np.zeros(rows,dtype=np.int64),p)
    free=[j for j in range(n) if j not in piv]
    basis=[]
    for j in piv:
        v=np.zeros(n,dtype=np.int64);v[j]=p;basis.append(v)
    for j in free:
        v=np.zeros(n,dtype=np.int64);v[j]=1;v[piv]=center(-R[:,j],p);basis.append(v)
    B=np.array(basis,dtype=np.int64)
    assert not np.any((A@B.T)%p)
    return B,piv

def gh(p,rank,n):
    return math.exp((rank*math.log(p)+math.lgamma(n/2+1))/n)/math.sqrt(math.pi)

def public_recovery(A,y,p,target_norm):
    """Affine lattice embedding; only public A,y and declared norm enter."""
    n=A.shape[1]; B,piv=homogeneous_basis(A,p)
    R,piv2=rref(A,y,p);assert piv==piv2
    x=np.zeros(n,dtype=np.int64);x[piv]=center(R[:,-1],p)
    assert not np.any((A@x-y)%p)
    # Embedding scale near the public norm. The extra column is checked exactly.
    scale=max(1,math.isqrt(target_norm))
    L=np.zeros((n+1,n+1),dtype=np.int64);L[:n,:n]=B;L[n,:n]=x;L[n,n]=scale
    F=IntegerMatrix.from_matrix(L.tolist())
    start=time.monotonic()
    for beta in (0,20,30,40):
        if beta==0: LLL.reduction(F)
        else: BKZ.reduction(F,BKZ.Param(block_size=beta,max_loops=2,max_time=45))
        for i in range(F.nrows):
            last=int(F[i,n])
            if abs(last)!=scale:continue
            v=np.array([int(F[i,j])*(1 if last>0 else -1) for j in range(n)],dtype=np.int64)
            if not np.any((A@v-y)%p) and norm(v)==target_norm:
                return {"method":"LLL" if not beta else f"BKZ-{beta}","elapsed_s":time.monotonic()-start,"candidate":v.tolist()}
        if time.monotonic()-start>90:break
    return {"method":"not recovered","elapsed_s":time.monotonic()-start}

def sis_probe(A,p,bound):
    """Find short kernel vector for the RELAXED norm-ball collision condition.
    A kernel vector <= 2B alone does not prove an exact-shell commitment collision."""
    B,piv=homogeneous_basis(A,p); F=IntegerMatrix.from_matrix(B.tolist())
    start=time.monotonic();LLL.reduction(F)
    best=min((np.array([int(F[i,j]) for j in range(F.ncols)],dtype=np.int64) for i in range(F.nrows)), key=norm)
    assert norm(best)>0 and not np.any((A@best)%p)
    return {"rank":len(piv),"columns":A.shape[1],"short_kernel_norm2":norm(best),
            "within_relaxed_difference_bound":norm(best)<=bound,"difference_bound2":bound,
            "gaussian_heuristic":gh(p,len(piv),A.shape[1]),"elapsed_s":time.monotonic()-start}

def main():
    data=json.loads(Path(sys.argv[1]).read_text());results=[]
    FPLLL.set_random_seed(1)
    for f in data:
        p=f["p"];A=matrix(f["A_rec"],p);B=matrix(f["B_rec"],p)
        y=flat(f["recipient_address"]);t=flat(f["tag"]);mask=flat(f["known_sender_mask"])
        expected=flat(f["expected_lab_secret"])
        assert np.array_equal(A@expected%p,y)
        # Sender knows mask. Remove its contribution from the linear tag.
        u=(t-matrix(f["B_mask"],p)@mask)%p
        assert np.array_equal(B@expected%p,u)
        J=np.vstack((A,B));v=np.concatenate((y,u))
        R,piv=rref(J,v,p)
        recovered=None
        if len(piv)==J.shape[1]:
            recovered=np.zeros(J.shape[1],dtype=np.int64)
            recovered[piv]=center(R[:,-1],p)
            assert np.array_equal(J@recovered%p,v)
        eq=bool(recovered is not None and np.array_equal(recovered,expected))
        print(f'{f["profile"]}: combined rank={len(piv)}/{J.shape[1]}, exact recipient recovery={eq}',flush=True)
        # Separately attempt public-address-only recovery. Expected secret is
        # used exclusively after the candidate was recovered, to score it.
        public=public_recovery(A,y,p,f["recipient_norm2"])
        candidate=public.pop("candidate",None)
        public["exact_recovery"]=candidate is not None and candidate==expected.tolist()
        public["valid_norm_and_address_candidate"]=candidate is not None
        print(f'{f["profile"]}: public-only {public}',flush=True)
        H=matrix([f["H"][2]],p)
        sis=sis_probe(H,p,4*f["blind_norm2"])
        print(f'{f["profile"]}: commitment kernel {sis}',flush=True)
        results.append({"profile":f["profile"],"recipient_columns":J.shape[1],
                        "sender_combined_rank":len(piv),"sender_exact_recovery":eq,
                        "public_only":public,"commitment_sis":sis})
    Path(sys.argv[2]).write_text(json.dumps(results,indent=2)+"\n")
    print("Security diagnostics completed; success is NOT a security certification.")
if __name__=="__main__":main()
