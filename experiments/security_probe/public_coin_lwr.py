#!/usr/bin/env python3
"""Synthetic research diagnostic for the experimental public-coin gate.

No real transaction, wallet or key access. Input is the fixture exported by
the repository's own deterministic laboratory benchmark. This diagnostic
assumes matched input/output pairs; it does not model how a sender obtains
these associations in an anonymous transaction graph.
"""
import json, math, sys, time
from pathlib import Path
import numpy as np
from fpylll import IntegerMatrix, LLL, CVP, FPLLL

def convolution(a,p):
    d=len(a)
    return np.array([[int(a[(i-j)%d])*(1 if i>=j else -1)%p
                      for j in range(d)] for i in range(d)],dtype=np.int64)

def independent_rows(A,p):
    """Select independent measurement rows via elimination of A transpose."""
    R=A.T.copy()%p
    n,m=R.shape
    piv=[]
    for col in range(m):
        rank=len(piv)
        if rank==n: break
        ix=np.flatnonzero(R[rank:,col])
        if not len(ix):continue
        k=rank+int(ix[0]);R[[rank,k]]=R[[k,rank]]
        R[rank]=R[rank]*pow(int(R[rank,col]),-1,p)%p
        f=R[:,col].copy();f[rank]=0
        R=(R-f[:,None]*R[rank])%p
        piv.append(col)
    return piv

def inverse(A,p):
    n=len(A)
    R=np.column_stack((A,np.eye(n,dtype=np.int64)))%p
    for j in range(n):
        ix=np.flatnonzero(R[j:,j])
        if not len(ix): raise ValueError("singular")
        k=j+int(ix[0]);R[[j,k]]=R[[k,j]]
        R[j]=R[j]*pow(int(R[j,j]),-1,p)%p
        f=R[:,j].copy();f[j]=0
        R=(R-f[:,None]*R[j])%p
    assert np.array_equal(R[:,:n],np.eye(n,dtype=np.int64))
    return R[:,n:]

def center(a,p):return (a+p//2)%p-p//2

def recover(A,y,p,rb):
    """Fit modular intervals using only labelled synthetic observations."""
    n=A.shape[1];m=A.shape[0];bucket=1<<rb
    piv=independent_rows(A,p)
    if len(piv)!=n:return None,{"status":"rank deficient","rank":len(piv)}
    chosen=set(piv);order=piv+[j for j in range(m) if j not in chosen]
    A=A[order];y=y[order]
    low=y*bucket;high=np.minimum(low+bucket-1,p-1)
    assert np.all(low<=high)
    target=(low+high)//2
    inv=inverse(A[:n],p)
    C=A[n:]@inv%p
    # Code lattice: image of A modulo p lifted to Z^m. First n
    # measurements are systematic coordinates. Determinant p^(m-n).
    B=np.zeros((m,m),dtype=np.int64)
    B[:n,:n]=np.eye(n,dtype=np.int64)
    B[:n,n:]=center(C.T,p)
    B[n:,n:]=p*np.eye(m-n,dtype=np.int64)
    def decode(v):
        v=np.array(v,dtype=np.int64)
        k=inv@(v[:n]%p)%p
        if np.array_equal((A@k%p)//bucket,y):return k
        return None
    start=time.monotonic()
    try:
        F=IntegerMatrix.from_matrix(B.tolist())
        LLL.reduction(F,delta=0.99)
        v=CVP.babai(F,target.tolist())
        k=decode(v)
        if k is not None:return k,{"status":"candidate","method":"LLL/Babai","elapsed_s":time.monotonic()-start}
        # Fixed-scale, bounded embedding attempt. No BKZ dependency or
        # heuristic success claim when no matching candidate is found.
        E=np.zeros((m+1,m+1),dtype=np.int64);E[:m,:m]=B
        E[m,:m]=target
        scale=max(1,bucket//2);E[m,m]=scale
        F=IntegerMatrix.from_matrix(E.tolist())
        LLL.reduction(F,delta=0.99)
        for i in range(m+1):
            last=int(F[i,m])
            if abs(last)!=scale:continue
            direction=1 if last>0 else -1
            v=target-np.array([int(F[i,j])*direction for j in range(m)],dtype=np.int64)
            k=decode(v)
            if k is not None:return k,{"status":"candidate","method":"LLL embedding","elapsed_s":time.monotonic()-start}
        return None,{"status":"not recovered","elapsed_s":time.monotonic()-start}
    except (RuntimeError,ValueError,ArithmeticError) as e:
        return None,{"status":"reduction aborted","error":str(e),"elapsed_s":time.monotonic()-start}

def main():
    data=json.loads(Path(sys.argv[1]).read_text())
    p=data["modulus"];d=data["degree"]
    assert p==65437 and d==64
    FPLLL.set_random_seed(123)
    results=[]
    for f in data["profiles"]:
        rb=f["round_bits"];samples=f["samples"]
        assert len(samples)==16 and rb in (4,8,12)
        A=np.vstack([convolution(x["input"],p) for x in samples])
        y=np.array([x["rounded"] for x in samples],dtype=np.int64).reshape(-1)
        expected=np.array(f["expected_lab_key"],dtype=np.int64)
        assert np.array_equal((A@expected%p)//(1<<rb),y)
        for count in (2,3,4,6):
            candidate,info=recover(A[:d*count],y[:d*count],p,rb)
            info.update(round_bits=rb,known_matched_payments=count,scalar_equations=d*count,key_dimension=d)
            info["exact_lab_key_recovered"]=bool(candidate is not None and np.array_equal(candidate,expected))
            info["heldout_matches"]=0
            info["heldout_total"]=len(samples)-count
            if candidate is not None:
                predicted=((A[d*count:]@candidate%p)//(1<<rb)).reshape(-1,d)
                actual=y[d*count:].reshape(-1,d)
                info["heldout_matches"]=int(np.sum(np.all(predicted==actual,axis=1)))
            results.append(info)
            print(json.dumps(info,sort_keys=True),flush=True)
            if info["exact_lab_key_recovered"]:break
    Path(sys.argv[2]).write_text(json.dumps(results,indent=2)+"\n")
    print("Synthetic diagnostics completed; a failed recovery is not evidence of security.",flush=True)
if __name__=="__main__":main()
