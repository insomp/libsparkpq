#!/usr/bin/env python3
"""IID-uniform scalar LWE surrogate dual-GSA screen. NOT actual security."""
import math,csv,sys
q=65437
def delta(beta):
    return ((math.pi*beta)**(1/beta)*beta/(2*math.pi*math.e))**(1/(2*(beta-1)))
def screen(n,rb):
    sigma=math.sqrt(((1<<rb)**2-1)/12)
    best=None
    for b in range(40,1201,8):
        logd=math.log(delta(b))
        for m in range(max(n+64,b),min(8192,4*n)+1,64):
            loglength=(m-1)*logd+n*math.log(q)/m
            if loglength>math.log(q)+8:continue
            l=math.exp(loglength)
            sample_log2=4*math.pi**2*sigma**2*l*l/q**2/math.log(2)
            score=.265*b+max(0,sample_log2)
            if best is None or score<best[0]:
                best=(score,b,m,sample_log2,.292*b,.265*b)
    return sigma,best
w=csv.writer(sys.stdout)
w.writerow(["rank","nominal_dimension","round_bits","uniform_noise_sigma","screen_beta","screen_m","surrogate_log2_samples","core_svp_classical_bits","core_svp_quantum_bits","illustrative_total_quantum_exponent","warning"])
for rank in (1,8,12,16):
    for rb in (8,12):
        sig,best=screen(rank*64,rb)
        if best is None:
            w.writerow([rank,rank*64,rb,sig,"","","","","","","no usable screened point"])
            continue
        score,b,m,sl,c,qc=best
        w.writerow([rank,rank*64,rb,round(sig,4),b,m,round(sl,3),round(c,3),round(qc,3),round(score,3),"NOT actual key security; iid uniform proxy only"])
