/*
 * Independent response-shape experiment against pinned LaBRADOR toolkit.
 * Not a BLOOM proof, not a recursive verifier, no claim of security equivalence.
 * Uses public synthetic fixture response coefficients only.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <inttypes.h>
#include <string.h>
#include <time.h>
#include "pack.h"
#include "proofsystem.h"
#include "polx.h"
#include "test_constraints_setup.h"
#include "comkey.h"
#include "malloc.h"
static void check(int v,const char *m){if(!v){fprintf(stderr,"%s\n",m);exit(1);}}
static double now_ms(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return 1000.*t.tv_sec+t.tv_nsec/1e6;}
int main(int argc,char **argv){
    check(argc==4,"usage: probe fixture z1|both zk0|zk1");
    int both=!strcmp(argv[2],"both"),zk=!strcmp(argv[3],"zk1");
    check(both||!strcmp(argv[2],"z1"),"mode");
    check(zk||!strcmp(argv[3],"zk0"),"zk mode");
    FILE *f=fopen(argv[1],"r");check(f!=NULL,"fixture open");
    size_t n[3],prefix,b1,b2,bh;
    check(fscanf(f,"%zu%zu%zu%zu%zu%zu%zu",&n[0],&n[1],&n[2],&prefix,&b1,&b2,&bh)==7,"header");
    for(unsigned i=0;i<3;i++)check(n[i]>0&&n[i]<=65536,"fixture shape");
    unsigned groups=both?4:2;size_t len[4],nn=0;
    for(unsigned g=0;g<groups;g++){len[g]=(n[g/2]+N-1)/N;nn+=len[g];}
    witness wt;statement st;pack_params pp;pack_proof pi;
    witness_init(wt,groups,groups);statement_init(st,groups,groups);
    wt->s[0]=_aligned_calloc(64,nn*sizeof(poly));
    for(unsigned g=0;g<groups;g++){wt->n[g]=st->n[g]=len[g];if(g)wt->s[g]=wt->s[g-1]+len[g-1];}
    uint64_t norms[4]={0};
    for(unsigned block=0;block<3;block++)for(size_t i=0;i<n[block];i++){
        int64_t x;check(fscanf(f,"%" SCNd64,&x)==1&&x>=-8388608&&x<8388608,"coefficient");
        if(block>=groups/2)continue;
        int64_t lo=((x%256)+256)%256;if(lo>=128)lo-=256;
        int64_t hi=(x-lo)/256;
        check(hi>=INT16_MIN&&hi<=INT16_MAX&&lo+256*hi==x,"radix decomposition");
        wt->s[2*block][i/N]->c[i%N]=(int16_t)lo;
        wt->s[2*block+1][i/N]->c[i%N]=(int16_t)hi;
        norms[2*block]+=(uint64_t)(lo*lo);norms[2*block+1]+=(uint64_t)(hi*hi);
    }
    fclose(f);
    // Fixture-only norm budgets: measured digit norms plus 25% margin.
    // These are not protocol-wide norm bounds or a privacy-preserving parameter choice.
    for(unsigned g=0;g<groups;g++){st->normsq[g]=norms[g]+norms[g]/4+1;st->normty[g]=L2APPROX;}
    polxvec sx;polxvec_init(sx,nn,1);polxvec_frompolyvec(sx,wt->s[0],1,nn,1);
    polxvec sq[4];size_t off=0;
    for(unsigned g=0;g<groups;g++){polxvec_setwidths1(sx,off,1,len[g],1.0*st->normsq[g]/(len[g]*N));polxvec_init_subvec2(sq[g],sx,off,1,len[g]);off+=len[g];}
    // Deliberately easier synthetic statement in toolkit's native ring, not BLOOM Q.
    // 21 full polynomial linear equations plus the toolkit's approximate norm checks.
    // No quadratic BLOOM F check, no Fiat-Shamir hash circuit, no hints/CRT bridge.
    uint8_t seed[16]={0x53,0x50,0x51,0x52,0x31};uint64_t nonce=0;
    rqcnstset_free(st->rqcnst);rqcnstset_init(st->rqcnst,21,0);
    st->rqcnst->sparse_nchal=21;st->rqcnst->com_nchal=0;
    for(unsigned i=0;i<21;i++)sparsecnst_sample(st->rqcnst->sparse[i],1,1,0,0,groups,sx,sq,seed,&nonce);
    // Same fixture hash convention as the toolkit's test harness; not a wire transcript.
    memset(st->h,0,sizeof(st->h));
    check(verify(st,wt),"input relation");
    comkey_init(nn);
    size_t estimated_bits=0, input_bits=b1+(both?b2:0);
    double a=now_ms();pack_params_gen(pp,&estimated_bits,st,zk,input_bits);double b=now_ms();
    pack_prove(pi,st,wt,pp);double c=now_ms();check(pack_verify(st,pp,pi),"pack verify");double d=now_ms();
    polxvec delta;polxvec_init(delta,1,1);polxvec_monomial(delta,0,0,1);
    polxvec_add(st->rqcnst->sparse[0]->b,st->rqcnst->sparse[0]->b,delta);
    check(!pack_verify(st,pp,pi),"altered public target accepted");
    polxvec_free(delta);
    // No portable pack_proof wire serializer in this toolkit. Its parameter-size
    // estimate is NOT measured bytes and excludes composition overhead.
    printf("RESULT,%s,%d,%d,%" PRIu64 ",%zu,%zu,%zu,%zu,%zu,%zu,%.3f,%.3f,%.3f,1\n",
       argv[2],zk,N,(uint64_t)PS_Q,nn,pp->np,input_bits,estimated_bits,
       prefix+(both?0:b2)+bh, (prefix+(both?0:b2)+bh+estimated_bits+7)/8,b-a,c-b,d-c);
    pack_proof_free(pi);pack_params_free(pp);statement_free(st);witness_free(wt);polxvec_free(sx);comkey_free();return 0;
}
