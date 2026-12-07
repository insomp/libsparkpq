"""Independent value-proof experiment; NOT BLOOM or production cryptography.

The BLOOM prover must separately prove an opening of the SAME selector D,
with the exact one-hot witness used by its membership proof. This module
alone authorizes no spend. Toy dense SIS-style commitments and Stern-like
binary linear-relation proof; no concrete binding, hiding or QROM claim.
"""
from dataclasses import dataclass
from hashlib import shake_256
from secrets import randbelow, token_bytes
import struct

Q = (1 << 61) - 1
MAX_MONEY = 21_000_000 * 100_000_000
MAX_ITEMS = 16
MAX_RING = 64
H = 48


def enc(xs):
    return b''.join(struct.pack('<Q', x) for x in xs)


def h(domain, *parts, n=H):
    s = shake_256(b'FiroPQ/linked-value/research/v1/' + domain + b'\0')
    for p in parts:
        s.update(struct.pack('<Q', len(p)))
        s.update(p)
    return s.digest(n)


def bits(x, n):
    if not 0 <= x < 1 << n:
        raise ValueError('out of binary range')
    return [(x >> i) & 1 for i in range(n)]


def binary(x, n):
    return len(x) == n and all(v in (0, 1) for v in x)


def matrix(seed, domain, rows, cols, q):
    # Rejection rather than modulo bias; transparent deterministic toy setup.
    out = []
    for i in range(rows):
        row = []
        for j in range(cols):
            k = 0
            while True:
                v = int.from_bytes(h(domain, seed, enc((i,j,k)), n=8), 'little')
                if v < ((1 << 64)//q)*q:
                    row.append(v % q)
                    break
                k += 1
        out.append(tuple(row))
    return tuple(out)


@dataclass(frozen=True)
class Suite:
    # These are deliberately tiny, unreviewed research matrices.
    seed: bytes = b'public research seed only'
    q: int = Q
    max_money: int = MAX_MONEY
    rows: int = 2
    randomness: int = 16
    rounds: int = 256

    def __post_init__(self):
        if not (0 < self.max_money <= MAX_MONEY and
                2*(MAX_ITEMS+1)*self.max_money < self.q <= Q and
                1 <= self.rows <= 8 and 1 <= self.randomness <= 256 and
                1 <= self.rounds <= 256 and isinstance(self.seed, bytes)):
            raise ValueError('unsupported research suite or unsafe integer bound')

    @property
    def width(self): return self.max_money.bit_length()
    @property
    def ident(self):
        return h(b'suite', self.seed, enc((self.q,self.max_money,self.rows,self.randomness,self.rounds)), n=32)
    def matrices(self, kind, width):
        return matrix(self.ident, kind+b'/R', self.rows, self.randomness, self.q), matrix(self.ident, kind+b'/G', self.rows,width,self.q)
    def opening(self): return tuple(randbelow(2) for _ in range(self.randomness))
    def commit(self, kind, msg, randomness):
        if not binary(msg,len(msg)) or not binary(randomness,self.randomness):
            raise ValueError('nonbinary opening')
        a,b = self.matrices(kind,len(msg))
        return tuple((sum(x*y for x,y in zip(ar,randomness))+sum(x*y for x,y in zip(br,msg)))%self.q for ar,br in zip(a,b))
    def value(self, amount, randomness):
        if not 1 <= amount <= self.max_money: raise ValueError('amount range')
        return self.commit(b'amount',bits(amount-1,self.width),randomness)
    def selector(self, ring_size, index, randomness):
        if not 2 <= ring_size <= MAX_RING or not 0 <= index < ring_size: raise ValueError('selector')
        return self.commit(b'selector',tuple(int(i==index) for i in range(ring_size)),randomness)


@dataclass(frozen=True)
class Coin:
    key: bytes
    commitment: tuple
    note: bytes


@dataclass(frozen=True)
class Spend:
    chain: bytes
    anchor: bytes
    bloom_suite: bytes
    ring: tuple     # authenticated ordered (key, commitment, note) records
    tags: tuple
    selectors: tuple
    outputs: tuple
    exits: tuple    # (atomic amount, transparent script)
    fee: int


@dataclass(frozen=True)
class Mint:
    chain: bytes
    funding: bytes  # authenticated funding identifier, host must consume it
    bloom_suite: bytes
    funding_value: int
    outputs: tuple
    fee: int


@dataclass(frozen=True)
class InputOpening:
    index: int
    selector_randomness: tuple
    amount: int
    amount_randomness: tuple


@dataclass(frozen=True)
class OutputOpening:
    amount: int
    randomness: tuple


def frame(*parts): return b''.join(struct.pack('<Q',len(x))+x for x in parts)


def canonical(s, tx):
    def coin(c):
        if not (isinstance(c.key,bytes) and 0<len(c.key)<=1024 and isinstance(c.note,bytes) and 0<len(c.note)<=4096): raise ValueError('coin fields')
        cv(c.commitment)
        return frame(c.key,enc(c.commitment),c.note)
    def cv(c):
        if len(c)!=s.rows or any(not isinstance(x,int) or not 0<=x<s.q for x in c): raise ValueError('noncanonical commitment')
    def coins(cs): return frame(*(coin(c) for c in cs))
    def identifier(x):
        if not isinstance(x,bytes) or len(x)!=32 or not any(x): raise ValueError('identifier')
        return x
    if not 0<=tx.fee<=s.max_money or len(tx.outputs)>MAX_ITEMS: raise ValueError('fee or outputs')
    domain=frame(s.ident,identifier(tx.chain),identifier(tx.bloom_suite))
    if isinstance(tx,Mint):
        if not tx.outputs or not tx.fee<tx.funding_value<=s.max_money: raise ValueError('mint funding')
        return frame(b'mint',domain,identifier(tx.funding),enc((tx.funding_value,tx.fee)),coins(tx.outputs))
    if not isinstance(tx,Spend) or not 2<=len(tx.ring)<=MAX_RING or not 1<=len(tx.tags)<=MAX_ITEMS or len(tx.tags)!=len(tx.selectors) or len(tx.exits)>MAX_ITEMS or not(tx.outputs or tx.exits): raise ValueError('spend shape')
    if len(set(c.key for c in tx.ring))!=len(tx.ring) or len(set(tx.tags))!=len(tx.tags) or any(not isinstance(t,bytes) or not 0<len(t)<=1024 for t in tx.tags): raise ValueError('duplicate keys/tags or invalid tags')
    for c in tx.selectors: cv(c)
    for v,script in tx.exits:
        if not 1<=v<=s.max_money or not isinstance(script,bytes) or not 0<len(script)<=1024: raise ValueError('exit')
    if tx.fee+sum(v for v,_ in tx.exits)>s.max_money: raise ValueError('public total')
    return frame(b'spend',domain,identifier(tx.anchor),coins(tx.ring),frame(*tx.tags),frame(*(enc(c) for c in tx.selectors)),coins(tx.outputs),frame(*(frame(enc((v,)),script) for v,script in tx.exits)),enc((tx.fee,)))


class Relation:
    def __init__(self,s,tx):
        self.s=s; self.context=canonical(s,tx); self.rows=[]; self.rhs=[]; self.n=0
        self.input_fields=[]; self.output_fields=[]
        balance={}
        def amount_fields():
            w=self.alloc(s.width); slack=self.alloc(s.width); r=self.alloc(s.randomness)
            # w = amount-1, slack = max_money-amount. Exact since q > 2^width*2.
            self.row([(i,1<<j) for j,i in enumerate(w)]+[(i,1<<j) for j,i in enumerate(slack)],s.max_money-1)
            return w,slack,r
        def balance_add(w,sign):
            for j,i in enumerate(w): balance[i]=sign*(1<<j)
        if isinstance(tx,Spend):
            for D in tx.selectors:
                e=self.alloc(len(tx.ring)); rho=self.alloc(s.randomness)
                self.row([(i,1) for i in e],1)
                self.commit_rows(b'selector',e,rho,D)
                w,slack,r=amount_fields()
                # Sum e_j*C_j = Com(amount;r), binding hidden selected coin value.
                self.commit_rows(b'amount',w,r,(0,)*s.rows,extra=[[(i,-tx.ring[j].commitment[k]) for j,i in enumerate(e)] for k in range(s.rows)])
                self.input_fields.append((e,rho,w,slack,r)); balance_add(w,1)
        for coin in tx.outputs:
            w,slack,r=amount_fields(); self.commit_rows(b'amount',w,r,coin.commitment); self.output_fields.append((w,slack,r)); balance_add(w,-1)
        if isinstance(tx,Mint):
            # No hidden inputs; negative output bit sum equals -(funding-fee-output_count).
            target=-(tx.funding_value-tx.fee-len(tx.outputs))
        else:
            target=tx.fee+sum(v for v,_ in tx.exits)-len(tx.tags)+len(tx.outputs)
        self.row(list(balance.items()),target)
    def alloc(self,n):
        x=list(range(self.n,self.n+n)); self.n+=n; return x
    def row(self,terms,y):
        d={}
        for i,v in terms: d[i]=(d.get(i,0)+v)%self.s.q
        self.rows.append(tuple(sorted((i,v) for i,v in d.items() if v))); self.rhs.append(y%self.s.q)
    def commit_rows(self,kind,msg,r,C,extra=None):
        a,b=self.s.matrices(kind,len(msg))
        for k,(ar,br) in enumerate(zip(a,b)):
            self.row(list(zip(r,ar))+list(zip(msg,br))+(extra[k] if extra else []),C[k])
    def mul(self,x): return tuple(sum(v*x[i] for i,v in row)%self.s.q for row in self.rows)
    def witness(self,inputs,outputs):
        if len(inputs)!=len(self.input_fields) or len(outputs)!=len(self.output_fields): raise ValueError('opening count')
        x=[0]*self.n
        def put(ids,vs):
            if not binary(vs,len(ids)): raise ValueError('opening shape')
            for i,v in zip(ids,vs):x[i]=v
        def put_amount(w,slack,r,a,randomness):
            if not 1<=a<=self.s.max_money: raise ValueError('amount range')
            put(w,bits(a-1,len(w)));put(slack,bits(self.s.max_money-a,len(slack)));put(r,randomness)
        for (e,rho,w,slack,r),o in zip(self.input_fields,inputs):
            if not 0<=o.index<len(e): raise ValueError('selector index')
            put(e,[int(i==o.index) for i in range(len(e))]);put(rho,o.selector_randomness);put_amount(w,slack,r,o.amount,o.amount_randomness)
        for (w,slack,r),o in zip(self.output_fields,outputs): put_amount(w,slack,r,o.amount,o.randomness)
        if self.mul(x)!=tuple(self.rhs): raise ValueError('witness violates commitment/range/balance relation')
        return tuple(x)


def commit(i,salt,*parts): return h(b'commit',bytes((i,)),salt,*parts)
def perm(x,p): return tuple(x[i] for i in p)
def challenges(context,cs,rounds):
    out=[]; k=0
    while len(out)<rounds:
        out.extend(x%3 for x in h(b'challenge',context,cs,enc((k,)),n=512) if x<255);k+=1
    return out[:rounds]


def prove(s,tx,inputs,outputs):
    rel=Relation(s,tx); a=rel.witness(inputs,outputs); x=a+tuple(1-v for v in a); w=len(x); q=s.q
    cs=[]; openings=[]
    for _ in range(s.rounds):
        p=list(range(w))
        for i in range(w-1,0,-1): j=randbelow(i+1);p[i],p[j]=p[j],p[i]
        p=tuple(p);r=tuple(randbelow(q) for _ in range(w));t=tuple((a+b)%q for a,b in zip(r,x));salts=tuple(token_bytes(H) for _ in range(3))
        cs.extend((commit(0,salts[0],enc(p),enc(rel.mul(r))),commit(1,salts[1],enc(perm(r,p))),commit(2,salts[2],enc(perm(t,p)))))
        openings.append((p,r,t,salts))
    head=b''.join(cs); body=[]
    for c,(p,r,t,salts) in zip(challenges(rel.context,head,s.rounds),openings):
        if c<2:body.extend((salts[0],salts[c+1],enc(p),enc(r if c==0 else t)))
        else:body.extend((salts[1],salts[2],enc(perm(r,p)),enc(perm(x,p))))
    return head+b''.join(body)


def verify(s,tx,proof):
    try:
        rel=Relation(s,tx);w=2*rel.n;q=s.q
        if not isinstance(proof,bytes) or len(proof)!=s.rounds*(5*H+16*w):return False
        head=proof[:s.rounds*3*H];off=len(head)
        for i,c in enumerate(challenges(rel.context,head,s.rounds)):
            c0,c1,c2=(head[(i*3+j)*H:(i*3+j+1)*H] for j in range(3));sa,sb=proof[off:off+H],proof[off+H:off+2*H];off+=2*H
            a=struct.unpack_from('<'+'Q'*w,proof,off);off+=8*w;b=struct.unpack_from('<'+'Q'*w,proof,off);off+=8*w
            if c<2:
                if sorted(a)!=list(range(w)) or any(v>=q for v in b):return False
                z=rel.mul(b)
                if c==1:z=tuple((v-y)%q for v,y in zip(z,rel.rhs))
                if c0!=commit(0,sa,enc(a),enc(z)) or (c1 if c==0 else c2)!=commit(c+1,sb,enc(perm(b,a))):return False
            else:
                if any(v>=q for v in a) or not binary(b,w) or sum(b)!=rel.n:return False
                if c1!=commit(1,sa,enc(a)) or c2!=commit(2,sb,enc(tuple((x+y)%q for x,y in zip(a,b)))):return False
        return off==len(proof)
    except (ValueError,TypeError,AttributeError,OverflowError,struct.error):return False
