"""Executable privacy-relation reference. No public ZK proof is generated."""
from dataclasses import dataclass
import ctypes as ct
import hashlib
from pathlib import Path
import secrets
import struct
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


LIB = ct.CDLL(str(Path(__file__).resolve().with_name("provider.so")))
P = ct.c_void_p
for name, args in {"kem_public": [P,P], "kem_encap": [P,P,P,P], "kem_decap": [P,P,P],
                   "kmac48": [P,P,ct.c_size_t,P]}.items():
    fn = getattr(LIB, name)
    fn.argtypes, fn.restype = args, ct.c_int
V = b"\x01"
ADDRESS_BYTES = 1+32+48+1184
NOTE_BYTES = 1+48+1088+12+40+16


def exact(data, n):
    if not isinstance(data, bytes) or len(data) != n:
        raise ValueError(f"expected {n} bytes")
    return data


def frame(*parts):
    return b"".join(len(data).to_bytes(4,"big")+data for data in parts)


def h(label, *parts):
    return hashlib.sha3_384(frame(b"SparkPQ/independent/v1", label, *parts)).digest()


def kem_public(seed):
    out = ct.create_string_buffer(1184)
    if LIB.kem_public(exact(seed,64),out)!=1:
        raise ValueError("ML-KEM public key")
    return out.raw


def encapsulate(pub, test_coins=None):
    enc, shared = ct.create_string_buffer(1088), ct.create_string_buffer(32)
    if LIB.kem_encap(exact(pub,1184), None if test_coins is None else exact(test_coins,32),enc,shared)!=1:
        raise ValueError("ML-KEM encapsulation")
    return enc.raw, shared.raw


def decapsulate(seed,enc):
    shared = ct.create_string_buffer(32)
    if LIB.kem_decap(exact(seed,64),exact(enc,1088),shared)!=1:
        raise ValueError("ML-KEM decapsulation")
    return shared.raw


def nf(key, chain, outpoint):
    msg = frame(exact(chain,32),exact(outpoint,36))
    out = ct.create_string_buffer(48)
    if LIB.kmac48(exact(key,32),msg,len(msg),out)!=1:
        raise ValueError("KMAC256")
    return out.raw


@dataclass(frozen=True)
class Address:
    chain: bytes
    anchor: bytes
    pk: bytes

    def encode(self):
        return V+exact(self.chain,32)+exact(self.anchor,48)+exact(self.pk,1184)

    @classmethod
    def decode(cls, raw):
        exact(raw, ADDRESS_BYTES)
        if raw[:1] != V: raise ValueError("address version")
        return cls(raw[1:33],raw[33:81],raw[81:])


@dataclass(frozen=True)
class Incoming:
    address: Address
    dec_seed: bytes

    def export(self):
        return b"I"+self.address.encode()+exact(self.dec_seed,64)

    @classmethod
    def load(cls,raw):
        exact(raw,1+ADDRESS_BYTES+64)
        if raw[:1] != b"I": raise ValueError("incoming view role")
        a=Address.decode(raw[1:1+ADDRESS_BYTES]); seed=raw[-64:]
        if kem_public(seed)!=a.pk: raise ValueError("KEM address binding")
        return cls(a,seed)


@dataclass(frozen=True)
class Full:
    incoming: Incoming
    nk: bytes

    def export(self):
        return b"F"+self.incoming.export()+exact(self.nk,32)

    @classmethod
    def load(cls,raw):
        exact(raw,2+ADDRESS_BYTES+64+32)
        if raw[:1] != b"F": raise ValueError("full view role")
        return cls(Incoming.load(raw[1:-32]),raw[-32:])


@dataclass(frozen=True)
class Spending:
    full: Full
    ask: bytes

    @classmethod
    def generate(cls,chain):
        ask, nk, seed = secrets.token_bytes(32), secrets.token_bytes(32), secrets.token_bytes(64)
        pub = kem_public(seed)
        a = Address(chain,h(b"anchor",chain,pub,ask,nk),pub)
        return cls(Full(Incoming(a,seed),nk),ask)


@dataclass(frozen=True)
class Opening:
    amount: int
    salt: bytes

    def encode(self):
        if not 0 < self.amount < 2**63: raise ValueError("amount")
        return struct.pack(">Q",self.amount)+exact(self.salt,32)


def commit(address,opening):
    return h(b"note",address.encode(),opening.encode())


def aad(chain,commitment,kem):
    return frame(b"SparkPQ/note-AEAD/v1",chain,commitment,kem)


def mint(public_address, amount, *, salt=None, nonce=None, test_coins=None):
    a=Address.decode(public_address)
    opening=Opening(amount,secrets.token_bytes(32) if salt is None else exact(salt,32))
    c=commit(a,opening)
    kem,ss=encapsulate(a.pk,test_coins)
    nonce=secrets.token_bytes(12) if nonce is None else exact(nonce,12)
    ad=aad(a.chain,c,kem)
    key=h(b"note-key",ss,ad)[:32]
    body=AESGCM(key).encrypt(nonce,opening.encode(),ad)
    return V+c+kem+nonce+body


def scan(incoming,wire):
    exact(wire,NOTE_BYTES)
    if wire[:1] != V: return None
    a=incoming.address; c,kem,nonce,body=wire[1:49],wire[49:1137],wire[1137:1149],wire[1149:]
    ad=aad(a.chain,c,kem)
    key=h(b"note-key",decapsulate(incoming.dec_seed,kem),ad)[:32]
    try: plain=AESGCM(key).decrypt(nonce,body,ad)
    except InvalidTag: return None
    value,=struct.unpack(">Q",plain[:8])
    if not 0<value<2**63: return None
    opening=Opening(value,plain[8:])
    return opening if secrets.compare_digest(commit(a,opening),c) else None


def u(txid,ordinal):
    return exact(txid,32)+struct.pack(">I",ordinal)


class Tree:
    """Ledger fixture. Reject repeated outpoints and authenticate (U,C) together."""
    def __init__(self,chain,records):
        if not records or len(records)&(len(records)-1): raise ValueError("tree shape")
        self.chain=exact(chain,32)
        self.records=tuple(records)
        if len({uid for uid,_ in records})!=len(records): raise ValueError("duplicate outpoint")
        self.levels=[[h(b"leaf",chain,exact(uid,36),exact(c,48)) for uid,c in records]]
        while len(self.levels[-1])>1:
            cur=self.levels[-1]
            self.levels.append([h(b"node",cur[i],cur[i+1]) for i in range(0,len(cur),2)])

    @property
    def root(self): return self.levels[-1][0]

    def witness(self,index):
        if not 0 <= index < len(self.records): raise ValueError("index")
        witness=[]
        for row in self.levels[:-1]:
            witness.append((index%2,row[index^1]))
            index//=2
        return witness


def check_witness(expected_root, expected_nf, recipient, uid, opening, path, withdrawal, fee):
    """Local relation check with secret witness. This is not a transferable spend verifier."""
    full=recipient.full
    a=full.incoming.address
    if h(b"anchor",a.chain,a.pk,exact(recipient.ask,32),exact(full.nk,32))!=a.anchor: return False
    if not (0<=fee<2**63 and 0<withdrawal<2**63 and withdrawal+fee==opening.amount): return False
    cur=h(b"leaf",a.chain,exact(uid,36),commit(a,opening))
    for side,sibling in path:
        exact(sibling,48)
        if side not in (0,1): return False
        cur=h(b"node",sibling,cur) if side==1 else h(b"node",cur,sibling)
    return cur==expected_root and secrets.compare_digest(nf(full.nk,a.chain,uid),expected_nf)
