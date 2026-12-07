"""Cross-process offline wallet controls. No statistical privacy score is inferred."""
import json
from pathlib import Path
import secrets
import subprocess
import sys
from reference import (ADDRESS_BYTES, NOTE_BYTES, Full, Incoming, Opening, Spending,
                       Tree, check_witness, mint, nf, scan, u)


def subprocess_role(role, data):
    p=subprocess.run([sys.executable,str(Path(__file__).resolve()),role],
                     input=json.dumps(data),text=True,capture_output=True,check=True)
    return json.loads(p.stdout)


def payer():
    data=json.load(sys.stdin)
    addr=bytes.fromhex(data["address"])
    # Save every private input used by this test payer. The provider's optional ikme
    # lets the harness replay encapsulation without special recipient access.
    salt,nonce,coins=secrets.token_bytes(32),secrets.token_bytes(12),secrets.token_bytes(32)
    wire=mint(addr,data["amount"],salt=salt,nonce=nonce,test_coins=coins)
    data.update(salt=salt.hex(),nonce=nonce.hex(),coins=coins.hex(),wire=wire.hex())
    print(json.dumps(data))


def inbox():
    data=json.load(sys.stdin)
    iv=Incoming.load(bytes.fromhex(data["ivk"]))
    out=[]
    for wire in data["wires"]:
        op=scan(iv,bytes.fromhex(wire))
        out.append(None if op is None else op.encode().hex())
    print(json.dumps(out))


def assert_ok(flag,label):
    if not flag: raise ValueError(label)
    print("PASS",label)


def checks():
    chain=secrets.token_bytes(32)
    alice,bob=Spending.generate(chain),Spending.generate(chain)
    a, b = alice.full.incoming.address, bob.full.incoming.address
    fund=lambda address: subprocess_role("payer",dict(address=address.encode().hex(),amount=50000))
    receipts=[fund(a),fund(a),fund(b),fund(b)]
    wires=[bytes.fromhex(r["wire"]) for r in receipts]
    assert_ok(all(len(w)==NOTE_BYTES for w in wires) and len(a.encode())==ADDRESS_BYTES,
              "2 recipients and 4 equal-amount, fixed-length mints from public addresses in separate processes")
    for r,w in zip(receipts,wires):
        again=mint(bytes.fromhex(r["address"]),r["amount"],salt=bytes.fromhex(r["salt"]),
                   nonce=bytes.fromhex(r["nonce"]),test_coins=bytes.fromhex(r["coins"]))
        if w!=again: raise ValueError("payer receipt replay")
    assert_ok(True,"retained payer inputs reproduce every original mint byte for byte")
    fresh=mint(a.encode(),50000)
    assert_ok(scan(alice.full.incoming,fresh).amount==50000,"ordinary provider-generated ML-KEM encapsulation round trip")
    for viewer,match in [(alice.full.incoming,[True,True,False,False]),(bob.full.incoming,[False,False,True,True])]:
        recovered=subprocess_role("inbox",dict(ivk=viewer.export().hex(),wires=[w.hex() for w in wires]))
        assert_ok([v is not None for v in recovered]==match and
                  all(v is None or bytes.fromhex(v)==Opening(50000,bytes.fromhex(r["salt"])).encode()
                      for v,r in zip(recovered,receipts)),"fresh scan-only process recovers exactly intended openings")
    op=scan(alice.full.incoming,wires[0])
    assert_ok(len(alice.full.incoming.export())==1+ADDRESS_BYTES+64 and
              len(alice.full.export())==1+len(alice.full.incoming.export())+32,
              "incoming export contains only public address and decapsulation seed; full export adds nk")
    full=Full.load(alice.full.export())
    txid=secrets.token_bytes(32)
    ids=[u(txid,i) for i in range(4)]
    tree=Tree(chain,[(uid,w[1:49]) for uid,w in zip(ids,wires)])
    nulls=[nf(full.nk,chain,uid) for uid in ids[:2]]
    assert_ok(nulls[0]!=nulls[1] and len(nulls[0])==48,"full view derives distinct 48-byte nullifiers for two payments")
    assert_ok(check_witness(tree.root,nulls[0],alice,ids[0],op,tree.witness(0),49997,3),
              "local secret-witness checker binds ownership, U, commitment, membership, amount and nullifier")
    observed_spent={nulls[0]}
    assert_ok([nf(full.nk,chain,uid) in observed_spent for uid in ids[:2]]==[True,False],
              "full viewer identifies exactly the marked spent output")
    assert_ok(not check_witness(tree.root,nulls[0],bob,ids[0],op,tree.witness(0),49997,3),
              "unrelated recipient fails the local opening relation")
    nexttree=Tree(chain,[(ids[1],wires[1][1:49]),(ids[0],wires[0][1:49])])
    assert_ok(tree.root!=nexttree.root and check_witness(nexttree.root,nulls[0],alice,ids[0],op,nexttree.witness(1),49995,5),
              "same coin and nullifier pass after cover reorder, root and fee change")
    twin=Tree(chain,[(ids[0],wires[0][1:49]),(ids[1],wires[0][1:49])])
    assert_ok(all(check_witness(twin.root,nulls[i],alice,ids[i],op,twin.witness(i),49997,3) for i in range(2)),
              "distinct authenticated ordinals can carry an identical note commitment with distinct nullifiers")
    try:
        Tree(chain,[(ids[0],wires[0][1:49]),(ids[0],wires[1][1:49])])
    except ValueError:
        pass
    else:
        raise ValueError("duplicate mint U")
    assert_ok(True,"ledger fixture rejects duplicate outpoints")
    bad_ask=Spending(full,secrets.token_bytes(32))
    assert_ok(not check_witness(tree.root,nulls[0],bad_ask,ids[0],op,tree.witness(0),49997,3),
              "full-view data and unrelated ask do not open the owner anchor")
    print(f"address_bytes={len(a.encode())} mint_bytes={len(wires[0])} "
          f"incoming_export_bytes={len(alice.full.incoming.export())} full_export_bytes={len(full.export())} "
          f"nullifier_bytes={len(nulls[0])} public_spend_proof=absent")

if __name__=="__main__":
    if len(sys.argv)==1: checks()
    elif sys.argv[1]=="payer": payer()
    elif sys.argv[1]=="inbox": inbox()
    else: raise SystemExit("unknown role")
