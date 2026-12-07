import unittest
from dataclasses import replace
from linked_value import *

class Test(unittest.TestCase):
    def setUp(self):
        self.s=Suite(rounds=32) # tests only; not a security level
        self.chain=b'c'*32;self.anchor=b'a'*32;self.bloom=b'b'*32
        self.a=123456789;self.b=987654321
        self.ra=self.s.opening();self.rb=self.s.opening();self.rho=self.s.opening()
        self.ring=(Coin(b'pk-a',self.s.value(self.a,self.ra),b'note-a'),Coin(b'pk-b',self.s.value(self.b,self.rb),b'note-b'))
        self.out_r=self.s.opening();self.out=self.a-100
        self.coin=Coin(b'new',self.s.value(self.out,self.out_r),b'new-note')
        self.tx=Spend(self.chain,self.anchor,self.bloom,self.ring,(b'tag-a',),(self.s.selector(2,0,self.rho),),(self.coin,),(),100)
        self.inp=InputOpening(0,self.rho,self.a,self.ra);self.o=OutputOpening(self.out,self.out_r)
    def test_mint(self):
        t=Mint(self.chain,b'f'*32,self.bloom,self.a+self.b+5,self.ring,5)
        p=prove(self.s,t,[],[OutputOpening(self.a,self.ra),OutputOpening(self.b,self.rb)])
        self.assertTrue(verify(self.s,t,p));self.assertFalse(verify(self.s,replace(t,funding_value=t.funding_value+1),p))
        with self.assertRaises(ValueError):prove(self.s,replace(t,funding_value=t.funding_value+1),[],[OutputOpening(self.a,self.ra),OutputOpening(self.b,self.rb)])
    def test_spend(self):
        p=prove(self.s,self.tx,[self.inp],[self.o]);self.assertTrue(verify(self.s,self.tx,p))
        for t in (replace(self.tx,fee=101),replace(self.tx,anchor=b'z'*32),replace(self.tx,chain=b'z'*32),replace(self.tx,bloom_suite=b'z'*32),replace(self.tx,tags=(b'new-tag',)),replace(self.tx,ring=self.ring[::-1]),replace(self.tx,selectors=(self.s.selector(2,1,self.rho),)),replace(self.tx,outputs=(replace(self.coin,note=b'tampered'),)),replace(self.tx,outputs=(replace(self.coin,key=b'tampered'),))):
            self.assertFalse(verify(self.s,t,p))
        for bad in (p[:-1],p+b'\0',bytes((p[0]^1,))+p[1:],p[:-1]+bytes((p[-1]^1,))):self.assertFalse(verify(self.s,self.tx,bad))
    def test_wrong_coin(self):
        # Higher value is committed correctly, but cannot open selector for lower coin.
        o=OutputOpening(self.b-100,self.out_r);c=replace(self.coin,commitment=self.s.value(o.amount,o.randomness));t=replace(self.tx,outputs=(c,))
        with self.assertRaises(ValueError):prove(self.s,t,[InputOpening(1,self.rho,self.b,self.rb)],[o])
        with self.assertRaises(ValueError):prove(self.s,t,[InputOpening(0,self.rho,self.b,self.rb)],[o])
    def test_multi_and_exit(self):
        rb=self.s.opening();D=self.s.selector(2,1,rb);v=self.a+self.b-11-100
        c=replace(self.coin,commitment=self.s.value(v,self.out_r))
        t=replace(self.tx,tags=(b'a',b'b'),selectors=(self.tx.selectors[0],D),outputs=(c,),exits=((100,b'script'),),fee=11)
        p=prove(self.s,t,[self.inp,InputOpening(1,rb,self.b,self.rb)],[OutputOpening(v,self.out_r)])
        self.assertTrue(verify(self.s,t,p));self.assertFalse(verify(self.s,replace(t,exits=((100,b'bad'),)),p))
    def test_bounds(self):
        with self.assertRaises(ValueError):Suite(q=257)
        with self.assertRaises(ValueError):self.s.value(0,self.ra)
        with self.assertRaises(ValueError):self.s.value(self.s.max_money+1,self.ra)
        for v in (1,self.s.max_money):
            c=Coin(b'k',self.s.value(v,self.ra),b'n');t=Mint(self.chain,b'f'*32,self.bloom,v,(c,),0)
            p=prove(self.s,t,[],[OutputOpening(v,self.ra)]);self.assertTrue(verify(self.s,t,p))
    def test_two_selectors_not_onehot(self):
        D=self.s.commit(b'selector',(1,1),self.rho);t=replace(self.tx,selectors=(D,))
        with self.assertRaises(ValueError):prove(self.s,t,[self.inp],[self.o])

if __name__=='__main__':unittest.main()
