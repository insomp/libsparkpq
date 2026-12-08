#include "shielded_wallet.hpp"
#include <algorithm>
#include <iostream>
#include <stdexcept>

namespace n=sparkpq::native_bloom;
namespace w=n::wallet;
namespace v=sparkpq::shielded::values;
void check(bool x,const char* reason){if(!x)throw std::runtime_error(reason);}
int main()try{
    const n::Seed chain{17};n::OfflineSuite suite(w::shielded_wallet_domain(chain));
    w::OfflineWallet alice(w::new_root(),chain,suite),bob(w::new_root(),chain,suite);
    n::threshold::Policy roles;
    for(auto& role:roles)role=suite.master(w::new_root()).pk;
    w::ThresholdAddress recipient{bob.address(),roles};
    for(uint8_t asset=0;asset<3;++asset){
        auto original=w::fresh_shielded_opening(asset,42+asset);
        auto coin=w::shielded_pay(suite,chain,recipient,original);
        auto wire=w::encode_shielded_note(coin);
        check(wire.size()==w::shielded_note_bytes,"fixed note width");
        auto copy=w::decode_shielded_note(wire);
        auto receipt=w::shielded_recover(suite,bob,roles,copy);
        check(receipt && receipt->opening.asset==asset && receipt->opening.amount==original.amount &&
              receipt->opening.blind==original.blind,"recover exact transferable typed value opening");
        check(suite.public_key(receipt->tracking)==copy.coin.key,"recovered spend key");
        for(size_t i=0;i<3;++i)
            check(suite.diversify(roles[i],receipt->masks[i])==coin.roles[i],"recovered per-note role mask");
        check(!w::shielded_recover(suite,alice,roles,coin),"wrong wallet opened");
        const auto second=w::shielded_pay(suite,chain,recipient,w::fresh_shielded_opening(asset,original.amount));
        check(coin.coin.key!=second.coin.key && coin.roles[0]!=second.roles[0] &&
              coin.coin.commitment!=second.coin.commitment && coin.coin.note!=second.coin.note,"reused offline address link");
        // Bind ciphertext, complete native record, recipient descriptor and all role slots.
        for(size_t off: {size_t(0),size_t(1088),size_t(1100),coin.coin.note.size()-1}){
            auto bad=coin;bad.coin.note[off]^=1;
            check(!w::shielded_recover(suite,bob,roles,bad),"changed encrypted receipt opened");
        }
        auto bad=coin;bad.coin.commitment[0]=(bad.coin.commitment[0]+1)%bloom::P;
        check(!w::shielded_recover(suite,bob,roles,bad),"changed typed commitment opened");
        bad=coin;bad.coin.key=second.coin.key;
        check(!w::shielded_recover(suite,bob,roles,bad),"changed one-time owner opened");
        bad=coin;std::swap(bad.roles[0],bad.roles[1]);
        check(!w::shielded_recover(suite,bob,roles,bad),"changed roster opened");
        auto other=roles;std::swap(other[0],other[1]);
        check(!w::shielded_recover(suite,bob,other,coin),"different descriptor opened");
        bool rejected=false;wire.push_back(0);
        try{(void)w::decode_shielded_note(wire);}catch(const std::exception&){rejected=true;}
        check(rejected,"note framing");
    }
    std::cout<<"PASS offline ML-KEM typed openings, distinct recipients and funds, ownership, role masks, tamper controls\n";
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
