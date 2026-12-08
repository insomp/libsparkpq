#include "threshold_recovery.hpp"
#include <openssl/crypto.h>
#include <algorithm>
#include <iostream>
#include <stdexcept>

namespace nb=sparkpq::native_bloom;
namespace tw=nb::wallet;

namespace {
void check(bool value,const char* what){
    if(!value) throw std::runtime_error(what);
}
nb::Bytes key_bytes(const nb::Coeffs& key){
    nb::Bytes result;
    for(uint16_t x:key){result.push_back(uint8_t(x));result.push_back(uint8_t(x>>8));}
    return result;
}
void check_public_fields(const nb::threshold::FundedCoin& coin,const tw::ThresholdAddress& address){
    for(const auto& pk:address.roster){
        const auto raw=key_bytes(pk);
        check(pk!=coin.coin.key &&
              std::find(coin.roles.begin(),coin.roles.end(),pk)==coin.roles.end(),"raw signer key in public record");
        check(std::search(coin.coin.note.begin(),coin.coin.note.end(),raw.begin(),raw.end())==coin.coin.note.end(),
              "raw signer key in envelope");
    }
    const auto tracking=key_bytes(address.tracking.master_public);
    for(const auto* raw:{&tracking,&address.tracking.kem_key}){
        check(std::search(coin.coin.note.begin(),coin.coin.note.end(),raw->begin(),raw->end())==coin.coin.note.end(),
              "raw recipient key in envelope");
    }
}
}

int main() try {
    const auto chain=tw::new_root(), receiver=tw::new_root();
    const nb::OfflineSuite suite(tw::new_root());
    nb::threshold::Policy roster;
    for(auto& public_key:roster) public_key=suite.master(tw::new_root()).pk;

    tw::ThresholdAddress address;
    {
        tw::OfflineWallet setup(receiver,chain,suite);
        address=tw::decode_threshold_address(tw::encode_threshold_address({setup.address(),roster}));
    }
    const auto one=tw::pay_threshold(suite,chain,address,12345);
    const auto two=tw::pay_threshold(suite,chain,address,67890);
    check_public_fields(one.funded,address);
    check_public_fields(two.funded,address);
    check(one.funded.coin.key!=two.funded.coin.key,"fresh tracking keys");
    for(size_t i=0;i<roster.size();++i){
        check(one.funded.roles[i]!=two.funded.roles[i],"fresh masked role keys");
        check(std::find(roster.begin(),roster.end(),one.funded.roles[i])==roster.end(),"no raw policy key");
    }
    tw::OfflineWallet wallet(receiver,chain,suite);
    auto view=wallet.view();
    auto scan=tw::scan_threshold(suite,view,roster,two.funded);
    check(scan&&scan->opening.amount==67890,"scan with view authority");
    auto a=tw::recover_threshold(suite,wallet,roster,one.funded);
    auto b=tw::recover_threshold(suite,wallet,roster,two.funded);
    check(a && b && a->owner.opening.amount==12345 && b->owner.opening.amount==67890,"offline recovery");
    check(suite.tag(a->owner.secret)!=suite.tag(b->owner.secret),"different coin tags");
    for(size_t i=0;i<roster.size();++i){
        check(suite.diversify(roster[i],a->masks[i])==one.funded.roles[i],"role mask recovery");
        check(a->masks[i]!=b->masks[i],"fresh role masks");
    }

    auto fail=[&](const auto& coin){
        check(!tw::scan_threshold(suite,view,roster,coin),"accepted modified view receipt");
        check(!tw::recover_threshold(suite,wallet,roster,coin),"accepted modified ownership receipt");
    };
    auto changed=one.funded;
    std::swap(changed.roles[0],changed.roles[1]);fail(changed);
    changed=one.funded;changed.roles[2]=two.funded.roles[2];fail(changed);
    changed=one.funded;changed.coin.note=two.funded.coin.note;fail(changed);
    changed=one.funded;changed.coin.note.back()^=1;fail(changed);
    changed=one.funded;changed.coin.key=two.funded.coin.key;fail(changed);
    changed=one.funded;changed.coin.commitment=two.funded.coin.commitment;fail(changed);
    changed=one.funded;changed.coin.note[0]=2;fail(changed);
    auto other=roster;std::swap(other[0],other[1]);
    check(!tw::recover_threshold(suite,wallet,other,one.funded),"accepted wrong address policy");
    tw::OfflineWallet outsider(tw::new_root(),chain,suite);
    check(!tw::recover_threshold(suite,outsider,roster,one.funded),"accepted wrong wallet");
    check(!wallet.recover(one.funded.coin),"accepted threshold envelope on legacy wallet path");
    auto legacy=tw::pay_offline(suite,chain,address.tracking,27);
    check(wallet.recover(legacy.coin).has_value(),"legacy recovery failed");
    changed=one.funded;changed.coin=legacy.coin;fail(changed);
    auto roster_dup=address;roster_dup.roster[1]=roster_dup.roster[0];
    bool invalid=false;
    try{(void)tw::encode_threshold_address(roster_dup);}catch(const std::exception&){invalid=true;}
    check(invalid,"accepted duplicate policy keys");
    {
        auto shares=tw::backup_tracking(suite,address,receiver);
        auto another_ceremony=tw::backup_tracking(suite,address,receiver);
        for(size_t first=0;first<3;++first) for(size_t second=0;second<3;++second){
            if(first==second) continue;
            auto restored=tw::recover_tracking(suite,address,shares[first],shares[second]);
            check(bool(restored),"failed to restore tracking wallet from two independent shares");
            auto recovered=tw::recover_threshold(suite,*restored,roster,one.funded);
            check(recovered && suite.tag(recovered->owner.secret)==suite.tag(a->owner.secret),
                  "restored pair disagrees on funded coin tag");
        }
        nb::Seed restored_root=tw::new_root();
        const auto reject=[&](const tw::ThresholdAddress& claimed,
                              const tw::TrackingShare& first,const tw::TrackingShare& second){
            restored_root.fill(0xa5);
            check(!tw::recover_tracking_root(suite,claimed,first,second,restored_root),"invalid share set accepted");
            check(restored_root==nb::Seed{},"failed restoration retained secret bytes");
        };
        reject(address,shares[0],shares[0]);
        reject(address,shares[1],another_ceremony[2]);
        shares[1].value[11]^=1;reject(address,shares[0],shares[1]);shares[1].value[11]^=1;
        shares[1].binding[0]^=1;reject(address,shares[0],shares[1]);shares[1].binding[0]^=1;
        shares[1].slot=0;reject(address,shares[0],shares[1]);shares[1].slot=2;
        auto other_descriptor=address;std::swap(other_descriptor.roster[0],other_descriptor.roster[1]);
        reject(other_descriptor,shares[0],shares[1]);
        other_descriptor=address;other_descriptor.tracking=outsider.address();
        reject(other_descriptor,shares[0],shares[1]);
        check(tw::recover_tracking_root(suite,address,shares[1],shares[2],restored_root) &&
              restored_root==receiver,"export did not reproduce the tracking seed");
        OPENSSL_cleanse(restored_root.data(),restored_root.size());
        bool wrong_seed=false;
        try{(void)tw::backup_tracking(suite,address,tw::new_root());}
        catch(const std::exception&){wrong_seed=true;}
        check(wrong_seed,"backup accepted a seed for another address");
    }
    std::cout<<"PASS all tracking recovery pairs, stable coin tag and invalid backup controls\n";
    std::cout<<"PASS ML-KEM offline threshold address, independent masking, recovery, legacy separation and modified receipts\n";
    return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}
