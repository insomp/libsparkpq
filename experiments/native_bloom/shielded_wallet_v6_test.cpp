#include "shielded_wallet_v6.hpp"
#include "shielded_member_v6.hpp"
#include <algorithm>
#include <iostream>
#include <limits>
#include <stdexcept>

namespace v=sparkpq::shielded::v6;
namespace w=v::wallet;
namespace n=sparkpq::native_bloom;
void check(bool ok,const char* what){if(!ok)throw std::runtime_error(what);}
int main()try {
    n::Seed chain{17},root{64};n::OfflineSuite suite(w::shielded_wallet_domain(chain));
    n::threshold::Policy roles;
    for(size_t j=0;j<3;++j)roles[j]=suite.master(n::Seed{uint8_t(70+j)}).pk;
    auto keys=w::derive(suite,chain,root,roles),other=w::derive(suite,chain,n::Seed{99},roles);
    keys.view.incoming.issued={0,w::address_limit-1};
    auto gap=w::pay(suite,w::address(suite,keys.view.incoming,7),1,19);
    check(!w::scan(suite,keys.view.incoming,gap.note),"unissued address credited");
    // Exercise the full bitmap branch without performing thousands of KEM operations.
    auto many=keys.view.incoming;
    many.issued.clear();
    for(uint32_t i=0;i<110000;i+=2)many.issued.push_back(i);
    check(w::decode_view(w::encode_view(many)).incoming.issued==many.issued,"dense issuance export");
    auto iv=w::decode_view(w::encode_view(keys.view.incoming));
    auto full=w::decode_view(w::encode_view(keys.view.incoming,&keys.view.nk));
    check(!iv.nk && full.nk==keys.view.nk,"incoming and full view-key tiers");
    auto first=w::address(suite,iv.incoming,0),last=w::address(suite,iv.incoming,w::address_limit-1);
    check(first.d!=last.d && first.t!=last.t && first.Q!=last.Q,"diversified owner and Kyber keys");
    for(size_t j=0;j<3;++j)check(first.roles[j]!=last.roles[j] && first.roles[j]!=roles[j],
                                   "stable signer role exposed in descriptor");
    check(w::encode_address(first)==w::encode_address(w::decode_address(w::encode_address(first))),"descriptor codec");
    try{(void)w::address(suite,iv.incoming,w::address_limit);throw std::runtime_error("address cap ignored");}
    catch(const std::invalid_argument&){}
    std::array<n::Coeffs,3> bootstrap_owners{};
    const std::array<uint64_t,3> variable_amounts{1,100'000'001,std::numeric_limits<uint64_t>::max()};
    for(uint8_t i=0;i<3;++i){
        const auto& address=i==1 ? last:first;
        auto sent=w::pay(suite,address,i,40+i,false,{'a','b'});
        auto repeated=w::pay(suite,address,i,40+i);
        check(sent.opening.blind!=repeated.opening.blind && sent.note.coin.key!=repeated.note.coin.key &&
                sent.note.coin.commitment!=repeated.note.coin.commitment,"fresh shared note blinding");
        auto wire=w::encode_shielded_note(sent.note);
        check(wire.size()==2447,"v6 note width");
        auto note=w::decode_shielded_note(wire);
        auto received=w::scan(suite,iv.incoming,note);
        check(received && received->index==(i==1 ? w::address_limit-1 :0) && received->memo==v::Bytes({'a','b'}),
              "single incoming view key failed diversified receipt or memo");
        check(w::encode_shielded_opening(sent.opening)==w::encode_shielded_opening(received->opening),
              "opening mismatch");
        auto q=v::owner::master_image(suite,keys.spending,keys.view.nk);
        auto qi=v::owner::address_image(suite,q,received->delta);
        check(qi==address.Q && v::owner::note_image(suite,qi,received->opening.blind)==note.coin.key,
              "recovered ownership witness");
        for(size_t j=0;j<3;++j){
            auto role=suite.diversify(roles[j],received->address_masks[j]);
            check(role==address.roles[j] && suite.diversify(role,received->masks[j])==note.roles[j],
                  "recovered address and note masks");
        }
        auto fv_receipt=w::scan(suite,full.incoming,note);
        check(fv_receipt && v::member::tag(suite,note,*full.nk)==v::member::tag(suite,note,keys.view.nk),
              "full viewer spent-tag reconstruction");
        auto bo=w::pay(suite,first,i,i==2 ? 80'000'000 : 100'000'000,true);
        check(bo.opening.blind==w::bootstrap_blind(chain,bo.note,i) && w::scan(suite,iv.incoming,bo.note),
              "publicly authenticated issuance blinding");
        check(w::verify_bootstrap_note(chain,bo.note,i,bo.opening.amount),"historical issuance amount");
        bootstrap_owners[i]=bo.note.coin.key;
        const auto amount=variable_amounts[i];
        const auto variable=w::pay(suite,address,i,amount,true);
        const auto issued=w::decode_shielded_note(w::encode_shielded_note(variable.note));
        const auto receipt=w::scan(suite,iv.incoming,issued);
        check(receipt && receipt->opening.asset==i && receipt->opening.amount==amount &&
              receipt->opening.blind==variable.opening.blind,"variable issuance receipt");
        check(w::verify_bootstrap_note(chain,issued,i,amount),"variable issuance public commitment");
        const auto different=amount==1 ? amount+1 : amount-1;
        check(!w::verify_bootstrap_note(chain,issued,i,different) &&
              !w::verify_bootstrap_note(chain,issued,(i+1)%3,amount) &&
              !w::verify_bootstrap_note(n::Seed{23},issued,i,amount),"wrong public issuance terms");
        for(size_t row=0;row<v::values::commitment_rows;++row){
            auto changed=issued;
            changed.coin.commitment[row*bloom::D]=(changed.coin.commitment[row*bloom::D]+1)%bloom::P;
            check(!w::verify_bootstrap_note(chain,changed,i,amount),"changed public issuance row");
        }
        check(!w::verify_bootstrap_note(chain,note,i,sent.opening.amount),"ordinary payment used as public issuance");
        check(!w::verify_bootstrap_note(chain,issued,i,0) && !w::verify_bootstrap_note(chain,issued,3,amount),
              "invalid public issuance amount or asset");
        check(!w::scan(suite,other.view.incoming,note),"wrong shared z accepted");
        for(size_t offset : {size_t(0),w::kem_bytes,w::kem_bytes+1,note.coin.note.size()-1}){
            auto broken=note;broken.coin.note[offset]^=1;
            check(!w::scan(suite,iv.incoming,broken),"damaged receipt accepted");
        }
        for(size_t j=0;j<2;++j){
            auto broken=note;broken.coin.commitment[j*bloom::D]^=1;
            check(!w::scan(suite,iv.incoming,broken),"modified commitment row accepted");
        }
        auto changed=note;changed.coin.key[0]^=1;
        check(!w::scan(suite,iv.incoming,changed),"modified owner accepted");
    }
    check(bootstrap_owners[0]!=bootstrap_owners[1] && bootstrap_owners[2]!=bootstrap_owners[0] &&
          bootstrap_owners[1]!=bootstrap_owners[2],"linkable bootstrap owner keys");
    try{(void)w::pay(suite,first,0,0,true);throw std::runtime_error("zero issuance accepted");}
    catch(const std::invalid_argument&){}
    auto zero=w::pay(suite,first,0,0);
    check(w::scan(suite,iv.incoming,zero.note).has_value(),"zero ordinary transfer output");
    std::cout<<"PASS diversified v6 two-view-tier receipts and spend witnesses\n";
    return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
