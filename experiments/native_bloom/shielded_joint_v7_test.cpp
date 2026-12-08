#include "shielded_joint_v7.hpp"
#include <algorithm>
#include <iostream>
#include <numeric>

namespace tx = sparkpq::shielded::v7::joint;
namespace hooks = bloom::joint::detail;

static void check(bool value, const char* failure) {
    if (!value) throw std::runtime_error(failure);
}

int main() try {
    bloom::Seed intent{};
    std::iota(intent.begin(), intent.end(), 0);
    tx::Commitments local{};
    for (size_t i=0; i<local.size(); ++i) local[i].fill(uint8_t(i+1));
    // Python hashlib.shake_256 over the ordered domain, intent and slot bytes.
    const bloom::Seed expected{
        0xd1,0x60,0xde,0x1e,0x10,0x1a,0x1a,0xd1,0x3f,0x23,0xa8,0x1a,0x57,0xcf,0x38,0x40,
        0x05,0xfc,0x5a,0x22,0x43,0xe1,0xe9,0xa4,0x17,0x1c,0xe3,0xfb,0x44,0x58,0x06,0x68};
    check(tx::challenge(intent,local)==expected,"wrong shared challenge encoding");
    const tx::Bytes response(expected.begin(),expected.end());
    size_t publications=0;
    auto payment=tx::prove_local(intent,{local[2],local[3]},
        [&](const tx::Terminal& terminal) {
            auto common=terminal(local[0]);
            return tx::Bytes(common.begin(),common.end());
        },
        [&] {
            auto common=hooks::prover_challenge(local[1]);
            return tx::Bytes(common.begin(),common.end());
        },
        [&](const tx::Commitments& actual) {
            check(actual==local,"wrong commitment order");
            ++publications;
        });
    check(publications==1 && payment.member==response && payment.balance==response &&
          payment.common==expected,"failed shared proof round");
    for (size_t device=2; device<4; ++device) {
        auto prove=[&] { return hooks::prover_challenge(local[device]); };
        check(tx::prove_part(device,intent,[&](const auto&){return local;},prove)==expected,
              "device derived a different challenge");
        auto swapped=local;
        std::swap(swapped[2],swapped[3]);
        bool rejected=false;
        try { tx::prove_part(device,intent,[&](const auto&){return swapped;},prove); }
        catch(const std::invalid_argument&) {rejected=true;}
        check(rejected,"device accepted substituted commitment");
    }
    auto verify=[&](const bloom::Seed& base,const tx::Commitments& actual) {
        return tx::verify(base,expected,[&](bloom::Seed& member){member=actual[0]; return true;},
                         [&](size_t slot){return hooks::capture(actual[slot],expected);});
    };
    check(verify(intent,local),"failed to reconstruct challenge");
    for(size_t i=0;i<local.size();++i) {
        auto changed=local;
        changed[i][0]^=1;
        check(!verify(intent,changed),"accepted modified component commitment");
    }
    intent[0]^=1;
    check(!verify(intent,local),"accepted different intent");
    check(!tx::verify(intent,expected,[](auto&){return true;},[](size_t){return true;}),
          "accepted missing component verification");
    std::cout << "PASS four-way shared-fold challenge, device slot binding and verifier reconstruction\n";
} catch(const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
