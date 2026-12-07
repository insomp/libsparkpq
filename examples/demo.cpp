#include <sparkpq/protocol.hpp>
#include <iostream>
int main() {
    using namespace sparkpq;
    // Tiny illustrative numbers, NOT cryptographic parameters.
    const reference::Matrix B({17,1,2,3}, {2,3,5,7,11,13});
    const Bytes s{1,0,1};
    const auto tag = reference::derive_tag(B,s);
    std::cout << "Reference u=B*s mod 17 = [" << tag[0] << ", " << tag[1] << "]\n";
    Id profile_id{}, chain_id{};
    profile_id[0] = 1; chain_id[0] = 2;
    const Profile profile{profile_id, 4, 8, 3, 64, 256, 32768};
    const Engine engine(profile,chain_id);
    const Bytes ring{1,0,0,0,2,0,0,0}, msg{3};
    const auto result = engine.sign({ring},msg,0,s);
    std::cout << "Sign: " << status_name(result.status) << " (expected; no proving backend)\n";
    return result.status == Status::BackendUnavailable && !result.signature ? 0 : 1;
}
