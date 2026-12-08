#pragma once
#include "joint_challenge.hpp"

namespace sparkpq::shielded::v7::joint {
using bloom::Seed;
using Bytes = std::vector<uint8_t>;
// Shared membership (all three lanes), typed balance, first device, second device.
using Commitments = std::array<Seed, 4>;
using Terminal = bloom::joint::detail::Terminal;
using Exchange = std::function<Commitments(const Seed&)>;

inline Seed challenge(const Seed& intent, const Commitments& commitments) {
    constexpr std::string_view label = "SparkPQ/shielded/v7/shared-fold/terminal";
    Bytes frame(label.begin(), label.end());
    frame.insert(frame.end(), intent.begin(), intent.end());
    for (size_t slot = 0; slot < commitments.size(); ++slot) {
        frame.push_back(static_cast<uint8_t>(slot));
        frame.insert(frame.end(), commitments[slot].begin(), commitments[slot].end());
    }
    Seed common{};
    bloom::Shake256(frame).squeeze(common);
    return common;
}

// Each device recomputes the challenge and checks its contribution in its
// assigned slot. A retry after this exchange must abandon all four openings.
template<class Prove>
auto prove_part(size_t slot, const Seed& intent, const Exchange& exchange, Prove prove) {
    if (slot == 0 || slot >= Commitments{}.size() || !exchange)
        throw std::invalid_argument("invalid shared-fold balance or signer slot");
    return bloom::joint::detail::prove_with_challenge([&](const Seed& local) {
        const auto all = exchange(local);
        if (all[slot] != local)
            throw std::invalid_argument("local precommitment missing from shared-fold round");
        return challenge(intent, all);
    }, prove, true);
}

struct LocalProof {
    Bytes member;
    Bytes balance;
    Seed common{};
};

// The membership lanes are suspended at their terminal round while the
// balance prover and the two devices finish the same four-way exchange.
template<class ProveMember, class ProveBalance, class Publish>
LocalProof prove_local(const Seed& intent, const std::array<Seed, 2>& devices,
                       ProveMember prove_member, ProveBalance prove_balance, Publish publish) {
    LocalProof result;
    bool used = false;
    const Terminal terminal = [&](const Seed& member_precommit) {
        if (used) throw std::logic_error("repeated shared membership terminal");
        used = true;
        const Exchange exchange = [&](const Seed& balance_precommit) {
            const Commitments all{member_precommit, balance_precommit, devices[0], devices[1]};
            publish(all);
            result.common = challenge(intent, all);
            return all;
        };
        result.balance = prove_part(1, intent, exchange, prove_balance);
        return result.common;
    };
    result.member = prove_member(terminal);
    if (!used) throw std::logic_error("missing shared membership terminal");
    return result;
}

template<class CheckMember, class CheckOther>
bool verify(const Seed& intent, const Seed& common, CheckMember check_member, CheckOther check_other) {
    try {
        Commitments all{};
        for (size_t slot = 1; slot < all.size(); ++slot) {
            if (!bloom::joint::detail::verify_with_challenge(common, all[slot],
                    [&] { return check_other(slot); }, true)) return false;
        }
        return check_member(all[0]) && challenge(intent, all) == common;
    } catch (const std::exception&) {
        return false;
    }
}
} // namespace sparkpq::shielded::v7::joint
