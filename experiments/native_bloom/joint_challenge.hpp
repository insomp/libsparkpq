#pragma once

#include <bloom/lrs.h>
#include <bloom/shake.h>
#include <array>
#include <functional>
#include <stdexcept>
#include <string_view>
#include <vector>

// Experimental shared terminal Fiat-Shamir challenge. The slots are,
// in order, the funded membership witness and the two distinct device openings.
namespace bloom::joint {
using Precommits = std::array<Seed, 3>;
using Exchange = std::function<Precommits(const Seed&)>;

class Retry final : public std::runtime_error {
public:
    Retry() : std::runtime_error("joint prover rejected; restart every slot with fresh coins") {}
};

inline Seed challenge(const Seed& intent, const Precommits& commitments) {
    constexpr std::string_view domain = "SparkPQ/packed-funded/joint-challenge/v1";
    std::vector<uint8_t> frame(domain.begin(), domain.end());
    frame.insert(frame.end(), intent.begin(), intent.end());
    for (size_t i = 0; i < commitments.size(); ++i) {
        frame.push_back(static_cast<uint8_t>(i));
        frame.insert(frame.end(), commitments[i].begin(), commitments[i].end());
    }
    Seed out{};
    Shake256(frame).squeeze(out);
    return out;
}

namespace detail {
using Terminal = std::function<Seed(const Seed&)>;
struct State {
    const Terminal* derive;
    const Seed* common;
    Seed* captured;
    bool compact;
    bool used = false;
};

// The upstream sign/verify entry points are also called by legacy suites.
// A scoped override is private to the current thread and exception-safe.
inline thread_local State* active = nullptr;
class Scope {
public:
    explicit Scope(State& current) {
        if (active) throw std::logic_error("nested joint transcript");
        active = &current;
    }
    Scope(const Scope&) = delete;
    Scope& operator=(const Scope&) = delete;
    ~Scope() { active = nullptr; }
};

inline bool signing() { return active && active->derive; }
inline bool verifying() { return active && active->common; }
inline bool compact() { return active && active->compact; }

inline Seed prover_challenge(const Seed& local) {
    if (!active) return local;
    if (!signing() || active->used) throw std::logic_error("reused or invalid joint prover slot");
    active->used = true;
    return (*active->derive)(local);
}
inline void rejected_response() {
    if (signing()) throw Retry();
}
inline bool capture(const Seed& precommit, const Seed& embedded) {
    if (!active) return precommit == embedded;
    if (!verifying() || active->used || embedded != *active->common) return false;
    *active->captured = precommit;
    active->used = true;
    return true;
}
template<class Prove>
auto prove_with_challenge(const Terminal& derive, Prove prove, bool compact) {
    State state{&derive, nullptr, nullptr, compact};
    Scope scope(state);
    auto body = prove();
    if (!state.used) throw std::logic_error("no BLOOM transcript in joint signing slot");
    return body;
}

template<class Check>
bool verify_with_challenge(const Seed& common, Seed& local, Check check, bool compact) {
    State state{nullptr, &common, &local, compact};
    Scope scope(state);
    return check() && state.used;
}
} // namespace detail

// exchange returns ALL three ordered commitments, never a coordinator-selected
// challenge. A device computes its challenge locally and answers exactly once.
template<class Prove>
auto prove_part(size_t slot, const Seed& intent, const Exchange& exchange, Prove prove,
                bool compact = false) {
    if (slot >= Precommits{}.size() || !exchange)
        throw std::invalid_argument("invalid joint signing slot");
    return detail::prove_with_challenge([&](const Seed& local) {
        const auto commitments = exchange(local);
        if (commitments[slot] != local)
            throw std::invalid_argument("own commitment missing from public joint round");
        return challenge(intent, commitments);
    }, prove, compact);
}

// Each check_part invokes one full BLOOM verifier with the indicated public
// statement. All the existing range, opening and canonicality checks run.
// Success additionally requires recomputing the one shared challenge.
template<class CheckPart>
bool verify(const Seed& intent, const Seed& common, CheckPart check_part, bool compact = false) {
    try {
        Precommits commitments{};
        for (size_t slot = 0; slot < commitments.size(); ++slot) {
            if (!detail::verify_with_challenge(common, commitments[slot],
                                               [&] { return check_part(slot); }, compact))
                return false;
        }
        return common == challenge(intent, commitments);
    } catch (const std::exception&) {
        return false;
    }
}
} // namespace bloom::joint
