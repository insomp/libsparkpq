#pragma once
#include "native.hpp"
namespace sparkpq::native_bloom::carrier {
// Bounded single-pool consensus experiment. State is authenticated by the
// previous carrier UTXO; no database outside the host chainstate is authoritative.
inline constexpr size_t MAX_COINS=128, MAX_PAYLOAD=145000;
struct State { Amount value{}; std::vector<Coin> coins; std::set<Coeffs> tags; };
struct Context { Seed chain{}; std::vector<Seed> prevouts; Amount funding{}; bool bootstrap{}; };
struct Transition { State before; Operation op; };
Bytes encode(const Transition&);
Transition decode(const Bytes&);
Seed root(const Seed& chain,const State&);
Bytes message(const Context&,const Transition&);
Seed funding(const Context&);
State apply(const Suite&,const Context&,const Transition&); // throws on invalid proof
// Public deterministic setup for isolated networks.
Seed setup_seed(const Seed& chain);
}
