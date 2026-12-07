#pragma once
#include "native.hpp"
#include <memory>
#include <string>
struct sqlite3;
namespace sparkpq::native_bloom::state {
// Canonical bounded laboratory wire format, NOT Firo network serialization.
Bytes encode(const Block&);
Block decode(const Bytes&);
// Same outpoint has the same funding ID regardless of funding route.
// Caller MUST authenticate the outpoint, amount, confirmation and ownership in
// the host. This utility does not attest to any UTXO or Spark proof.
Seed funding_id(const Seed& chain,const Seed& txid,uint32_t output);
// In-memory staging + durable SQLite block journal. Single logical writer;
// replays and verifies all persisted blocks from the pinned genesis fixture.
// No live UTXOs, no persistent secrets, no consensus or network activation.
class Journal {
public:
    Journal(std::string filename,Suite,Seed chain,Seed genesis,std::map<Seed,Amount> funding);
    ~Journal();
    Journal(const Journal&)=delete;
    Journal& operator=(const Journal&)=delete;
    const LabPool& pool()const;
    Result connect(const Block&);
    Result disconnect(const Seed&);
    Result admit(const Operation&); // validates alongside staged operations
    std::size_t pending()const{return pending_.size();}
private:
    sqlite3* db_{};
    Suite suite_; Seed chain_,genesis_; std::map<Seed,Amount> funding_;
    std::unique_ptr<LabPool> pool_; std::vector<Operation> pending_;
    bool usable_{true};
    std::unique_ptr<LabPool> replay()const;
    bool matches()const;
};
}
