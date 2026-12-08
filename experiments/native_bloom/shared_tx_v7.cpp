#include "shared_tx_v7.hpp"
#include "shared_backend_v7.hpp"
#include "common_ring_v7.hpp"
#include <bloom/shake.h>
#include <algorithm>
#include <span>
#include <stdexcept>
#include <string_view>

namespace sparkpq::shielded::v7::membership {
namespace {
namespace backend = bloom::shared_v7;
namespace mem = v6::member;
constexpr size_t lanes = 3;
constexpr size_t lane_limit = 256 * 1024;
constexpr std::array<uint8_t,4> magic{'M','F','S',7};
using Digests = std::array<Seed,lanes>;

void require(bool ok,const char* reason) { if (!ok) throw std::invalid_argument(reason); }
Seed aggregate_hash(std::string_view domain, const Seed& intent, size_t level, const Digests& ordered) {
    Bytes b(domain.begin(),domain.end());
    b.insert(b.end(),intent.begin(),intent.end());
    b.push_back(uint8_t(level));
    for (const auto& h : ordered) b.insert(b.end(),h.begin(),h.end());
    Seed out{};
    bloom::Shake256(b).squeeze(out);
    return out;
}
Bytes message(const Seed& intent,size_t lane) {
    constexpr std::string_view d="SparkPQ/v7/funded-membership-lane";
    Bytes m(d.begin(),d.end());
    m.push_back(uint8_t(lane));
    m.insert(m.end(),intent.begin(),intent.end());
    return m;
}

struct Session {
    unsigned depth;
    CommonFold fold;
    const bloom::Ring& base;
    const Seed& intent;
    std::array<bloom::Ring,lanes> direct{};
    std::array<bloom::PublicParams,lanes> parameters;
    std::array<Bytes,lanes> messages;
    Digests statements;
    std::array<backend::Feed,lanes> feed;
    std::array<size_t,lanes> indices{};

    Session(const OfflineSuite& suite,const bloom::Ring& b,const Seed& headers,size_t count,
            const Tags& tags,const Refresh& fresh,const AuthKeys& auth,const Seed& tx)
        : depth(mem::depth(count)),fold(b,fresh),base(b),intent(tx) {
        require(base.size()==8*mem::capacity(depth),"v7 ring size");
        require(tags[0]!=tags[1] && tags[0]!=tags[2] && tags[1]!=tags[2],"v7 duplicate nullifier");
        for (size_t i=0;i<lanes;++i) {
            if (!depth) direct[i]=fold.direct_ring(i);
            parameters[i]=mem::parameters(suite,tags[i],depth);
            statements[i]=mem::statement_digest(headers,count,fresh[i],auth);
            messages[i]=message(intent,i);
        }
    }
    const bloom::Ring& ring(size_t lane) const {return depth ? base : direct[lane];}

    template<class T>
    Seed bind(std::array<backend::Lane<T>,lanes>& tasks, bool proving) {
        Digests ordered{};
        for (unsigned j=0;j<depth;++j) {
            for (size_t i=0;i<lanes;++i) ordered[i]=tasks[i].round(backend::Round::fold).digest;
            const auto seed=aggregate_hash("SparkPQ/v7/all-input-fold",intent,j,ordered);
            bloom::Shake128 x(seed);
            const size_t width=j ? bloom::D : base.nd;
            std::vector<uint16_t> phi(8*width);
            for (auto& a:phi) a=uint16_t(x.uniform_mod(bloom::P));
            fold.advance(phi);
            for (size_t i=0;i<lanes;++i) {
                feed[i].round_seed=seed;
                feed[i].phi=phi;
                if (proving) feed[i].selected=fold.column(i,indices[i]%fold.columns());
                if (j+1==depth) feed[i].terminal_table=fold.final_table(i);
            }
        }
        for (size_t i=0;i<lanes;++i) ordered[i]=tasks[i].round(backend::Round::terminal).digest;
        return aggregate_hash("SparkPQ/v7/all-input-precommit",intent,depth,ordered);
    }
};

// Response blocks omit both the terminal challenge and the reconstructible
// quadratic response. They can only be opened by running the shared rounds.
Bytes encode(const std::array<bloom::Signature,lanes>& responses) {
    Bytes out(magic.begin(),magic.end());
    for (const auto& r:responses) {
        require(r.tag.empty() && !r.proof.empty() && r.proof.size()<=lane_limit,"v7 membership response length");
        for (size_t k=0;k<4;++k) out.push_back(uint8_t(r.proof.size()>>(8*k)));
    }
    for (const auto& r:responses) out.insert(out.end(),r.proof.begin(),r.proof.end());
    return out;
}
std::array<bloom::Signature,lanes> parse(const Bytes& bytes) {
    constexpr size_t header_size=magic.size()+4*lanes;
    require(bytes.size()>=header_size && bytes.size()<=header_size+lanes*lane_limit &&
            std::equal(magic.begin(),magic.end(),bytes.begin()),"v7 membership frame");
    std::array<bloom::Signature,lanes> responses;
    size_t at=header_size;
    for (size_t i=0;i<lanes;++i) {
        uint32_t n=0;
        for (size_t k=0;k<4;++k) n|=uint32_t(bytes[magic.size()+4*i+k])<<(8*k);
        require(n>0 && n<=lane_limit && n<=bytes.size()-at,"v7 membership block length");
        responses[i].proof.assign(bytes.begin()+at,bytes.begin()+at+n);
        at+=n;
    }
    require(at==bytes.size(),"v7 trailing membership bytes");
    return responses;
}
}

Bytes prove(const OfflineSuite& suite,const bloom::Ring& base,const Seed& headers,size_t count,
            const std::vector<FundedCoin>& real_notes,const Tags& tags,const Refresh& fresh,
            const AuthKeys& auth,const Witnesses& witnesses,const Seed& intent,const Seed& coins,
            const Terminal& terminal) {
    require(bool(terminal),"missing v7 joint challenge");
    Session session(suite,base,headers,count,tags,fresh,auth,intent);
    std::array<bloom::SecretKey,lanes> secrets;
    std::array<Seed,lanes> randomness;
    std::array<backend::Lane<bloom::Signature>,lanes> tasks;
    for (size_t i=0;i<lanes;++i) {
        const auto& w=witnesses[i];
        auto [index,secret]=mem::witness(suite,real_notes.at(w.index),count,tags[i],fresh[i],auth,w);
        session.indices[i]=index;
        secrets[i]=std::move(secret);
        randomness[i]=aggregate_hash("SparkPQ/v7/private-lane-randomness",coins,i,session.statements);
        tasks[i]=backend::prove_lane(session.parameters[i],session.ring(i),session.statements[i],
                    index,secrets[i],session.messages[i],randomness[i],session.feed[i]);
    }
    const Seed member=session.bind(tasks,true);
    const Seed common=terminal(member);
    std::array<bloom::Signature,lanes> responses;
    for (size_t i=0;i<lanes;++i) {
        session.feed[i].common=common;
        responses[i]=tasks[i].finish();
    }
    return encode(responses);
}

bool verify(const OfflineSuite& suite,const bloom::Ring& base,const Seed& headers,size_t count,
            const Tags& tags,const Refresh& fresh,const AuthKeys& auth,const Seed& intent,
            const Bytes& aggregate,const Seed& common,Seed& member) {
    try {
        const auto responses=parse(aggregate);
        Session session(suite,base,headers,count,tags,fresh,auth,intent);
        std::array<backend::Lane<bool>,lanes> tasks;
        for (size_t i=0;i<lanes;++i) {
            session.feed[i].common=common;
            tasks[i]=backend::verify_lane(session.parameters[i],session.ring(i),session.statements[i],
                        session.messages[i],responses[i],session.feed[i]);
        }
        const Seed digest=session.bind(tasks,false);
        for(auto& task:tasks) if(!task.finish())return false;
        member=digest;
        return true;
    } catch (const std::exception&) {return false;}
}
} // namespace sparkpq::shielded::v7::membership
