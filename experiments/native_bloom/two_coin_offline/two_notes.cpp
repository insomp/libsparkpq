#include "wallet.hpp"
#include "carrier.hpp"
#include <openssl/rand.h>
#include <sys/wait.h>
#include <unistd.h>
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>

using namespace sparkpq::native_bloom;
namespace wallet = sparkpq::native_bloom::wallet;
namespace carrier = sparkpq::native_bloom::carrier;
namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;
constexpr Amount value = 12345678, fee = 1000, change_value = 2901111;
constexpr uint8_t version = 2;

void require(bool b, const char* what) { if (!b) throw std::runtime_error(what); }
double millis(Clock::time_point t) {
    return std::chrono::duration<double,std::milli>(Clock::now()-t).count();
}
Bytes read(const fs::path& name) {
    std::ifstream f(name, std::ios::binary);
    require(bool(f),"reading fixture");
    return Bytes(std::istreambuf_iterator<char>(f),{});
}
void save(const fs::path& name,const auto& data) {
    std::ofstream f(name,std::ios::binary|std::ios::trunc);
    f.write(reinterpret_cast<const char*>(data.data()),data.size());
    require(bool(f),"writing fixture");
}
Seed read_seed(const fs::path& name) {
    auto bytes=read(name); Seed result{};
    require(bytes.size()==result.size(),"seed width");
    std::copy(bytes.begin(),bytes.end(),result.begin()); return result;
}

// This GNU linker wrapper only observes the native wallet library's own random-byte
// requests in the two child payers. Normal runs draw fresh OpenSSL private randomness.
namespace tape {
enum class Mode { normal, save, replay };
Mode mode=Mode::normal;
Bytes bytes; size_t cursor=0;
}
extern "C" int __real_RAND_priv_bytes(unsigned char*,int);
extern "C" int __wrap_RAND_priv_bytes(unsigned char* out,int n) {
    if (n<0) return 0;
    if (tape::mode==tape::Mode::replay) {
        if (size_t(n)>tape::bytes.size()-tape::cursor) return 0;
        std::copy_n(tape::bytes.begin()+tape::cursor,n,out);
        tape::cursor+=size_t(n); return 1;
    }
    const int ok=__real_RAND_priv_bytes(out,n);
    if (ok==1 && tape::mode==tape::Mode::save)
        tape::bytes.insert(tape::bytes.end(),out,out+n);
    return ok;
}

struct Book {
    const OfflineSuite& suite;
    Seed chain;
    carrier::State state;
    void apply(const carrier::Context& ctx,const Bytes& wire) {
        const auto tx=carrier::decode(wire);
        require(tx.version==version && carrier::root(chain,state,version)==
                carrier::root(chain,tx.before,version),"stale previous carrier");
        state=carrier::apply(suite,ctx,tx);
    }
};

Bytes mint_wire(const OfflineSuite& suite,const carrier::State& state,
                const carrier::Context& ctx, const std::vector<wallet::PaymentNote>& receipts) {
    MintPQ mint;
    mint.funding=carrier::funding(ctx,version);
    std::vector<Opening> opens;
    for (const auto& r : receipts) { mint.coins.push_back(r.coin); opens.push_back(r.opening); }
    carrier::Transition tx{state,mint,version};
    auto& op=std::get<MintPQ>(tx.op);
    op.value_proof=suite.values().prove_values({},op.coins,ctx.funding,0,opens,
                                              carrier::message(ctx,tx),wallet::new_root());
    return carrier::encode(tx);
}

int payer(const fs::path& dir,bool replay) {
    const auto chain=read_seed(dir/"chain"), prev=read_seed(dir/"prev");
    const OfflineSuite suite(carrier::setup_seed(chain,version));
    const auto address=wallet::decode_offline_address(read(dir/"address"));
    const auto state=carrier::decode(read(dir/"snapshot")).before;
    carrier::Context ctx{chain,{prev},value,false};
    if (replay) tape::bytes=read(dir/"randomness");
    tape::mode=replay?tape::Mode::replay:tape::Mode::save;
    auto receipt=wallet::pay_offline(suite,chain,address,value);
    auto wire=mint_wire(suite,state,ctx,{receipt});
    tape::mode=tape::Mode::normal;
    // KEM encapsulation coins, value blinding, GCM nonce, and proof seed.
    require(tape::bytes.size()==32+32+12+32,"unexpected wallet random draws: liboqs build required");
    if (replay) require(tape::cursor==tape::bytes.size() && wire==read(dir/"public_mint"),
                        "retained payer transcript differs");
    else { save(dir/"randomness",tape::bytes); save(dir/"public_mint",wire); }
    return 0;
}
void launch(const std::string& binary,const fs::path& dir,bool replay) {
    auto pid=fork(); require(pid>=0,"fork payer");
    if (pid==0) {
        const auto arg=dir.string();
        execl(binary.c_str(),binary.c_str(),"payer",arg.c_str(),replay?"replay":"record",nullptr);
        _exit(127);
    }
    int status=0; require(waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==0,
                          "separate payer process");
}

struct SpendSample {
    carrier::Context ctx; Bytes wire; Coeffs tag; Coin output;
    size_t proof_size, balance_size; double prove_ms; std::optional<Coin> change;
};
SpendSample spend(const Book& ledger,const Owned& input,size_t slot,
                  const wallet::OfflineAddress& destination, const wallet::OfflineAddress* change_address) {
    const auto& suite=ledger.suite;
    carrier::Context ctx{ledger.chain,{wallet::new_root()},0,false};
    const auto output=wallet::pay_offline(suite,ledger.chain,destination,
                                         value-fee-(change_address?change_value:0));
    std::optional<wallet::PaymentNote> change;
    if (change_address) change=wallet::pay_offline(suite,ledger.chain,*change_address,change_value);
    const auto refreshed=suite.values().blind(value,wallet::new_root());
    SpendPQ op; op.anchor=carrier::root(ledger.chain,ledger.state,version);
    op.fee=fee; op.cover_count=64; op.cover_start=0; op.coins={output.coin};
    if (change) op.coins.push_back(change->coin);
    op.inputs={{suite.tag(input.secret),suite.values().commit(refreshed),{}}};
    const Bytes msg=carrier::message(ctx,{ledger.state,op,version});
    const auto ring=std::vector<Coin>(ledger.state.coins.begin(),ledger.state.coins.begin()+64);
    require(slot<ring.size() && ring[slot].key==input.coin.key,"same original cover");
    auto t=Clock::now();
    auto& in=op.inputs.front();
    in.proof=suite.sign_member(ring,{slot,input,refreshed},in,msg,wallet::new_root());
    std::vector<Opening> openings={refreshed,output.opening};
    if(change) openings.push_back(change->opening);
    op.value_proof=suite.values().prove_values({in.refreshed},op.coins,0,fee,openings,msg,wallet::new_root());
    double proving=millis(t);
    return {ctx,carrier::encode({ledger.state,op,version}),in.tag,output.coin,
            in.proof.size(),op.value_proof.size(),proving,change?std::optional<Coin>(change->coin):std::nullopt};
}

void test(const fs::path& tmp,const std::string& self,bool with_change) {
    Seed chain=wallet::new_root(); OfflineSuite suite(carrier::setup_seed(chain,version));
    const auto receiver_seed=wallet::new_root(), destination_seed=wallet::new_root();
    auto publish=[&](const Seed& seed) {
        wallet::OfflineWallet ephemeral(seed,chain,suite); return ephemeral.address();
    };
    const auto receiver=publish(receiver_seed), destination=publish(destination_seed);
    const auto background=publish(wallet::new_root());
    Book book{suite,chain,{}};
    std::vector<Coin> public_notes;
    auto begin=Clock::now();
    // 31 genuine two-output funded mints fill 62 background positions.
    for (size_t i=0;i<31;++i) {
        carrier::Context ctx{chain,{wallet::new_root()},2*value,i==0};
        std::vector<wallet::PaymentNote> notes={wallet::pay_offline(suite,chain,background,value),
                                               wallet::pay_offline(suite,chain,background,value)};
        const auto wire=mint_wire(suite,book.state,ctx,notes);
        book.apply(ctx,wire);
        for (const auto& n:notes) public_notes.push_back(n.coin);
    }
    for (size_t i=0;i<2;i++) {
        auto dir=tmp/("payer"+std::to_string(i)); fs::create_directory(dir);
        const auto prev=wallet::new_root();
        save(dir/"chain",chain); save(dir/"prev",prev); save(dir/"address",wallet::encode_offline_address(receiver));
        save(dir/"snapshot",carrier::encode({book.state,MintPQ{},version}));
        launch(self,dir,false);
        const auto wire=read(dir/"public_mint");
        book.apply({chain,{prev},value,false},wire);
        public_notes.push_back(std::get<MintPQ>(carrier::decode(wire).op).coins.at(0));
    }
    require(book.state.coins.size()==64 && book.state.value==64*value,"full funded cover");
    std::cout<<"minted_state: 33 native mint proofs, 64 notes, same-value cover; setup_ms="<<millis(begin)<<"\n"<<std::flush;
    wallet::OfflineWallet restored(receiver_seed,chain,suite);
    std::vector<Owned> coins;
    for(size_t i=0;i<64;i++) {
        const bool expected=i>=62;
        auto incoming=wallet::scan_offline(suite,restored.view(),public_notes[i]);
        auto owned=restored.recover(public_notes[i]);
        require(bool(incoming)==expected && bool(owned)==expected,"wrong scan result");
        if (owned) {
            require(owned->opening.amount==value && owned->coin.key==suite.public_key(owned->secret),
                    "restored note amount or ownership");
            coins.push_back(*owned);
        }
    }
    require(coins.size()==2 && coins[0].coin.key!=coins[1].coin.key,"two unique owned keys");
    const std::array tags={suite.tag(coins[0].secret),suite.tag(coins[1].secret)};
    require(tags[0]!=tags[1],"independent tags for distinct notes");
    // The two worlds are separate copies of the *same* 64-note admitted state.
    for(size_t branch=0;branch<2;++branch) {
        auto ledger=book;
        std::vector<Coin> received,change_received;
        for(size_t step=0;step<2;++step) {
            size_t selected=branch^step;
            auto sample=spend(ledger,coins[selected],62+selected,destination,with_change?&receiver:nullptr);
            auto t=Clock::now(); ledger.apply(sample.ctx,sample.wire); const auto verify_ms=millis(t);
            require(ledger.state.tags.size()==step+1 && ledger.state.tags.contains(tags[selected]) &&
                    sample.tag==tags[selected],"incorrect spent set");
            require(ledger.state.value==64*value-(step+1)*fee &&
                    ledger.state.coins.size()==64+(step+1)*(with_change?2:1),"public liability and outputs");
            received.push_back(sample.output);
            if (sample.change) change_received.push_back(*sample.change);
            std::cout<<"accepted branch="<<branch<<" step="<<step+1<<" membership_B="<<sample.proof_size
                     <<" balance_B="<<sample.balance_size<<" carrier_B="<<sample.wire.size()
                     <<" private_outputs="<<(with_change?2:1)<<" prove_ms="<<sample.prove_ms<<" decode_apply_ms="<<verify_ms<<"\n"<<std::flush;
        }
        wallet::OfflineWallet payee(destination_seed,chain,suite);
        for (const auto& c:received) {
            auto recovered=payee.recover(c);
            require(recovered && recovered->opening.amount==value-fee-(with_change?change_value:0),"private destination did not recover");
        }
        require(change_received.size()==(with_change?2u:0u),"change output count");
        for (const auto& c:change_received) {
            auto opened=restored.recover(c);
            require(opened && opened->opening.amount==change_value && !payee.recover(c),"private change receipt");
        }
        if(branch==0) {
            auto before=carrier::root(chain,ledger.state,version);
            for (size_t i=0; i<coins.size(); ++i) {
                auto repeat=spend(ledger,coins[i],62+i,destination,with_change?&receiver:nullptr);
                require(repeat.tag==tags[i],"rebased proof changed spent tag");
                bool spent_rejected=false;
                try { ledger.apply(repeat.ctx,repeat.wire); }
                catch(const std::exception& e) { spent_rejected=std::string(e.what())=="spent tag"; }
                require(spent_rejected && carrier::root(chain,ledger.state,version)==before,"duplicate changed state");
                std::cout<<"rejected prior_input="<<i<<" reason=spent_tag identical_state_root=1\n"<<std::flush;
            }
        }
    }
    for (size_t i=0;i<2;++i) launch(self,tmp/("payer"+std::to_string(i)),true);
    std::cout<<"PASS both orders on independent branches; two sequential private transfers per branch; same fee and cover for all; no public withdrawals; same coin tag stable across roots; recipient recovered both privately paid outputs per branch; rebased duplicates for both coins rejected with state unchanged; both separate payers reproduced their complete original mint wire from their retained random tape (108 bytes each)."<<"\n";
}
int main(int argc,char**argv) {
    try {
        if (argc==4 && std::string(argv[1])=="payer") return payer(argv[2],std::string(argv[3])=="replay");
        require(argc==3 && (std::string(argv[2])=="with-change" || std::string(argv[2])=="single-output"),
                "usage: two_notes PRIVATE_TEMP_DIRECTORY with-change|single-output");
        test(argv[1],fs::canonical(argv[0]).string(),std::string(argv[2])=="with-change"); return 0;
    } catch(const std::exception& e) {std::cerr<<e.what()<<"\n"; return 1;}
}
