#ifdef SPARKPQ_TRANSFER_V6
#include "shielded_wallet_v6.hpp"
#ifdef SPARKPQ_TRANSFER_V8
#include "shielded_transfer_v8.hpp"
#include "shielded_scale_v8_count.hpp"
#elif defined(SPARKPQ_TRANSFER_V7)
#include "shielded_transfer_v7.hpp"
#include "common_ring_v7.hpp"
#else
#include "shielded_transfer_v6.hpp"
#endif
#include "shielded_scale_v6.hpp"
#else
#include "shielded_wallet.hpp"
#include "shielded_transfer.hpp"
#include "shielded_scale.hpp"

#endif
#include <openssl/rand.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <vector>
#include <fcntl.h>
#include <unistd.h>

namespace {
namespace fs = std::filesystem;
namespace nb = sparkpq::native_bloom;
#ifdef SPARKPQ_TRANSFER_V6
namespace shield = sparkpq::shielded::v6;
namespace wallet = shield::wallet;
using Note = shield::FundedCoin;
#ifdef SPARKPQ_TRANSFER_V8
constexpr std::string_view worker_command="s8-device-worker";
#elif defined(SPARKPQ_TRANSFER_V7)
constexpr std::string_view worker_command="s7-device-worker";
#else
constexpr std::string_view worker_command="s6-device-worker";
#endif
#else
namespace shield = sparkpq::shielded;
namespace wallet = nb::wallet;
using Note = nb::threshold::FundedCoin;
constexpr std::string_view worker_command="s3-device-worker";
#endif
#ifdef SPARKPQ_TRANSFER_V8
namespace transfer = sparkpq::shielded::v8::transfer;
using Measurement = sparkpq::shielded::v8::scale::Measurement;
constexpr size_t fee_asset_args = 1;
#else
constexpr size_t fee_asset_args = 0;
#ifdef SPARKPQ_TRANSFER_V7
namespace transfer = sparkpq::shielded::v7::transfer;
using Measurement = sparkpq::shielded::v7::FoldMeasurement;
#else
namespace transfer = shield::transfer;
#endif
#endif
constexpr size_t input_count = std::tuple_size_v<transfer::Witnesses>;
namespace member = shield::member;
using nb::Bytes;
using nb::Seed;

void require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

Bytes read_file(const fs::path& file) {
    std::ifstream stream(file, std::ios::binary | std::ios::ate);
    if (!stream) throw std::runtime_error("cannot read " + file.string());
    const auto n = stream.tellg();
    require(n >= 0 && n <= 4*1024*1024, "file size out of range");
    stream.seekg(0);
    Bytes bytes(static_cast<size_t>(n));
    if (n) stream.read(reinterpret_cast<char*>(bytes.data()), n);
    require(stream.good(), "incomplete file");
    return bytes;
}

void create_file(const fs::path& file, const Bytes& bytes) {
    const int fd = ::open(file.c_str(), O_WRONLY|O_EXCL|O_CREAT|O_CLOEXEC|O_NOFOLLOW, 0600);
    if (fd < 0) throw std::runtime_error("new file required: " + file.string());
    size_t count = 0;
    while (count < bytes.size()) {
        const auto n = ::write(fd, bytes.data()+count, bytes.size()-count);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        count += size_t(n);
    }
    const int status = ::close(fd);
    if (count != bytes.size() || status != 0) {
        ::unlink(file.c_str());
        throw std::runtime_error("incomplete write");
    }
}

uint64_t parse_integer(std::string_view text) {
    uint64_t value = 0;
    const auto p = std::from_chars(text.data(), text.data()+text.size(), value);
    require(p.ec == std::errc{} && p.ptr == text.data()+text.size(), "invalid unsigned integer");
    return value;
}

Seed parse_seed(std::string_view hex) {
    require(hex.size() == 64, "expected 32-byte hexadecimal field");
    Seed seed{};
    for (size_t i=0; i<seed.size(); ++i) {
        const char* p = hex.data()+2*i;
        uint8_t value = 0;
        auto parsed = std::from_chars(p, p+2, value, 16);
        require(parsed.ec == std::errc{} && parsed.ptr == p+2, "malformed hexadecimal field");
        seed[i] = value;
    }
    return seed;
}

template<class Sequence>
std::string hex(const Sequence& bytes) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(2*bytes.size());
    for (uint8_t byte : bytes) {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 15]);
    }
    return result;
}

std::vector<Note> read_ledger(const fs::path& dir) {
    std::vector<Note> notes;
    const auto count = std::distance(fs::directory_iterator(dir), fs::directory_iterator());
    require(count >= static_cast<std::ptrdiff_t>(input_count) && count <= 65536, "ledger size out of range");
    for (size_t i=0; i<static_cast<size_t>(count); ++i) {
        auto file = dir/("note-" + std::to_string(i) + ".bin");
        notes.push_back(wallet::decode_shielded_note(read_file(file)));
    }
    return notes;
}

using Opening = shield::values::Opening;

std::array<size_t,input_count> indices(std::string_view text) {
    std::array<size_t,input_count> result{};
    for (size_t i=0; i<result.size(); ++i) {
        const auto pos = text.find(',');
        require((pos == text.npos) == (i+1 == result.size()), "wrong number of ledger indices");
        const auto index = parse_integer(text.substr(0, pos));
        require(std::find(result.begin(), result.begin()+i, index)==result.begin()+i, "duplicate ledger input");
        result[i] = index;
        if (pos != text.npos) text.remove_prefix(pos+1);
    }
    return result;
}

Seed as_seed(const Bytes& bytes) {
    require(bytes.size()==32, "expected 32-byte seed");
    Seed seed{};
    std::copy(bytes.begin(), bytes.end(), seed.begin());
    return seed;
}

constexpr size_t blind_bytes = std::tuple_size_v<shield::values::Blind>;
constexpr size_t draft_randomness_bytes = 2*32+input_count*blind_bytes;
struct Plan {
    transfer::Context ctx;
    nb::OfflineSuite suite;
    std::vector<Note> ledger;
    transfer::Transfer tx;
    transfer::Witnesses witnesses;
    transfer::OutputOpenings openings;
    transfer::Devices devices;
    Plan(const transfer::Context& c, std::vector<Note> notes)
        : ctx(c), suite(wallet::shielded_wallet_domain(c.chain)), ledger(std::move(notes)) {}
};

Plan read_plan(char** argv, const Bytes& random) {
    require(random.size()==draft_randomness_bytes, "invalid private draft");
    const transfer::Context ctx{parse_seed(argv[2]), parse_seed(argv[3]), parse_seed(argv[4])};
    char** fee_tail = argv + 5 + fee_asset_args;
    const fs::path wallet_dir=fee_tail[1], output_dir=fee_tail[6];
    const auto a=parse_integer(fee_tail[2]), b=parse_integer(fee_tail[3]);
    require(a<3 && b<3 && a!=b, "two distinct device slots required");
    const std::array<unsigned,2> slots{unsigned(a),unsigned(b)};
    auto selected=indices(fee_tail[4]);
    Plan p(ctx,read_ledger(fee_tail[5]));
    p.tx.fee=parse_integer(fee_tail[0]);
#ifdef SPARKPQ_TRANSFER_V8
    const auto asset = parse_integer(argv[5]);
    require(asset < 3 && p.tx.fee > 0, "invalid fee asset or zero fee");
    p.tx.fee_asset = static_cast<uint8_t>(asset);
#endif
#ifdef SPARKPQ_TRANSFER_V6
    const auto keys=wallet::load_wallet(p.suite,ctx.chain,wallet_dir);
    const auto& roster=keys.view.incoming.roles;
#else
    const auto address=wallet::decode_threshold_address(read_file(wallet_dir/"address.bin"));
    wallet::OfflineWallet tracker(as_seed(read_file(wallet_dir/"tracking.seed")),ctx.chain,p.suite);
    const auto& roster=address.roster;
#endif
#ifdef SPARKPQ_TRANSFER_V7
    // exec this process image even if a new version replaces its installed path
    // while a multi-round payment is being signed.
    p.devices.executable="/proc/self/exe";
#else
    p.devices.executable=fs::canonical("/proc/self/exe");
#endif
    for (size_t j=0; j<2; ++j) {
        std::copy_n(random.begin()+32*j,32,p.devices.auth_masks[j].begin());
        p.devices.directories[j]=wallet_dir/("device-"+std::to_string(slots[j]));
        p.tx.auth_keys[j]=p.suite.diversify(roster[slots[j]],p.devices.auth_masks[j]);
    }
    for (size_t i=0; i<p.witnesses.size(); ++i) {
        const auto& note=p.ledger.at(selected[i]);
#ifdef SPARKPQ_TRANSFER_V6
        const auto owned=wallet::scan(p.suite,keys.view.incoming,note);
#else
        const auto owned=wallet::shielded_recover(p.suite,tracker,roster,note);
#endif
        require(owned.has_value(), "selected input does not belong to this wallet");
        auto& w=p.witnesses[i];
        w.index=selected[i];
#ifdef SPARKPQ_TRANSFER_V6
        w.spending=keys.spending;
        w.nk=keys.view.nk;
        w.delta=owned->delta;
        for (size_t j=0; j<2; ++j) w.address_masks[j]=owned->address_masks[slots[j]];
        p.tx.nullifiers[i]=member::tag(p.suite,note,w.nk);
#else
        w.tracking=owned->tracking;
        p.tx.nullifiers[i]=member::tag(p.suite,note,w.tracking);
#endif
        w.original=owned->opening;
        w.refreshed=w.original;
        std::copy_n(random.begin()+64+blind_bytes*i,blind_bytes,w.refreshed.blind.begin());
        w.masks.slots=slots;
        w.masks.auth_masks=p.devices.auth_masks;
        for (size_t j=0; j<2; ++j) w.masks.note_masks[j]=owned->masks[slots[j]];
        p.tx.refreshed[i]=shield::values::commit(w.refreshed);
    }
    for (size_t i=0; i<p.openings.size(); ++i) {
        const auto suffix=std::to_string(i)+".bin";
        p.tx.outputs[i]=wallet::decode_shielded_note(read_file(output_dir/("output-"+suffix)));
        p.openings[i]=wallet::decode_shielded_opening(read_file(output_dir/("opening-"+suffix)));
    }
    std::array<uint64_t,3> in{}, out{};
    auto add=[](auto& totals,const Opening& opening) {
        require(opening.asset<3 && opening.amount<=std::numeric_limits<uint64_t>::max()-totals[opening.asset],
                "invalid per-asset total");
        totals[opening.asset]+=opening.amount;
    };
    for (const auto& w:p.witnesses) add(in,w.original);
    for (size_t i=0; i<p.openings.size(); ++i) {
        const auto commitment=shield::values::commit(p.openings[i]);
        const auto& encoded=p.tx.outputs[i].coin.commitment;
        for (size_t j=0; j<encoded.size(); ++j)
            require(encoded[j]==(uint16_t(commitment[2*j]) | (uint16_t(commitment[2*j+1])<<8)),
                    "output opening mismatch");
        add(out,p.openings[i]);
    }
#ifdef SPARKPQ_TRANSFER_V8
    require(p.witnesses[0].original.asset == p.tx.fee_asset, "fee asset differs from funded input");
    for (const auto& o : p.openings) require(o.asset == p.tx.fee_asset, "output asset differs from fee asset");
    const auto funded = in[p.tx.fee_asset];
    require(funded >= p.tx.fee && out[p.tx.fee_asset] == funded - p.tx.fee,
            "one-input payment amounts do not balance");
#else
    require(in[0]>=p.tx.fee && in[0]-p.tx.fee==out[0] && in[1]==out[1] && in[2]==out[2],
            "asset balance or native fee mismatch");
#endif
    return p;
}

std::optional<unsigned> bench_depth(int& argc,char** argv) {
    if (argc<4 || std::string_view(argv[argc-2])!="--population") return {};
    const auto count=parse_integer(argv[argc-1]);
    size_t capacity=8;
    for (unsigned k=0; k<=7; ++k,capacity*=8) {
        if (capacity==count) { argc-=2; return k; }
    }
    throw std::runtime_error("population must be a power of eight from 8 through 2^24");
}

#ifdef SPARKPQ_TRANSFER_V8
void print_fold_counts(const Measurement& measured) {
    std::cout << ",\"first_passes\":" << measured.first_passes << ",\"first_columns\":" << measured.first_columns;
}
#elif defined(SPARKPQ_TRANSFER_V7)
void print_fold_counts(const Measurement& measured) {
    std::cout << ",\"shared_first_passes\":" << measured.first_passes
              << ",\"shared_fold_levels\":" << measured.levels
              << ",\"shared_first_columns\":" << measured.first_columns;
}
#endif

void print_stats(const transfer::Transfer& tx,const transfer::Stats& stats,size_t frame_size
#ifdef SPARKPQ_TRANSFER_V7
                 ,const Measurement& measured
#endif
                 ) {
    const auto sum=[](const auto& bodies) {
        size_t total=0;
        for (const auto& body:bodies) total+=body.size();
        return total;
    };
#ifdef SPARKPQ_TRANSFER_V7
    const size_t members=tx.membership.size();
#else
    const size_t members=sum(tx.members);
#endif
    const size_t responses=sum(tx.responses);
    std::cout << "{\"frame_bytes\":" << frame_size
              << ",\"proof_body_bytes\":" << members+responses+tx.common.size()
              << ",\"membership_body_bytes\":" << members
              << ",\"value_body_bytes\":" << tx.responses[0].size()
              << ",\"approval_body_bytes\":" << tx.responses[1].size()+tx.responses[2].size()
              << ",\"joint_attempts\":" << stats.joint_attempts
#ifndef SPARKPQ_TRANSFER_V7
              << ",\"membership_ms\":" << stats.membership_ms
#endif
              << ",\"joint_ms\":" << stats.joint_ms;
#ifdef SPARKPQ_TRANSFER_V7
    print_fold_counts(measured);
#endif
    std::cout << "}\n";
}

int run(int argc,char** argv) {
    require(argc>=2,"missing command");
    const std::string_view mode=argv[1];
    if (mode==worker_command && argc==4) {
        transfer::run_device(parse_seed(argv[2]),argv[3]);
        return 0;
    }
    if (mode=="approve" && argc==4) {
        transfer::approve_device(argv[2],parse_seed(argv[3]));
        return 0;
    }
    const auto k=bench_depth(argc,argv);
    if (((mode=="draft" || mode=="review") && argc==13+int(fee_asset_args)) || (mode=="sign" && argc==14+int(fee_asset_args))) {
        const bool drafting=mode=="draft";
        Bytes random(draft_randomness_bytes);
        if (drafting)
            require(RAND_bytes(random.data(),static_cast<int>(random.size()))==1,"random generation failed");
        else
            random=read_file(argv[12+fee_asset_args]);
        auto p=read_plan(argv,random);
        std::optional<shield::scale::Population> population;
        if (k) population.emplace(p.suite,p.ledger,*k);
        const auto count=population ? population->size() : p.ledger.size();
        const auto headers=population ? population->digest() : member::header_digest(p.ledger);
        const auto digest=transfer::intent(p.ctx,count,headers,p.tx);
        if (mode!="sign") {
            if (drafting) create_file(argv[12+fee_asset_args],random);
            std::cout << hex(digest) << '\n';
        } else {
#ifdef SPARKPQ_TRANSFER_V7
            Measurement measured;
#endif
            transfer::Stats stats;
            if (population) {
                auto ring=[&](const auto& ref,const auto& auth) {
#ifdef SPARKPQ_TRANSFER_V8
                    return measured.wrap(population->ring(ref,auth));
#else
                    return population->ring(ref,auth);
#endif
                };
                stats=transfer::prove_benchmark(p.suite,p.ctx,p.ledger,count,headers,ring,p.tx,p.witnesses,p.openings,p.devices);
            } else {
                stats=transfer::prove(p.suite,p.ctx,p.ledger,p.tx,p.witnesses,p.openings,p.devices);
            }
            auto wire=transfer::encode(p.tx);
            create_file(argv[13+fee_asset_args],wire);
#ifdef SPARKPQ_TRANSFER_V7
            print_stats(p.tx,stats,wire.size(),measured);
#else
            print_stats(p.tx,stats,wire.size());
#endif
        }
        return 0;
    }
    if (mode=="inspect" && argc==3 && !k) {
        const auto tx=transfer::decode(read_file(argv[2]));
        std::cout << "{\"fee\":" << tx.fee;
#ifdef SPARKPQ_TRANSFER_V8
        std::cout << ",\"fee_asset\":" << unsigned(tx.fee_asset);
#endif
        std::cout << ",\"tags\":[";
        for (size_t i=0; i<tx.nullifiers.size(); ++i) {
            if (i) std::cout << ',';
#ifdef SPARKPQ_TRANSFER_V6
            std::cout << '"' << hex(member::pack_tag(tx.nullifiers[i])) << '"';
#else
            std::cout << '"' << hex(tx.nullifiers[i]) << '"';
#endif
        }
        std::cout << "]";
#ifdef SPARKPQ_TRANSFER_V6
        std::cout << ",\"note_bytes\":" << wallet::shielded_note_bytes
                  << ",\"public_tag_bytes\":" << sizeof(member::PackedTag)
#ifdef SPARKPQ_TRANSFER_V8
                  << ",\"membership_bytes\":[" << tx.membership.size()
#elif defined(SPARKPQ_TRANSFER_V7)
                  << ",\"shared_membership_bytes\":" << tx.membership.size()
                  << ",\"membership_bytes\":[" << tx.membership.size()
#else
                  << ",\"membership_bytes\":[" << tx.members[0].size() << ',' << tx.members[1].size() << ',' << tx.members[2].size()
#endif
                  << "],\"common_bytes\":" << tx.common.size()
                  << ",\"response_bytes\":[" << tx.responses[0].size() << ',' << tx.responses[1].size() << ',' << tx.responses[2].size() << ']';
#endif
        std::cout << "}\n";
        return 0;
    }
    if (mode=="verify" && argc==7) {
        transfer::Context ctx{parse_seed(argv[2]),parse_seed(argv[3]),parse_seed(argv[4])};
        const nb::OfflineSuite suite(wallet::shielded_wallet_domain(ctx.chain));
        auto tx=transfer::decode(read_file(argv[6]));
        const auto ledger=read_ledger(argv[5]);
        if (k) {
#ifdef SPARKPQ_TRANSFER_V7
            Measurement measured;
#endif
            using Clock=std::chrono::steady_clock;
            const auto begin=Clock::now();
            shield::scale::Population population(suite,ledger,*k);
            const auto ready=Clock::now();
            auto ring=[&](const auto& ref,const auto& auth) {
#ifdef SPARKPQ_TRANSFER_V8
                return measured.wrap(population.ring(ref,auth));
#else
                return population.ring(ref,auth);
#endif
            };
            require(transfer::verify_benchmark(suite,ctx,population.size(),population.digest(),ring,tx),"benchmark transfer did not verify");
            const auto done=Clock::now();
            const std::chrono::duration<double,std::milli> setup=ready-begin, proof=done-ready;
            std::cout<<"{\"population_ms\":"<<setup.count()<<",\"verify_ms\":"<<proof.count();
#ifdef SPARKPQ_TRANSFER_V7
            print_fold_counts(measured);
#endif
            std::cout << "}\n";
        } else {
            require(transfer::verify(suite,ctx,ledger,tx),"transfer did not verify");
        }
        return 0;
    }
#ifdef SPARKPQ_TRANSFER_V8
    throw std::runtime_error("expected draft/review/sign CHAIN ROOT PREVOUT FEE_ASSET FEE WALLET SLOT1 SLOT2 INDEX LEDGER OUTPUT_DIR PRIVATE_DRAFT [FRAME], approve DEVICE INTENT, or verify CHAIN ROOT PREVOUT LEDGER FRAME");
#else
    throw std::runtime_error("expected draft/sign CHAIN ROOT PREVOUT FEE WALLET SLOT1 SLOT2 I,J,K LEDGER OUTPUT_DIR PRIVATE_DRAFT [FRAME], approve DEVICE INTENT, or verify CHAIN ROOT PREVOUT LEDGER FRAME");
#endif
}
} // namespace

int main(int argc,char** argv) {
    try { return run(argc,argv); }
    catch (const std::exception& e) {
        std::cerr << "shielded transfer: " << e.what() << '\n';
        return 1;
    }
}
