// Reuse the pinned native carrier mint and payer random-tape regression helpers.
// They exercise the real wallet, liboqs ML-KEM and native mint value proof.
#define main upstream_two_coin_test_main
#include "two_notes.cpp"
#undef main
#include <sys/stat.h>

namespace packed_notes {
constexpr size_t members = 64;
constexpr size_t note_bytes = 1317;
constexpr size_t header_bytes = 3 * bloom::D * 2;
constexpr size_t owner_polys = OFFLINE_BASE + OFFLINE_MASK;

template<class Range>
void append_coeffs(Bytes& out, const Range& coefficients) {
    for (auto x : coefficients) {
        require(x < bloom::P, "noncanonical public coefficient");
        out.push_back(uint8_t(x));
        out.push_back(uint8_t(x >> 8));
    }
}

Bytes column(const Coin& coin) {
    require(coin.key.size() == 2 * bloom::D, "native public key length");
    Bytes b;
    append_coeffs(b, coin.key);
    append_coeffs(b, coin.commitment);
    require(b.size() == header_bytes, "native header width");
    return b;
}

Bytes envelope(const Coin& coin) {
    auto b = column(coin);
    require(coin.note.size() == note_bytes && coin.note[0] == version, "native note width or version");
    b.insert(b.end(), coin.note.begin(), coin.note.end());
    return b;
}
Coin decode(const Bytes& b) {
    require(b.size() == header_bytes + note_bytes && b[header_bytes] == version, "wrong envelope");
    Coin coin;
    auto at = [&](size_t j) { return uint16_t(b[2*j]) | uint16_t(b[2*j+1]) << 8; };
    for (size_t j = 0; j < 2*bloom::D; ++j) coin.key.push_back(at(j));
    for (size_t j = 0; j < bloom::D; ++j) coin.commitment[j] = at(2*bloom::D+j);
    coin.note.assign(b.begin()+header_bytes,b.end());
    require(envelope(coin) == b, "noncanonical native envelope");
    return coin;
}

void append_blind(Bytes& b, const Opening& opening) {
    require(opening.randomness.size() == R, "blinding polynomial count");
    for (const auto& polynomial : opening.randomness)
        for (auto c : polynomial) {
            require(c <= 1, "nonbinary commitment opening");
            b.push_back(uint8_t(c));
        }
}

// Evaluate the public linear maps on standard basis vectors. The routine only
// touches the public suite and public basis vectors. No payment witness enters.
Bytes public_matrices(const OfflineSuite& suite) {
    std::array<Bytes,2> rows;
    for (size_t j = 0; j < owner_polys; ++j) {
        bloom::SecretKey basis;
        basis.s.resize(owner_polys * bloom::D);
        basis.s[j*bloom::D] = 1;
        const auto pub = suite.public_key(basis);
        for (size_t r = 0; r < rows.size(); ++r)
            append_coeffs(rows[r], std::span<const uint16_t>(pub).subspan(r*bloom::D,bloom::D));
    }
    Bytes b = std::move(rows[0]);
    b.insert(b.end(),rows[1].begin(),rows[1].end());
    Opening o{2, bloom::PolyVec(R)}; // bits(amount - 1) = polynomial 1
    append_coeffs(b, suite.values().commit(o));
    o.amount = 1;
    for (auto& h : o.randomness) {
        h[0] = 1;
        append_coeffs(b,suite.values().commit(o));
        h[0] = 0;
    }
    require(b.size() == (2*owner_polys+1+R)*bloom::D*2, "public matrix length");
    return b;
}

int pay_and_record(const fs::path& dir,bool replay) {
    const auto chain=read_seed(dir/"chain"), prev=read_seed(dir/"prev");
    const OfflineSuite suite(carrier::setup_seed(chain,version));
    const auto address=wallet::decode_offline_address(read(dir/"address"));
    const auto state=carrier::decode(read(dir/"snapshot")).before;
    carrier::Context ctx{chain,{prev},value,state.coins.empty()};
    if (replay) tape::bytes=read(dir/"randomness");
    tape::mode=replay?tape::Mode::replay:tape::Mode::save;
    auto receipt=wallet::pay_offline(suite,chain,address,value);
    auto wire=mint_wire(suite,state,ctx,{receipt});
    tape::mode=tape::Mode::normal;
    require(tape::bytes.size()==32+32+12+32,"native payer tape length");
    if (replay) require(tape::cursor==tape::bytes.size() && wire==read(dir/"public_mint"),
                        "payer failed to reconstruct entire mint");
    else { save(dir/"randomness",tape::bytes); save(dir/"public_mint",wire); }
    return 0;
}

void make(const fs::path& dir,const std::string& binary) {
    require(fs::create_directory(dir),"output directory must be new");
    const auto chain=wallet::new_root(), recipient_seed=wallet::new_root();
    const OfflineSuite suite(carrier::setup_seed(chain,version));
    const auto addr=wallet::OfflineWallet(recipient_seed,chain,suite).address();
    save(dir/"chain.pub",chain); save(dir/"suite.pub",suite.seed()); save(dir/"matrix.bin",public_matrices(suite));
    std::array<uint8_t,2> pos{};
    do { const auto draw=wallet::new_root(); pos={uint8_t(draw[0]%members),uint8_t(draw[1]%members)}; } while(pos[0]==pos[1]);
    save(dir/"positions.private",pos);
    Book book{suite,chain,{}};
    std::set<Bytes> addresses{wallet::encode_offline_address(addr)};
    std::vector<Coin> archived;
    Bytes funding;
    for (size_t n=0; n<members; ++n) {
        const auto prev=wallet::new_root();
        carrier::Context ctx{chain,{prev},value,n==0};
        Bytes wire;
        if (n==pos[0] || n==pos[1]) {
            const size_t index=n==pos[0]?0:1;
            const auto payer=dir/("payer"+std::to_string(index));
            require(fs::create_directory(payer),"payer dir");
            save(payer/"chain",chain); save(payer/"prev",prev);
            save(payer/"address",wallet::encode_offline_address(addr));
            save(payer/"snapshot",carrier::encode({book.state,MintPQ{},version}));
            launch(binary,payer,false); launch(binary,payer,true);
            wire=read(payer/"public_mint");
        } else {
            const auto other=wallet::OfflineWallet(wallet::new_root(),chain,suite).address();
            require(addresses.insert(wallet::encode_offline_address(other)).second,"duplicate background address");
            auto payment=wallet::pay_offline(suite,chain,other,value);
            wire=mint_wire(suite,book.state,ctx,{payment});
        }
        book.apply(ctx,wire);
        auto tx=carrier::decode(wire);
        archived.push_back(std::get<MintPQ>(tx.op).coins.at(0));
        funding.insert(funding.end(),prev.begin(),prev.end());
        for(unsigned i=0; i<4; ++i) funding.push_back(uint8_t(wire.size()>>(i*8)));
        funding.insert(funding.end(),wire.begin(),wire.end());
    }
    save(dir/"funding.public",funding);
    require(book.state.coins.size()==members && book.state.value==members*value,"admitted native cover");
    save(dir/"native-funding-root.pub",carrier::root(chain,book.state,version));
    wallet::OfflineWallet recipient(recipient_seed,chain,suite);
    auto viewer=recipient.view();
    Bytes ring;
    for (size_t n=0; n<members; ++n) {
        const auto& coin=archived.at(n);
        require(column(coin)==column(book.state.coins.at(n)),"archive and admitted header differ");
        auto header=column(coin);
        ring.insert(ring.end(),header.begin(),header.end());
        const bool expected=n==pos[0] || n==pos[1];
        auto seen=wallet::scan_offline(suite,viewer,coin);
        auto owned=recipient.recover(coin);
        require(bool(seen)==expected && bool(owned)==expected,"offline scanner result");
        if (owned) {
            require(owned->opening.amount==value && suite.public_key(owned->secret)==coin.key &&
                    suite.values().commit(owned->opening)==coin.commitment,"native owner and opening");
            const size_t label=n==pos[0]?0:1;
            Bytes witness=owned->secret.s;
            require(witness.size()==owner_polys*bloom::D,"native owner witness width");
            append_blind(witness,owned->opening);
            save(dir/("coin"+std::to_string(label)+".private"),witness);
        }
    }
    require(addresses.size()==members-1 && ring.size()==members*header_bytes,"address count or ring size");
    save(dir/"ring.bin",ring);
    auto w0=read(dir/"coin0.private"), w1=read(dir/"coin1.private");
    require(w0.size()==w1.size() && std::equal(w0.begin(),w0.begin()+OFFLINE_BASE*bloom::D,w1.begin()),
            "receiver master witness differs");
    require(!std::equal(w0.begin()+OFFLINE_BASE*bloom::D,w0.begin()+owner_polys*bloom::D,
                        w1.begin()+OFFLINE_BASE*bloom::D),"independent notes have equal ownership masks");

    for(size_t k=0; k<2; ++k) {
        const auto receiver_seed=wallet::new_root();
        const auto receiver=wallet::OfflineWallet(receiver_seed,chain,suite).address();
        auto output=wallet::pay_offline(suite,chain,receiver,value-fee);
        const auto prefix="out"+std::to_string(k);
        save(dir/(prefix+".pub"),envelope(output.coin));
        Bytes blind; append_blind(blind,output.opening); save(dir/(prefix+".private"),blind);
        save(dir/("payee"+std::to_string(k)+".private"),receiver_seed);
    }
    std::cout<<"PASS native_funded_single_output_mints=64 distinct_recipient_addresses=63 independent_challenge_payers=2 full_mint_random_tapes_replayed=2 tape_bytes_per_payer=108 restored_incoming_and_spendable_notes=2 public_coin_header_B=384 native_payee_envelope_B=1701\n";
}

void verify_public(const fs::path& dir) {
    const auto chain=read_seed(dir/"chain.pub");
    const OfflineSuite suite(carrier::setup_seed(chain,version));
    require(suite.seed()==read_seed(dir/"suite.pub") && public_matrices(suite)==read(dir/"matrix.bin"),"public setup mismatch");
    const auto funding=read(dir/"funding.public");
    size_t off=0;
    auto take=[&](size_t n) {
        require(n<=funding.size()-off,"truncated funding records");
        auto part=std::span<const uint8_t>(funding).subspan(off,n);
        off+=n;
        return part;
    };
    Book book{suite,chain,{}};
    std::set<Seed> credits;
    for(size_t n=0; n<members; ++n) {
        const auto prev=take(32);
        Seed id{};
        std::copy(prev.begin(),prev.end(),id.begin());
        require(credits.insert(id).second,"repeated credit");
        const auto encoded_length=take(4);
        size_t length=0;
        for(unsigned i=0; i<4; ++i) length|=size_t(encoded_length[i])<<(8*i);
        const auto wire=take(length);
        const Bytes bytes(wire.begin(),wire.end());
        auto tx=carrier::decode(bytes);
        const auto& mint=std::get<MintPQ>(tx.op);
        require(mint.fee==0 && mint.coins.size()==1,"funding shape");
        book.apply({chain,{id},value,n==0},bytes);
    }
    require(off==funding.size() && book.state.coins.size()==members && book.state.value==members*value,"funding ledger");
    auto root=carrier::root(chain,book.state,version);
    require(root==read_seed(dir/"native-funding-root.pub"),"public funding checkpoint mismatch");
    Bytes headers;
    for(const auto& coin:book.state.coins) {
        const auto entry=column(coin);
        headers.insert(headers.end(),entry.begin(),entry.end());
    }
    require(headers==read(dir/"ring.bin"),"public covered headers mismatch");
    std::cout<<"PASS wallet_free_mints_verified=64 distinct_research_credits=64 public_header_rows_rederived=64 native_funding_checkpoint_matched=1 public_suite_and_matrices_rederived=1\n";
}

void check_outputs(const fs::path& dir,const fs::path& first,const fs::path& second) {
    auto chain=read_seed(dir/"chain.pub");
    OfflineSuite suite(carrier::setup_seed(chain,version));
    require(suite.seed()==read_seed(dir/"suite.pub") && public_matrices(suite)==read(dir/"matrix.bin"),"public setup mismatch");
    const std::array outputs{decode(read(first)),decode(read(second))};
    for(size_t k=0;k<outputs.size();++k) {
        wallet::OfflineWallet wallet(read_seed(dir/("payee"+std::to_string(k)+".private")),chain,suite);
        auto opened=wallet.recover(outputs[k]);
        require(opened && opened->opening.amount==value-fee && suite.public_key(opened->secret)==outputs[k].key &&
                suite.values().commit(opened->opening)==outputs[k].commitment,"payee failed to recover spendable note");
        require(!wallet.recover(outputs[1-k]),"wrong payee recovered");
    }
    std::cout<<"PASS native_payees_recovered_spend_witness=2 wrong_payee_rejections=2 recomputed_public_suite_and_matrices=1\n";
}
}

int main(int argc,char** argv) {
    try {
        ::umask(0077);
        if(argc==4 && std::string(argv[1])=="payer") return packed_notes::pay_and_record(argv[2],std::string(argv[3])=="replay");
        if(argc==3 && std::string(argv[1])=="make") packed_notes::make(argv[2],fs::canonical(argv[0]).string());
        else if(argc==3 && std::string(argv[1])=="public-check") packed_notes::verify_public(argv[2]);
        else if(argc==5 && std::string(argv[1])=="check") packed_notes::check_outputs(argv[2],argv[3],argv[4]);
        else throw std::invalid_argument("usage: native_notes make NEW_PRIVATE_DIR | public-check PUBLIC_DIR | check PRIVATE_DIR OUT0_ENVELOPE OUT1_ENVELOPE");
    } catch(const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
