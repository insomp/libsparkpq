// Deterministic synthetic policy headers for actual large-set SIZE measurements.
// Six distinct ordered pair columns per header, in eight role-major bands. The
// two spare bands repeat pairs 0 and 1. Only the prefix of funded headers comes
// from the wallet ledger. Synthetic headers deliberately have public structure.
namespace distinct_cover_bench {
constexpr size_t column_width = 9 * D;
constexpr uint16_t marker = 39173;
using Cache = std::vector<uint8_t>;
thread_local unsigned recursive_workers=4;

template <typename F>
void parallel_ranges(size_t count, const F& operation) {
    const unsigned workers = count < 65536 ? 1 : 4;
    if (workers == 1) { operation(0,count); return; }
    std::vector<std::thread> pool;
    std::vector<std::exception_ptr> errors(workers);
    try {
        for (unsigned i=0;i<workers;++i)
            pool.emplace_back([&,i] {
                try { operation(count*i/workers,count*(i+1)/workers); }
                catch (...) { errors[i]=std::current_exception(); }
            });
    } catch (...) {
        for (auto& t:pool) t.join();
        throw;
    }
    for (auto& t:pool) t.join();
    for (const auto& err:errors) if (err) std::rethrow_exception(err);
}

std::shared_ptr<const Cache> packed_octets(unsigned k, size_t notes) {
    // This lookup contains only deterministic public bits. Generating one table
    // per process/depth also permits a fresh verifier to rebuild it independently.
    static std::array<std::shared_ptr<const Cache>,8> cached;
    static std::mutex mutex;
    std::lock_guard lock(mutex);
    if (const auto& cached_value=cached.at(k)) return cached_value;
    auto bytes=std::make_shared<Cache>(notes*D);
    parallel_ranges(notes,[&](size_t begin,size_t end) {
        constexpr std::string_view domain="SPQ-PACKED-BINARY";
        // Same domain, canonical header and 2-byte uniform_mod(2) sampling
        // as threshold::packed::coin_factors. Only input words 0 and 1 vary.
        std::vector<uint8_t> input(domain.begin(),domain.end());
        input.push_back(1); input.push_back(8);
        const size_t off=input.size();
        input.resize(off+6*D);
        input[off+4]=uint8_t(marker);
        input[off+5]=uint8_t(marker>>8);
        for (size_t i=begin;i<end;++i) {
            const uint16_t lo=uint16_t(i%P), hi=uint16_t(i/P);
            input[off]=uint8_t(lo); input[off+1]=uint8_t(lo>>8);
            input[off+2]=uint8_t(hi); input[off+3]=uint8_t(hi>>8);
            std::array<uint8_t,2*8*D> stream;
            Shake128(input).squeeze(stream);
            for(size_t c=0;c<D;++c){
                unsigned value=0;
                for(size_t lane=0;lane<8;++lane) value|=(stream[2*(lane*D+c)]&1u)<<lane;
                (*bytes)[i*D+c]=uint8_t(value);
            }
        }
    });
    cached[k]=bytes;
    return bytes;
}

const uint16_t* base_column(const Ring& ring,size_t record,size_t band) {
    return ring.coeffs.data()+(6*record+band%6)*ring.nd;
}

void column(const Ring& ring,size_t note,size_t band,std::span<uint16_t> out) {
    if(note<ring.distinct_bench_funded){
        std::copy_n(base_column(ring,note,band),ring.nd,out.begin());
        return;
    }
    // Each index has a distinct nonzero canonical ownership key. The remaining
    // base words, refreshed commitment, and three policy roles are fixed. This
    // population models distinct public headers and does not certify funding.
    std::copy_n(base_column(ring,0,band),ring.nd,out.begin());
    std::fill_n(out.begin(),3*D,0);
    out[0]=uint16_t(note%P); out[1]=uint16_t(note/P); out[2]=marker;
    const auto* bits=ring.distinct_bench_packed->data()+note*D;
    std::copy_n(bits,D,out.begin()+4*D);
}

std::vector<uint16_t> first_fold(const Ring& ring,std::span<const uint16_t> phi) {
    if(phi.size()!=8*column_width) throw std::invalid_argument("distinct first-fold dimensions");
    const auto notes=ring.distinct_bench_notes;
    std::array<std::array<uint16_t,8>,8> fixed{};
    // All synthetic columns share the refreshed commitment, marker and eight
    // public role-difference blocks. Precompute just these linear terms.
    for (size_t row=0;row<8;++row) {
        const auto* challenge=phi.data()+row*column_width;
        for(size_t band=0;band<8;++band){
            const auto* col=base_column(ring,0,band);
            uint64_t acc=uint64_t(challenge[2])*marker;
            for(size_t j=3*D;j<4*D;++j) acc+=uint64_t(challenge[j])*col[j];
            for(size_t j=5*D;j<column_width;++j) acc+=uint64_t(challenge[j])*col[j];
            fixed[row][band]=uint16_t(acc%P);
        }
    }
    std::vector<uint16_t> out(notes*D);
    parallel_ranges(notes,[&](size_t begin,size_t end){
        for(size_t note=begin;note<end;++note){
            auto* folded=out.data()+note*D;
            if(note<ring.distinct_bench_funded){
                for(size_t row=0;row<8;++row) for(size_t band=0;band<8;++band){
                    const auto* col=base_column(ring,note,band);
                    const auto* challenge=phi.data()+row*column_width;
                    uint64_t acc=0;
                    for(size_t j=0;j<column_width;++j) acc+=uint64_t(challenge[j])*col[j];
                    folded[row*8+band]=uint16_t(acc%P);
                }
                continue;
            }
            const auto* bits=ring.distinct_bench_packed->data()+note*D;
            for(size_t row=0;row<8;++row){
                const auto* challenge=phi.data()+row*column_width;
                uint32_t tag_sum=0; // 64 * 255 * (P-1) fits 32 bits.
                for(size_t j=0;j<D;++j) tag_sum+=uint32_t(challenge[4*D+j])*bits[j];
                const auto varying=(tag_sum+uint64_t(challenge[0])*(note%P)
                                   +uint64_t(challenge[1])*(note/P))%P;
                for(size_t band=0;band<8;++band)
                    folded[8*row+band]=uint16_t((varying+fixed[row][band])%P);
            }
        }
    });
    return out;
}
} // namespace distinct_cover_bench

DistinctBenchWorkerScope::DistinctBenchWorkerScope(unsigned workers)
    : previous_(distinct_cover_bench::recursive_workers) {
    if (workers<1 || workers>4) throw std::invalid_argument("distinct recursion worker budget must be 1..4");
    distinct_cover_bench::recursive_workers=workers;
}
DistinctBenchWorkerScope::~DistinctBenchWorkerScope() {
    distinct_cover_bench::recursive_workers=previous_;
}

void distinct_note_ring_for_size_bench(Ring& ring,unsigned k,size_t funded_count) {
    using namespace distinct_cover_bench;
    if(k<1 || k>7 || ring.nd!=column_width || ring.size()!=D ||
       ring.coeffs.size()!=D*ring.nd || ring.periodic_count_for_bench || ring.distinct_bench_notes ||
       funded_count<1 || funded_count>D/6)
        throw std::invalid_argument("distinct benchmark requires the 64-column packed policy fixture");
    for(size_t j=0;j<funded_count;++j){
        const auto* c=base_column(ring,j,0);
        // Reject any admitted key in the reserved synthetic owner-key domain.
        if(c[2]==marker && std::all_of(c+3,c+2*D,[](auto x){return x==0;}))
            throw std::invalid_argument("real note collides with synthetic key space");
    }
    ring.distinct_bench_notes=(size_t(D)<<(3*k))/8;
    ring.distinct_bench_funded=funded_count;
    ring.distinct_recursive_workers=recursive_workers;
    ring.distinct_bench_packed=packed_octets(k,ring.distinct_bench_notes);
}

Ring materialize_distinct_size_bench(const Ring& pattern) {
    using namespace distinct_cover_bench;
    if(!pattern.distinct_bench_notes || pattern.size()>4096)
        throw std::invalid_argument("explicit distinct reference limited to 4096 columns");
    Ring dense{pattern.nd,{}};
    dense.coeffs.resize(pattern.size()*pattern.nd);
    for(size_t band=0;band<8;++band) for(size_t note=0;note<pattern.distinct_bench_notes;++note){
        const auto index=band*pattern.distinct_bench_notes+note;
        column(pattern,note,band,{dense.coeffs.data()+index*pattern.nd,pattern.nd});
    }
    return dense;
}
