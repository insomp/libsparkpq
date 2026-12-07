// GNU/Linux benchmark instrumentation for the actual rank-8 native verifier.
#include <bloom/lrs.h>
#include <bloom/shake.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <unistd.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string_view>

#ifndef SHAKE_CTOR
#error SHAKE_CTOR must name the ordinary SHAKE128 byte-span constructor.
#endif
#define STRING_IMPL(s) #s
#define STRING(s) STRING_IMPL(s)

namespace {
std::atomic<std::uint64_t> shake_calls{0}, coin_expansions{0};
std::uint64_t read_bytes() {
    std::ifstream f("/proc/self/io");
    std::string key;
    std::uint64_t value;
    while (f >> key >> value) if (key == "read_bytes:") return value;
    throw std::runtime_error("no process I/O counters");
}
struct Resident {size_t total, present;};
Resident ring_pages(const bloom::Ring& ring) {
    const auto page = static_cast<std::uintptr_t>(sysconf(_SC_PAGESIZE));
    const auto first = reinterpret_cast<std::uintptr_t>(ring.coeffs.data());
    const auto start = first / page * page;
    const auto end = first + ring.coeffs.size() * sizeof(std::uint16_t);
    const auto size = end - start;
    std::vector<unsigned char> cache((size + page - 1) / page);
    if (mincore(reinterpret_cast<void*>(start), size, cache.data()) != 0)
        throw std::runtime_error("mincore failed");
    const auto n = std::count_if(cache.begin(), cache.end(), [](unsigned char c){return c & 1;});
    return {cache.size(), static_cast<size_t>(n)};
}
}
using ByteSpan = std::span<const std::uint8_t>;
extern "C" void real_shake(bloom::Shake128*, ByteSpan) asm("__real_" STRING(SHAKE_CTOR));
extern "C" void wrapped_shake(bloom::Shake128*, ByteSpan) asm("__wrap_" STRING(SHAKE_CTOR));
extern "C" void wrapped_shake(bloom::Shake128* self, ByteSpan bytes) {
    constexpr std::string_view prefix = "SPQ-PACKED-BINARY";
    ++shake_calls;
    if (bytes.size() >= prefix.size() &&
        std::equal(prefix.begin(), prefix.end(), bytes.begin())) ++coin_expansions;
    real_shake(self,bytes);
}
using Verify = bool(const bloom::PublicParams&, const bloom::Ring&, const bloom::Seed&,
                    const std::vector<std::uint8_t>&, const bloom::Signature&);
extern "C" Verify real_verify asm("__real_" STRING(VERIFY_SYMBOL));
extern "C" Verify wrapped_verify asm("__wrap_" STRING(VERIFY_SYMBOL));
extern "C" bool wrapped_verify(const bloom::PublicParams& pp, const bloom::Ring& ring,
        const bloom::Seed& digest, const std::vector<std::uint8_t>& msg, const bloom::Signature& sig) {
    if (ring.size() < 262144) return real_verify(pp,ring,digest,msg,sig);
    if (ring.expand_lab || !ring.mapped_lab.empty() || ring.coeffs.size()!=ring.size()*ring.nd)
        throw std::runtime_error("expected the owned in-memory ring with no expansion callback");
    const auto before_checks=coin_expansions.load();
    const auto pages=ring_pages(ring);
    if (pages.present!=pages.total || before_checks<ring.size())
        throw std::runtime_error("ring not fully resident or missing expansion positive control");
    for (unsigned i=0;i<3;++i) {
        const auto start_sha=shake_calls.load(), start_coin=coin_expansions.load();
        const auto start_io=read_bytes();
        rusage start_ru{},end_ru{};
        if (getrusage(RUSAGE_SELF,&start_ru)!=0) throw std::runtime_error("getrusage");
        const auto start=std::chrono::steady_clock::now();
        const bool ok=real_verify(pp,ring,digest,msg,sig);
        const auto end=std::chrono::steady_clock::now();
        if (getrusage(RUSAGE_SELF,&end_ru)!=0) throw std::runtime_error("getrusage");
        const auto end_io=read_bytes();
        if (!ok) return false; // Original harness deliberately checks a truncated proof after the valid one.
        const auto delta_coin=coin_expansions.load()-start_coin;
        const auto delta_sha=shake_calls.load()-start_sha;
        if (delta_coin!=0 || delta_sha==0) throw std::runtime_error("unexpected verifier SHAKE counters");
        std::cerr<<"rank=8 members="<<ring.size()<<" repeat="<<i+1<<" accepted=1 before_checks="<<before_checks
                 <<" packed_expansion_calls="<<delta_coin<<" plain_shake_calls="<<delta_sha
                 <<" owned_bytes="<<ring.coeffs.size()*sizeof(std::uint16_t)
                 <<" mapped_elements="<<ring.mapped_lab.size()<<" expansion_callback="<<(ring.expand_lab!=nullptr)
                 <<" pages_resident="<<pages.present<<"/"<<pages.total
                 <<" disk_read_bytes="<<end_io-start_io<<" major_faults="<<end_ru.ru_majflt-start_ru.ru_majflt
                 <<" max_rss_kib="<<end_ru.ru_maxrss<<" verify_ms="
                 <<std::chrono::duration<double,std::milli>(end-start).count()<<"\n";
    }
    return true;
}
