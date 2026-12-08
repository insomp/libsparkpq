"""Build round-suspendable versions of the pinned membership algebra.

Keep parsing, all equations, canonical opening and norm checks identical to
the existing backend. Replace only the challenge schedule, fold and wire
handling. Both v7 functions run inside the generated lrs translation unit.
"""
from pathlib import Path

def prepare(dest):
    path = Path(dest) / 'src/lrs.cpp'
    source = path.read_text()
    begin = source.index('Signature sign(const PublicParams&')
    mid = source.index('bool verify(const PublicParams&', begin)
    end = source.index('\n} // namespace bloom', mid)
    prover, verifier = source[begin:mid], source[mid:end]

    def change(s, before, after, count=1):
        if s.count(before) != count:
            raise ValueError(f'Unexpected shared membership backend: {before[:100]}')
        return s.replace(before, after)

    prover = change(prover, 'Signature sign(', 'shared_v7::Lane<Signature> shared_v7::prove_lane(')
    prover = change(prover, 'SignStats* stats)', 'shared_v7::Feed& feed)')
    prover = change(prover, '        if (stats) stats->attempts = attempt;\n', '')
    start = prover.index('            C.draw_phi0(tr);')
    stop = prover.index('        // Garbage for the Type-2 batch', start)
    prover = prover[:start] + '''            for (size_t j = 0; j < k; ++j) {
                co_yield shared_v7::Event{shared_v7::Round::fold, tr.st};
                tr.absorb(0x77, std::vector<uint8_t>(feed.round_seed.begin(),feed.round_seed.end()));
                if (j == 0) C.phi0 = feed.phi; else C.phis.push_back(feed.phi);
                xm[rw.w(j)] = poly_scale(feed.selected, b);
                tw.push_back(poly_add(Bs2[rw.w(j)], xm[rw.w(j)]));
                tr.absorb(uint8_t(20 + j), PolyVec{tw.back()});
            }
            C.Tk = feed.terminal_table;
        }

''' + prover[stop:]
    prover = change(prover, 'cseed = joint::detail::prover_challenge(cseed);',
        'co_yield shared_v7::Event{shared_v7::Round::terminal, cseed};\n        cseed = feed.common;')
    prover = change(prover, '{ joint::detail::rejected_response(); continue; }', 'throw joint::Retry();')
    prover = change(prover, 'if (joint::detail::compact()) bw.polys(PolyVec{tv[0]}); else bw.polys(tv);', 'bw.polys(PolyVec{tv[0]});')
    prover = change(prover, '        if (!joint::detail::signing()) for (auto v : cseed) bw.bits(v, 8);\n', '')
    prover = change(prover, 'return sig;', 'co_return sig;')

    verifier = change(verifier, 'bool verify(', 'shared_v7::Lane<bool> shared_v7::verify_lane(')
    verifier = change(verifier, 'const Signature& sig)', 'const Signature& sig, shared_v7::Feed& feed)')
    start = verifier.index('    PolyVec tv = br.polys(')
    stop = verifier.index('    const auto z1', start)
    verifier = verifier[:start] + '    PolyVec tv = br.polys(1);\n    const Seed cseed=feed.common;\n' + verifier[stop:]
    start = verifier.index('        C.draw_phi0(tr);')
    stop = verifier.index('    tr.absorb(13, tg);', start)
    verifier = verifier[:start] + '''        for (size_t j = 0; j < k; ++j) {
            co_yield shared_v7::Event{shared_v7::Round::fold, tr.st};
            tr.absorb(0x77, std::vector<uint8_t>(feed.round_seed.begin(),feed.round_seed.end()));
            if (j == 0) C.phi0=feed.phi; else C.phis.push_back(feed.phi);
            tr.absorb(uint8_t(20 + j), PolyVec{tw[j]});
        }
        C.Tk=feed.terminal_table;
    }
''' + verifier[stop:]
    verifier = change(verifier, 'if (joint::detail::compact()) tv.push_back(expected_tv);\n    else if (expected_tv != tv[1]) return false;', 'tv.push_back(expected_tv);')
    verifier = change(verifier, 'return joint::detail::capture(check, cseed);',
                      'co_yield shared_v7::Event{shared_v7::Round::terminal, check};\n    co_return true;')
    verifier=verifier.replace('return false;', 'co_return false;')
    source = '#include "shared_backend_v7.hpp"\n' + source[:end] + '\n' + prover + '\n' + verifier + source[end:]
    path.write_text(source)
