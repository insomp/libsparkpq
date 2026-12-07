# Local test report — v0.1.0

Execution environment: Linux x86-64, CMake 3.31.6. Tests were run against the packaged source. The project uses synthetic public matrices and secrets; no actual wallet or signature proof was used.

| Configuration | Result |
|---|---|
| GCC 14.2.0, Release | Build and CTest passed; 2,654 checks passed |
| Clang 17.0.0, Debug, AddressSanitizer + UndefinedBehaviorSanitizer | Build and CTest passed; 2,654 checks passed; no sanitizer findings in tested paths |
| Parent CMake smoke project, GCC Release | Build and CTest passed |
| Reference tag example, both compilers | `u=B*s mod 17 = [7, 3]`; signing returned `proof backend unavailable` |

The check count includes 250 deterministic randomized polynomial multiplication trials (two assertions per trial), 2,000 random/mutated parser inputs, plus targeted arithmetic, encoding, domain, parser, negative and API tests. The checks are assertions within one unit-test executable, not 2,654 separate CTest test suites. The test provider is deliberately insecure and is linked only in that test executable; proof binding tests demonstrate integration behavior, not the security of a real cryptographic proof.

No upstream Firo build, actual BLOOM LRS, post-quantum security assessment, 2^24-member verification benchmark, side-channel test, fuzz campaign, Windows build or macOS build was performed. GitHub DNS failed in the build environment, so the integration smoke target is generic, not an actual Firo build. CI is provided for future runs; it has not been executed remotely.
