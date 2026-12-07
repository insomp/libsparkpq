# Opt-in, research only. No upstream sources are stored in libsparkpq.
find_package(Python3 REQUIRED COMPONENTS Interpreter)
find_package(Threads REQUIRED)
set(BLOOM_GENERATED "${CMAKE_CURRENT_BINARY_DIR}/generated")
execute_process(COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/prepare.py"
    "${SPARKPQ_BLOOM_SOURCE_DIR}" "${BLOOM_GENERATED}"
    RESULT_VARIABLE rc)
if(NOT rc EQUAL 0)
    message(FATAL_ERROR "Pinned BLOOM source preparation failed")
endif()
add_library(sparkpq_bloom_experiment STATIC
    "${BLOOM_GENERATED}/src/lrs.cpp"
    "${BLOOM_GENERATED}/src/arith.cpp"
    "${BLOOM_GENERATED}/src/shake.cpp"
    native.cpp)
target_include_directories(sparkpq_bloom_experiment PUBLIC "${BLOOM_GENERATED}/include" "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(sparkpq_bloom_experiment PUBLIC cxx_std_20)
target_link_libraries(sparkpq_bloom_experiment PUBLIC Threads::Threads)
target_compile_options(sparkpq_bloom_experiment PRIVATE -ffp-contract=off)
if(SPARKPQ_SANITIZERS)
    target_compile_options(sparkpq_bloom_experiment PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(sparkpq_bloom_experiment PUBLIC -fsanitize=address,undefined)
endif()
add_executable(sparkpq_native_bloom_tests test.cpp)
target_link_libraries(sparkpq_native_bloom_tests PRIVATE sparkpq_bloom_experiment)
add_test(NAME sparkpq_native_bloom_tests COMMAND sparkpq_native_bloom_tests)
set_tests_properties(sparkpq_native_bloom_tests PROPERTIES TIMEOUT 300)

# Durable laboratory journal and canonical wire tests; no node/UTXO linkage.
option(SPARKPQ_BUILD_DURABLE_STATE "Build SQLite laboratory journal" ON)
if(SPARKPQ_BUILD_DURABLE_STATE)
find_package(SQLite3 REQUIRED)
add_library(sparkpq_bloom_state STATIC state.cpp)
target_link_libraries(sparkpq_bloom_state PUBLIC sparkpq_bloom_experiment SQLite::SQLite3)
add_executable(sparkpq_bloom_state_tests state_test.cpp)
target_link_libraries(sparkpq_bloom_state_tests PRIVATE sparkpq_bloom_state)
add_test(NAME sparkpq_bloom_state_tests COMMAND sparkpq_bloom_state_tests)
endif()
option(SPARKPQ_BUILD_PQ_WALLET "Build ML-KEM note and wallet experiment" OFF)
if(SPARKPQ_BUILD_PQ_WALLET)
    find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto)
    add_library(sparkpq_bloom_wallet STATIC wallet.cpp)
    target_link_libraries(sparkpq_bloom_wallet PUBLIC sparkpq_bloom_experiment OpenSSL::Crypto)
    add_executable(sparkpq_bloom_wallet_tests wallet_test.cpp)
    target_link_libraries(sparkpq_bloom_wallet_tests PRIVATE sparkpq_bloom_wallet)
    add_test(NAME sparkpq_bloom_wallet_tests COMMAND sparkpq_bloom_wallet_tests)
endif()
add_executable(sparkpq_bloom_scale scale.cpp)
target_link_libraries(sparkpq_bloom_scale PRIVATE sparkpq_bloom_experiment)
add_executable(sparkpq_bloom_funding_probe funding_probe.cpp)
target_link_libraries(sparkpq_bloom_funding_probe PRIVATE sparkpq_bloom_experiment)

# Isolated research benchmark: does not alter LabPool validation or wire format.
add_executable(sparkpq_bloom_unified_bench unified_bench.cpp)
target_link_libraries(sparkpq_bloom_unified_bench PRIVATE sparkpq_bloom_experiment)
add_test(NAME sparkpq_bloom_unified_bench COMMAND sparkpq_bloom_unified_bench 0)
set_tests_properties(sparkpq_bloom_unified_bench PROPERTIES TIMEOUT 600)

add_executable(sparkpq_bloom_packed_scale packed_scale.cpp)
target_link_libraries(sparkpq_bloom_packed_scale PRIVATE sparkpq_bloom_experiment)
add_test(NAME sparkpq_bloom_packed_smoke COMMAND sparkpq_bloom_packed_scale 0 1 1)

add_executable(sparkpq_bloom_fold_equivalence fold_equivalence.cpp)
target_link_libraries(sparkpq_bloom_fold_equivalence PRIVATE sparkpq_bloom_experiment)
add_test(NAME sparkpq_bloom_fold_equivalence COMMAND sparkpq_bloom_fold_equivalence)

# Standalone proof research only, no new wallet or consensus parameters.
add_executable(sparkpq_bloom_size_sweep size_sweep.cpp)
target_link_libraries(sparkpq_bloom_size_sweep PRIVATE sparkpq_bloom_experiment)
add_test(NAME sparkpq_bloom_size_sweep_smoke COMMAND sparkpq_bloom_size_sweep 0 1 1)
set_tests_properties(sparkpq_bloom_size_sweep_smoke PROPERTIES TIMEOUT 600)

add_executable(sparkpq_bloom_weighted_sweep weighted_sweep.cpp)
target_link_libraries(sparkpq_bloom_weighted_sweep PRIVATE sparkpq_bloom_experiment)

# Synthetic key fixtures for security diagnostics, not a wallet API.
add_executable(sparkpq_bloom_security_fixture security_fixture.cpp)
target_link_libraries(sparkpq_bloom_security_fixture PRIVATE sparkpq_bloom_experiment)

# Optional reference composition: huge MPC-in-the-head proof, no production API.
option(SPARKPQ_BUILD_HIDDEN_NULLIFIER_REFERENCE "Build independent hidden-nullifier reference" OFF)
if(SPARKPQ_BUILD_HIDDEN_NULLIFIER_REFERENCE)
find_package(OpenSSL REQUIRED COMPONENTS Crypto)
add_executable(sparkpq_bloom_hidden_nullifier hidden_nullifier_bench.cpp hidden_nullifier.cpp)
target_link_libraries(sparkpq_bloom_hidden_nullifier PRIVATE sparkpq_bloom_experiment OpenSSL::Crypto)
endif()

add_executable(sparkpq_bloom_branch_gate branch_gate_bench.cpp)
target_link_libraries(sparkpq_bloom_branch_gate PRIVATE sparkpq_bloom_experiment)
add_test(NAME sparkpq_bloom_branch_gate_smoke COMMAND sparkpq_bloom_branch_gate 0 1 1)
set_tests_properties(sparkpq_bloom_branch_gate_smoke PROPERTIES TIMEOUT 600)

add_executable(sparkpq_bloom_message_state message_state_bench.cpp)
target_link_libraries(sparkpq_bloom_message_state PRIVATE sparkpq_bloom_experiment)
add_test(NAME sparkpq_bloom_message_state_smoke COMMAND sparkpq_bloom_message_state 0 1 1)
set_tests_properties(sparkpq_bloom_message_state_smoke PROPERTIES TIMEOUT 600)

add_executable(sparkpq_bloom_public_coin_gate public_coin_gate_bench.cpp)
target_link_libraries(sparkpq_bloom_public_coin_gate PRIVATE sparkpq_bloom_experiment)
add_test(NAME sparkpq_bloom_public_coin_gate_smoke COMMAND sparkpq_bloom_public_coin_gate 0 1 1)
set_tests_properties(sparkpq_bloom_public_coin_gate_smoke PROPERTIES TIMEOUT 600)

add_executable(sparkpq_bloom_module_lwr module_lwr_bench.cpp)
target_link_libraries(sparkpq_bloom_module_lwr PRIVATE sparkpq_bloom_experiment)
add_test(NAME sparkpq_bloom_module_lwr_smoke COMMAND sparkpq_bloom_module_lwr 0 1 1)
set_tests_properties(sparkpq_bloom_module_lwr_smoke PROPERTIES TIMEOUT 600)

add_executable(sparkpq_bloom_implicit_module implicit_module_bench.cpp)
target_link_libraries(sparkpq_bloom_implicit_module PRIVATE sparkpq_bloom_experiment)
add_test(NAME sparkpq_bloom_implicit_module_smoke COMMAND sparkpq_bloom_implicit_module 0 1 1)
set_tests_properties(sparkpq_bloom_implicit_module_smoke PROPERTIES TIMEOUT 600)

# Linux-only ephemeral mmap experiment, no production storage API.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
add_executable(sparkpq_bloom_mapped_module mapped_module_bench.cpp)
target_link_libraries(sparkpq_bloom_mapped_module PRIVATE sparkpq_bloom_experiment)
add_test(NAME sparkpq_bloom_mapped_module_smoke COMMAND sparkpq_bloom_mapped_module 0 1 8)
set_tests_properties(sparkpq_bloom_mapped_module_smoke PROPERTIES TIMEOUT 600)
endif()

add_executable(sparkpq_bloom_packed_module packed_module_bench.cpp)
target_link_libraries(sparkpq_bloom_packed_module PRIVATE sparkpq_bloom_experiment)
add_test(NAME sparkpq_bloom_packed_module_smoke COMMAND sparkpq_bloom_packed_module 0 1 1)
set_tests_properties(sparkpq_bloom_packed_module_smoke PROPERTIES TIMEOUT 600)
