cmake_minimum_required(VERSION 3.16)
project(sparkpq_parent_smoke LANGUAGES CXX)
# Simulates a parent project including the standalone target.
# This is not linked to Firo and does not build Firo.
set(SPARKPQ_BUILD_TESTS OFF CACHE BOOL "Standalone tests" FORCE)
set(SPARKPQ_BUILD_EXAMPLES OFF CACHE BOOL "Standalone examples" FORCE)
add_subdirectory(.. sparkpq-build EXCLUDE_FROM_ALL)
add_executable(sparkpq_parent_smoke smoke.cpp)
target_link_libraries(sparkpq_parent_smoke PRIVATE sparkpq::sparkpq)
enable_testing()
add_test(NAME sparkpq_parent_smoke COMMAND sparkpq_parent_smoke)
