#include <array>
#include <cstdint>

#include <catch2/benchmark/catch_benchmark.hpp>
#include <catch2/catch_test_macros.hpp>

#include "benchmark_platform.hpp"
#include "sdsign_test_helpers.hpp"
#include "pkp_owf.hpp"

namespace
{
template <typename P> void bench_keygen_case()
{
    sdsign::test_helpers::configure_benchmark_thread();
    std::array<uint8_t, sdsign::test_helpers::pk_bytes<P>> pk{};
    std::array<uint8_t, sdsign::test_helpers::sk_bytes<P>> sk{};
    std::size_t counter = 1;
    BENCHMARK("keygen") { return sdsign::test_helpers::keygen<P>(pk.data(), sk.data(), counter); };
}
} // namespace

#define PKP_KEYGEN_CASE(sec, param, variant, type)                                                 \
    TEST_CASE("bench pkp keygen " #sec " " #param " " #variant,                                 \
              "[.][bench][pkp][keygen][" #sec "][" #variant "][" #param "]")                   \
    {                                                                                               \
        bench_keygen_case<type>();                                                                  \
    }


PKP_KEYGEN_CASE(128, p0, s, sdsign::pkp_128_s)
PKP_KEYGEN_CASE(128, p0, f, sdsign::pkp_128_f)
PKP_KEYGEN_CASE(192, p0, s, sdsign::pkp_192_s)
PKP_KEYGEN_CASE(192, p0, f, sdsign::pkp_192_f)
PKP_KEYGEN_CASE(256, p0, s, sdsign::pkp_256_s)
PKP_KEYGEN_CASE(256, p0, f, sdsign::pkp_256_f)
