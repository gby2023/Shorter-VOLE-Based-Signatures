#include <array>
#include <cstdlib>
#include <cstdint>
#include <string>
#include <vector>

#include "benchmark_platform.hpp"
#include "sdsign_test_helpers.hpp"
#include "pkp_owf.hpp"
#include "profile.hpp"

#include <catch2/benchmark/catch_benchmark.hpp>
#include <catch2/catch_test_macros.hpp>

namespace
{
template <typename P> void bench_sign_case()
{
    sdsign::test_helpers::configure_benchmark_thread();
    std::array<uint8_t, sdsign::test_helpers::sk_bytes<P>> sk{};
    std::array<uint8_t, sdsign::test_helpers::pk_bytes<P>> pk{};
    std::size_t keygen_counter = 1;
    std::size_t sign_counter = 1;
    REQUIRE(sdsign::test_helpers::keygen<P>(pk.data(), sk.data(), keygen_counter) == 0);

    const std::string message = "SDSign signature scheme";
    std::vector<uint8_t> signature(sdsign::test_helpers::sig_bytes<P>);

#if defined(SDSIGN_COARSE_PROFILE)
    sdsign::profile::reset();
    sdsign::profile::set_all_stages_enabled(true);
    sdsign::profile::set_skip_calls(0);
    sdsign::profile::set_enabled(true);
    const std::size_t sign_counter_before = sign_counter;
#endif
    BENCHMARK("sign")
    {
        return sdsign::test_helpers::sign<P>(signature.data(),
                                       reinterpret_cast<const uint8_t*>(message.data()),
                                       message.size(), sk.data(), sign_counter);
    };
#if defined(SDSIGN_COARSE_PROFILE)
    sdsign::profile::set_enabled(false);
    constexpr std::size_t profiled_calls = 100;
    const auto profile_values = sdsign::profile::snapshot_last_calls(profiled_calls);
    const auto ns_per_call = [&](std::size_t stage) {
        return static_cast<double>(profile_values[stage]) /
               (1000000.0 * static_cast<double>(profiled_calls));
    };
    const double phase1 = ns_per_call(sdsign::profile::SIGN_MU) +
                          ns_per_call(sdsign::profile::SIGN_SEED_IV) +
                          ns_per_call(sdsign::profile::SIGN_VEC_COMMIT) +
                          ns_per_call(sdsign::profile::SIGN_HASH_LEAVES);
    const double phase2 = ns_per_call(sdsign::profile::SIGN_VOLE_SENDER) +
                          ns_per_call(sdsign::profile::SIGN_CHAL1) +
                          ns_per_call(sdsign::profile::SIGN_VOLE_CHECK_CHAL2);
    const double phase3 = ns_per_call(sdsign::profile::SIGN_QS_OWF_PROVE);
    const double phase4 = ns_per_call(sdsign::profile::SIGN_GRIND_OPEN);
    std::fprintf(stderr,
                 "COARSE calls=%zu phase1=%.6f phase2=%.6f phase3=%.6f phase4=%.6f sum=%.6f ms\n",
                 profiled_calls, phase1, phase2, phase3, phase4,
                 phase1 + phase2 + phase3 + phase4);
#endif

    // Force observation of the produced signature/message buffer so LTO cannot
    // treat writes in sdsign_sign as dead stores in this single-sign benchmark.
    volatile uint8_t sink = 0;
    for (const auto b : signature)
        sink ^= b;
    REQUIRE(sink == sink);
}
} // namespace

#define PKP_SIGN_CASE(sec, param, variant, type)                                                   \
    TEST_CASE("bench pkp sign " #sec " " #param " " #variant,                                    \
              "[.][bench][pkp][sign][" #sec "][" #variant "][" #param "]")                     \
    {                                                                                               \
        bench_sign_case<type>();                                                                    \
    }


PKP_SIGN_CASE(128, p0, s, sdsign::pkp_128_s)
PKP_SIGN_CASE(128, p0, f, sdsign::pkp_128_f)
PKP_SIGN_CASE(192, p0, s, sdsign::pkp_192_s)
PKP_SIGN_CASE(192, p0, f, sdsign::pkp_192_f)
PKP_SIGN_CASE(256, p0, s, sdsign::pkp_256_s)
PKP_SIGN_CASE(256, p0, f, sdsign::pkp_256_f)
