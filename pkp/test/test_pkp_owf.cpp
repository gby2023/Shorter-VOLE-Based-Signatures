#include "pkp_owf.hpp"
#include "keys.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include <catch2/catch_test_macros.hpp>

namespace
{
template <typename P> void check_hpx_scaled_path()
{
    using F = sdsign::pkp_gfq<P>;

    std::vector<uint16_t> h(P::pkp_n * P::pkp_m);
    std::vector<uint16_t> x(P::pkp_n);
    std::vector<uint16_t> permutation(P::pkp_n);
    std::vector<uint16_t> direct(P::pkp_m);
    std::vector<uint16_t> scaled_out(P::pkp_m);
    std::vector<uint16_t> scaled(P::pkp_n * P::pkp_n * P::pkp_m);

    for (std::size_t col = 0; col < P::pkp_n; ++col)
        for (std::size_t row = 0; row < P::pkp_m; ++row)
            h[col * P::pkp_m + row] =
                static_cast<uint16_t>(((col + 1) * 257u + (row + 3) * 19u) & F::mask);

    for (std::size_t i = 0; i < P::pkp_n; ++i)
    {
        x[i] = static_cast<uint16_t>(((i + 5) * 73u + 11u) & F::mask);
        permutation[i] = static_cast<uint16_t>((i * 5u + 7u) % P::pkp_n);
    }

    sdsign::pkp_compute_hpx<P>(direct.data(), h.data(), x.data(), permutation.data());
    sdsign::pkp_precompute_scaled_h_columns<P>(scaled.data(), h.data(), x.data());
    sdsign::pkp_compute_hpx_from_scaled<P>(scaled_out.data(), scaled.data(), permutation.data());

    REQUIRE(scaled_out == direct);
}

template <typename F> void check_binary_field()
{
    constexpr uint16_t mask = F::mask;
    const uint16_t a = static_cast<uint16_t>(0x053u & mask);
    const uint16_t b = static_cast<uint16_t>(0x1b7u & mask);
    const uint16_t c = static_cast<uint16_t>(0x2c9u & mask);

    REQUIRE(F::mul(a, 0) == 0);
    REQUIRE(F::mul(a, 1) == a);
    REQUIRE(F::mul(a, b ^ c) == static_cast<uint16_t>(F::mul(a, b) ^ F::mul(a, c)));
    for (uint16_t x = 0; x <= mask; ++x)
    {
        REQUIRE(F::mul_consttime(x, 0) == F::mul(x, 0));
        REQUIRE(F::mul_consttime(x, 1) == F::mul(x, 1));
        REQUIRE(F::mul_consttime(x, b) == F::mul(x, b));
        REQUIRE(F::mul_consttime(x, c) == F::mul(x, c));
    }
}

template <typename P> void check_systematic_matrix_and_kernel()
{
    typename P::prg_t::key_t matrix_seed = P::prg_t::key_t::set_zero();
    std::array<uint8_t, P::secpar_bytes> seed_bytes{};
    for (std::size_t i = 0; i < seed_bytes.size(); ++i)
        seed_bytes[i] = static_cast<uint8_t>(3 + 29 * i);
    std::memcpy(&matrix_seed, seed_bytes.data(), seed_bytes.size());

    std::vector<uint16_t> h(P::pkp_n * P::pkp_m);
    sdsign::sdsign_detail::pkp_expand_h_matrix<P>(h.data(), matrix_seed);

    for (std::size_t col = 0; col < P::pkp_m; ++col)
        for (std::size_t row = 0; row < P::pkp_m; ++row)
            REQUIRE(h[col * P::pkp_m + row] == ((col == row) ? 1 : 0));

    std::array<uint16_t, P::pkp_n> kernel{};
    sdsign::sdsign_detail::pkp_sample_kernel_vector<P>(
        kernel.data(), h.data(), seed_bytes.data(), seed_bytes.size());

    std::array<uint16_t, P::pkp_n> identity{};
    for (std::size_t i = 0; i < identity.size(); ++i)
        identity[i] = static_cast<uint16_t>(i);
    REQUIRE(sdsign::pkp_hpx_is_zero<P>(h.data(), kernel.data(), identity.data()));
}
} // namespace

TEST_CASE("pkp table domain sizes", "[pkp_owf]")
{
    REQUIRE(sdsign::pkp_domain_size<sdsign::pkp_128>() == 62);
    REQUIRE(sdsign::pkp_domain_size<sdsign::pkp_192>() == 90);
    REQUIRE(sdsign::pkp_domain_size<sdsign::pkp_256>() == 128);
    REQUIRE(sdsign::pkp_128::pkp_n == 62);
    REQUIRE(sdsign::pkp_192::pkp_n == 90);
    REQUIRE(sdsign::pkp_256::pkp_n == 118);
}

TEST_CASE("pkp binary fields are linear over xor", "[pkp_owf]")
{
    check_binary_field<sdsign::pkp_binary_field<11>>();
    check_binary_field<sdsign::pkp_binary_field<12>>();
}

TEST_CASE("pkp HPx scaled path matches direct multiplication", "[pkp_owf]")
{
    check_hpx_scaled_path<sdsign::pkp_128_s>();
    check_hpx_scaled_path<sdsign::pkp_128_f>();
    check_hpx_scaled_path<sdsign::pkp_192_s>();
    check_hpx_scaled_path<sdsign::pkp_192_f>();
    check_hpx_scaled_path<sdsign::pkp_256_s>();
    check_hpx_scaled_path<sdsign::pkp_256_f>();
}

TEST_CASE("pkp matrices are systematic and sampled vectors lie in the kernel", "[pkp_owf]")
{
    check_systematic_matrix_and_kernel<sdsign::pkp_128_s>();
    check_systematic_matrix_and_kernel<sdsign::pkp_192_s>();
    check_systematic_matrix_and_kernel<sdsign::pkp_256_s>();
}
