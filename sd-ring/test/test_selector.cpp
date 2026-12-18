#include "ring_signature/selector.hpp"

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>

#include <catch2/catch_test_macros.hpp>

namespace
{

bool ring_rsd_memberships_vanish(uint16_t point)
{
    using encoding = sdsign::ring::reduction_compensated_encoding;
    uint8_t evaluations = 0;
    for (std::size_t rank = 0; rank < encoding::monomial_count; ++rank)
        if ((encoding::monomials[rank] & static_cast<uint16_t>(~point)) == 0)
            evaluations ^= encoding::phi_packed[rank];
    return (evaluations & ((uint8_t{1} << encoding::membership_count) - 1)) == 0;
}

template <std::size_t Eta>
bool radius_two_polynomial_constraints_hold(const std::array<uint8_t, Eta>& bits)
{
    for (std::size_t i = 0; i < Eta; ++i)
        for (std::size_t j = i + 1; j < Eta; ++j)
            for (std::size_t k = j + 1; k < Eta; ++k)
                if ((bits[i] & bits[j] & bits[k]) != 0)
                    return false;
    return true;
}

template <std::size_t Eta> void check_membership_polynomials_exhaustive()
{
    using selector = sdsign::ring::selector_encoding<64>;
    for (std::size_t mask = 0; mask < (std::size_t{1} << Eta); ++mask)
    {
        std::array<uint8_t, Eta> bits{};
        for (std::size_t bit = 0; bit < Eta; ++bit)
            bits[bit] = static_cast<uint8_t>((mask >> bit) & 1u);
        const bool member = std::popcount(mask) <= 2;
        REQUIRE(radius_two_polynomial_constraints_hold(bits) == member);
        if (!member)
            continue;

        uint8_t indicator_sum = 0;
        for (std::size_t rank = 0; rank < sdsign::ring::radius_two_ball_size(Eta); ++rank)
            indicator_sum ^= selector::ball_indicator(bits, rank);
        REQUIRE(indicator_sum == 1);
    }
}

template <std::size_t RingSize> void check_boundary_polynomial_exhaustive()
{
    using selector = sdsign::ring::selector_encoding<RingSize>;
    constexpr std::size_t full_left_rows = RingSize / selector::right_size;
    constexpr std::size_t partial_right = RingSize % selector::right_size;
    for (std::size_t flat_rank = 0; flat_rank < selector::capacity; ++flat_rank)
    {
        const auto left = sdsign::ring::radius_two_unrank_ct<selector::params::eta_left>(
            flat_rank / selector::right_size);
        const auto right = sdsign::ring::radius_two_unrank_ct<selector::params::eta_right>(
            flat_rank % selector::right_size);
        uint8_t invalid_left = 0;
        for (std::size_t rank = full_left_rows + 1; rank < selector::left_size; ++rank)
            invalid_left ^= selector::ball_indicator(left, rank);
        const uint8_t partial_left = selector::ball_indicator(left, full_left_rows);
        uint8_t invalid_right = 0;
        for (std::size_t rank = partial_right; rank < selector::right_size; ++rank)
            invalid_right ^= selector::ball_indicator(right, rank);
        const uint8_t boundary = invalid_left ^ (partial_left & invalid_right);
        REQUIRE(boundary == (flat_rank < RingSize ? 0 : 1));
    }
}

template <std::size_t RingSize> void check_selector()
{
    using selector = sdsign::ring::selector_encoding<RingSize>;
    for (std::size_t signer = 0; signer < RingSize; ++signer)
    {
        const auto rep = selector::encode(signer);
        REQUIRE(selector::is_valid(rep));
        for (std::size_t member = 0; member < RingSize; ++member)
            REQUIRE(selector::indicator(rep, member) == (member == signer ? 1 : 0));
    }

    // Every surplus Cartesian-product representative must be rejected.  This
    // catches the easy-to-miss 77-versus-64 soundness gap in the first set.
    for (std::size_t rank = RingSize; rank < selector::capacity; ++rank)
    {
        typename selector::representative rep{
            sdsign::ring::radius_two_unrank_ct<selector::params::eta_left>(
                rank / selector::right_size),
            sdsign::ring::radius_two_unrank_ct<selector::params::eta_right>(
                rank % selector::right_size),
        };
        REQUIRE_FALSE(selector::is_valid(rep));
    }
}

template <std::size_t RingSize> void check_large_selector_samples()
{
    using selector = sdsign::ring::selector_encoding<RingSize>;
    constexpr std::array<std::size_t, 5> signers = {
        0, 1, RingSize / 2, RingSize - 2, RingSize - 1};
    for (const std::size_t signer : signers)
    {
        const auto rep = selector::encode(signer);
        REQUIRE(selector::is_valid(rep));
        REQUIRE(selector::indicator(rep, signer) == 1);
        REQUIRE(selector::indicator(rep, (signer + 1) % RingSize) == 0);
        REQUIRE(selector::indicator(rep, (signer + RingSize / 3) % RingSize) == 0);
    }

    const std::size_t rank = RingSize;
    typename selector::representative surplus{
        sdsign::ring::radius_two_unrank_ct<selector::params::eta_left>(
            rank / selector::right_size),
        sdsign::ring::radius_two_unrank_ct<selector::params::eta_right>(
            rank % selector::right_size),
    };
    REQUIRE_FALSE(selector::is_valid(surplus));
}

} // namespace

TEST_CASE("ring-only RSD membership map cuts out exactly 540 representatives",
          "[ring][rsd][parameters][soundness]")
{
    using encoding = sdsign::ring::reduction_compensated_encoding;
    std::size_t accepted = 0;
    for (std::size_t point = 0; point < encoding::universe_size; ++point)
    {
        const bool member = encoding::contains(static_cast<uint16_t>(point));
        REQUIRE(ring_rsd_memberships_vanish(static_cast<uint16_t>(point)) == member);
        accepted += member ? 1 : 0;
    }
    REQUIRE(accepted == 540);
}

TEST_CASE("radius-two polynomial constraints reject malicious weight-three witnesses",
          "[ring][selector][soundness]")
{
    check_membership_polynomials_exhaustive<3>();
    check_membership_polynomials_exhaustive<4>();
    check_membership_polynomials_exhaustive<7>();
    check_membership_polynomials_exhaustive<8>();
}

TEST_CASE("selector boundary polynomial excludes exactly the surplus representatives",
          "[ring][selector][soundness]")
{
    check_boundary_polynomial_exhaustive<64>();
    check_boundary_polynomial_exhaustive<1024>();
}

TEST_CASE("ring selector N=64 is one-hot and excludes surplus representatives", "[ring][selector]")
{
    check_selector<64>();
}

TEST_CASE("ring selector N=1024 is one-hot and excludes surplus representatives",
          "[ring][selector]")
{
    check_selector<1024>();
}

TEST_CASE("large paper ring selectors pass boundary and surplus checks", "[ring][selector]")
{
    check_large_selector_samples<262144>();
    check_large_selector_samples<1048576>();
}

TEST_CASE("paper ring parameter capacities cover every ring", "[ring][selector][parameters]")
{
#define CHECK_CAPACITY(N)                                                                          \
    STATIC_REQUIRE(sdsign::ring::selector_encoding<N>::capacity >= N)
    CHECK_CAPACITY(64);
    CHECK_CAPACITY(1024);
    CHECK_CAPACITY(4096);
    CHECK_CAPACITY(16384);
    CHECK_CAPACITY(65536);
    CHECK_CAPACITY(262144);
    CHECK_CAPACITY(1048576);
    CHECK_CAPACITY(2097152);
#undef CHECK_CAPACITY
}
