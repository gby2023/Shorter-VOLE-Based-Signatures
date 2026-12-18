#include "pkp_optimal_encoding.hpp"

#include <bit>
#include <cstddef>
#include <cstdint>

#include <catch2/catch_test_macros.hpp>

namespace
{

constexpr bool bit(uint16_t x, std::size_t i) { return ((x >> i) & 1u) != 0; }

constexpr bool elementary_symmetric(uint16_t variables, std::size_t degree)
{
    bool value = false;
    for (uint16_t subset = variables;; subset = static_cast<uint16_t>((subset - 1) & variables))
    {
        if (static_cast<std::size_t>(std::popcount(static_cast<unsigned>(subset))) == degree)
            value = !value;
        if (subset == 0)
            break;
    }
    return value;
}

constexpr uint8_t eta7_expanded_anf(uint16_t point)
{
    const bool z1 = bit(point, 0);
    const bool z2 = bit(point, 1);
    const bool z3 = bit(point, 2);
    const bool z4 = bit(point, 3);
    const bool z5 = bit(point, 4);
    const bool z6 = bit(point, 5);
    const bool y = bit(point, 6);
    const uint16_t variables = static_cast<uint16_t>((point >> 1) & 0x1fu);
    const bool E1 = elementary_symmetric(variables, 1);
    const bool E2 = elementary_symmetric(variables, 2);
    const bool E3 = elementary_symmetric(variables, 3);
    const bool L = z3 && (z2 ^ z4 ^ z5);
    const bool q1 = E3 ^ L ^ (y && (true ^ E1 ^ E2 ^ L));
    const bool q2 = (z1 && E2) ^ (z4 && z5 && z6) ^ (z2 && z3) ^
                    (y && ((z1 && !E1) ^ (z2 && z3)));
    return static_cast<uint8_t>(q1 | (static_cast<uint8_t>(q2) << 1));
}

template <std::size_t Eta> void check_exhaustive_membership(std::size_t expected_size)
{
    using set = sdsign::pkp_optimal::representative_set<Eta>;
    std::size_t count = 0;
    for (uint16_t point = 0; point < (uint16_t{1} << Eta); ++point)
    {
        const bool member = set::contains(point);
        CAPTURE(Eta, point);
        CHECK((set::membership(point) == 0) == member);
        count += member ? 1 : 0;
    }
    CHECK(count == expected_size);
}

template <std::size_t Eta, std::size_t UsedPoints> void check_compiled_polynomials()
{
    using set = sdsign::pkp_optimal::representative_set<Eta>;
    constexpr auto points = sdsign::pkp_optimal::enumerate_members<Eta>();
    constexpr auto monomials = sdsign::pkp_optimal::degree3_monomials<Eta>();
    constexpr auto membership_program =
        sdsign::pkp_optimal::canonical_membership_program<Eta>::make();
    const auto data = sdsign::pkp_optimal::make_polynomial_data<Eta, UsedPoints>();

    const auto evaluate = [&](const auto& coefficients, uint16_t point) {
        bool value = false;
        for (std::size_t i = 0; i < monomials.size(); ++i)
            value ^= coefficients[i] != 0 && (point & monomials[i]) == monomials[i];
        return value;
    };

    for (std::size_t row = 0; row < UsedPoints; ++row)
    {
        for (std::size_t coordinate = 0; coordinate < UsedPoints; ++coordinate)
        {
            CAPTURE(Eta, row, coordinate);
            CHECK(evaluate(data.reconstruction[coordinate], points[row]) ==
                  (row == coordinate));
        }
    }
    for (uint16_t point = 0; point < (uint16_t{1} << Eta); ++point)
    {
        const uint8_t expected = set::membership(point);
        uint8_t program_value = 0;
        for (std::size_t i = 0; i < monomials.size(); ++i)
            if ((point & monomials[i]) == monomials[i])
                program_value ^= membership_program[i];
        CAPTURE(Eta, point);
        CHECK(program_value == expected);

        bool all_zero = true;
        for (std::size_t equation = 0; equation < set::membership_count; ++equation)
        {
            CAPTURE(Eta, point, equation);
            const bool value = evaluate(data.membership[equation], point);
            CHECK(value == (((expected >> equation) & 1u) != 0));
            all_zero &= !value;
        }
        for (std::size_t equation = set::membership_count;
             equation < data.membership_count; ++equation)
            all_zero &= !evaluate(data.membership[equation], point);

        bool retained = false;
        for (std::size_t coordinate = 0; coordinate < UsedPoints; ++coordinate)
            retained |= point == points[coordinate];
        CAPTURE(Eta, point);
        CHECK(all_zero == retained);
    }
}

} // namespace

TEST_CASE("PKP optimal eta=7 bitwise membership", "[pkp][optimal][membership]")
{
    using set = sdsign::pkp_optimal::representative_set<7>;
    for (uint16_t point = 0; point < 128; ++point)
    {
        CAPTURE(point);
        CHECK(set::membership(point) == eta7_expanded_anf(point));
    }
    check_exhaustive_membership<7>(62);
    check_compiled_polynomials<7, 62>();
}

TEST_CASE("PKP optimal eta=8 block-Pascal membership", "[pkp][optimal][membership]")
{
    check_exhaustive_membership<8>(90);
    check_compiled_polynomials<8, 90>();
}

TEST_CASE("PKP optimal eta=9 two-cubic graph membership", "[pkp][optimal][membership]")
{
    check_exhaustive_membership<9>(128);
    check_compiled_polynomials<9, 118>();
}
