#include "constants.hpp"
#include "quicksilver.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

#include <catch2/catch_test_macros.hpp>

namespace
{

constexpr auto security = sdsign::secpar::L1;
constexpr std::size_t degree = 4;
using prover_state = sdsign::quicksilver_state<security, false, degree>;
using verifier_state = sdsign::quicksilver_state<security, true, degree>;
using block = sdsign::block_secpar<security>;
using qs_constants = sdsign::QS_CONSTANTS<security, degree>;

struct checks
{
    std::array<uint8_t, qs_constants::CHECK_BYTES> prover{};
    std::array<uint8_t, qs_constants::CHECK_BYTES> verifier{};
};

checks membership_check(std::size_t weight)
{
    constexpr std::size_t witness_bits = 8;
    constexpr std::size_t mask_bits = (degree - 1) * sdsign::secpar_to_bits(security);
    std::array<uint8_t, (witness_bits + mask_bits) / 8> witness{};
    for (std::size_t bit = 0; bit < weight; ++bit)
        witness[0] |= static_cast<uint8_t>(1u << bit);

    std::array<block, witness_bits + mask_bits> prover_macs{};
    std::array<block, witness_bits + mask_bits> verifier_macs{};
    const block delta = block::set_all_8(0x5a);
    for (std::size_t bit = 0; bit < weight; ++bit)
        verifier_macs[bit] = delta;

    std::array<uint8_t, qs_constants::CHALLENGE_BYTES> challenge{};
    for (std::size_t i = 0; i < challenge.size(); ++i)
        challenge[i] = static_cast<uint8_t>(3 * i + 1);

    prover_state prover(witness.data(), prover_macs.data(), 1, challenge.data());
    const auto p0 = prover.get_witness_bit(0);
    const auto p1 = prover.get_witness_bit(1);
    const auto p2 = prover.get_witness_bit(2);
    const auto prover_constraint =
        sdsign::quicksilver_gfsecpar<prover_state, 3>(p0 * p1 * p2);
    // Feed the non-value coefficients exactly as a malicious prover would.
    // add_constraint() contains a diagnostic assertion that is intentionally
    // true only for an honest witness, so it is not the adversarial API.
    std::array<sdsign::poly_secpar<security>, 3> prover_coefficients{};
    for (std::size_t i = 0; i < prover_coefficients.size(); ++i)
        prover_coefficients[i] = prover_constraint.mac.coeffs[i];
    prover.add_prover_constraint_coeffs(prover_coefficients);

    verifier_state verifier(verifier_macs.data(), 1, delta, challenge.data());
    const auto v0 = verifier.get_witness_bit(0);
    const auto v1 = verifier.get_witness_bit(1);
    const auto v2 = verifier.get_witness_bit(2);
    verifier.add_constraint(sdsign::quicksilver_gfsecpar<verifier_state, 3>(v0 * v1 * v2));

    std::array<uint8_t, qs_constants::PROOF_BYTES> proof{};
    checks result;
    prover.prove(witness_bits, proof.data(), result.prover.data());
    verifier.verify(witness_bits, proof.data(), result.verifier.data());
    return result;
}

} // namespace

TEST_CASE("QuickSilver distinguishes a malicious weight-three selector witness",
          "[ring][selector][quicksilver][soundness]")
{
    const auto valid = membership_check(2);
    REQUIRE(valid.prover == valid.verifier);

    const auto malicious = membership_check(3);
    REQUIRE(malicious.prover != malicious.verifier);
}
