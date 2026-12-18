#include "pkp_owf.hpp"
#include "sdsign.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

#include <catch2/catch_test_macros.hpp>

namespace
{
template <typename P> void check_pkp_sign_verify()
{
    std::array<uint8_t, sdsign::SDSIGN_PACKED_PUBLIC_KEY_BYTES<P>> pk{};
    std::array<uint8_t, sdsign::SDSIGN_SECRET_KEY_BYTES<P>> sk{};
    std::array<uint8_t, sdsign::SDSIGN_SIGNATURE_BYTES<P>> sig{};
    std::array<uint8_t, sdsign::SDSIGN_KEYGEN_RANDOM_SEED_BYTES<P>> keygen_seed{};
    std::array<uint8_t, 16> sign_seed{};
    constexpr uint8_t msg[] = {'p', 'k', 'p', '-', 's', 'd', 's', 'i', 'g', 'n'};

    for (std::size_t i = 0; i < keygen_seed.size(); ++i)
        keygen_seed[i] = static_cast<uint8_t>(0xa0u + 17u * i);
    for (std::size_t i = 0; i < sign_seed.size(); ++i)
        sign_seed[i] = static_cast<uint8_t>(0x30u + 13u * i);

    REQUIRE(sdsign::sdsign_keygen<P>(pk.data(), sk.data(), keygen_seed.data(),
                                     keygen_seed.size()));
    REQUIRE(sdsign::sdsign_sign<P>(sig.data(), msg, sizeof(msg), sk.data(), sign_seed.data(),
                                   sign_seed.size()));
    REQUIRE(sdsign::sdsign_verify<P>(sig.data(), msg, sizeof(msg), pk.data()));
}
} // namespace

TEST_CASE("pkp sign and verify 128", "[pkp_sign][128]")
{
    check_pkp_sign_verify<sdsign::pkp_128_s>();
    check_pkp_sign_verify<sdsign::pkp_128_f>();
}

TEST_CASE("pkp sign and verify 192", "[pkp_sign][192]")
{
    check_pkp_sign_verify<sdsign::pkp_192_s>();
    check_pkp_sign_verify<sdsign::pkp_192_f>();
}

TEST_CASE("pkp sign and verify 256", "[pkp_sign][256]")
{
    check_pkp_sign_verify<sdsign::pkp_256_s>();
    check_pkp_sign_verify<sdsign::pkp_256_f>();
}
