#include "hash.hpp"
#include "ring_signature/verify.hpp"
#include "rsd_parameters.hpp"
#include "sdsign.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

#include <catch2/catch_test_macros.hpp>

TEST_CASE("L1 short N=64 ring signature sign and verify", "[ring][sign]")
{
    using Base = sdsign::ring::reduction_compensated_l1_short_set1_base;
    using RP = sdsign::ring::parameter_set<Base, 64>;
    constexpr std::size_t N = RP::ring_size;
    using packed_pk = std::array<uint8_t, sdsign::SDSIGN_PACKED_PUBLIC_KEY_BYTES<Base>>;
    using packed_sk = std::array<uint8_t, sdsign::SDSIGN_SECRET_KEY_BYTES<Base>>;
    std::array<packed_pk, N> public_keys{};
    std::array<packed_sk, N> secret_keys{};
    std::array<const uint8_t*, N> public_key_ptrs{};

    for (std::size_t member = 0; member < N; ++member)
    {
        std::array<uint8_t, sdsign::SDSIGN_KEYGEN_RANDOM_SEED_BYTES<Base>> seed{};
        for (std::size_t i = 0; i < seed.size(); ++i)
            seed[i] = static_cast<uint8_t>(13 * member + i + 3);
        for (std::size_t i = Base::secret_seed_bytes;
             i < Base::secret_seed_bytes + Base::secpar_bytes; ++i)
            seed[i] = static_cast<uint8_t>(0x70 + i);
        REQUIRE(sdsign::sdsign_keygen<Base>(public_keys[member].data(), secret_keys[member].data(),
                                            seed.data(), seed.size()));
        public_key_ptrs[member] = public_keys[member].data();
    }
    sdsign::ring::public_ring<Base, N> ring{};
    REQUIRE(sdsign::ring::build_public_ring<Base, N>(&ring, public_key_ptrs));

    constexpr std::size_t signer = 37;
    constexpr std::array<uint8_t, 7> message = {'r', 'i', 'n', 'g', '-', 's', 'd'};
    const std::array<uint8_t, 16> randomness = {1, 3, 5, 7, 9, 11, 13, 15,
                                                2, 4, 6, 8, 10, 12, 14, 16};
    std::array<uint8_t, sdsign::ring::signature_bytes<RP>> signature{};
    STATIC_REQUIRE(Base::rsd_w == 47);
    STATIC_REQUIRE(Base::elementary_vector_len == 540);
    STATIC_REQUIRE(Base::rsd_n == 25380);
    STATIC_REQUIRE(Base::deg == 4);
    STATIC_REQUIRE(Base::encoding_eta == 11);
    STATIC_REQUIRE(Base::rsd_codim == 432);
    STATIC_REQUIRE(Base::membership_constraints_per_subvector == 4);
    REQUIRE(sdsign::ring::sign<RP>(signature.data(), message.data(), message.size(), ring,
                                   secret_keys[signer].data(), signer, randomness.data(),
                                   randomness.size()));
    REQUIRE(sdsign::ring::verify<RP>(signature.data(), message.data(), message.size(), ring));
    const auto prepared = sdsign::ring::prepare_public_ring(ring);
    std::array<uint8_t, sdsign::ring::signature_bytes<RP>> prepared_signature{};
    REQUIRE(sdsign::ring::sign<RP>(prepared_signature.data(), message.data(), message.size(),
                                   prepared, secret_keys[signer].data(), signer, randomness.data(),
                                   randomness.size()));
    REQUIRE(prepared_signature == signature);
    uint64_t kat_digest = UINT64_C(14695981039346656037);
    for (const uint8_t byte : signature)
    {
        kat_digest ^= byte;
        kat_digest *= UINT64_C(1099511628211);
    }
    REQUIRE(kat_digest == UINT64_C(15459311394470765752));
    sdsign::hash_state kat_hasher;
    kat_hasher.init(sdsign::secpar::L1);
    kat_hasher.update(signature.data(), signature.size());
    kat_hasher.update_byte(0x4b);
    std::array<uint8_t, 32> kat_shake_digest{};
    kat_hasher.finalize(kat_shake_digest.data(), kat_shake_digest.size());
    constexpr std::array<uint8_t, 32> expected_kat_shake_digest = {
        0x06, 0x2e, 0xf2, 0x94, 0x79, 0xf4, 0x9a, 0x96,
        0x12, 0xba, 0x37, 0xa2, 0x4b, 0xa7, 0x30, 0xaa,
        0x27, 0xe4, 0xcd, 0xd8, 0xce, 0x0c, 0xd9, 0x37,
        0xd6, 0xe1, 0x4d, 0xe8, 0x2c, 0x36, 0x29, 0xf3,
    };
    REQUIRE(kat_shake_digest == expected_kat_shake_digest);
    REQUIRE(sdsign::ring::verify<RP>(prepared_signature.data(), message.data(), message.size(),
                                     prepared));
    auto tampered_signature = signature;
    tampered_signature[0] ^= 1;
    REQUIRE_FALSE(sdsign::ring::verify<RP>(tampered_signature.data(), message.data(),
                                           message.size(), ring));

    // Corrupt the committed selector into a weight-three left block.  This
    // checks end-to-end rejection; the isolated QuickSilver membership check
    // is covered separately in test_quicksilver_soundness.cpp.
    auto malicious_selector_signature = signature;
    constexpr std::size_t correction_offset =
        RP::CONSTS::VOLE_COMMIT_SIZE + RP::CONSTS::VOLE_CHECK::PROOF_BYTES;
    const auto valid_selector = sdsign::ring::selector_encoding<N>::encode(signer);
    std::size_t flips_needed = 3;
    for (uint8_t bit : valid_selector.left)
        flips_needed -= bit;
    for (std::size_t bit = 0; bit < valid_selector.left.size() && flips_needed != 0; ++bit)
    {
        if (valid_selector.left[bit] != 0)
            continue;
        const std::size_t witness_bit = RP::selector_witness_offset + bit;
        malicious_selector_signature[correction_offset + witness_bit / 8] ^=
            static_cast<uint8_t>(1u << (witness_bit % 8));
        --flips_needed;
    }
    REQUIRE(flips_needed == 0);
    REQUIRE_FALSE(sdsign::ring::verify<RP>(malicious_selector_signature.data(), message.data(),
                                           message.size(), ring));
    REQUIRE_FALSE(sdsign::ring::sign<RP>(signature.data(), message.data(), message.size(), ring,
                                         secret_keys[signer].data(), signer + 1, randomness.data(),
                                         randomness.size()));

    auto changed_message = message;
    changed_message[0] ^= 1;
    REQUIRE_FALSE(sdsign::ring::verify<RP>(signature.data(), changed_message.data(),
                                           changed_message.size(), ring));
    std::swap(ring.syndromes[0], ring.syndromes[1]);
    REQUIRE_FALSE(sdsign::ring::verify<RP>(signature.data(), message.data(), message.size(), ring));
    // A prepared handle owns the immutable statement it hashed.  Mutating the
    // caller's original ring cannot split the transcript from the relation.
    REQUIRE(sdsign::ring::verify<RP>(prepared_signature.data(), message.data(), message.size(),
                                     prepared));
}
