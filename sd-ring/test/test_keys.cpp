#include "ring_signature/keys.hpp"
#include "ring_signature/transcript.hpp"
#include "rsd_parameters.hpp"
#include "sdsign.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <catch2/catch_test_macros.hpp>

TEST_CASE("ring public-key format enforces shared H and binds ordering", "[ring][keys]")
{
    using P = sdsign::ring::reduction_compensated_l1_short_set1_base;
    constexpr std::size_t N = 64;
    using packed_pk = std::array<uint8_t, sdsign::SDSIGN_PACKED_PUBLIC_KEY_BYTES<P>>;
    using packed_sk = std::array<uint8_t, sdsign::SDSIGN_SECRET_KEY_BYTES<P>>;
    std::array<packed_pk, N> public_keys{};
    std::array<packed_sk, N> secret_keys{};
    std::array<std::array<uint8_t, sdsign::SDSIGN_KEYGEN_RANDOM_SEED_BYTES<P>>, N> seeds{};
    std::array<const uint8_t*, N> public_key_ptrs{};

    for (std::size_t member = 0; member < N; ++member)
    {
        for (std::size_t i = 0; i < seeds[member].size(); ++i)
            seeds[member][i] = static_cast<uint8_t>(17 * member + i + 1);
        // seed_pk begins after seed_sk.  Keep it identical for every member.
        for (std::size_t i = P::secret_seed_bytes;
             i < P::secret_seed_bytes + P::secpar_bytes; ++i)
            seeds[member][i] = static_cast<uint8_t>(0xa0 + i);
        REQUIRE(sdsign::sdsign_keygen<P>(public_keys[member].data(), secret_keys[member].data(),
                                         seeds[member].data(), seeds[member].size()));
        public_key_ptrs[member] = public_keys[member].data();
    }

    sdsign::ring::public_ring<P, N> ring{};
    REQUIRE(sdsign::ring::build_public_ring<P, N>(&ring, public_key_ptrs));
    for (std::size_t signer = 0; signer < N; ++signer)
        REQUIRE(sdsign::ring::secret_key_matches_ring<P, N>(ring, secret_keys[signer].data(), signer));
    REQUIRE_FALSE(sdsign::ring::secret_key_matches_ring<P, N>(ring, secret_keys[0].data(), 1));

    std::array<uint8_t, sdsign::ring::packed_public_ring_bytes<P, N>> packed{};
    sdsign::ring::pack_public_ring<P, N>(packed.data(), ring);
    sdsign::ring::public_ring<P, N> unpacked{};
    sdsign::ring::unpack_public_ring<P, N>(&unpacked, packed.data());
    std::array<uint8_t, packed.size()> repacked{};
    sdsign::ring::pack_public_ring<P, N>(repacked.data(), unpacked);
    REQUIRE(packed == repacked);

    constexpr uint8_t message[] = {'r', 'i', 'n', 'g'};
    const auto digest = sdsign::ring::context_digest<P, N>(ring, message, sizeof(message));
    std::swap(ring.syndromes[0], ring.syndromes[1]);
    const auto reordered = sdsign::ring::context_digest<P, N>(ring, message, sizeof(message));
    REQUIRE(std::memcmp(&digest, &reordered, sizeof(digest)) != 0);

    // A single different matrix seed must make ring construction fail.
    public_keys[1][0] ^= 1;
    REQUIRE_FALSE(sdsign::ring::build_public_ring<P, N>(&ring, public_key_ptrs));
}
