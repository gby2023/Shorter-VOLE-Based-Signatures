#include "benchmark_platform.hpp"
#include "ring_signature/ring_signature.hpp"
#include "ring_signature/profile.hpp"
#include "sdsign.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <vector>

namespace
{

template <typename RP> bool run_case(std::size_t repetitions, std::size_t signer_index)
{
    using Base = typename RP::base_parameter;
    constexpr std::size_t N = RP::ring_size;
    auto ring = std::make_unique<sdsign::ring::public_ring<Base, N>>();
    std::array<uint8_t, sdsign::SDSIGN_PACKED_PUBLIC_KEY_BYTES<Base>> packed_pk{};
    std::array<uint8_t, sdsign::SDSIGN_SECRET_KEY_BYTES<Base>> packed_sk{};
    std::array<uint8_t, sdsign::SDSIGN_SECRET_KEY_BYTES<Base>> signer_sk{};
    if (signer_index >= N)
        return false;

    for (std::size_t member = 0; member < N; ++member)
    {
        std::array<uint8_t, sdsign::SDSIGN_KEYGEN_RANDOM_SEED_BYTES<Base>> seed{};
        for (std::size_t byte = 0; byte < Base::secret_seed_bytes; ++byte)
            seed[byte] = static_cast<uint8_t>(byte * 17 + 5);
        for (std::size_t byte = 0;
             byte < sizeof(member) && byte < Base::secret_seed_bytes; ++byte)
            seed[byte] = static_cast<uint8_t>(member >> (8 * byte));
        for (std::size_t byte = Base::secret_seed_bytes;
             byte < Base::secret_seed_bytes + Base::secpar_bytes; ++byte)
            seed[byte] = static_cast<uint8_t>(0x91 + byte);
        if (!sdsign::sdsign_keygen<Base>(packed_pk.data(), packed_sk.data(), seed.data(), seed.size()))
            return false;
        sdsign::sdsign_public_key<Base> unpacked{};
        sdsign::sdsign_unpack_public_key<Base>(&unpacked, packed_pk.data());
        if (member == 0)
            ring->seed_pk = unpacked.seed_pk;
        ring->syndromes[member] = unpacked.y;
        if (member == signer_index)
            signer_sk = packed_sk;
    }

    constexpr std::array<uint8_t, 18> message = {
        'S', 'D', '-', 'r', 'i', 'n', 'g', '-', 'b', 'e', 'n', 'c', 'h', '-', 'v', '1', 0, 1};
    const std::array<uint8_t, 16> randomness = {
        3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3};
    std::vector<uint8_t> signature(sdsign::ring::signature_bytes<RP>);
    using clock = std::chrono::steady_clock;
    std::vector<double> offline_ms;
    offline_ms.reserve(repetitions);
    for (std::size_t repetition = 0; repetition < repetitions; ++repetition)
    {
        // Copying is caller-side ownership setup, not cryptographic ring
        // preparation.  The timed offline phase is the transcript precompute
        // performed after ownership of an immutable ring is transferred.
        auto offline_ring = std::make_unique<sdsign::ring::public_ring<Base, N>>(*ring);
        const auto start = clock::now();
        const auto offline_prepared =
            sdsign::ring::prepare_public_ring<Base, N>(std::move(offline_ring));
        const auto stop = clock::now();
        if (!offline_prepared.ring)
            return false;
        offline_ms.push_back(std::chrono::duration<double, std::milli>(stop - start).count());
    }
    const auto prepared = sdsign::ring::prepare_public_ring<Base, N>(std::move(ring));

    if (!sdsign::ring::sign<RP>(signature.data(), message.data(), message.size(), prepared,
                                signer_sk.data(), signer_index, randomness.data(), randomness.size()))
        return false;
    if (!sdsign::ring::verify<RP>(signature.data(), message.data(), message.size(), prepared))
        return false;

    std::vector<double> sign_ms;
    std::vector<double> verify_ms;
    sign_ms.reserve(repetitions);
    verify_ms.reserve(repetitions);
    sdsign::ring::profile::reset();
    for (std::size_t repetition = 0; repetition < repetitions; ++repetition)
    {
        auto start = clock::now();
        if (!sdsign::ring::sign<RP>(signature.data(), message.data(), message.size(), prepared,
                                    signer_sk.data(), signer_index, randomness.data(),
                                    randomness.size()))
            return false;
        auto stop = clock::now();
        sign_ms.push_back(std::chrono::duration<double, std::milli>(stop - start).count());

        start = clock::now();
        if (!sdsign::ring::verify<RP>(signature.data(), message.data(), message.size(), prepared))
            return false;
        stop = clock::now();
        verify_ms.push_back(std::chrono::duration<double, std::milli>(stop - start).count());
    }

    const auto mean = [](const std::vector<double>& samples)
    {
        double total = 0;
        for (double sample : samples)
            total += sample;
        return total / samples.size();
    };
    std::sort(offline_ms.begin(), offline_ms.end());
    std::sort(sign_ms.begin(), sign_ms.end());
    std::sort(verify_ms.begin(), verify_ms.end());
    std::cout << N << '\t' << sdsign::ring::selector_parameters<N>::eta_left << '+'
              << sdsign::ring::selector_parameters<N>::eta_right << '\t'
              << RP::selector_bits << '\t'
              << sdsign::ring::packed_public_ring_bytes<Base, N> << '\t'
              << signature.size() << '\t' << repetitions << '\t'
              << mean(offline_ms) << '\t' << offline_ms[offline_ms.size() / 2] << '\t'
              << mean(sign_ms) << '\t' << sign_ms[sign_ms.size() / 2] << '\t'
              << mean(verify_ms) << '\t' << verify_ms[verify_ms.size() / 2] << '\n';
#if defined(SDSIGN_RING_PROFILE)
    constexpr std::array<const char*, sdsign::ring::profile::STAGE_COUNT> names = {
        "fold_h", "base_constraints", "selector_constraints", "ring_contraction",
        "context_digest", "secret_key_match"};
    const auto sign_profile = sdsign::ring::profile::snapshot(false);
    const auto verify_profile = sdsign::ring::profile::snapshot(true);
    for (std::size_t stage = 0; stage < names.size(); ++stage)
        std::cerr << "PROFILE\t" << N << '\t' << names[stage] << '\t'
                  << static_cast<double>(sign_profile[stage]) / (1.0e6 * repetitions) << '\t'
                  << static_cast<double>(verify_profile[stage]) / (1.0e6 * repetitions) << '\n';
#endif
    return true;
}

template <std::size_t N> bool dispatch(std::size_t repetitions, std::size_t signer_index)
{
    using RP = sdsign::ring::parameter_set<sdsign::ring::l1_short_set1_base, N>;
    return run_case<RP>(repetitions, signer_index);
}

} // namespace

int main(int argc, char** argv)
{
    if (argc != 3 && argc != 4)
    {
        std::cerr << "usage: " << argv[0] << " LOG2_RING_SIZE REPETITIONS [SIGNER_INDEX]\n";
        return 2;
    }
    const std::size_t ring_log_size = std::strtoull(argv[1], nullptr, 10);
    const std::size_t repetitions = std::strtoull(argv[2], nullptr, 10);
    if (ring_log_size > 20 || repetitions == 0)
        return 2;
    const std::size_t ring_size = std::size_t{1} << ring_log_size;
    const std::size_t signer_index =
        argc == 4 ? std::strtoull(argv[3], nullptr, 10) : ring_size / 2 + 1;
    sdsign::test_helpers::configure_benchmark_thread();
    std::cout << "N\teta\tselector_bits\tring_pk_bytes\tsig_bytes\trepetitions\t"
                 "offline_mean_ms\toffline_median_ms\tsign_mean_ms\tsign_median_ms\t"
                 "verify_mean_ms\tverify_median_ms\n";
    bool ok = false;
    switch (ring_log_size)
    {
    case 6: ok = dispatch<64>(repetitions, signer_index); break;
    case 10: ok = dispatch<1024>(repetitions, signer_index); break;
    case 12: ok = dispatch<4096>(repetitions, signer_index); break;
    case 14: ok = dispatch<16384>(repetitions, signer_index); break;
    case 16: ok = dispatch<65536>(repetitions, signer_index); break;
    case 18: ok = dispatch<262144>(repetitions, signer_index); break;
    case 20: ok = dispatch<1048576>(repetitions, signer_index); break;
    default:
        std::cerr << "unsupported LOG2_RING_SIZE (supported: 6 10 12 14 16 18 20)\n";
        return 2;
    }
    return ok ? 0 : 1;
}
