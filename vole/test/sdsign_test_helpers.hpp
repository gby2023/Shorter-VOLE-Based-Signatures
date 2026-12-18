#ifndef TEST_SDSIGN_TEST_HELPERS_HPP
#define TEST_SDSIGN_TEST_HELPERS_HPP

#include "keygen.hpp"
#include "keys.hpp"
#include "rsd_parameters.hpp"
#include "sign.hpp"
#include "verify.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace sdsign::test_helpers
{

template <secpar S, proof_system_variant V, proof_system_set SET, std::size_t PARAM_SET>
using rsd_param = sdsign_rsd_parameter_set<S, V, SET, PARAM_SET>;

template <secpar S, proof_system_variant V, proof_system_set SET, std::size_t PARAM_SET,
          quicksilver_term QS_TERM>
using rsd_param_term = sdsign_rsd_parameter_set<S, V, SET, PARAM_SET, QS_TERM>;

template <std::size_t PARAM_SET>
using rsd_128_s_param =
    rsd_param<secpar::L1, proof_system_variant::s, proof_system_set::set0, PARAM_SET>;

template <std::size_t PARAM_SET>
using rsd_128_f_param =
    rsd_param<secpar::L1, proof_system_variant::f, proof_system_set::set0, PARAM_SET>;

template <std::size_t PARAM_SET, quicksilver_term QS_TERM>
using rsd_128_s_param_term =
    rsd_param_term<secpar::L1, proof_system_variant::s, proof_system_set::set0, PARAM_SET,
                   QS_TERM>;

template <std::size_t PARAM_SET, quicksilver_term QS_TERM>
using rsd_128_f_param_term =
    rsd_param_term<secpar::L1, proof_system_variant::f, proof_system_set::set0, PARAM_SET,
                   QS_TERM>;

template <typename P>
constexpr std::size_t pk_bytes = SDSIGN_PACKED_PUBLIC_KEY_BYTES<P>;

template <typename P>
constexpr std::size_t sk_bytes = SDSIGN_PACKED_SECRET_KEY_BYTES<P>;

template <typename P>
constexpr std::size_t sig_bytes = SDSIGN_SIGNATURE_BYTES<P>;

template <std::size_t N> std::array<uint8_t, N> make_seed(std::size_t counter)
{
    std::array<uint8_t, N> seed{};
    for (std::size_t i = 0; i < N; ++i)
        seed[i] = static_cast<uint8_t>(counter + 17 * i + 1);
    return seed;
}

template <typename P> int keygen(uint8_t* pk, uint8_t* sk, std::size_t& counter)
{
    const auto seed = make_seed<SDSIGN_KEYGEN_RANDOM_SEED_BYTES<P>>(counter++);
    return sdsign_keygen<P>(pk, sk, seed.data(), seed.size()) ? 0 : -1;
}

template <typename P>
int sign(uint8_t* signature, const uint8_t* msg, std::size_t msg_len, const uint8_t* sk,
         std::size_t& counter)
{
    const auto seed = make_seed<P::secpar_bytes>(counter++);
    return sdsign_sign<P>(signature, msg, msg_len, sk, seed.data(), seed.size()) ? 0 : -1;
}

template <typename P>
int verify(const uint8_t* signature, const uint8_t* msg, std::size_t msg_len, const uint8_t* pk)
{
    return sdsign_verify<P>(signature, msg, msg_len, pk) ? 0 : -1;
}

} // namespace sdsign::test_helpers

#endif
