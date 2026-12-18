#include "sd_owf_proof.inc"
#include "rsd_parameters.hpp"

namespace sdsign
{

// clang-format off

#define SDSIGN_INSTANTIATE_OWF(...)                                                                \
    template void sdsign_owf_constraints<__VA_ARGS__, false>(                                      \
        quicksilver_state<__VA_ARGS__::secpar_v, false, __VA_ARGS__::OWF_CONSTS::QS_DEGREE,       \
                          __VA_ARGS__::quicksilver_term_v>*,                                       \
        const sdsign_public_key<__VA_ARGS__>*, uint8_t*);                                          \
    template void sdsign_owf_constraints<__VA_ARGS__, true>(                                       \
        quicksilver_state<__VA_ARGS__::secpar_v, true, __VA_ARGS__::OWF_CONSTS::QS_DEGREE,        \
                          __VA_ARGS__::quicksilver_term_v>*,                                       \
        const sdsign_public_key<__VA_ARGS__>*, uint8_t*)

#if defined(SDSIGN_API_PARAM_TYPE)
SDSIGN_INSTANTIATE_OWF(SDSIGN_API_PARAM_TYPE);
#else
SDSIGN_INSTANTIATE_OWF(pkp_128_s);
SDSIGN_INSTANTIATE_OWF(pkp_128_f);
SDSIGN_INSTANTIATE_OWF(pkp_192_s);
SDSIGN_INSTANTIATE_OWF(pkp_192_f);
SDSIGN_INSTANTIATE_OWF(pkp_256_s);
SDSIGN_INSTANTIATE_OWF(pkp_256_f);
#endif

#undef SDSIGN_INSTANTIATE_OWF

// clang-format on

} // namespace sdsign
