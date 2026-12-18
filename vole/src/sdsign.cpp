#include "sdsign.hpp"
#include "pkp_owf.hpp"
#include "rsd_parameters.hpp"
#include "small_vole.inc"
#include "vole_commit.inc"

namespace sdsign
{

// clang-format off

#define SDSIGN_INSTANTIATE_VOLE_RECEIVER(...)                                                      \
    template void vole_receiver<__VA_ARGS__>(                                                      \
        unsigned int, const block_secpar<__VA_ARGS__::secpar_v>* __restrict__, block128, uint32_t, \
        const vole_block* __restrict__, vole_block* __restrict__, const uint8_t* __restrict__);    \
    template void vole_receiver_apply_correction<__VA_ARGS__>(                                    \
        size_t, size_t, const vole_block* __restrict__, vole_block* __restrict__,                 \
        const uint8_t* __restrict__);                                                            \
    template bool vole_reconstruct<__VA_ARGS__>(block128, vole_block* __restrict__, const uint8_t*, \
                                                const uint8_t* __restrict__,                       \
                                                const uint8_t* __restrict__, uint8_t* __restrict__)

#if defined(SDSIGN_API_PARAM_TYPE)
SDSIGN_INSTANTIATE_VOLE_RECEIVER(SDSIGN_API_PARAM_TYPE);
#else
SDSIGN_INSTANTIATE_VOLE_RECEIVER(pkp_128_s);
SDSIGN_INSTANTIATE_VOLE_RECEIVER(pkp_128_f);
SDSIGN_INSTANTIATE_VOLE_RECEIVER(pkp_192_s);
SDSIGN_INSTANTIATE_VOLE_RECEIVER(pkp_192_f);
SDSIGN_INSTANTIATE_VOLE_RECEIVER(pkp_256_s);
SDSIGN_INSTANTIATE_VOLE_RECEIVER(pkp_256_f);
#endif

#undef SDSIGN_INSTANTIATE_VOLE_RECEIVER

// clang-format on

} // namespace sdsign
