#include "new_modeling_parameters.h"

const signature_parameters NEW_MODELING_CAT1_SHORT_PARAMETERS = {
    .lambda = 128, .kappa = 11, .tau = 11,
    .target_topen = 109, .proofow_w = 9,
    .rsd_w = 44, .rsd_n = 16896,
    .mux_depth = 0, .mux_arities = {0},
    .proofow_variant = PROOFOW_VARIANT_SHAKE,
    .encoding_eta = 10, .encoding_degree = 4, .rsd_codim = 392
};

const signature_parameters NEW_MODELING_CAT1_FAST_PARAMETERS = {
    .lambda = 128, .kappa = 7, .tau = 18,
    .target_topen = 107, .proofow_w = 4,
    .rsd_w = 44, .rsd_n = 16896,
    .mux_depth = 0, .mux_arities = {0},
    .proofow_variant = PROOFOW_VARIANT_SHAKE,
    .encoding_eta = 10, .encoding_degree = 4, .rsd_codim = 392
};

const signature_parameters NEW_MODELING_CAT3_SHORT_PARAMETERS = {
    .lambda = 192, .kappa = 11, .tau = 17,
    .target_topen = 169, .proofow_w = 7,
    .rsd_w = 58, .rsd_n = 31900,
    .mux_depth = 0, .mux_arities = {0},
    .proofow_variant = PROOFOW_VARIANT_SHAKE,
    .encoding_eta = 11, .encoding_degree = 4, .rsd_codim = 536
};

const signature_parameters NEW_MODELING_CAT3_FAST_PARAMETERS = {
    .lambda = 192, .kappa = 7, .tau = 27,
    .target_topen = 161, .proofow_w = 5,
    .rsd_w = 58, .rsd_n = 31900,
    .mux_depth = 0, .mux_arities = {0},
    .proofow_variant = PROOFOW_VARIANT_SHAKE,
    .encoding_eta = 11, .encoding_degree = 4, .rsd_codim = 536
};

const signature_parameters NEW_MODELING_CAT5_SHORT_PARAMETERS = {
    .lambda = 256, .kappa = 11, .tau = 23,
    .target_topen = 228, .proofow_w = 5,
    .rsd_w = 89, .rsd_n = 26255,
    .mux_depth = 0, .mux_arities = {0},
    .proofow_variant = PROOFOW_VARIANT_SHAKE,
    .encoding_eta = 12, .encoding_degree = 3, .rsd_codim = 736
};

const signature_parameters NEW_MODELING_CAT5_FAST_PARAMETERS = {
    .lambda = 256, .kappa = 7, .tau = 36,
    .target_topen = 216, .proofow_w = 6,
    .rsd_w = 89, .rsd_n = 26255,
    .mux_depth = 0, .mux_arities = {0},
    .proofow_variant = PROOFOW_VARIANT_SHAKE,
    .encoding_eta = 12, .encoding_degree = 3, .rsd_codim = 736
};

// L3 parameters with eta = 12 and encoding degree = 3.
const signature_parameters NEW_MODELING_CAT3_D3_SHORT_PARAMETERS = {
    .lambda=192,.kappa=11,.tau=17,.target_topen=169,.proofow_w=7,
    .rsd_w=70,.rsd_n=20160,.mux_depth=0,.mux_arities={0},
    .proofow_variant=PROOFOW_VARIANT_SHAKE,
    .encoding_eta=12,.encoding_degree=3,.rsd_codim=576
};
const signature_parameters NEW_MODELING_CAT3_D3_FAST_PARAMETERS = {
    .lambda=192,.kappa=7,.tau=27,.target_topen=161,.proofow_w=5,
    .rsd_w=70,.rsd_n=20160,.mux_depth=0,.mux_arities={0},
    .proofow_variant=PROOFOW_VARIANT_SHAKE,
    .encoding_eta=12,.encoding_degree=3,.rsd_codim=576
};
