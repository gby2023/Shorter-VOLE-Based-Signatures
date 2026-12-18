#ifndef NEW_MODELING_RELATION_H
#define NEW_MODELING_RELATION_H

#include "new_modeling_parameters.h"
#include "vole_parameters.h"

EXPORT int new_modeling_check_profile(const signature_parameters* p);
EXPORT uint64_t new_modeling_memberships(uint64_t eta);
EXPORT uint64_t new_modeling_tmp_bytes(const signature_parameters* p);
/* Workspace for folded L3 relations. */
EXPORT uint64_t new_modeling_fold_relation_tmp_bytes(const signature_parameters* p);
EXPORT void new_modeling_fold_for_relation(const signature_parameters* p,const vole_parameters* v,
    void* folded_y,const void* challenge,const void* seed,const void* y,void* scratch);
EXPORT void new_modeling_prove_folded_relation(const signature_parameters* p,const vole_parameters* v,
    void* accumulator,const void* inputs,const void* weights,void* scratch);
EXPORT void new_modeling_verify_folded_relation(const signature_parameters* p,const vole_parameters* v,
    void* accumulator,const void* inputs,const void* weights,void* scratch);
EXPORT void new_modeling_keygen(const signature_parameters* p, const vole_parameters* v,
    void* y, void* witness, const void* sk_seed, const void* pk_seed);
EXPORT void new_modeling_fold_matrix(const signature_parameters* p, const vole_parameters* v,
    void* folded_h,
    void* folded_y, const void* challenge, const void* seed, const void* y);
EXPORT void new_modeling_prove_block(const signature_parameters* p, const vole_parameters* v,
    void* polynomial,
    const void* inputs, const void* folded_h, const void* weights, void* scratch);
EXPORT void new_modeling_verify_block(const signature_parameters* p, const vole_parameters* v,
    void* evaluation,
    const void* inputs, const void* folded_h, const void* weights, void* scratch);
/* Accumulate all blocks using the shared public reconstruction schedule. */
EXPORT void new_modeling_prove_relation(const signature_parameters* p, const vole_parameters* v,
    void* accumulator, const void* inputs, const void* folded_h, const void* weights, void* scratch);
EXPORT void new_modeling_verify_relation(const signature_parameters* p, const vole_parameters* v,
    void* accumulator, const void* inputs, const void* folded_h, const void* weights, void* scratch);
/* Check the fixed arithmetic identity. */
EXPORT int new_modeling_arithmetic_check(const signature_parameters* p);

#endif
