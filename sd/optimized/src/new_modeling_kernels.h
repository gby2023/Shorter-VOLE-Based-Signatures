#ifndef NEW_MODELING_KERNELS_H
#define NEW_MODELING_KERNELS_H

#include "sdith_algebra.h"
#include "sdith_arithmetic.h"
#include "sdith_prng.h"

/* Sum public-indexed 32-byte vectors. offsets is nrows x nterms in bytes;
 * output and table must not overlap. Used by the fixed SD reconstruction. */
EXPORT void new_modeling_xor_reduce_indexed32_avx2(bitvec_t* output, uint64_t nrows,
    uint64_t nterms, const bitvec_t* table, const uint32_t* offsets);
/* out[j] = in[j] XOR field32 for nfields native 32-byte field carriers. */
EXPORT void new_modeling_xor_broadcast32_avx2(bitvec_t* out, const bitvec_t* in,
    const bitvec_t* field32, uint64_t nfields);
/* output[j] ^= table[public_indices[j]], with 32-byte native carriers. */
EXPORT void new_modeling_xor_add_indexed32_avx2(bitvec_t* output, const bitvec_t* table,
    const uint8_t* public_indices, uint64_t nfields);
/* fields[dst] ^= fields[src] & mask; public offsets, 16/24/32-byte fields. */
EXPORT void new_modeling_xor_masked_offsets_avx2(bitvec_t* fields, uint64_t stride,
    const uint16_t* destinations, const uint16_t* sources, uint64_t count, uint64_t mask);
/* Exact native gf192 carrier conversion; output stride is 24 or 32. */
EXPORT void new_modeling_convert192_stride_avx2(void* out,uint64_t out_stride,
    const void* in,uint64_t in_stride,uint64_t count);
EXPORT void new_modeling_xor_offsets_fields_avx2(void* fields,uint64_t stride,
    const uint16_t* destinations,const uint16_t* sources,uint64_t count);
/* Fixed six-bit M4RM; public patterns is ceil(ninputs/6) x noutputs. */
EXPORT void new_modeling_m4rm6_indexed_avx2(void* out,const void* values,
    const uint8_t* patterns,uint64_t ninputs,uint64_t noutputs,uint64_t stride);
/* L5 combined linear map: 299 inputs/outputs and two native 32-byte lanes. */
EXPORT void new_modeling_l5_m4rm6_constant_avx2(void* out,const void* values);
/* For active=0,1,2, each block maps 295 H and 4 Gamma fields to 299
 * contiguous 32-byte fields. The buffers must not overlap. */
EXPORT void new_modeling_l5_m4rm6_stream_avx2(void* out,const void* h,const void* gamma,uint64_t active);
/* L3 degree-three map, active=0,1,2. Each block takes 288 H and 4 Gamma
 * fields of 24 bytes and writes 299 zero-padded 32-byte fields in
 * degree-rank order. The buffers must not overlap. */
EXPORT void new_modeling_d3_288_m4rm6_stream_avx2(void* out,const void* h,const void* gamma,uint64_t active);
/* Degree-four zeta transform for eta=10 on 386 slots of four 16-byte lanes. */
EXPORT void new_modeling_l1_zeta64_constant_avx2(void* fields);
EXPORT void new_modeling_l1_verify_zeta64_constant_avx2(void* fields);
/* One L1 Taylor layer on four independent 16-byte coefficient lanes. */
EXPORT void new_modeling_l1_taylor64_constant_avx2(void* fields,const uint64_t* masks);
EXPORT void new_modeling_l1_zeta_taylor64_constant_avx2(void* fields,const uint64_t* masks);
EXPORT void new_modeling_l3_zeta32_constant_avx2(void* fields);
EXPORT void new_modeling_l1_taylor64_layer_avx2(void* fields,const uint16_t* destinations,
    const uint16_t* sources,uint64_t count,const uint64_t* lane_masks);
EXPORT void new_modeling_xor_label_groups_avx2(void* fields,uint64_t stride,const void* labels,
    const uint16_t* ranks,const uint16_t* offsets,uint64_t nlabels);
EXPORT void new_modeling_subset_sums_avx2(void* out,const void* variables,uint64_t width,uint64_t stride);
/* Original split-scatter/zeta in padded native GF192 slots; public schedules. */
/* Original adjacent binary layers with register reuse inside disjoint groups. */
EXPORT void new_modeling_zeta_tail3_32_avx2(void* fields,const uint16_t* full,uint64_t nfull,
    const uint16_t* quadratic,uint64_t nquadratic,const uint16_t* linear,uint64_t nlinear);
EXPORT void new_modeling_taylor_tail3_32_avx2(void* fields,const uint16_t* full,uint64_t nfull,
    const uint16_t* quadratic,uint64_t nquadratic,const uint16_t* linear,uint64_t nlinear,const uint64_t* masks);
EXPORT void new_modeling_zeta_sparse4_32_avx2(void* fields,const uint16_t* quadratic,uint64_t nquadratic,
    const uint16_t* linear,uint64_t nlinear);
EXPORT void new_modeling_taylor_sparse4_32_avx2(void* fields,const uint16_t* quadratic,uint64_t nquadratic,
    const uint16_t* linear,uint64_t nlinear,const uint64_t* masks);
EXPORT void new_modeling_zeta_edges32_avx2(void* fields,const uint16_t* destinations,
    const uint16_t* sources,uint64_t count);
EXPORT void new_modeling_zeta_pair32_avx2(void* fields,const uint16_t* full,uint64_t nfull,
    const uint16_t* triangle,uint64_t ntriangle);
EXPORT void new_modeling_taylor_pair32_avx2(void* fields,const uint16_t* full,uint64_t nfull,
    const uint16_t* triangle,uint64_t ntriangle,uint64_t mask0,uint64_t mask1);
EXPORT void new_modeling_reconstruct_wide192_avx2(void* out,const void* h,uint64_t points,
    const uint16_t* primary,const uint16_t* secondary_offsets,const uint16_t* secondary,
    const uint16_t* secondary_points,uint64_t secondary_point_count,
    const uint16_t* uncovered,uint64_t uncovered_count,const uint16_t* destinations,
    const uint16_t* sources,uint64_t edges,const void* labels,
    const uint16_t* seed_ranks,const uint16_t* seed_offsets,uint64_t nlabels);
EXPORT void new_modeling_finish_primary192_avx2(void* out,const uint16_t* uncovered,
    uint64_t uncovered_count,const uint16_t* source_bytes,const uint16_t* boundaries,
    const uint16_t* destination_bytes,uint64_t source_count);

EXPORT void new_modeling_l3_zeta_taylor32_constant_avx2(void* fields,const uint64_t* expanded_first_masks);


/* Fixed model-model coefficient addresses and matrix checks. */
EXPORT void new_modeling_fold_coefficients192(void* out,const void* rows,const void* challenge,
    uint64_t count,uint64_t rowbytes,uint64_t limbs);
EXPORT void new_modeling_fold_coefficients192_scattered(void* out,const void* rows,
    const void* challenge,uint64_t count,uint64_t rowbytes,
    const uint32_t* public_destinations);
EXPORT void new_modeling_indexed_dot256(void* out,const void* coefficients,
    const uint16_t* indices,const void* products,uint64_t size);


/* Fold rows directly into the fixed L3 model coordinates. */
EXPORT void new_modeling_fold_rows192_avx2(
    const matrix_rng_t* rng, void* dest, const void* prepared,
    uint64_t first, uint64_t count, const uint32_t* destinations);


#endif  // NEW_MODELING_KERNELS_H
