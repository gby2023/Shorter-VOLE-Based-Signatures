#ifndef NEW_MODELING_PROFILE_H
#define NEW_MODELING_PROFILE_H

#include "commons.h"

enum new_modeling_profile_stage {
  NEW_MODELING_PHASE_COMMIT, NEW_MODELING_PHASE_CORRELATION, NEW_MODELING_PHASE_RELATION, NEW_MODELING_PHASE_OPEN,
  NEW_MODELING_DETAIL_MATRIX, NEW_MODELING_DETAIL_RECONSTRUCTION, NEW_MODELING_DETAIL_MEMBERSHIP,
  NEW_MODELING_DETAIL_TAYLOR, NEW_MODELING_DETAIL_MONOMIAL_DOT, NEW_MODELING_DETAIL_HORNER, NEW_MODELING_PROFILE_STAGE_COUNT
};
enum new_modeling_profile_operation { NEW_MODELING_PROFILE_SIGN, NEW_MODELING_PROFILE_VERIFY };

EXPORT void new_modeling_profile_reset(void);
EXPORT void new_modeling_profile_snapshot(uint64_t* out); /* 2 x STAGE_COUNT ns */

EXPORT uint64_t new_modeling_profile_now(void); /* Outer API clock is available in both builds. */
#ifdef NEW_MODELING_ENABLE_PROFILE
EXPORT void new_modeling_profile_begin(unsigned operation);
EXPORT void new_modeling_profile_mark(unsigned stage);
EXPORT void new_modeling_profile_add(unsigned stage, uint64_t elapsed);
#define NEW_MODELING_PROFILE_BEGIN(op) new_modeling_profile_begin(op)
#define NEW_MODELING_PROFILE_MARK(stage) new_modeling_profile_mark(stage)
#define NEW_MODELING_PROFILE_START(name) const uint64_t name = new_modeling_profile_now()
#define NEW_MODELING_PROFILE_END(name, stage) new_modeling_profile_add(stage, new_modeling_profile_now() - name)
#else
#define NEW_MODELING_PROFILE_BEGIN(op) ((void)0)
#define NEW_MODELING_PROFILE_MARK(stage) ((void)0)
#define NEW_MODELING_PROFILE_START(name) ((void)0)
#define NEW_MODELING_PROFILE_END(name, stage) ((void)0)
#endif

#endif
