#include "new_modeling_profile.h"
#include <chrono>
#include <cstring>

EXPORT uint64_t new_modeling_profile_now(void) {
  return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
      std::chrono::steady_clock::now().time_since_epoch()).count());
}

#ifdef NEW_MODELING_ENABLE_PROFILE
namespace {
thread_local uint64_t times[2][NEW_MODELING_PROFILE_STAGE_COUNT] = {};
thread_local uint64_t cursor = 0;
thread_local unsigned operation = 0;
}
EXPORT void new_modeling_profile_begin(unsigned op) {
  operation = op;
  cursor = new_modeling_profile_now();
}
EXPORT void new_modeling_profile_mark(unsigned stage) {
  const auto now = new_modeling_profile_now();
  times[operation][stage] += now - cursor;
  cursor = now;
}
EXPORT void new_modeling_profile_add(unsigned stage, uint64_t elapsed) {
  times[operation][stage] += elapsed;
}
EXPORT void new_modeling_profile_reset(void) { memset(times, 0, sizeof(times)); }
EXPORT void new_modeling_profile_snapshot(uint64_t* out) { memcpy(out, times, sizeof(times)); }
#else
EXPORT void new_modeling_profile_reset(void) {}
EXPORT void new_modeling_profile_snapshot(uint64_t* out) {
  memset(out, 0, 2 * NEW_MODELING_PROFILE_STAGE_COUNT * sizeof(uint64_t));
}
#endif
