#ifndef NEW_MODELING_TIMER_H
#define NEW_MODELING_TIMER_H
#include <chrono>
// Unchanged timer extracted from upstream test/bench_signature.cpp.
inline double get_time() {
  std::chrono::high_resolution_clock::time_point t = std::chrono::high_resolution_clock::now();
  return t.time_since_epoch().count() / 1e9;
}
#endif
