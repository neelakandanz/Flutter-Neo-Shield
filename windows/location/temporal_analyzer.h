#ifndef TEMPORAL_ANALYZER_H_
#define TEMPORAL_ANALYZER_H_

#include <algorithm>
#include <chrono>
#include <cmath>
#include <deque>

namespace flutter_neo_shield {

/// Layer 6: finds impossible movement between location fixes.
/// Keep in sync with the copy in the other desktop platform's folder.
class TemporalAnalyzer {
 public:
  struct Fix {
    double latitude = 0;
    double longitude = 0;
    double altitude = 0;
    double speed = 0;
    double bearing = 0;
    double accuracy = 0;
    double timestamp = 0;  // seconds since epoch
  };

  double last_score() const { return last_score_; }

  void Add(const Fix& fix) {
    const double now = std::chrono::duration<double>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    last_score_ = history_.empty() ? 0.0 : Analyze(fix, now);
    history_.push_back({fix, now});
    if (history_.size() > kMaxHistory) history_.pop_front();
  }

 private:
  struct Entry {
    Fix fix;
    double received_at;  // monotonic seconds
  };
  static constexpr size_t kMaxHistory = 100;

  double Analyze(const Fix& current, double now) const {
    const Fix& prev = history_.back().fix;
    const double elapsed = current.timestamp - prev.timestamp;
    if (elapsed <= 0) return 0.6;

    double score = 0.0;
    const double speed = Distance(prev, current) / elapsed;
    if (speed > 340.0) score += 0.9;
    else if (speed > 100.0 && prev.speed < 5.0) score += 0.7;

    if (std::abs(current.altitude - prev.altitude) / elapsed > 100.0) score += 0.6;

    double turn = std::abs(current.bearing - prev.bearing);
    if (turn > 180) turn = 360 - turn;
    if (turn > 150 && current.speed > 20.0 && elapsed < 2.0) score += 0.5;

    const double real_elapsed = now - history_.back().received_at;
    if (real_elapsed > 0 && std::abs(elapsed / real_elapsed - 1.0) > 0.5) score += 0.4;

    if (std::abs(current.accuracy - prev.accuracy) > 50.0 && elapsed < 5.0) score += 0.3;

    const auto duplicates = std::count_if(
        history_.begin(), history_.end(), [&current](const Entry& e) {
          return std::abs(e.fix.latitude - current.latitude) < 0.000001 &&
                 std::abs(e.fix.longitude - current.longitude) < 0.000001;
        });
    if (duplicates > 3) score += 0.5;

    return score < 1.0 ? score : 1.0;
  }

  /// Haversine distance in meters.
  static double Distance(const Fix& a, const Fix& b) {
    constexpr double kRadians = 3.14159265358979323846 / 180.0;
    const double d_lat = (b.latitude - a.latitude) * kRadians;
    const double d_lon = (b.longitude - a.longitude) * kRadians;
    const double h = std::sin(d_lat / 2) * std::sin(d_lat / 2) +
                     std::cos(a.latitude * kRadians) * std::cos(b.latitude * kRadians) *
                     std::sin(d_lon / 2) * std::sin(d_lon / 2);
    return 6371000.0 * 2 * std::atan2(std::sqrt(h), std::sqrt(1.0 - h));
  }

  std::deque<Entry> history_;
  double last_score_ = 0.0;
};

}  // namespace flutter_neo_shield

#endif  // TEMPORAL_ANALYZER_H_
