#ifndef DEVICE_SECURITY_H_
#define DEVICE_SECURITY_H_

#include <optional>
#include <string>
#include <vector>

namespace flutter_neo_shield {

/// Lowercase hex SHA-256, or an empty string on failure.
std::string Sha256Hex(const std::string& input);

/// Key-value storage encrypted with DPAPI for the current Windows user.
///
/// Each value is a file in %LOCALAPPDATA%\flutter_neo_shield\<exe name>. DPAPI
/// keeps other users out, but not other programs run by the same user.
class SecureStorage {
 public:
  static bool Write(const std::string& key, const std::string& value);
  static std::optional<std::string> Read(const std::string& key);
  static bool Delete(const std::string& key);
  static bool ContainsKey(const std::string& key);
  static bool WipeAll();
};

/// A stable, hashed ID for this Windows installation. Empty on failure.
std::string GetDeviceFingerprint();

/// Paths of loaded modules whose file name looks like an injected payload.
std::vector<std::string> GetSuspiciousModules();

bool IsScreenReaderActive();

}  // namespace flutter_neo_shield

#endif  // DEVICE_SECURITY_H_
