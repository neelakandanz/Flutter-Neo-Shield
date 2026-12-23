#ifndef DEVICE_SECURITY_H_
#define DEVICE_SECURITY_H_

#include <string>
#include <vector>

namespace flutter_neo_shield {

/// A stable, hashed ID for this Linux installation. Empty on failure.
std::string GetDeviceFingerprint();

/// Paths of loaded libraries whose file name looks like an injected payload.
std::vector<std::string> GetSuspiciousModules();

/// True if LD_PRELOAD is set or a suspicious library is loaded.
bool IsCodeInjected();

}  // namespace flutter_neo_shield

#endif  // DEVICE_SECURITY_H_
