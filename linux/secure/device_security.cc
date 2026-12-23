#include "device_security.h"

#include <glib.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <set>

namespace flutter_neo_shield {

std::string GetDeviceFingerprint() {
  std::ifstream file("/etc/machine-id");
  std::string id;
  if (!(file >> id)) return "";
  // The machine ID itself is confidential, so only a salted hash is returned.
  const std::string salted = "flutter_neo_shield:" + id;
  g_autofree gchar* hash =
      g_compute_checksum_for_string(G_CHECKSUM_SHA256, salted.c_str(), -1);
  return hash ? hash : "";
}

std::vector<std::string> GetSuspiciousModules() {
  static const char* const kMarkers[] = {
      "inject", "payload", "exploit", "backdoor", "trojan", "keylog", "frida"};
  std::ifstream maps("/proc/self/maps");
  std::set<std::string> found;
  std::string line;
  while (std::getline(maps, line)) {
    const size_t start = line.find('/');
    if (start == std::string::npos) continue;
    const std::string path = line.substr(start);
    // Match the file name only: the app's own folder may contain a marker.
    std::string name = path.substr(path.rfind('/') + 1);
    std::transform(name.begin(), name.end(), name.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    for (const char* marker : kMarkers) {
      if (name.find(marker) != std::string::npos) found.insert(path);
    }
  }
  return {found.begin(), found.end()};
}

bool IsCodeInjected() {
  const char* preload = std::getenv("LD_PRELOAD");
  return (preload && *preload) || !GetSuspiciousModules().empty();
}

}  // namespace flutter_neo_shield
