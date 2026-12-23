#include "device_security.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <psapi.h>
#include <shlobj.h>
#include <wincrypt.h>

#include <algorithm>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <iterator>

namespace flutter_neo_shield {

namespace fs = std::filesystem;

namespace {

DATA_BLOB ToBlob(const std::string& s) {
  return {static_cast<DWORD>(s.size()),
          reinterpret_cast<BYTE*>(const_cast<char*>(s.data()))};
}

std::string ToUtf8(const std::wstring& wide) {
  const int source_size = static_cast<int>(wide.size());
  const int size = WideCharToMultiByte(CP_UTF8, 0, wide.data(), source_size,
                                       nullptr, 0, nullptr, nullptr);
  std::string out(size, '\0');
  WideCharToMultiByte(CP_UTF8, 0, wide.data(), source_size, out.data(), size,
                      nullptr, nullptr);
  return out;
}

/// Empty if the folder cannot be determined.
fs::path StorageDir() {
  PWSTR base = nullptr;
  const HRESULT hr = SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &base);
  const fs::path local = SUCCEEDED(hr) ? fs::path(base) : fs::path();
  CoTaskMemFree(base);

  std::wstring exe(32768, L'\0');
  const DWORD length =
      GetModuleFileNameW(nullptr, exe.data(), static_cast<DWORD>(exe.size()));
  if (local.empty() || length == 0 || length >= exe.size()) return {};
  exe.resize(length);
  return local / L"flutter_neo_shield" / fs::path(exe).stem();
}

/// The key is hashed because it may contain characters not allowed in files.
fs::path FileFor(const std::string& key) {
  const fs::path dir = StorageDir();
  const std::string name = Sha256Hex(key);
  if (dir.empty() || name.empty()) return {};
  return dir / (name + ".bin");
}

}  // namespace

std::string Sha256Hex(const std::string& input) {
  BYTE hash[32];
  DWORD size = sizeof(hash);
  if (!CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, nullptr,
                             reinterpret_cast<const BYTE*>(input.data()),
                             static_cast<DWORD>(input.size()), hash, &size)) {
    return "";
  }
  static const char kHex[] = "0123456789abcdef";
  std::string out;
  for (BYTE b : hash) {
    out += kHex[b >> 4];
    out += kHex[b & 0xF];
  }
  return out;
}

bool SecureStorage::Write(const std::string& key, const std::string& value) {
  const fs::path file = FileFor(key);
  if (file.empty()) return false;
  std::error_code ec;
  fs::create_directories(file.parent_path(), ec);
  if (ec) return false;

  // Using the key as entropy stops one value being swapped for another.
  DATA_BLOB plain = ToBlob(value);
  DATA_BLOB entropy = ToBlob(key);
  DATA_BLOB sealed{};
  if (!CryptProtectData(&plain, nullptr, &entropy, nullptr, nullptr,
                        CRYPTPROTECT_UI_FORBIDDEN, &sealed)) {
    return false;
  }

  // Write to a second file first, so a crash cannot damage the stored value.
  fs::path temp = file;
  temp += L".tmp";
  std::ofstream out(temp, std::ios::binary | std::ios::trunc);
  out.write(reinterpret_cast<const char*>(sealed.pbData), sealed.cbData);
  out.close();
  const bool written = !out.fail();
  LocalFree(sealed.pbData);
  return written && MoveFileExW(temp.c_str(), file.c_str(),
                                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
}

std::optional<std::string> SecureStorage::Read(const std::string& key) {
  const fs::path file = FileFor(key);
  if (file.empty()) return std::nullopt;
  std::ifstream in(file, std::ios::binary);
  if (!in) return std::nullopt;
  const std::string data((std::istreambuf_iterator<char>(in)),
                         std::istreambuf_iterator<char>());

  DATA_BLOB sealed = ToBlob(data);
  DATA_BLOB entropy = ToBlob(key);
  DATA_BLOB plain{};
  if (!CryptUnprotectData(&sealed, nullptr, &entropy, nullptr, nullptr,
                          CRYPTPROTECT_UI_FORBIDDEN, &plain)) {
    return std::nullopt;
  }
  std::string value(reinterpret_cast<char*>(plain.pbData), plain.cbData);
  if (plain.pbData) {
    SecureZeroMemory(plain.pbData, plain.cbData);
    LocalFree(plain.pbData);
  }
  return value;
}

bool SecureStorage::Delete(const std::string& key) {
  const fs::path file = FileFor(key);
  std::error_code ec;
  if (!file.empty()) fs::remove(file, ec);
  return !file.empty() && !ec;
}

bool SecureStorage::ContainsKey(const std::string& key) {
  const fs::path file = FileFor(key);
  std::error_code ec;
  return !file.empty() && fs::exists(file, ec);
}

bool SecureStorage::WipeAll() {
  const fs::path dir = StorageDir();
  if (dir.empty()) return false;
  std::error_code ec;
  if (!fs::exists(dir, ec)) return !ec;

  std::vector<fs::path> files;
  for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
    const auto extension = it->path().extension();
    if (extension == L".bin" || extension == L".tmp") files.push_back(it->path());
  }
  bool ok = !ec;
  for (const auto& file : files) {
    fs::remove(file, ec);
    if (ec) ok = false;
  }
  return ok;
}

std::string GetDeviceFingerprint() {
  wchar_t guid[64] = {};
  DWORD size = sizeof(guid);
  if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography",
                   L"MachineGuid", RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
                   nullptr, guid, &size) != ERROR_SUCCESS) {
    return "";
  }
  return Sha256Hex("flutter_neo_shield:" + ToUtf8(guid));
}

std::vector<std::string> GetSuspiciousModules() {
  static const wchar_t* const kMarkers[] = {
      L"inject", L"payload", L"exploit", L"backdoor", L"trojan", L"keylog", L"frida"};
  std::vector<HMODULE> modules(1024);
  DWORD needed = 0;
  const HANDLE process = GetCurrentProcess();
  if (!EnumProcessModules(process, modules.data(),
                          static_cast<DWORD>(modules.size() * sizeof(HMODULE)), &needed)) {
    return {};
  }
  modules.resize(std::min<size_t>(modules.size(), needed / sizeof(HMODULE)));

  std::vector<std::string> found;
  for (HMODULE module : modules) {
    wchar_t path[MAX_PATH] = {};
    if (!GetModuleFileNameW(module, path, MAX_PATH)) continue;
    // Match the file name only: the app's own folder may contain a marker.
    std::wstring name = fs::path(path).filename().wstring();
    std::transform(name.begin(), name.end(), name.begin(),
                   [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    if (std::any_of(std::begin(kMarkers), std::end(kMarkers), [&name](const wchar_t* m) {
          return name.find(m) != std::wstring::npos;
        })) {
      found.push_back(ToUtf8(path));
    }
  }
  return found;
}

bool IsScreenReaderActive() {
  BOOL active = FALSE;
  return SystemParametersInfoW(SPI_GETSCREENREADER, 0, &active, 0) && active;
}

}  // namespace flutter_neo_shield
