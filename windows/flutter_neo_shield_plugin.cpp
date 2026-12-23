#include "include/flutter_neo_shield/flutter_neo_shield_plugin_c_api.h"

#include <flutter/method_channel.h>
#include <flutter/plugin_registrar_windows.h>
#include <flutter/standard_method_codec.h>
#include <flutter/event_channel.h>
#include <flutter/event_stream_handler_functions.h>

#include <memory>
#include <string>
#include <map>
#include <vector>
#include <mutex>

#include "rasp/debugger_detector.h"
#include "rasp/privilege_detector.h"
#include "rasp/vm_detector.h"
#include "rasp/frida_detector.h"
#include "rasp/hook_detector.h"
#include "rasp/integrity_detector.h"
#include "rasp/developer_mode_detector.h"
#include "rasp/signature_detector.h"
#include "rasp/native_debug_detector.h"
#include "rasp/network_threat_detector.h"
#include "screen/screen_protector.h"
#include "screen/screen_recording_detector.h"
#include "location/location_shield_handler.h"
#include "secure/device_security.h"
#include "shield_codec.h"

namespace flutter_neo_shield {

class FlutterNeoShieldPlugin : public flutter::Plugin {
 public:
  static void RegisterWithRegistrar(flutter::PluginRegistrarWindows *registrar);

  FlutterNeoShieldPlugin(flutter::PluginRegistrarWindows *registrar);
  virtual ~FlutterNeoShieldPlugin();

 private:
  // Secure storage, device binding and v2 RASP checks.
  // Returns false if the method is not one of these.
  static bool HandleV2Call(
      const flutter::MethodCall<flutter::EncodableValue> &method_call,
      flutter::MethodResult<flutter::EncodableValue> &result);

  void HandleMethodCall(
      const flutter::MethodCall<flutter::EncodableValue> &method_call,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);

  // Secure memory storage
  std::map<std::string, std::vector<uint8_t>> secure_storage_;
  std::mutex storage_mutex_;

  // Screen components
  ScreenProtector screen_protector_;
  ScreenRecordingDetector screen_recording_detector_;

  // Location Shield
  LocationShieldHandler location_handler_;

  flutter::PluginRegistrarWindows *registrar_;
};

void FlutterNeoShieldPlugin::RegisterWithRegistrar(
    flutter::PluginRegistrarWindows *registrar) {
  auto memory_channel =
      std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
          registrar->messenger(),
          ShieldCodec::Decode(ShieldCodec::ChannelMemory()),
          &flutter::StandardMethodCodec::GetInstance());

  auto rasp_channel =
      std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
          registrar->messenger(),
          ShieldCodec::Decode(ShieldCodec::ChannelRasp()),
          &flutter::StandardMethodCodec::GetInstance());

  auto screen_channel =
      std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
          registrar->messenger(),
          ShieldCodec::Decode(ShieldCodec::ChannelScreen()),
          &flutter::StandardMethodCodec::GetInstance());

  auto location_channel =
      std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
          registrar->messenger(),
          ShieldCodec::Decode(ShieldCodec::ChannelLocation()),
          &flutter::StandardMethodCodec::GetInstance());

  auto storage_channel =
      std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
          registrar->messenger(),
          ShieldCodec::Decode(ShieldCodec::ChannelSecureStorage()),
          &flutter::StandardMethodCodec::GetInstance());

  auto binding_channel =
      std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
          registrar->messenger(),
          ShieldCodec::Decode(ShieldCodec::ChannelDeviceBinding()),
          &flutter::StandardMethodCodec::GetInstance());

  auto plugin = std::make_unique<FlutterNeoShieldPlugin>(registrar);
  auto plugin_ptr = plugin.get();

  storage_channel->SetMethodCallHandler(
      [plugin_ptr](const auto &call, auto result) {
        plugin_ptr->HandleMethodCall(call, std::move(result));
      });

  binding_channel->SetMethodCallHandler(
      [plugin_ptr](const auto &call, auto result) {
        plugin_ptr->HandleMethodCall(call, std::move(result));
      });

  memory_channel->SetMethodCallHandler(
      [plugin_ptr](const auto &call, auto result) {
        plugin_ptr->HandleMethodCall(call, std::move(result));
      });

  rasp_channel->SetMethodCallHandler(
      [plugin_ptr](const auto &call, auto result) {
        plugin_ptr->HandleMethodCall(call, std::move(result));
      });

  screen_channel->SetMethodCallHandler(
      [plugin_ptr](const auto &call, auto result) {
        plugin_ptr->HandleMethodCall(call, std::move(result));
      });

  location_channel->SetMethodCallHandler(
      [plugin_ptr](const auto &call, auto result) {
        plugin_ptr->HandleMethodCall(call, std::move(result));
      });

  registrar->AddPlugin(std::move(plugin));
}

FlutterNeoShieldPlugin::FlutterNeoShieldPlugin(
    flutter::PluginRegistrarWindows *registrar)
    : registrar_(registrar), screen_protector_(registrar) {}

FlutterNeoShieldPlugin::~FlutterNeoShieldPlugin() {
  // Secure wipe all stored data
  std::lock_guard<std::mutex> lock(storage_mutex_);
  for (auto &pair : secure_storage_) {
    if (!pair.second.empty()) {
      SecureZeroMemory(pair.second.data(), pair.second.size());
    }
  }
  secure_storage_.clear();
}

bool FlutterNeoShieldPlugin::HandleV2Call(
    const flutter::MethodCall<flutter::EncodableValue> &method_call,
    flutter::MethodResult<flutter::EncodableValue> &result) {
  using Codec = ShieldCodec;
  const auto &method = method_call.method_name();
  const auto is = [&method](const std::vector<uint8_t> &name) {
    return method == Codec::Decode(name);
  };
  const auto argument = [&method_call](const char *name) -> std::string {
    const auto *args = std::get_if<flutter::EncodableMap>(method_call.arguments());
    if (!args) return "";
    const auto it = args->find(flutter::EncodableValue(name));
    if (it == args->end()) return "";
    const auto *value = std::get_if<std::string>(&it->second);
    return value ? *value : "";
  };

  if (method == "writeSecure") {
    result.Success(flutter::EncodableValue(
        SecureStorage::Write(argument("key"), argument("value"))));
  } else if (method == "readSecure") {
    const auto value = SecureStorage::Read(argument("key"));
    result.Success(value ? flutter::EncodableValue(*value) : flutter::EncodableValue());
  } else if (method == "deleteSecure") {
    result.Success(flutter::EncodableValue(SecureStorage::Delete(argument("key"))));
  } else if (method == "containsKeySecure") {
    result.Success(flutter::EncodableValue(SecureStorage::ContainsKey(argument("key"))));
  } else if (method == "wipeAllSecure") {
    result.Success(flutter::EncodableValue(SecureStorage::WipeAll()));
  } else if (method == "getDeviceFingerprint") {
    const auto fingerprint = GetDeviceFingerprint();
    result.Success(fingerprint.empty() ? flutter::EncodableValue()
                                       : flutter::EncodableValue(fingerprint));
  } else if (is(Codec::MethodCheckCodeInjection())) {
    result.Success(flutter::EncodableValue(!GetSuspiciousModules().empty()));
  } else if (is(Codec::MethodGetSuspiciousModules())) {
    std::string joined;
    for (const auto &path : GetSuspiciousModules()) {
      if (!joined.empty()) joined += ",";
      joined += path;
    }
    result.Success(flutter::EncodableValue(joined));
  } else if (is(Codec::MethodCheckScreenReader())) {
    result.Success(flutter::EncodableValue(IsScreenReaderActive()));
  } else if (is(Codec::MethodGetAccessibilityServices()) ||
             is(Codec::MethodGetKeyboardPackage())) {
    result.Success(flutter::EncodableValue(std::string()));
  } else if (is(Codec::MethodCheckOverlay()) ||
             is(Codec::MethodEnableOverlayProtection()) ||
             is(Codec::MethodDisableOverlayProtection()) ||
             is(Codec::MethodCheckClickjacking()) ||
             is(Codec::MethodCheckAccessibility()) ||
             is(Codec::MethodCheckKeyboard()) ||
             is(Codec::MethodCheckKeylogger()) ||
             is(Codec::MethodCheckObfuscation()) ||
             is(Codec::MethodCheckCameraInUse()) ||
             is(Codec::MethodCheckMicInUse()) ||
             is(Codec::MethodCheckBgLocation())) {
    // Not implemented on Windows, so there is nothing to report.
    result.Success(flutter::EncodableValue(false));
  } else {
    return false;
  }
  return true;
}

void FlutterNeoShieldPlugin::HandleMethodCall(
    const flutter::MethodCall<flutter::EncodableValue> &method_call,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  const auto &method = method_call.method_name();

  // Memory Shield
  if (method == ShieldCodec::Decode(ShieldCodec::MethodAllocateSecure())) {
    const auto *args = std::get_if<flutter::EncodableMap>(method_call.arguments());
    if (!args) {
      result->Error("INVALID_ARGS", "Arguments required");
      return;
    }
    auto id_it = args->find(flutter::EncodableValue("id"));
    auto data_it = args->find(flutter::EncodableValue("data"));
    if (id_it == args->end() || data_it == args->end()) {
      result->Error("INVALID_ARGS", "id and data required");
      return;
    }
    auto id = std::get<std::string>(id_it->second);
    auto data = std::get<std::vector<uint8_t>>(data_it->second);
    std::lock_guard<std::mutex> lock(storage_mutex_);
    secure_storage_[id] = std::move(data);
    result->Success();
  }
  else if (method == ShieldCodec::Decode(ShieldCodec::MethodReadSecure())) {
    const auto *args = std::get_if<flutter::EncodableMap>(method_call.arguments());
    if (!args) {
      result->Error("NOT_FOUND", "No secure data found");
      return;
    }
    auto id_it = args->find(flutter::EncodableValue("id"));
    if (id_it == args->end()) {
      // Secure storage uses the same method name, with "key" instead of "id".
      HandleV2Call(method_call, *result);
      return;
    }
    auto id = std::get<std::string>(id_it->second);
    std::lock_guard<std::mutex> lock(storage_mutex_);
    auto it = secure_storage_.find(id);
    if (it == secure_storage_.end()) {
      result->Error("NOT_FOUND", "No secure data found");
      return;
    }
    result->Success(flutter::EncodableValue(it->second));
  }
  else if (method == ShieldCodec::Decode(ShieldCodec::MethodWipeSecure())) {
    const auto *args = std::get_if<flutter::EncodableMap>(method_call.arguments());
    if (args) {
      auto id_it = args->find(flutter::EncodableValue("id"));
      if (id_it != args->end()) {
        auto id = std::get<std::string>(id_it->second);
        std::lock_guard<std::mutex> lock(storage_mutex_);
        auto it = secure_storage_.find(id);
        if (it != secure_storage_.end()) {
          if (!it->second.empty()) {
            SecureZeroMemory(it->second.data(), it->second.size());
          }
          secure_storage_.erase(it);
        }
      }
    }
    result->Success();
  }
  else if (method == ShieldCodec::Decode(ShieldCodec::MethodWipeAll())) {
    std::lock_guard<std::mutex> lock(storage_mutex_);
    for (auto &pair : secure_storage_) {
      if (!pair.second.empty()) {
        SecureZeroMemory(pair.second.data(), pair.second.size());
      }
    }
    secure_storage_.clear();
    result->Success();
  }
  // RASP Shield
  else if (method == ShieldCodec::Decode(ShieldCodec::MethodCheckDebugger())) {
    result->Success(flutter::EncodableValue(DebuggerDetector::Check()));
  }
  else if (method == ShieldCodec::Decode(ShieldCodec::MethodCheckRoot())) {
    result->Success(flutter::EncodableValue(PrivilegeDetector::Check()));
  }
  else if (method == ShieldCodec::Decode(ShieldCodec::MethodCheckEmulator())) {
    result->Success(flutter::EncodableValue(VMDetector::Check()));
  }
  else if (method == ShieldCodec::Decode(ShieldCodec::MethodCheckHooks())) {
    result->Success(flutter::EncodableValue(HookDetector::Check()));
  }
  else if (method == ShieldCodec::Decode(ShieldCodec::MethodCheckFrida())) {
    result->Success(flutter::EncodableValue(FridaDetector::Check()));
  }
  else if (method == ShieldCodec::Decode(ShieldCodec::MethodCheckIntegrity())) {
    result->Success(flutter::EncodableValue(IntegrityDetector::Check()));
  }
  else if (method == ShieldCodec::Decode(ShieldCodec::MethodCheckDeveloperMode())) {
    result->Success(flutter::EncodableValue(DeveloperModeDetector::Check()));
  }
  else if (method == ShieldCodec::Decode(ShieldCodec::MethodCheckSignature())) {
    result->Success(flutter::EncodableValue(SignatureDetector::Check()));
  }
  else if (method == ShieldCodec::Decode(ShieldCodec::MethodGetSignatureHash())) {
    result->Success();
  }
  else if (method == ShieldCodec::Decode(ShieldCodec::MethodCheckNativeDebug())) {
    result->Success(flutter::EncodableValue(NativeDebugDetector::Check()));
  }
  else if (method == ShieldCodec::Decode(ShieldCodec::MethodCheckNetworkThreats())) {
    result->Success(flutter::EncodableValue(NetworkThreatDetector::CheckSimple()));
  }
  // Screen Shield
  else if (method == ShieldCodec::Decode(ShieldCodec::MethodEnableScreenProtection())) {
    result->Success(flutter::EncodableValue(screen_protector_.Enable()));
  }
  else if (method == ShieldCodec::Decode(ShieldCodec::MethodDisableScreenProtection())) {
    result->Success(flutter::EncodableValue(screen_protector_.Disable()));
  }
  else if (method == ShieldCodec::Decode(ShieldCodec::MethodIsScreenProtectionActive())) {
    result->Success(flutter::EncodableValue(screen_protector_.IsActive()));
  }
  else if (method == ShieldCodec::Decode(ShieldCodec::MethodEnableAppSwitcherGuard())) {
    result->Success(flutter::EncodableValue(false));
  }
  else if (method == ShieldCodec::Decode(ShieldCodec::MethodDisableAppSwitcherGuard())) {
    result->Success(flutter::EncodableValue(false));
  }
  else if (method == ShieldCodec::Decode(ShieldCodec::MethodIsScreenBeingRecorded())) {
    result->Success(flutter::EncodableValue(screen_recording_detector_.IsRecording()));
  }
  // Location Shield
  else if (method == ShieldCodec::Decode(ShieldCodec::MethodCheckFakeLocation()) ||
           method == ShieldCodec::Decode(ShieldCodec::MethodCheckMockProvider()) ||
           method == ShieldCodec::Decode(ShieldCodec::MethodCheckSpoofingApps()) ||
           method == ShieldCodec::Decode(ShieldCodec::MethodCheckLocationHooks()) ||
           method == ShieldCodec::Decode(ShieldCodec::MethodCheckGpsAnomaly()) ||
           method == ShieldCodec::Decode(ShieldCodec::MethodCheckSensorFusion()) ||
           method == ShieldCodec::Decode(ShieldCodec::MethodCheckTemporalAnomaly())) {
    location_handler_.HandleMethodCall(method_call, std::move(result));
  }
  else if (!HandleV2Call(method_call, *result)) {
    result->NotImplemented();
  }
}

}  // namespace flutter_neo_shield

void FlutterNeoShieldPluginCApiRegisterWithRegistrar(
    FlutterDesktopPluginRegistrarRef registrar) {
  flutter_neo_shield::FlutterNeoShieldPlugin::RegisterWithRegistrar(
      flutter::PluginRegistrarManager::GetInstance()
          ->GetRegistrar<flutter::PluginRegistrarWindows>(registrar));
}
