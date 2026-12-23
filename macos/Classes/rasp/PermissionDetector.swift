import CoreAudio
import CoreMediaIO
class PermissionDetector {
    /// True if any app is streaming from any camera.
    static func isCameraInUse() -> Bool {
        let system = CMIOObjectID(kCMIOObjectSystemObject)
        var address = cameraAddress(Int(kCMIOHardwarePropertyDevices))
        var size: UInt32 = 0
        guard CMIOObjectGetPropertyDataSize(system, &address, 0, nil, &size) == 0, size > 0 else { return false }
        var devices = [CMIOObjectID](repeating: 0, count: Int(size) / MemoryLayout<CMIOObjectID>.size)
        var used: UInt32 = 0
        guard CMIOObjectGetPropertyData(system, &address, 0, nil, size, &used, &devices) == 0 else { return false }

        return devices.contains { device in
            var running = cameraAddress(Int(kCMIODevicePropertyDeviceIsRunningSomewhere))
            var value: UInt32 = 0
            var valueUsed: UInt32 = 0
            let status = CMIOObjectGetPropertyData(
                device, &running, 0, nil, UInt32(MemoryLayout<UInt32>.size), &valueUsed, &value
            )
            return status == 0 && value != 0
        }
    }

    /// True if any app is recording from the default input device.
    static func isMicrophoneInUse() -> Bool {
        var address = AudioObjectPropertyAddress(
            mSelector: kAudioHardwarePropertyDefaultInputDevice,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: 0
        )
        var device = AudioDeviceID(0)
        var size = UInt32(MemoryLayout<AudioDeviceID>.size)
        let system = AudioObjectID(kAudioObjectSystemObject)
        guard AudioObjectGetPropertyData(system, &address, 0, nil, &size, &device) == noErr, device != 0 else { return false }

        address.mSelector = kAudioDevicePropertyDeviceIsRunningSomewhere
        var running: UInt32 = 0
        size = UInt32(MemoryLayout<UInt32>.size)
        return AudioObjectGetPropertyData(device, &address, 0, nil, &size, &running) == noErr && running != 0
    }

    static func isLocationAccessedInBackground() -> Bool { return false }

    private static func cameraAddress(_ selector: Int) -> CMIOObjectPropertyAddress {
        return CMIOObjectPropertyAddress(
            mSelector: CMIOObjectPropertySelector(selector),
            mScope: CMIOObjectPropertyScope(kCMIOObjectPropertyScopeGlobal),
            mElement: 0
        )
    }
}
