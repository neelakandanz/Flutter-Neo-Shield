package com.neelakandan.flutter_neo_shield.rasp
import android.content.Context
import android.view.accessibility.AccessibilityManager
class AccessibilityDetector {
    fun check(context: Context): Boolean {
        return try {
            val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager ?: return true
            val services = am.getEnabledAccessibilityServiceList(android.accessibilityservice.AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            for (service in services) {
                // Looking the package up fails on Android 11+ if it is hidden
                // from this app, so use the info the service already carries.
                val appInfo = service.resolveInfo?.serviceInfo?.applicationInfo ?: continue
                if (appInfo.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM == 0) return true
            }
            false
        } catch (e: Exception) { true }
    }
    fun getEnabledServices(context: Context): String {
        return try {
            val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager ?: return ""
            val services = am.getEnabledAccessibilityServiceList(android.accessibilityservice.AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            services.mapNotNull { it.resolveInfo?.serviceInfo?.packageName }.joinToString(",")
        } catch (e: Exception) { "" }
    }
    fun isScreenReaderActive(context: Context): Boolean {
        return try {
            val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager ?: return false
            am.isEnabled && am.isTouchExplorationEnabled
        } catch (e: Exception) { false }
    }
}
