package com.neelakandan.flutter_neo_shield.rasp
class ObfuscationDetector {
    /** True if R8/ProGuard renamed this class. */
    fun check(): Boolean = !this::class.java.name.contains("ObfuscationDetector")
}
