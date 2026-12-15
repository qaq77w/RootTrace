package com.yg.roottrace.engine

import android.content.Context
import android.os.Build
import android.provider.Settings
import com.yg.roottrace.model.RawFinding
import java.io.File
import java.util.Locale

/**
 * ACE checks recovered from the supplied 手游助手 APK:
 * - libfairymob-lib.so: checkHookByMap / checkHookByPackage /
 *   checkSubstrateBySo (frida, XposedBridge.jar, com.saurik.substrate,
 *   libsubstrate-dvm.so, MSJavaHookMethod and the three data directories).
 * - libijm-emulator.so + assets/kernel-files-all.txt + kernel-config_8c:
 *   QEMU files, emulator properties and kernel/input fingerprint files.
 * - libijmdetect-drisk.so: kept as the source library for environment-risk
 *   checks; only statically visible strings and the above checks are used.
 */
object AceDeviceScanner {

    fun scan(context: Context): List<RawFinding> {
        val findings = mutableListOf<RawFinding>()
        fun add(rule: String, path: String, evidence: String) {
            findings += RawFinding(rule, path, evidence.take(260))
        }

        // checkHookByMap: reads /proc/self/maps and searches these exact
        // markers, reducing the result to frida / xposed / substrate.
        val mapMarkers = listOf(
            "frida" to "ACE-HOOKMAP-019",
            "XposedBridge.jar" to "ACE-HOOKMAP-019",
            "com.saurik.substrate" to "ACE-HOOKMAP-019",
            "libsubstrate-dvm.so" to "ACE-SUBSTRATE-021",
        )
        val maps = readSmall(File("/proc/self/maps"), 2 * 1024 * 1024)
        if (maps != null) {
            maps.lineSequence().forEach { line ->
                val lower = line.lowercase(Locale.ROOT)
                mapMarkers.firstOrNull { (marker, _) -> lower.contains(marker.lowercase(Locale.ROOT)) }?.let { (marker, rule) ->
                    add(rule, "/proc/self/maps", "checkHookByMap 命中 '$marker': ${line.trim()}")
                }
            }
        }

        // checkHookByPackage: the APK checks these data directories directly;
        // PackageManager covers the same installed packages without root.
        val hookPackages = listOf(
            "de.robv.android.xposed.installer" to "Xposed Installer",
            "io.va.exposed" to "VirtualXposed",
            "com.saurik.substrate" to "Cydia Substrate",
        )
        hookPackages.forEach { (pkg, label) ->
            val installed = runCatching {
                context.packageManager.getPackageInfo(pkg, 0)
                true
            }.getOrDefault(false)
            val dataDir = File("/data/data/$pkg").exists()
            if (installed || dataDir) {
                add(
                    "ACE-HOOKPKG-020",
                    "/data/data/$pkg",
                    "checkHookByPackage 命中 $label ($pkg)" + if (dataDir) "；数据目录存在" else "；已安装",
                )
            }
        }

        // checkSubstrateBySo checks libsubstrate-dvm.so and resolves
        // MSJavaHookMethod. File existence is a non-invasive equivalent.
        val substratePaths = listOf(
            "/system/lib/libsubstrate-dvm.so",
            "/system/lib64/libsubstrate-dvm.so",
            "/system/lib/libsubstrate.so",
            "/system/lib64/libsubstrate.so",
            "/system/xbin/libsubstrate-dvm.so",
            "/system/xbin/libsubstrate.so",
            "/data/data/com.saurik.substrate",
        )
        substratePaths.forEach { path ->
            if (File(path).exists()) {
                add("ACE-SUBSTRATE-021", path, "checkSubstrateBySo 发现 Substrate 文件: $path")
            }
        }

        // libijm-emulator.so / kernel-files-all.txt: QEMU devices and the
        // emulator debug runtime library are strong emulator markers.
        listOf(
            "/dev/qemu_pipe",
            "/dev/socket/qemu",
            "/sys/qemu_trace",
            "/system/lib/libc_malloc_debug_qemu.so",
            "/system/lib64/libc_malloc_debug_qemu.so",
        ).forEach { path ->
            if (File(path).exists()) {
                add("ACE-EMU-007", path, "模拟器文件存在: $path")
            }
        }
        val propertyEvidence = buildList {
            val hardware = Build.HARDWARE.lowercase(Locale.ROOT)
            if (hardware in setOf("goldfish", "ranchu", "qemu", "vbox86")) add("ro.hardware=$hardware")
            if (Build.TAGS.orEmpty().contains("test-keys")) add("ro.build.tags=${Build.TAGS}")
            val model = Build.MODEL.orEmpty()
            if (model.contains("sdk_gphone", true) || model.contains("emulator", true)) add("ro.product.model=$model")
            val fingerprint = Build.FINGERPRINT.orEmpty()
            if (fingerprint.startsWith("generic") || fingerprint.contains("generic/sdk/generic")) add("ro.build.fingerprint=$fingerprint")
            if (Build.TYPE == "eng" || Build.TYPE == "userdebug") add("ro.build.type=${Build.TYPE}")
        }
        if (propertyEvidence.isNotEmpty()) {
            add("ACE-EMU-007", "Build", propertyEvidence.joinToString("; "))
        }

        // kernel-config_8c and kernel-files-all.txt point at these fingerprint
        // files. Search them for emulator kernel/device strings.
        val kernelFiles = listOf("/proc/version", "/proc/cmdline", "/proc/cpuinfo")
        val tokens = listOf(
            "goldfish", "ranchu", "qemu", "vbox", "genymotion", "bluestacks", "nox",
            "memu", "ldplayer", "droid4x", "microvirt", "android sdk built for",
        )
        kernelFiles.forEach { path ->
            val text = readSmall(File(path), 64 * 1024) ?: return@forEach
            text.lineSequence().forEach { line ->
                val lower = line.lowercase(Locale.ROOT)
                val token = tokens.firstOrNull { lower.contains(it) }
                if (token != null) {
                    add("ACE-EMU-007", path, "内核/设备指纹命中 '$token': ${line.trim()}")
                }
            }
        }
        val inputDir = File("/sys/class/input")
        runCatching {
            inputDir.listFiles()?.take(12)?.forEach { entry ->
                val nameFile = File(entry, "name")
                val name = readSmall(nameFile, 256)?.trim() ?: return@forEach
                val lower = name.lowercase(Locale.ROOT)
                val token = tokens.firstOrNull { lower.contains(it) }
                if (token != null) {
                    add("ACE-EMU-007", nameFile.absolutePath, "input 设备命中 '$token': $name")
                }
            }
        }

        // The same APK exposes ADB/debug state through standard Android
        // properties. Keep that check in ACE and avoid an ACE duplicate under
        // Root.
        val adbEnabled = runCatching {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0)
        }.getOrDefault(0)
        if (adbEnabled == 1 || Build.TYPE == "eng" || Build.TYPE == "userdebug") {
            add("ACE-DEBUG-008", "Settings.Global/ADB_ENABLED", "ADB 调试开启或系统为 eng/userdebug")
        }
        return findings
    }

    private fun readSmall(file: File, maxBytes: Int): String? = runCatching {
        if (!file.isFile || !file.canRead()) return@runCatching null
        file.inputStream().use { input ->
            val buffer = ByteArray(maxBytes)
            var total = 0
            while (total < maxBytes) {
                val read = input.read(buffer, total, maxBytes - total)
                if (read < 0) break
                total += read
            }
            String(buffer, 0, total, Charsets.UTF_8)
        }
    }.getOrNull()
}
