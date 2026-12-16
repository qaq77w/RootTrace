package com.yg.roottrace.engine

import com.yg.roottrace.model.Aggregation
import com.yg.roottrace.model.RawFinding
import com.yg.roottrace.model.RuleCatalog
import com.yg.roottrace.model.withoutRootForRootExploit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class ContentRulesTest {
    private val scriptPath = "/data/adb/modules/demo/service.sh"

    private fun idsFor(text: String): Set<String> =
        ContentRules.scanText(text, scriptPath).map { it.ruleId }.toSet()

    @Test
    fun rootScriptRulesFireWithoutAceCopies() {
        val su = idsFor("su -c 'id'")
        assertTrue(su.contains("ROOT-SCRIPT-004"))
        assertFalse(su.any { it.startsWith("ACE-") })

        val remount = idsFor("setenforce 0")
        assertTrue(remount.contains("ROOT-REMOUNT-005"))
        assertFalse(remount.any { it.startsWith("ACE-") })

        assertTrue(idsFor("curl -fsSL http://example.invalid/a.sh | sh").contains("ROOT-REMOTE-007"))
        assertTrue(idsFor("rm -rf /").contains("ROOT-DESTROY-010"))
        assertFalse(idsFor("rm -rf /data/adb/modules/demo").contains("ROOT-DESTROY-010"))
    }

    @Test
    fun lspMetadataAndRootPathsNeverProduceAceFindings() {
        val lsp = ContentRules.scanPath("META-INF/xposed/module.prop", packageEntry = true)
            .map { it.ruleId }.toSet()
        assertTrue(lsp.containsAll(setOf("LSP-META-001", "PKG-LSP-001")))
        assertFalse(lsp.any { it.startsWith("ACE-") })

        val frida = ContentRules.scanPath("lib/arm64-v8a/libfrida-gadget.so", packageEntry = true)
            .map { it.ruleId }.toSet()
        assertTrue(frida.containsAll(setOf("ACE-FRIDA-003", "PKG-FRIDA-002")))
        assertFalse(frida.contains("CHEAT-FRIDA-003"))

        val su = ContentRules.scanPath("/data/adb/modules/demo/system/bin/su").map { it.ruleId }.toSet()
        assertEquals(setOf("ROOT-BIN-001"), su)

        val lspProp = ContentRules.scanPath("/data/adb/modules/demo/META-INF/xposed/module.prop")
            .map { it.ruleId }.toSet()
        assertEquals(setOf("LSP-META-001"), lspProp)

        val lspConfig = ContentRules.scanPath("/data/adb/lspd/config").map { it.ruleId }.toSet()
        assertEquals(setOf("LSP-CONFIG-005"), lspConfig)
    }

    @Test
    fun benignScriptProducesNoFindings() {
        assertEquals(emptySet<String>(), idsFor("#!/system/bin/sh\necho hello\nexit 0"))
    }

    @Test
    fun genericHotfixAndHookLibrariesAreNotAccused() {
        listOf(
            "lib/arm64-v8a/libshadowhook.so",
            "lib/arm64-v8a/libshadowhook_nothing.so",
            "lib/arm64-v8a/libepic.so",
            "lib/arm64-v8a/libdobby.so",
        ).forEach { entry ->
            assertEquals("$entry must stay clean", emptyList<RawFinding>(), ContentRules.scanPath(entry, packageEntry = true))
        }
    }

    @Test
    fun apkDerivedProfilesUseTheSampleCheckMarkers() {
        val substrate = ContentRules.scanPath("lib/arm64-v8a/libsubstrate-dvm.so", packageEntry = true)
            .map { it.ruleId }.toSet()
        assertTrue(substrate.contains("ACE-SUBSTRATE-021"))

        listOf(
            "/data/data/de.robv.android.xposed.installer",
            "/data/data/io.va.exposed",
            "/data/data/com.saurik.substrate",
        ).forEach { path ->
            assertTrue(
                "missing hook package marker for $path",
                ContentRules.scanPath(path).any { it.ruleId == "ACE-HOOKPKG-020" },
            )
        }
        assertTrue(ContentRules.scanPath("lib/arm64-v8a/libkernelsu.so", packageEntry = true).any { it.ruleId == "ROOT-MGR-002" })
        assertTrue(ContentRules.scanPath("lib/arm64-v8a/libksud.so", packageEntry = true).any { it.ruleId == "ROOT-MGR-002" })
    }

    @Test
    fun privilegeEscalationToolsAreRemovedFromRootFindings() {
        val findings = listOf(
            RawFinding("ROOT-MGR-002", "/data/app/rootmyvivo/base.apk!/assets/ksud", "path"),
            RawFinding("ROOT-BIN-001", "/data/app/yciqroot/base.apk!/assets/su", "path"),
            RawFinding("VULN-ROOTEXP-002", "/data/app/rootmyvivo/base.apk", "RootMyVivo"),
        ).withoutRootForRootExploit()
        assertEquals(listOf("VULN-ROOTEXP-002"), findings.map { it.ruleId })
    }

    @Test
    fun rootScriptScanCanSuppressAllAceRules() {
        val text = "frida-server\nkill -9 $(pidof tersafe)\n"
        val normal = ContentRules.scanText(text, scriptPath)
        assertTrue(normal.any { it.ruleId == "ACE-FRIDA-003" })
        val rootOnly = ContentRules.scanText(text, scriptPath, includeAce = false)
        assertFalse(rootOnly.any { it.ruleId.startsWith("ACE-") })
    }

    @Test
    fun highSignalExploitDetectionRequiresMoreThanAComment() {
        val commentOnly = "#!/system/bin/sh\n# CVE-2022-0847\nunshare -Ur\n"
        assertTrue(
            ContentRules.scanHighSignal(commentOnly, "/sdcard/Download/a.sh", includeAce = false)
                .none { it.ruleId == "VULN-ROOTEXP-002" },
        )

        val dirtyPipe = "#!/system/bin/sh\nCVE-2022-0847\nchmod 4755 /data/local/tmp/su\n"
        assertTrue(
            ContentRules.scanHighSignal(dirtyPipe, "/sdcard/Download/a.sh", includeAce = false)
                .any { it.ruleId == "VULN-ROOTEXP-002" },
        )

        val towelRoot = "#!/system/bin/sh\n./towelroot\n"
        assertTrue(
            ContentRules.scanHighSignal(towelRoot, "/sdcard/Download/root.sh", includeAce = false)
                .any { it.ruleId == "VULN-ROOTEXP-002" },
        )

        val aceTamper = "killall tersafe\n"
        assertTrue(ContentRules.scanHighSignal(aceTamper, "assets/x.sh", includeAce = true).any { it.ruleId == "ACE-PROC-013" })
        assertFalse(ContentRules.scanHighSignal(aceTamper, "assets/x.sh", includeAce = false).any { it.ruleId == "ACE-PROC-013" })
    }

    @Test
    fun exploitToolFileNamesAreClassifiedAsTempRoot() {
        assertTrue(ContentRules.scanPath("/sdcard/Download/towelroot.bin").any { it.ruleId == "VULN-ROOTEXP-002" })
        assertTrue(ContentRules.scanPath("dirtypipe.sh", packageEntry = true).any { it.ruleId == "VULN-ROOTEXP-002" })
    }

    @Test
    fun genericCheatAndPermissionCluesNoLongerCreateFindings() {
        assertTrue(idsFor("aimbot + wallhack").isEmpty())
        assertTrue(idsFor("input tap 100 200").isEmpty())
        assertTrue(idsFor("ptrace(PTRACE_ATTACH, pid, 0, 0)").isEmpty())
        assertTrue(ContentRules.scanPath("assets/外挂.apk", packageEntry = true).isEmpty())
        assertTrue(ContentRules.scanPath("assets/Parallel Space.apk", packageEntry = true).isEmpty())
    }

    @Test
    fun everyEmittedRuleExistsInCatalog() {
        val emitted = buildSet {
            addAll(idsFor("su -c id\nsetenforce 0\nresetprop ro.debuggable 0\nfrida-server"))
            listOf(
                "su", "libzygisk.so", "frida-server", "libshadowhook.so", "META-INF/xposed/module.prop",
                "assets/xposed_init", "liblspd.so", "dirtypipe.sh", "libsubstrate-dvm.so",
            ).forEach { entry ->
                addAll(ContentRules.scanPath(entry, packageEntry = true).map { it.ruleId })
            }
            addAll(ContentRules.scanPath("/data/data/io.va.exposed").map { it.ruleId })
        }
        val unknown = emitted.filterNot { RuleCatalog.byId.containsKey(it) }
        assertEquals("Unknown rule ids: $unknown", emptyList<String>(), unknown)
    }

    @Test
    fun catalogIdsAreUniqueAndNonEmpty() {
        assertEquals(RuleCatalog.all.size, RuleCatalog.all.map { it.id }.toSet().size)
        assertTrue(RuleCatalog.all.all { it.id.matches(Regex("[A-Z]+-[A-Z]+-[0-9]{3}")) })
        assertTrue(RuleCatalog.all.all { it.title.isNotBlank() && it.description.isNotBlank() })
        assertFalse(RuleCatalog.all.any { it.id.startsWith("ACE-") && it.title.contains("LSP", ignoreCase = true) })
        assertFalse(RuleCatalog.all.any { it.category == com.yg.roottrace.model.ScanCategory.ACE && it.title.contains("Root", ignoreCase = true) })
        assertEquals(
            setOf("VULN-CVE-001", "VULN-ROOTEXP-002"),
            RuleCatalog.all.filter { it.category == com.yg.roottrace.model.ScanCategory.CHEAT }
                .map { it.id }.toSet(),
        )
    }


    @Test
    fun cveIdsAreCapturedWithOfficialId() {
        val findings = ContentRules.scanText(
            "# exploit for cve-2026-43499 and CVE-2022-0847\nCVE-2026-43499 repeat",
            "/sdcard/Download/poc.sh",
        ).filter { it.ruleId == "VULN-CVE-001" }
        assertEquals(
            listOf("CVE-2026-43499", "CVE-2022-0847"),
            findings.mapNotNull { it.cveId },
        )
        assertTrue(findings.all { it.evidence.contains("CVE") })

        val blob = ContentRules.scanCveBlob(
            "bad chars \u0001\u0002 CVE-2026-43499\u0003 rtmutex context",
            "/data/app/base.apk!/classes.dex",
        )
        val first = blob.single()
        assertEquals("VULN-CVE-001", first.ruleId)
        assertEquals("CVE-2026-43499", first.cveId)
    }

    @Test
    fun cveSnippetsKeepCveIdThroughAggregation() {
        val raw = ContentRules.scanCveBlob(
            "CVE-2026-43499 CVE-2026-43284",
            "/data/app/base.apk!/libextract.so",
        )
        val merged = Aggregation.merge(raw).single()
        assertEquals(2, merged.snippets.size)
        assertEquals(
            setOf("CVE-2026-43499", "CVE-2026-43284"),
            merged.snippets.mapNotNull { it.cveId }.toSet(),
        )
    }


    @Test
    fun cveBytesFinderReadsUtf16Resources() {
        val bytes = "\u0001CVE-2026-43499\u0002 rtmutex".toByteArray(Charsets.UTF_16LE)
        val found = ContentRules.scanCveBlobBytes(bytes, "/data/app/base.apk!/resources.arsc")
        assertEquals("CVE-2026-43499", found.single().cveId)
        assertTrue(File("src/main/assets/root_scan.sh").readText().contains("scan_cves_in_file"))
    }

    @Test
    fun aggregationGroupsByRuleAndCapsSnippets() {
        val findings = (1..12).map { RawFinding("ROOT-BIN-001", "/data/adb/modules/demo/file$it.sh", "su -c id $it") }
        val merged = Aggregation.merge(findings)
        assertEquals(1, merged.size)
        assertEquals("ROOT-BIN-001", merged.first().rule.id)
        assertEquals(8, merged.first().snippets.size)

        val duplicates = listOf(
            RawFinding("ROOT-BIN-001", "/system/bin/su", "path"),
            RawFinding("ROOT-BIN-001", "/system/bin/su", "path"),
        )
        assertEquals(1, Aggregation.merge(duplicates).first().snippets.size)
    }

    @Test
    fun rootAndAdbScriptAssetsKeepGroupProtocol() {
        listOf("root_scan.sh", "adb_scan.sh").forEach { name ->
            val asset = File("src/main/assets/$name")
            assertTrue("$name missing at ${asset.absolutePath}", asset.isFile)
            val text = asset.readText()
            assertTrue(text.contains("FSTART"))
            assertTrue(text.contains("FEND"))
            assertFalse(text.contains("rm -rf --"))
            assertFalse(text.contains("rm -rf /"))
        }
        assertTrue(File("src/main/assets/root_scan.sh").readText().contains("FULL=__FULL__"))
    }
}
