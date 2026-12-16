package com.yg.roottrace.engine

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PackageClassificationTest {
    @Test
    fun finasuIsARootManager() {
        assertTrue(ApkInspector.knownRootPackages["me.yuki.fina"] == "FinaSU")
    }

    @Test
    fun vulnerabilityRootToolsStayOutOfRootManagers() {
        val tools = listOf(
            "com.rootmyvivo",
            "com.byyc.yciqroot.test",
            "com.ting.root",
            "com.kai.exphub",
            "com.lmhcodes.nrfr.root",
            "df.root",
            "roro.stellar.yuehong",
            "org.lsposed.lsprivilege",
        )
        tools.forEach { pkg ->
            assertTrue("$pkg is not classified as an exploit/temp-root tool", ApkInspector.knownExploitRootPackages.containsKey(pkg))
            assertFalse("$pkg must not be classified as a Root manager", ApkInspector.knownRootPackages.containsKey(pkg))
        }
    }

    @Test
    fun dirtyFragFingerprintProducesItsCve() {
        val findings = ApkInspector().inspect(
            packageName = "df.root",
            label = "DirtyFrag",
            apk = null,
            packageInfo = null,
            sourceLabel = "test",
        ).filter { it.ruleId == "VULN-CVE-001" }
        assertTrue(
            "DirtyFrag must map to CVE-2026-43284 even without a literal CVE string",
            findings.any { it.cveId == "CVE-2026-43284" },
        )
    }

    @Test
    fun rootLauncherNameAloneIsNotAVulnerabilityFinding() {
        val findings = ApkInspector().inspect(
            packageName = "com.lmhcodes.nrfr.root",
            label = "Nrfr Root",
            apk = null,
            packageInfo = null,
            sourceLabel = "test",
        )
        assertFalse(
            "A package name/label alone must not produce VULN-ROOTEXP-002",
            findings.any { it.ruleId == "VULN-ROOTEXP-002" },
        )
    }
}
