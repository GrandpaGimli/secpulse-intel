package com.grandpagimli.secpulse

import com.grandpagimli.secpulse.domain.ExploitMaturity
import com.grandpagimli.secpulse.domain.IntelAnalyzer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class IntelAnalyzerTest {

    @Test
    fun extractsCvesAndKbsCaseInsensitiveAndDeduped() {
        val text = "Patch KB5034441 and kb5034442 fix CVE-2026-12345, cve-2026-12345 and CVE-2025-0001234."
        assertEquals(listOf("CVE-2026-12345", "CVE-2025-0001234"), IntelAnalyzer.extractCves(text))
        assertEquals(listOf("KB5034441", "KB5034442"), IntelAnalyzer.extractKbs(text))
    }

    @Test
    fun extractsMitreIds() {
        assertEquals(listOf("T1059.001", "T1190"), IntelAnalyzer.extractMitre("Uses T1059.001 and T1190 but not T2000."))
    }

    @Test
    fun refangsCommonDefangPatterns() {
        val refanged = IntelAnalyzer.refang("hxxps://evil[.]example(.)com/a[:]80 contact admin[at]evil[.]com hxxp://x[.]y")
        assertTrue(refanged.contains("https://evil.example.com/a:80"))
        assertTrue(refanged.contains("admin@evil.com"))
        assertTrue(refanged.contains("http://x.y"))
    }

    @Test
    fun extractsDefangedIocsAsRefanged() {
        val iocs = IntelAnalyzer.extractIocs("C2 at hxxps://evil-c2[.]net/payload.bin and 203[.]0[.]113[.]9 beacon.")
        assertTrue(iocs.urls.contains("https://evil-c2.net/payload.bin"))
        assertTrue(iocs.domains.contains("evil-c2.net"))
        assertEquals(listOf("203.0.113.9"), iocs.ips)
    }

    @Test
    fun filtersPrivateLoopbackAndBenignIndicators() {
        val iocs = IntelAnalyzer.extractIocs(
            "Seen 192.168.1.5 10.0.0.1 172.16.5.4 172.31.9.9 127.0.0.1 0.0.0.0 and 8.8.4.4. " +
                "Read bleepingcomputer.com, learn.microsoft.com, github.com and cisa.gov. Dropper setup.exe from bad-host.org",
        )
        assertEquals(listOf("8.8.4.4"), iocs.ips)
        assertEquals(listOf("bad-host.org"), iocs.domains)
        assertFalse(iocs.domains.any { it.endsWith(".exe") })
    }

    @Test
    fun treats172NonPrivateRangeAsPublic() {
        assertTrue(IntelAnalyzer.isPublicIpv4("172.32.0.1"))
        assertFalse(IntelAnalyzer.isPublicIpv4("172.16.0.1"))
    }

    @Test
    fun extractsHashesPathsAndRegistryKeys() {
        val sha256 = "a".repeat(64)
        val sha1 = "b".repeat(40)
        val md5 = "c".repeat(32)
        val text = """Hashes $sha256 $sha1 $md5 dropped C:\Windows\Temp\evil.exe and set HKLM\Software\Microsoft\Windows\CurrentVersion\Run\Evil"""
        val iocs = IntelAnalyzer.extractIocs(text)
        assertEquals(listOf(sha256), iocs.sha256)
        assertEquals(listOf(sha1), iocs.sha1)
        assertEquals(listOf(md5), iocs.md5)
        assertTrue(iocs.paths.contains("""C:\Windows\Temp\evil.exe"""))
        assertTrue(iocs.registry.contains("""HKLM\Software\Microsoft\Windows\CurrentVersion\Run\Evil"""))
    }

    @Test
    fun classifiesActiveExploitationFromKevOrText() {
        assertEquals(ExploitMaturity.ACTIVE_EXPLOITATION, IntelAnalyzer.classify("routine", inKev = true))
        assertEquals(ExploitMaturity.ACTIVE_EXPLOITATION, IntelAnalyzer.classify("The flaw is being Exploited in the Wild."))
    }

    @Test
    fun classifiesPocHighLikelihoodRegressionAndDefault() {
        assertEquals(ExploitMaturity.PUBLIC_POC_AVAILABLE, IntelAnalyzer.classify("Researchers released a proof-of-concept"))
        assertEquals(ExploitMaturity.PUBLIC_POC_AVAILABLE, IntelAnalyzer.classify("plain", pocCount = 2))
        assertEquals(ExploitMaturity.HIGH_EXPLOIT_LIKELIHOOD, IntelAnalyzer.classify("plain", maxEpssPercentile = 0.95))
        assertEquals(ExploitMaturity.HIGH_EXPLOIT_LIKELIHOOD, IntelAnalyzer.classify("Unauthenticated remote code execution in appliance"))
        assertEquals(ExploitMaturity.PATCH_REGRESSION_RISK, IntelAnalyzer.classify("Update fails to install with 0x800f081f"))
        assertEquals(ExploitMaturity.STANDARD_ADVISORY, IntelAnalyzer.classify("Monthly security update notes", maxEpssPercentile = 0.2))
    }

    @Test
    fun maturityPriorityOrderIsRespected() {
        val text = "Exploit code and a proof of concept exist; the bug is actively exploited. Update fails to install."
        assertEquals(ExploitMaturity.ACTIVE_EXPLOITATION, IntelAnalyzer.classify(text))
        assertEquals(ExploitMaturity.PUBLIC_POC_AVAILABLE, IntelAnalyzer.classify("proof of concept released; boot loop reported"))
    }

    @Test
    fun analyzeCombinesExtractors() {
        val a = IntelAnalyzer.analyze("CVE-2026-1111 / KB5000001 via hxxp://bad[.]example[.]org uses T1190")
        assertEquals(listOf("CVE-2026-1111"), a.cves)
        assertEquals(listOf("KB5000001"), a.kbs)
        assertEquals(listOf("T1190"), a.mitre)
        assertTrue(a.iocs.domains.contains("bad.example.org"))
    }
}
