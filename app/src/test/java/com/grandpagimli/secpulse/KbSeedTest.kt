package com.grandpagimli.secpulse

import com.grandpagimli.secpulse.data.db.EdrQueryEntity
import com.grandpagimli.secpulse.data.db.FullPlaybook
import com.grandpagimli.secpulse.data.db.IocBaselineEntity
import com.grandpagimli.secpulse.data.db.PlaybookEntity
import com.grandpagimli.secpulse.data.db.TriggerEntity
import com.grandpagimli.secpulse.domain.KbBundle
import com.grandpagimli.secpulse.domain.KbCodec
import com.grandpagimli.secpulse.domain.KbPlaybookJson
import com.grandpagimli.secpulse.domain.KbQueryJson
import com.grandpagimli.secpulse.domain.KnowledgebaseResolver
import com.grandpagimli.secpulse.domain.Platforms
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class KbSeedTest {

    private fun seedText(): String {
        val candidates = listOf("src/main/assets/kb_seed_v1.json", "app/src/main/assets/kb_seed_v1.json")
        return candidates.map(::File).first { it.exists() }.readText()
    }

    private fun toFull(p: KbPlaybookJson) = FullPlaybook(
        playbook = PlaybookEntity(p.id, p.title, p.description, p.category, p.mitigation, p.remediation.joinToString("\n"), p.powershell),
        queries = p.queries.map { EdrQueryEntity(playbookId = p.id, platform = it.platform, title = it.title, query = it.query, fpNotes = it.fpNotes) },
        iocs = p.iocs.map { IocBaselineEntity(playbookId = p.id, type = it.type, value = it.value) },
        triggers = p.triggers.map { TriggerEntity(playbookId = p.id, triggerType = it.type, triggerValue = it.value) },
    )

    @Test
    fun seedParsesAndValidates() {
        val bundle = KbCodec.parse(seedText())
        assertEquals(emptyList<String>(), KbCodec.validate(bundle))
        assertTrue(bundle.playbooks.size >= 10)
    }

    @Test
    fun everyPlaybookHasAllFourPlatformsAndScripts() {
        val bundle = KbCodec.parse(seedText())
        for (p in bundle.playbooks) {
            assertEquals("platforms in ${p.id}", Platforms.ALL.toSet(), p.queries.map { it.platform }.toSet())
            assertTrue("powershell in ${p.id}", p.powershell.isNotBlank())
            assertTrue("mitigation in ${p.id}", p.mitigation.isNotBlank())
            assertTrue("remediation in ${p.id}", p.remediation.isNotEmpty())
            assertTrue("iocs in ${p.id}", p.iocs.isNotEmpty())
        }
    }

    @Test
    fun requiredPlaybooksArePresent() {
        val ids = KbCodec.parse(seedText()).playbooks.map { it.id }.toSet()
        val required = setOf(
            "PB-MS-IIS-ASPNET-RCE", "PB-MS-ENTRA-SYNCJACK", "PB-MS-EXCHANGE-OWA-XSS", "PB-MS-AZURE-APIM-EOPE",
            "PB-MS-WIN-LOCKSCREEN-BYPASS", "PB-MS-AD-KERBEROS-LSASS", "PB-MS-HYPERV-ESCAPE",
            "PB-EDGE-VPN-FIREWALL-0DAY", "PB-RMM-ABUSE-PERSISTENCE", "PB-WIN-KB-REGRESSION",
            "PB-BEHAVIOR-RCE-SHELL", "PB-BEHAVIOR-LPE-TOKEN", "PB-BEHAVIOR-WEB-SESSION",
        )
        assertTrue("missing: ${required - ids}", ids.containsAll(required))
    }

    @Test
    fun seedResolvesRealisticHeadlines() {
        val resolver = KnowledgebaseResolver(KbCodec.parse(seedText()).playbooks.map(::toFull))
        fun ids(title: String, summary: String = "") = resolver.resolve(emptyList(), title, summary).map { it.playbook.id }

        assertTrue(ids("Critical IIS and .NET Framework flaw exploited").contains("PB-MS-IIS-ASPNET-RCE"))
        assertTrue(ids("Fortinet VPN zero-day under attack").contains("PB-EDGE-VPN-FIREWALL-0DAY"))
        assertTrue(ids("Attackers abuse ScreenConnect").contains("PB-RMM-ABUSE-PERSISTENCE"))
        assertTrue(ids("Entra Connect syncjacking attack").contains("PB-MS-ENTRA-SYNCJACK"))
        // No product keyword: falls through to behavioral tier
        assertEquals(listOf("PB-BEHAVIOR-LPE-TOKEN"), ids("Windows driver elevation of privilege bug"))
        assertEquals(listOf("PB-BEHAVIOR-RCE-SHELL"), ids("Zero-day remote code execution in a router"))
    }

    @Test
    fun validatorRejectsBadBundles() {
        val bad = KbBundle(
            version = 1,
            playbooks = listOf(
                KbPlaybookJson(id = "bad id", title = "", queries = listOf(KbQueryJson("NOPE", "q", ""))),
                KbPlaybookJson(id = "PB-DUP", title = "a"),
                KbPlaybookJson(id = "PB-DUP", title = "b"),
            ),
        )
        val errors = KbCodec.validate(bad)
        assertTrue(errors.any { it.contains("bad playbook id") })
        assertTrue(errors.any { it.contains("blank title") })
        assertTrue(errors.any { it.contains("unknown platform") })
        assertTrue(errors.any { it.contains("duplicate playbook id") })
        assertTrue(KbCodec.validate(KbBundle(version = 1, playbooks = emptyList())).isNotEmpty())
    }
}
