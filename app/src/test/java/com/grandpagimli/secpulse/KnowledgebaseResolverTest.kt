package com.grandpagimli.secpulse

import com.grandpagimli.secpulse.data.db.FullPlaybook
import com.grandpagimli.secpulse.data.db.PlaybookEntity
import com.grandpagimli.secpulse.data.db.TriggerEntity
import com.grandpagimli.secpulse.domain.KnowledgebaseResolver
import com.grandpagimli.secpulse.domain.KnowledgebaseResolver.Tier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class KnowledgebaseResolverTest {

    private fun pb(id: String, vararg triggers: Pair<String, String>) = FullPlaybook(
        playbook = PlaybookEntity(id = id, title = id),
        triggers = triggers.map { TriggerEntity(playbookId = id, triggerType = it.first, triggerValue = it.second) },
    )

    private val library = listOf(
        pb("PB-CVE-SPECIFIC", "CVE" to "CVE-2026-9999"),
        pb("PB-IIS", "PRODUCT_KEYWORD" to "iis", "PRODUCT_KEYWORD" to ".net"),
        pb("PB-RMM", "PRODUCT_KEYWORD" to "screenconnect"),
        pb("PB-BEHAVIOR-RCE-SHELL"),
        pb("PB-BEHAVIOR-LPE-TOKEN"),
        pb("PB-BEHAVIOR-WEB-SESSION"),
    )
    private val resolver = KnowledgebaseResolver(library)

    @Test
    fun tier1ExactCveWins() {
        val r = resolver.resolveWithTier(listOf("cve-2026-9999"), "Some title", "no product words")
        assertEquals(listOf("PB-CVE-SPECIFIC"), r.map { it.first.playbook.id })
        assertEquals(Tier.EXACT_CVE, r.first().second)
    }

    @Test
    fun tier2ProductKeywordMatchesTitleAndSummary() {
        val r = resolver.resolveWithTier(emptyList(), "IIS patch", "A .NET Framework update")
        assertEquals(listOf("PB-IIS"), r.map { it.first.playbook.id })
        assertEquals(Tier.PRODUCT, r.first().second)
    }

    @Test
    fun tier1AndTier2AreCombinedWithoutDuplicates() {
        val ids = resolver.resolve(listOf("CVE-2026-9999"), "IIS flaw", "ScreenConnect abuse").map { it.playbook.id }
        assertEquals(listOf("PB-CVE-SPECIFIC", "PB-IIS", "PB-RMM"), ids)
    }

    @Test
    fun tier3BehavioralFallbackWhenNothingElseMatches() {
        val rce = resolver.resolveWithTier(emptyList(), "Zero-day", "A remote code execution flaw in a widget")
        assertEquals(listOf("PB-BEHAVIOR-RCE-SHELL"), rce.map { it.first.playbook.id })
        assertEquals(Tier.BEHAVIOR, rce.first().second)

        assertEquals(
            listOf("PB-BEHAVIOR-LPE-TOKEN"),
            resolver.resolve(emptyList(), "Elevation of privilege", "in a driver").map { it.playbook.id },
        )
        assertEquals(
            listOf("PB-BEHAVIOR-WEB-SESSION"),
            resolver.resolve(emptyList(), "Cross-site scripting bug", "in a portal").map { it.playbook.id },
        )
        assertEquals(
            listOf("PB-BEHAVIOR-WEB-SESSION"),
            resolver.resolve(emptyList(), "Spoofing vulnerability", "in a mail client").map { it.playbook.id },
        )
    }

    @Test
    fun tier3IsSkippedWhenAnEarlierTierMatched() {
        val ids = resolver.resolve(emptyList(), "IIS remote code execution", "").map { it.playbook.id }
        assertEquals(listOf("PB-IIS"), ids)
    }

    @Test
    fun returnsEmptyWhenNothingMatches() {
        assertTrue(resolver.resolve(emptyList(), "Gardening tips", "tomatoes").isEmpty())
    }

    @Test
    fun keywordMatchingRespectsWordBoundaries() {
        assertTrue(KnowledgebaseResolver.containsTerm("iis server patched", "iis"))
        assertFalse(KnowledgebaseResolver.containsTerm("the wiis console", "iis"))
        assertTrue(KnowledgebaseResolver.containsTerm("asp .net core", ".net"))
    }
}
