package com.grandpagimli.secpulse

import com.grandpagimli.secpulse.data.db.ArticleEntity
import com.grandpagimli.secpulse.data.db.EdrQueryEntity
import com.grandpagimli.secpulse.data.db.FullPlaybook
import com.grandpagimli.secpulse.data.db.KevEntity
import com.grandpagimli.secpulse.data.db.PlaybookEntity
import com.grandpagimli.secpulse.domain.ExploitMaturity
import com.grandpagimli.secpulse.domain.IncidentBrief
import com.grandpagimli.secpulse.domain.IocSet
import com.grandpagimli.secpulse.domain.KbCodec
import com.grandpagimli.secpulse.domain.Platforms
import org.junit.Assert.assertTrue
import org.junit.Test

class IncidentBriefTest {
    @Test
    fun briefContainsVerdictKevCvesIocsAndTopHunt() {
        val article = ArticleEntity(
            id = "1", feedName = "Test", title = "IIS zero-day", link = "https://example.org/a",
            summary = "s", publishedAt = 0, fetchedAt = 0, cves = "CVE-2026-1111", kbs = "KB5000001",
            iocJson = KbCodec.json.encodeToString(IocSet.serializer(), IocSet(ips = listOf("203.0.113.9"))),
            maturity = ExploitMaturity.ACTIVE_EXPLOITATION.name, kevMatch = true,
            epssScore = 0.5, epssPercentile = 0.97,
        )
        val kev = listOf(KevEntity(cveID = "CVE-2026-1111", dueDate = "2026-12-31", knownRansomwareCampaignUse = "Known"))
        val pb = FullPlaybook(
            PlaybookEntity("PB-X", "Test playbook"),
            queries = listOf(EdrQueryEntity(playbookId = "PB-X", platform = Platforms.KQL, title = "hunt", query = "DeviceProcessEvents | take 1")),
        )
        val md = IncidentBrief.build(article, kev, listOf(pb))
        assertTrue(md.contains("ACTIVELY EXPLOITED"))
        assertTrue(md.contains("IN CISA KEV"))
        assertTrue(md.contains("KNOWN RANSOMWARE USE"))
        assertTrue(md.contains("CVE-2026-1111"))
        assertTrue(md.contains("203.0.113.9"))
        assertTrue(md.contains("DeviceProcessEvents | take 1"))
        assertTrue(md.contains("https://example.org/a"))
        assertTrue(md.contains("97th percentile"))
    }
}
