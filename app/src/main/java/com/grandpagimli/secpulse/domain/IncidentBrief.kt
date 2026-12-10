package com.grandpagimli.secpulse.domain

import com.grandpagimli.secpulse.data.db.ArticleEntity
import com.grandpagimli.secpulse.data.db.FullPlaybook
import com.grandpagimli.secpulse.data.db.KevEntity

object IncidentBrief {

    fun build(article: ArticleEntity, kev: List<KevEntity>, playbooks: List<FullPlaybook>): String {
        val sb = StringBuilder()
        sb.appendLine("# Incident Brief: ${article.title}")
        sb.appendLine()
        sb.appendLine("**Verdict:** ${article.maturityEnum().label}")
        val kevLine = if (kev.isNotEmpty()) {
            "IN CISA KEV (${kev.joinToString { it.cveID }})" +
                (kev.firstOrNull()?.let { " — due ${it.dueDate}" } ?: "") +
                if (kev.any { it.ransomwareKnown }) " — KNOWN RANSOMWARE USE" else ""
        } else "Not in KEV"
        sb.appendLine("**KEV:** $kevLine")
        val pct = article.epssPercentile
        sb.appendLine(
            "**EPSS:** " + if (article.epssScore != null && pct != null)
                "%.2f%% probability, %.0fth percentile".format(article.epssScore * 100, pct * 100)
            else "n/a",
        )
        if (article.pocCount > 0) sb.appendLine("**Public PoC repos (GitHub):** ${article.pocCount}")
        sb.appendLine()
        if (article.cves.isNotBlank()) sb.appendLine("**CVEs:** ${article.cveList().joinToString(", ")}")
        if (article.kbs.isNotBlank()) sb.appendLine("**KBs:** ${article.kbList().joinToString(", ")}")
        if (article.mitre.isNotBlank()) sb.appendLine("**MITRE ATT&CK:** ${article.mitreList().joinToString(", ")}")

        val iocs = article.iocSet()
        if (!iocs.isEmpty()) {
            sb.appendLine()
            sb.appendLine("## IOCs (refanged)")
            for ((label, values) in iocs.categories()) {
                sb.appendLine("- **$label:** " + values.take(15).joinToString(", ") { "`$it`" })
            }
        }

        val top = playbooks.firstOrNull()
        val hunt = top?.queries?.firstOrNull { it.platform == Platforms.KQL } ?: top?.queries?.firstOrNull()
        if (top != null && hunt != null) {
            sb.appendLine()
            sb.appendLine("## Top EDR hunt — ${top.playbook.title}")
            sb.appendLine("_${Platforms.label(hunt.platform)}: ${hunt.title}_")
            sb.appendLine("```")
            sb.appendLine(hunt.query)
            sb.appendLine("```")
        }
        sb.appendLine()
        sb.appendLine("Source: ${article.link}")
        return sb.toString()
    }

    /** JSON export for bulk IOC import (CrowdStrike / SentinelOne / Defender workflows). */
    fun iocJson(article: ArticleEntity): String {
        val obj = KbCodec.json.encodeToString(IocSet.serializer(), article.iocSet())
        return obj
    }
}
