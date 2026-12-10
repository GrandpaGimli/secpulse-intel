package com.grandpagimli.secpulse.domain

import com.grandpagimli.secpulse.data.db.FullPlaybook

/**
 * 3-tier resolution so every article maps to at least one actionable playbook:
 *  1. Exact CVE trigger
 *  2. Product / stack keyword trigger (title + summary)
 *  3. Behavioral (CWE-style) fallback when tiers 1 and 2 produce nothing
 */
class KnowledgebaseResolver(private val playbooks: List<FullPlaybook>) {

    enum class Tier { EXACT_CVE, PRODUCT, BEHAVIOR }

    fun resolve(
        cves: Collection<String>,
        title: String,
        summary: String,
        maxResults: Int = 6,
    ): List<FullPlaybook> = resolveWithTier(cves, title, summary, maxResults).map { it.first }

    fun resolveWithTier(
        cves: Collection<String>,
        title: String,
        summary: String,
        maxResults: Int = 6,
    ): List<Pair<FullPlaybook, Tier>> {
        val results = LinkedHashMap<String, Pair<FullPlaybook, Tier>>()
        val cveSet = cves.map { it.uppercase() }.toSet()
        val haystack = "$title $summary".lowercase()

        // Tier 1: exact CVE
        for (pb in playbooks) {
            if (pb.triggers.any { it.triggerType == TriggerTypes.CVE && it.triggerValue.uppercase() in cveSet }) {
                results.putIfAbsent(pb.playbook.id, pb to Tier.EXACT_CVE)
            }
        }

        // Tier 2: product / stack keywords
        for (pb in playbooks) {
            if (pb.triggers.any { it.triggerType == TriggerTypes.PRODUCT_KEYWORD && containsTerm(haystack, it.triggerValue) }) {
                results.putIfAbsent(pb.playbook.id, pb to Tier.PRODUCT)
            }
        }

        // Tier 3: behavioral fallback, only when nothing else matched
        if (results.isEmpty()) {
            val byId = playbooks.associateBy { it.playbook.id }
            for ((term, id) in DEFAULT_BEHAVIOR_MAP) {
                val pb = byId[id] ?: continue
                if (containsTerm(haystack, term)) results.putIfAbsent(id, pb to Tier.BEHAVIOR)
            }
            for (pb in playbooks) {
                if (pb.triggers.any { it.triggerType == TriggerTypes.BEHAVIOR_KEYWORD && containsTerm(haystack, it.triggerValue) }) {
                    results.putIfAbsent(pb.playbook.id, pb to Tier.BEHAVIOR)
                }
            }
        }
        return results.values.take(maxResults)
    }

    companion object {
        val DEFAULT_BEHAVIOR_MAP: List<Pair<String, String>> = listOf(
            "remote code execution" to "PB-BEHAVIOR-RCE-SHELL",
            "elevation of privilege" to "PB-BEHAVIOR-LPE-TOKEN",
            "privilege escalation" to "PB-BEHAVIOR-LPE-TOKEN",
            "cross-site scripting" to "PB-BEHAVIOR-WEB-SESSION",
            "spoofing" to "PB-BEHAVIOR-WEB-SESSION",
        )

        fun containsTerm(haystackLower: String, term: String): Boolean {
            val t = term.trim().lowercase()
            if (t.isEmpty()) return false
            val re = Regex("(?<![a-z0-9])" + Regex.escape(t) + "(?![a-z0-9])")
            return re.containsMatchIn(haystackLower)
        }
    }
}
