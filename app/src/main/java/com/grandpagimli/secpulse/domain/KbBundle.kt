package com.grandpagimli.secpulse.domain

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

@Serializable
data class KbBundle(val version: Int = 1, val playbooks: List<KbPlaybookJson> = emptyList())

@Serializable
data class KbPlaybookJson(
    val id: String,
    val title: String,
    val description: String = "",
    val category: String = "",
    val mitigation: String = "",
    val remediation: List<String> = emptyList(),
    val powershell: String = "",
    val queries: List<KbQueryJson> = emptyList(),
    val iocs: List<KbIocJson> = emptyList(),
    val triggers: List<KbTriggerJson> = emptyList(),
)

@Serializable
data class KbQueryJson(val platform: String, val title: String, val query: String, val fpNotes: String = "")

@Serializable
data class KbIocJson(val type: String, val value: String)

@Serializable
data class KbTriggerJson(val type: String, val value: String)

object Platforms {
    const val CS_CQL = "CS_CQL"
    const val CS_RTR = "CS_RTR"
    const val S1QL = "S1QL"
    const val KQL = "KQL"
    val ALL = listOf(CS_CQL, CS_RTR, S1QL, KQL)

    fun label(platform: String): String = when (platform) {
        CS_CQL -> "CrowdStrike CQL"
        CS_RTR -> "CrowdStrike RTR"
        S1QL -> "SentinelOne S1QL"
        KQL -> "Defender KQL"
        else -> platform
    }
}

object TriggerTypes {
    const val CVE = "CVE"
    const val PRODUCT_KEYWORD = "PRODUCT_KEYWORD"
    const val BEHAVIOR_KEYWORD = "BEHAVIOR_KEYWORD"
    val ALL = setOf(CVE, PRODUCT_KEYWORD, BEHAVIOR_KEYWORD)
}

object KbCodec {
    val json = Json {
        ignoreUnknownKeys = true
        isLenient = true
        prettyPrint = false
    }

    fun parse(text: String): KbBundle = json.decodeFromString(KbBundle.serializer(), text)

    /** Returns a list of human-readable problems. Empty list == valid bundle. */
    fun validate(bundle: KbBundle): List<String> {
        val errors = mutableListOf<String>()
        if (bundle.version < 1) errors += "version must be >= 1"
        if (bundle.playbooks.isEmpty()) errors += "bundle has no playbooks"
        val idRegex = Regex("^PB-[A-Z0-9-]{3,60}$")
        val seen = HashSet<String>()
        for (p in bundle.playbooks) {
            if (!idRegex.matches(p.id)) errors += "bad playbook id '${p.id}'"
            if (!seen.add(p.id)) errors += "duplicate playbook id '${p.id}'"
            if (p.title.isBlank()) errors += "${p.id}: blank title"
            for (q in p.queries) {
                if (q.platform !in Platforms.ALL) errors += "${p.id}: unknown platform '${q.platform}'"
                if (q.query.isBlank()) errors += "${p.id}: blank query '${q.title}'"
            }
            for (t in p.triggers) {
                if (t.type !in TriggerTypes.ALL) errors += "${p.id}: unknown trigger type '${t.type}'"
                if (t.value.isBlank()) errors += "${p.id}: blank trigger value"
            }
        }
        return errors
    }
}
