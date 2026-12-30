package com.grandpagimli.secpulse.data.db

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "intel_clusters",
    indices = [
        Index("priorityScore"),
        Index("alertLane"),
    ],
)
data class IntelClusterEntity(
    @PrimaryKey val clusterKey: String,
    val primaryCve: String?,
    val relatedCvesJson: String,
    val headline: String,
    val summary: String,
    val linksJson: String,
    val sourcesJson: String,
    val matchedTagsJson: String,
    val isStackRelevant: Boolean,
    val priorityScore: Int,
    val priorityTier: String,
    val alertLane: String,
    val reasonBadgesJson: String,
    val inCisaKev: Boolean,
    val inEuvdKev: Boolean,
    val inVulncheckKev: Boolean,
    val kevDueDate: String?,
    val kevDateAdded: String?,
    val kevRequiredAction: String,
    val knownRansomware: String,
    val forensicTriage: Boolean,
    val cwesJson: String,
    val ssvcExploitation: String,
    val ssvcAutomatable: String,
    val ssvcTechnicalImpact: String,
    val hasPublicPoc: Boolean,
    val epssScore: Double,
    val epssDelta: Double,
    val epssBucket: String,
    val reopenReasonsJson: String,
    val iaLinksJson: String,
    val detectionRulesJson: String,
    val bod2604ChecklistJson: String,
    val deltaFingerprint: String,
    val advisoryRevision: String,
    val publishedAt: String?,
    val updatedAt: String,
)

@Entity(
    tableName = "triage_states",
    indices = [
        Index("status"),
    ],
)
data class TriageStateEntity(
    @PrimaryKey val clusterKey: String,
    val status: String,
    val savedFingerprint: String,
    val savedAdvisoryRevision: String,
    val isDeltaEscalated: Boolean,
    val hasTextUpdate: Boolean,
    val analystNotes: String,
    val updatedAtMs: Long,
)

@Entity(tableName = "digest_iocs")
data class DigestIocEntity(
    @PrimaryKey val iocKey: String,
    val ioc: String,
    val defanged: String,
    val type: String,
    val malware: String,
    val confidence: Int,
    val firstSeen: String,
    val source: String,
    val vtUrl: String,
    val greynoiseUrl: String,
    val shodanUrl: String,
)
