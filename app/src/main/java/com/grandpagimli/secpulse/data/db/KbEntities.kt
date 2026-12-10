package com.grandpagimli.secpulse.data.db

import androidx.room.Embedded
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import androidx.room.Relation

@Entity(tableName = "kb_playbooks")
data class PlaybookEntity(
    @PrimaryKey val id: String,
    val title: String,
    val description: String = "",
    val category: String = "",
    val mitigation: String = "",
    /** Newline-separated checklist items. */
    val remediation: String = "",
    val powershell: String = "",
) {
    fun remediationList(): List<String> = remediation.split("\n").filter { it.isNotBlank() }
}

@Entity(tableName = "kb_edr_queries", indices = [Index("playbookId")])
data class EdrQueryEntity(
    @PrimaryKey(autoGenerate = true) val rowId: Long = 0,
    val playbookId: String,
    val platform: String,
    val title: String,
    val query: String,
    val fpNotes: String = "",
)

@Entity(tableName = "kb_ioc_baselines", indices = [Index("playbookId")])
data class IocBaselineEntity(
    @PrimaryKey(autoGenerate = true) val rowId: Long = 0,
    val playbookId: String,
    val type: String,
    val value: String,
)

@Entity(tableName = "kb_triggers", indices = [Index("playbookId"), Index("triggerType")])
data class TriggerEntity(
    @PrimaryKey(autoGenerate = true) val rowId: Long = 0,
    val playbookId: String,
    val triggerType: String,
    val triggerValue: String,
)

data class FullPlaybook(
    @Embedded val playbook: PlaybookEntity,
    @Relation(parentColumn = "id", entityColumn = "playbookId")
    val queries: List<EdrQueryEntity> = emptyList(),
    @Relation(parentColumn = "id", entityColumn = "playbookId")
    val iocs: List<IocBaselineEntity> = emptyList(),
    @Relation(parentColumn = "id", entityColumn = "playbookId")
    val triggers: List<TriggerEntity> = emptyList(),
)
