package com.grandpagimli.secpulse.data.db

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import com.grandpagimli.secpulse.domain.ExploitMaturity
import com.grandpagimli.secpulse.domain.IocSet
import com.grandpagimli.secpulse.domain.KbCodec

@Entity(tableName = "articles", indices = [Index("publishedAt")])
data class ArticleEntity(
    @PrimaryKey val id: String,
    val feedName: String,
    val title: String,
    val link: String,
    val summary: String,
    val publishedAt: Long,
    val fetchedAt: Long,
    val cves: String = "",
    val kbs: String = "",
    val mitre: String = "",
    val iocJson: String = "{}",
    val maturity: String = ExploitMaturity.STANDARD_ADVISORY.name,
    val kevMatch: Boolean = false,
    val epssScore: Double? = null,
    val epssPercentile: Double? = null,
    val pocCount: Int = 0,
    val pocUrls: String = "",
    val pocCheckedAt: Long = 0L,
    val playbookIds: String = "",
    val notified: Boolean = false,
) {
    fun cveList(): List<String> = cves.split(",").filter { it.isNotBlank() }
    fun kbList(): List<String> = kbs.split(",").filter { it.isNotBlank() }
    fun mitreList(): List<String> = mitre.split(",").filter { it.isNotBlank() }
    fun playbookIdList(): List<String> = playbookIds.split(",").filter { it.isNotBlank() }
    fun pocUrlList(): List<String> = pocUrls.split("\n").filter { it.isNotBlank() }
    fun maturityEnum(): ExploitMaturity = ExploitMaturity.fromName(maturity)
    fun iocSet(): IocSet = runCatching {
        KbCodec.json.decodeFromString(IocSet.serializer(), iocJson)
    }.getOrDefault(IocSet())
}
