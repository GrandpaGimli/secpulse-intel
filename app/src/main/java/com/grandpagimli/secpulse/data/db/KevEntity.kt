package com.grandpagimli.secpulse.data.db

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "kev_entries")
data class KevEntity(
    @PrimaryKey val cveID: String,
    val vendorProject: String = "",
    val product: String = "",
    val vulnerabilityName: String = "",
    val dateAdded: String = "",
    val shortDescription: String = "",
    val requiredAction: String = "",
    val dueDate: String = "",
    val knownRansomwareCampaignUse: String = "Unknown",
    val notes: String = "",
) {
    val ransomwareKnown: Boolean get() = knownRansomwareCampaignUse.equals("Known", ignoreCase = true)
}
