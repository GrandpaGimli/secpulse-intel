package com.grandpagimli.secpulse.data.db

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [
        ArticleEntity::class,
        KevEntity::class,
        PlaybookEntity::class,
        EdrQueryEntity::class,
        IocBaselineEntity::class,
        TriggerEntity::class,
        IntelClusterEntity::class,
        TriageStateEntity::class,
        DigestIocEntity::class,
    ],
    version = 2,
    exportSchema = false,
)
abstract class SecPulseDatabase : RoomDatabase() {
    abstract fun dao(): SecPulseDao

    companion object {
        @Volatile private var instance: SecPulseDatabase? = null

        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `intel_clusters` (
                        `clusterKey` TEXT NOT NULL,
                        `primaryCve` TEXT,
                        `relatedCvesJson` TEXT NOT NULL,
                        `headline` TEXT NOT NULL,
                        `summary` TEXT NOT NULL,
                        `linksJson` TEXT NOT NULL,
                        `sourcesJson` TEXT NOT NULL,
                        `matchedTagsJson` TEXT NOT NULL,
                        `isStackRelevant` INTEGER NOT NULL,
                        `priorityScore` INTEGER NOT NULL,
                        `priorityTier` TEXT NOT NULL,
                        `alertLane` TEXT NOT NULL,
                        `reasonBadgesJson` TEXT NOT NULL,
                        `inCisaKev` INTEGER NOT NULL,
                        `inEuvdKev` INTEGER NOT NULL,
                        `inVulncheckKev` INTEGER NOT NULL,
                        `kevDueDate` TEXT,
                        `kevDateAdded` TEXT,
                        `kevRequiredAction` TEXT NOT NULL,
                        `knownRansomware` TEXT NOT NULL,
                        `forensicTriage` INTEGER NOT NULL,
                        `cwesJson` TEXT NOT NULL,
                        `ssvcExploitation` TEXT NOT NULL,
                        `ssvcAutomatable` TEXT NOT NULL,
                        `ssvcTechnicalImpact` TEXT NOT NULL,
                        `hasPublicPoc` INTEGER NOT NULL,
                        `epssScore` REAL NOT NULL,
                        `epssDelta` REAL NOT NULL,
                        `epssBucket` TEXT NOT NULL,
                        `reopenReasonsJson` TEXT NOT NULL,
                        `iaLinksJson` TEXT NOT NULL,
                        `detectionRulesJson` TEXT NOT NULL,
                        `bod2604ChecklistJson` TEXT NOT NULL,
                        `deltaFingerprint` TEXT NOT NULL,
                        `advisoryRevision` TEXT NOT NULL,
                        `publishedAt` TEXT,
                        `updatedAt` TEXT NOT NULL,
                        PRIMARY KEY(`clusterKey`)
                    )
                    """.trimIndent(),
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_intel_clusters_priorityScore` ON `intel_clusters` (`priorityScore`)")
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_intel_clusters_alertLane` ON `intel_clusters` (`alertLane`)")

                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `triage_states` (
                        `clusterKey` TEXT NOT NULL,
                        `status` TEXT NOT NULL,
                        `savedFingerprint` TEXT NOT NULL,
                        `savedAdvisoryRevision` TEXT NOT NULL,
                        `isDeltaEscalated` INTEGER NOT NULL,
                        `hasTextUpdate` INTEGER NOT NULL,
                        `analystNotes` TEXT NOT NULL,
                        `updatedAtMs` INTEGER NOT NULL,
                        PRIMARY KEY(`clusterKey`)
                    )
                    """.trimIndent(),
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_triage_states_status` ON `triage_states` (`status`)")

                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `digest_iocs` (
                        `iocKey` TEXT NOT NULL,
                        `ioc` TEXT NOT NULL,
                        `defanged` TEXT NOT NULL,
                        `type` TEXT NOT NULL,
                        `malware` TEXT NOT NULL,
                        `confidence` INTEGER NOT NULL,
                        `firstSeen` TEXT NOT NULL,
                        `source` TEXT NOT NULL,
                        `vtUrl` TEXT NOT NULL,
                        `greynoiseUrl` TEXT NOT NULL,
                        `shodanUrl` TEXT NOT NULL,
                        PRIMARY KEY(`iocKey`)
                    )
                    """.trimIndent(),
                )
            }
        }

        fun get(context: Context): SecPulseDatabase = instance ?: synchronized(this) {
            instance ?: Room.databaseBuilder(
                context.applicationContext,
                SecPulseDatabase::class.java,
                "intel_kb.db",
            )
                .addMigrations(MIGRATION_1_2)
                .build()
                .also { instance = it }
        }
    }
}
