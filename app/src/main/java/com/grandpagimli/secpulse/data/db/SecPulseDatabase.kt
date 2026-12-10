package com.grandpagimli.secpulse.data.db

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(
    entities = [
        ArticleEntity::class,
        KevEntity::class,
        PlaybookEntity::class,
        EdrQueryEntity::class,
        IocBaselineEntity::class,
        TriggerEntity::class,
    ],
    version = 1,
    exportSchema = false,
)
abstract class SecPulseDatabase : RoomDatabase() {
    abstract fun dao(): SecPulseDao

    companion object {
        @Volatile private var instance: SecPulseDatabase? = null

        fun get(context: Context): SecPulseDatabase = instance ?: synchronized(this) {
            instance ?: Room.databaseBuilder(
                context.applicationContext,
                SecPulseDatabase::class.java,
                "intel_kb.db",
            ).fallbackToDestructiveMigration(true).build().also { instance = it }
        }
    }
}
