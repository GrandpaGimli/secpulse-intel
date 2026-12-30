package com.grandpagimli.secpulse.data.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction
import androidx.room.Update
import kotlinx.coroutines.flow.Flow

@Dao
abstract class SecPulseDao {

    // ---------- Articles ----------
    @Query("SELECT * FROM articles ORDER BY publishedAt DESC LIMIT 500")
    abstract fun observeArticles(): Flow<List<ArticleEntity>>

    @Query("SELECT * FROM articles WHERE id = :id")
    abstract fun observeArticle(id: String): Flow<ArticleEntity?>

    @Query("SELECT * FROM articles WHERE id = :id")
    abstract suspend fun getArticle(id: String): ArticleEntity?

    @Query("SELECT id FROM articles WHERE id IN (:ids)")
    abstract suspend fun existingIds(ids: List<String>): List<String>

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    abstract suspend fun insertArticles(items: List<ArticleEntity>)

    @Update
    abstract suspend fun updateArticle(item: ArticleEntity)

    @Query("UPDATE articles SET notified = 1 WHERE id IN (:ids)")
    abstract suspend fun markNotified(ids: List<String>)

    @Query("DELETE FROM articles WHERE publishedAt < :cutoff")
    abstract suspend fun pruneArticles(cutoff: Long)

    @Query("SELECT * FROM articles WHERE fetchedAt >= :since AND cves != ''")
    abstract suspend fun recentWithCves(since: Long): List<ArticleEntity>

    // ---------- KEV ----------
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    abstract suspend fun upsertKev(items: List<KevEntity>)

    @Query("SELECT * FROM kev_entries WHERE cveID IN (:cves)")
    abstract suspend fun kevForCves(cves: List<String>): List<KevEntity>

    @Query("SELECT * FROM kev_entries WHERE cveID IN (:cves)")
    abstract fun observeKevForCves(cves: List<String>): Flow<List<KevEntity>>

    @Query("SELECT COUNT(*) FROM kev_entries")
    abstract suspend fun kevCount(): Int

    // ---------- Knowledgebase ----------
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    abstract suspend fun insertPlaybooks(items: List<PlaybookEntity>)

    @Insert
    abstract suspend fun insertQueries(items: List<EdrQueryEntity>)

    @Insert
    abstract suspend fun insertIocs(items: List<IocBaselineEntity>)

    @Insert
    abstract suspend fun insertTriggers(items: List<TriggerEntity>)

    @Query("DELETE FROM kb_edr_queries WHERE playbookId = :id")
    abstract suspend fun deleteQueries(id: String)

    @Query("DELETE FROM kb_ioc_baselines WHERE playbookId = :id")
    abstract suspend fun deleteIocs(id: String)

    @Query("DELETE FROM kb_triggers WHERE playbookId = :id")
    abstract suspend fun deleteTriggers(id: String)

    @Transaction
    open suspend fun upsertPlaybookBundle(
        playbook: PlaybookEntity,
        queries: List<EdrQueryEntity>,
        iocs: List<IocBaselineEntity>,
        triggers: List<TriggerEntity>,
    ) {
        deleteQueries(playbook.id)
        deleteIocs(playbook.id)
        deleteTriggers(playbook.id)
        insertPlaybooks(listOf(playbook))
        insertQueries(queries)
        insertIocs(iocs)
        insertTriggers(triggers)
    }

    @Transaction
    @Query("SELECT * FROM kb_playbooks ORDER BY title")
    abstract fun observeFullPlaybooks(): Flow<List<FullPlaybook>>

    @Transaction
    @Query("SELECT * FROM kb_playbooks")
    abstract suspend fun allFullPlaybooks(): List<FullPlaybook>

    @Transaction
    @Query("SELECT * FROM kb_playbooks WHERE id IN (:ids)")
    abstract fun observeFullPlaybooksByIds(ids: List<String>): Flow<List<FullPlaybook>>

    @Query("SELECT COUNT(*) FROM kb_playbooks")
    abstract suspend fun playbookCount(): Int

    // ---------- v3 Digest Snapshot & 6-State Triage ----------
    @Query("SELECT * FROM intel_clusters ORDER BY priorityScore DESC, clusterKey ASC")
    abstract suspend fun allDigestClusters(): List<IntelClusterEntity>

    @Query("SELECT * FROM intel_clusters ORDER BY priorityScore DESC, clusterKey ASC")
    abstract fun observeDigestClusters(): Flow<List<IntelClusterEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    abstract suspend fun insertDigestClusters(items: List<IntelClusterEntity>)

    @Query("DELETE FROM intel_clusters")
    abstract suspend fun clearDigestClusters()

    @Query("SELECT * FROM digest_iocs ORDER BY confidence DESC, firstSeen DESC")
    abstract suspend fun allDigestIocs(): List<DigestIocEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    abstract suspend fun insertDigestIocs(items: List<DigestIocEntity>)

    @Query("DELETE FROM digest_iocs")
    abstract suspend fun clearDigestIocs()

    @Transaction
    open suspend fun replaceDigestSnapshot(
        clusters: List<IntelClusterEntity>,
        iocs: List<DigestIocEntity>,
    ) {
        clearDigestClusters()
        clearDigestIocs()
        if (clusters.isNotEmpty()) insertDigestClusters(clusters)
        if (iocs.isNotEmpty()) insertDigestIocs(iocs)
    }

    @Query("SELECT * FROM triage_states")
    abstract suspend fun allTriageStates(): List<TriageStateEntity>

    @Query("SELECT * FROM triage_states")
    abstract fun observeTriageStates(): Flow<List<TriageStateEntity>>

    @Query("SELECT * FROM triage_states WHERE clusterKey = :clusterKey")
    abstract suspend fun getTriageState(clusterKey: String): TriageStateEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    abstract suspend fun upsertTriageState(state: TriageStateEntity)
}
