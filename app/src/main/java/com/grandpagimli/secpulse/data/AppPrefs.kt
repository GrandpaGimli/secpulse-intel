package com.grandpagimli.secpulse.data

import android.content.Context

data class FeedSource(val name: String, val url: String)

class AppPrefs(context: Context) {
    private val sp = context.applicationContext.getSharedPreferences("secpulse_prefs", Context.MODE_PRIVATE)

    var feeds: List<FeedSource>
        get() = sp.getString(KEY_FEEDS, null)?.let(::decodeFeeds)?.takeIf { it.isNotEmpty() } ?: DEFAULT_FEEDS
        set(value) = sp.edit().putString(KEY_FEEDS, value.joinToString("\n") { "${it.name}\t${it.url}" }).apply()

    var keywords: List<String>
        get() = sp.getString(KEY_KEYWORDS, null)?.split("\n")?.filter { it.isNotBlank() } ?: DEFAULT_KEYWORDS
        set(value) = sp.edit().putString(KEY_KEYWORDS, value.joinToString("\n")).apply()

    /** 15 = Patch Tuesday boost, 60 = standard. */
    var intervalMinutes: Int
        get() = sp.getInt(KEY_INTERVAL, 60)
        set(value) = sp.edit().putInt(KEY_INTERVAL, value).apply()

    var otaManifestUrl: String
        get() = sp.getString(KEY_OTA, DEFAULT_OTA_URL) ?: DEFAULT_OTA_URL
        set(value) = sp.edit().putString(KEY_OTA, value).apply()

    var kbVersion: Int
        get() = sp.getInt(KEY_KB_VERSION, 0)
        set(value) = sp.edit().putInt(KEY_KB_VERSION, value).apply()

    var lastSyncMs: Long
        get() = sp.getLong(KEY_LAST_SYNC, 0L)
        set(value) = sp.edit().putLong(KEY_LAST_SYNC, value).apply()

    var lastKevMs: Long
        get() = sp.getLong(KEY_LAST_KEV, 0L)
        set(value) = sp.edit().putLong(KEY_LAST_KEV, value).apply()

    private fun decodeFeeds(raw: String): List<FeedSource> = raw.split("\n").mapNotNull {
        val parts = it.split("\t")
        if (parts.size == 2 && parts[1].isNotBlank()) FeedSource(parts[0], parts[1]) else null
    }

    companion object {
        private const val KEY_FEEDS = "feeds"
        private const val KEY_KEYWORDS = "keywords"
        private const val KEY_INTERVAL = "interval"
        private const val KEY_OTA = "ota_url"
        private const val KEY_KB_VERSION = "kb_version"
        private const val KEY_LAST_SYNC = "last_sync"
        private const val KEY_LAST_KEV = "last_kev"

        const val DEFAULT_OTA_URL =
            "https://raw.githubusercontent.com/GrandpaGimli/secpulse-intel/main/ota/kb_manifest.json"

        val DEFAULT_FEEDS = listOf(
            FeedSource("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
            FeedSource("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
            FeedSource("SANS ISC", "https://isc.sans.edu/rssfeed_full.xml"),
            FeedSource("Krebs on Security", "https://krebsonsecurity.com/feed/"),
            FeedSource("MSRC", "https://api.msrc.microsoft.com/update-guide/rss"),
        )

        val DEFAULT_KEYWORDS = listOf(
            "entra", "active directory", "exchange", "sharepoint", "intune", "azure",
            "api management", "iis", ".net", "hyper-v", "rdp", "vpn", "rmm", "screenconnect", "powershell",
        )
    }
}
