package com.grandpagimli.secpulse.data.remote

import android.util.Xml
import org.jsoup.Jsoup
import org.xmlpull.v1.XmlPullParser
import java.io.StringReader
import java.time.OffsetDateTime
import java.time.format.DateTimeFormatter

data class RawItem(
    val id: String,
    val feedName: String,
    val title: String,
    val link: String,
    val summary: String,
    val publishedAt: Long,
)

class RssPullParser {

    fun parse(xml: String, feedName: String, now: Long = System.currentTimeMillis()): List<RawItem> {
        val parser = Xml.newPullParser()
        parser.setFeature(XmlPullParser.FEATURE_PROCESS_NAMESPACES, false)
        parser.setInput(StringReader(xml.trimStart('\uFEFF', ' ', '\n', '\r', '\t')))

        val items = mutableListOf<RawItem>()
        var event = parser.eventType
        while (event != XmlPullParser.END_DOCUMENT) {
            if (event == XmlPullParser.START_TAG && (parser.name == "item" || parser.name == "entry")) {
                readItem(parser, feedName, now)?.let { items += it }
            }
            event = parser.next()
        }
        return items
    }

    private fun readItem(p: XmlPullParser, feedName: String, now: Long): RawItem? {
        val endName = p.name
        var title = ""
        var link = ""
        var guid = ""
        var summary = ""
        var content = ""
        var date = ""

        while (true) {
            val ev = p.next()
            if (ev == XmlPullParser.END_DOCUMENT) break
            if (ev == XmlPullParser.END_TAG && p.name == endName) break
            if (ev != XmlPullParser.START_TAG) continue

            when (p.name) {
                "title" -> title = readInner(p)
                "link" -> {
                    val href = p.getAttributeValue(null, "href")
                    val rel = p.getAttributeValue(null, "rel")
                    val text = readInner(p).trim()
                    if (href != null) {
                        if (rel == null || rel == "alternate" || link.isEmpty()) link = href
                    } else if (text.isNotEmpty()) {
                        link = text
                    }
                }
                "guid", "id" -> guid = readInner(p).trim()
                "description", "summary" -> summary = readInner(p)
                "content:encoded", "content" -> content = readInner(p)
                "pubDate", "published", "updated", "dc:date" -> if (date.isEmpty()) date = readInner(p).trim() else readInner(p)
                else -> readInner(p)
            }
        }

        val cleanTitle = clean(title)
        if (cleanTitle.isEmpty() && link.isEmpty()) return null
        val body = clean(if (content.isNotBlank()) content else summary).take(MAX_SUMMARY)
        val id = (link.ifEmpty { guid }.ifEmpty { "$feedName:$cleanTitle" })
        return RawItem(
            id = id,
            feedName = feedName,
            title = cleanTitle,
            link = link.ifEmpty { guid },
            summary = body,
            publishedAt = parseDate(date) ?: now,
        )
    }

    /** Reads text of the current element including nested content; leaves parser on its END_TAG. */
    private fun readInner(p: XmlPullParser): String {
        val sb = StringBuilder()
        var depth = 1
        while (depth > 0) {
            when (p.next()) {
                XmlPullParser.START_TAG -> depth++
                XmlPullParser.END_TAG -> depth--
                XmlPullParser.TEXT, XmlPullParser.CDSECT -> sb.append(p.text)
                XmlPullParser.END_DOCUMENT -> return sb.toString()
            }
        }
        return sb.toString()
    }

    companion object {
        const val MAX_SUMMARY = 3000

        fun clean(html: String): String = Jsoup.parse(html).text().replace(Regex("\\s+"), " ").trim()

        fun parseDate(raw: String): Long? {
            if (raw.isBlank()) return null
            return runCatching { java.time.ZonedDateTime.parse(raw, DateTimeFormatter.RFC_1123_DATE_TIME).toInstant().toEpochMilli() }
                .recoverCatching { OffsetDateTime.parse(raw).toInstant().toEpochMilli() }
                .recoverCatching { java.time.Instant.parse(raw).toEpochMilli() }
                .getOrNull()
        }
    }
}
