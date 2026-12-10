package com.grandpagimli.secpulse.data.remote

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.IOException

const val USER_AGENT = "SecPulse/0.1 (+https://github.com/GrandpaGimli/secpulse-intel)"

class HttpStatusException(val code: Int, message: String) : IOException(message)

suspend fun OkHttpClient.fetchText(url: String, headers: Map<String, String> = emptyMap()): String =
    withContext(Dispatchers.IO) {
        val builder = Request.Builder().url(url).header("User-Agent", USER_AGENT)
        headers.forEach { (k, v) -> builder.header(k, v) }
        newCall(builder.build()).execute().use { resp ->
            if (!resp.isSuccessful) throw HttpStatusException(resp.code, "HTTP ${resp.code} for $url")
            resp.body.string()
        }
    }

suspend fun OkHttpClient.fetchBytes(url: String): ByteArray = withContext(Dispatchers.IO) {
    val req = Request.Builder().url(url).header("User-Agent", USER_AGENT).build()
    newCall(req).execute().use { resp ->
        if (!resp.isSuccessful) throw HttpStatusException(resp.code, "HTTP ${resp.code} for $url")
        resp.body.bytes()
    }
}
