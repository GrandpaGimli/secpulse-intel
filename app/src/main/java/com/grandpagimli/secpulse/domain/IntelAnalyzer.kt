package com.grandpagimli.secpulse.domain

import kotlinx.serialization.Serializable

enum class ExploitMaturity(val label: String, val rank: Int) {
    ACTIVE_EXPLOITATION("ACTIVELY EXPLOITED", 5),
    PUBLIC_POC_AVAILABLE("PUBLIC POC", 4),
    HIGH_EXPLOIT_LIKELIHOOD("HIGH EXPLOIT LIKELIHOOD", 3),
    PATCH_REGRESSION_RISK("PATCH REGRESSION RISK", 2),
    STANDARD_ADVISORY("ADVISORY", 1);

    companion object {
        fun fromName(name: String?): ExploitMaturity =
            entries.firstOrNull { it.name == name } ?: STANDARD_ADVISORY
    }
}

@Serializable
data class IocSet(
    val ips: List<String> = emptyList(),
    val domains: List<String> = emptyList(),
    val urls: List<String> = emptyList(),
    val sha256: List<String> = emptyList(),
    val sha1: List<String> = emptyList(),
    val md5: List<String> = emptyList(),
    val paths: List<String> = emptyList(),
    val registry: List<String> = emptyList(),
) {
    fun isEmpty(): Boolean = all().isEmpty()
    fun all(): List<String> = ips + domains + urls + sha256 + sha1 + md5 + paths + registry
    fun categories(): List<Pair<String, List<String>>> = listOf(
        "IPv4 Addresses" to ips,
        "Domains" to domains,
        "URLs" to urls,
        "SHA-256" to sha256,
        "SHA-1" to sha1,
        "MD5" to md5,
        "File Paths" to paths,
        "Registry Keys" to registry,
    ).filter { it.second.isNotEmpty() }
}

data class Analysis(
    val cves: List<String>,
    val kbs: List<String>,
    val mitre: List<String>,
    val iocs: IocSet,
)

object IntelAnalyzer {

    private val CVE_RE = Regex("""\bCVE-\d{4}-\d{4,19}\b""", RegexOption.IGNORE_CASE)
    private val KB_RE = Regex("""\bKB\d{6,7}\b""", RegexOption.IGNORE_CASE)
    private val MITRE_RE = Regex("""\bT1\d{3}(?:\.\d{3})?\b""")
    private val IPV4_RE = Regex("""(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)""")
    private val URL_RE = Regex("""https?://[^\s"'<>)\]}]+""", RegexOption.IGNORE_CASE)
    private val DOMAIN_RE = Regex(
        """\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b""",
        RegexOption.IGNORE_CASE,
    )
    private val SHA256_RE = Regex("""\b[a-fA-F0-9]{64}\b""")
    private val SHA1_RE = Regex("""\b[a-fA-F0-9]{40}\b""")
    private val MD5_RE = Regex("""\b[a-fA-F0-9]{32}\b""")
    private val PATH_RE = Regex("""\b[a-zA-Z]:\\(?:[^\\/:*?"<>|\r\n\s]+\\)*[^\\/:*?"<>|\r\n\s]*""")
    private val REG_RE = Regex("""\bHK(?:LM|CU|CR|U|CC)\\[^\s"'<>]+""", RegexOption.IGNORE_CASE)

    private val BENIGN_DOMAINS = setOf(
        "bleepingcomputer.com", "microsoft.com", "cisa.gov", "github.com", "nist.gov",
        "thehackernews.com", "feedburner.com", "sans.org", "sans.edu", "krebsonsecurity.com",
        "first.org", "mitre.org", "google.com", "twitter.com", "x.com", "linkedin.com",
        "youtube.com", "wikipedia.org", "w3.org", "aka.ms", "githubusercontent.com",
        "windows.com", "office.com", "microsoftonline.com", "reddit.com", "facebook.com",
    )
    private val FALSE_POSITIVE_DOMAINS = setOf("asp.net", "system.net", "vb.net", "ado.net", "dotnet.net")
    private val FILE_EXTENSIONS = setOf(
        "exe", "dll", "js", "php", "py", "sh", "ps1", "zip", "txt", "png", "jpg", "jpeg", "gif",
        "html", "htm", "json", "xml", "bat", "msi", "docx", "xlsx", "pdf", "sys", "cmd", "vbs",
        "jar", "log", "cfg", "ini", "dat", "tmp", "bin", "lnk", "iso", "rar", "gz", "tar", "svg",
        "css", "asp", "aspx", "config", "md", "yml", "yaml", "csv", "doc", "xls", "ppt", "pptx",
        "reg", "dmp", "cab", "msu", "mui", "inf", "so", "apk", "jsp", "cs", "java", "cpp",
    )

    private const val MAX_PER_CATEGORY = 100

    fun refang(text: String): String {
        var t = text
        t = Regex("hxxp", RegexOption.IGNORE_CASE).replace(t, "http")
        t = Regex("""\[\s*at\s*]""", RegexOption.IGNORE_CASE).replace(t, "@")
        t = Regex("""\[\s*dot\s*]""", RegexOption.IGNORE_CASE).replace(t, ".")
        return t.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[@]", "@")
    }

    fun extractCves(text: String): List<String> =
        CVE_RE.findAll(text).map { it.value.uppercase() }.distinct().toList()

    fun extractKbs(text: String): List<String> =
        KB_RE.findAll(text).map { it.value.uppercase() }.distinct().toList()

    fun extractMitre(text: String): List<String> =
        MITRE_RE.findAll(text).map { it.value }.distinct().toList()

    fun isPublicIpv4(ip: String): Boolean {
        val o = ip.split(".").map { it.toIntOrNull() ?: return false }
        if (o.size != 4 || o.any { it !in 0..255 }) return false
        val (a, b) = o[0] to o[1]
        return when {
            a == 0 || a == 10 || a == 127 -> false
            a == 192 && b == 168 -> false
            a == 172 && b in 16..31 -> false
            a == 169 && b == 254 -> false
            a >= 224 -> false
            else -> true
        }
    }

    private fun isBenignHost(host: String): Boolean {
        val h = host.lowercase().trimEnd('.')
        return BENIGN_DOMAINS.any { h == it || h.endsWith(".$it") }
    }

    private fun hostOf(url: String): String =
        url.substringAfter("://").substringBefore('/').substringBefore('?').substringBefore('#')
            .substringAfter('@').substringBefore(':')

    fun extractIocs(rawText: String): IocSet {
        val text = refang(rawText)

        val ips = IPV4_RE.findAll(text).map { it.value }.filter(::isPublicIpv4).distinct().toList()

        val urls = URL_RE.findAll(text)
            .map { it.value.trimEnd('.', ',', ';', ':') }
            .filter { !isBenignHost(hostOf(it)) }
            .distinct().toList()

        val domains = DOMAIN_RE.findAll(text)
            .map { it.value.lowercase() }
            .filter { d ->
                val tld = d.substringAfterLast('.')
                tld !in FILE_EXTENSIONS && d !in FALSE_POSITIVE_DOMAINS && !isBenignHost(d)
            }
            .distinct().toList()

        val sha256 = SHA256_RE.findAll(text).map { it.value.lowercase() }.distinct().toList()
        val sha1 = SHA1_RE.findAll(text).map { it.value.lowercase() }.distinct().toList()
        val md5 = MD5_RE.findAll(text).map { it.value.lowercase() }.distinct().toList()

        val paths = PATH_RE.findAll(text).map { it.value.trimEnd('.', ',', ';') }
            .filter { it.length > 3 }.distinct().toList()
        val registry = REG_RE.findAll(text).map { it.value.trimEnd('.', ',', ';') }.distinct().toList()

        return IocSet(
            ips = ips.take(MAX_PER_CATEGORY),
            domains = domains.take(MAX_PER_CATEGORY),
            urls = urls.take(MAX_PER_CATEGORY),
            sha256 = sha256.take(MAX_PER_CATEGORY),
            sha1 = sha1.take(MAX_PER_CATEGORY),
            md5 = md5.take(MAX_PER_CATEGORY),
            paths = paths.take(MAX_PER_CATEGORY),
            registry = registry.take(MAX_PER_CATEGORY),
        )
    }

    fun analyze(text: String): Analysis {
        val clean = refang(text)
        return Analysis(extractCves(clean), extractKbs(clean), extractMitre(clean), extractIocs(text))
    }

    private val ACTIVE_PHRASES = listOf(
        "actively exploited", "exploited in attacks", "exploited in the wild", "zero-day exploited",
    )
    private val POC_PHRASES = listOf(
        "proof-of-concept", "proof of concept", "poc exploit", "exploit code", "demonstration on github",
    )
    private val HIGH_PHRASES = listOf(
        "unauthenticated remote code execution", "pre-auth rce", "authentication bypass",
    )
    private val REGRESSION_PHRASES = listOf(
        "fails to install", "installation issues", "0x800f081f", "0x80073701", "boot loop", "bsod",
    )

    fun classify(
        text: String,
        inKev: Boolean = false,
        pocCount: Int = 0,
        maxEpssPercentile: Double? = null,
    ): ExploitMaturity {
        val t = refang(text).lowercase()
        return when {
            inKev || ACTIVE_PHRASES.any { it in t } -> ExploitMaturity.ACTIVE_EXPLOITATION
            pocCount > 0 || POC_PHRASES.any { it in t } -> ExploitMaturity.PUBLIC_POC_AVAILABLE
            (maxEpssPercentile ?: 0.0) >= 0.90 || HIGH_PHRASES.any { it in t } ->
                ExploitMaturity.HIGH_EXPLOIT_LIKELIHOOD
            REGRESSION_PHRASES.any { it in t } -> ExploitMaturity.PATCH_REGRESSION_RISK
            else -> ExploitMaturity.STANDARD_ADVISORY
        }
    }
}
