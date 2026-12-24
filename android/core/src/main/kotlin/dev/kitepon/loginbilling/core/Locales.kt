package dev.kitepon.loginbilling.core

private val Q = Regex("^(0(\\.[0-9]{0,3})?|1(\\.0{0,3})?)$")

/**
 * The one of the 43 locales for a BCP-47 tag or an Accept-Language value (vectors/locales.json): by q, then by place; "en" when none.
 */
internal fun matchLocale(value: String?): String = (value ?: "").split(',').mapNotNull { entry ->
    val parts = entry.split(';').map { it.trim() }
    var q = 1.0
    for (p in parts.drop(1)) {
        val kv = p.split('=', limit = 2).map { it.trim() }
        if (kv.size == 2 && kv[0].equals("q", ignoreCase = true)) q = if (Q.matches(kv[1])) kv[1].toDouble() else 0.0
    }
    if (q > 0) parts[0] to q else null
}.sortedByDescending { it.second }.firstNotNullOfOrNull { localeOf(it.first) } ?: "en"

private fun localeOf(tag: String): String? {
    // ASCII only: the platform's own lowercasing follows its language (a Turkish I)
    val sub = tag.substringBefore('@').substringBefore('.').replace('_', '-').map { if (it in 'A'..'Z') it + 32 else it }.joinToString("").split('-')
    var script: String? = null
    var region: String? = null
    for (s in sub.drop(1)) {
        if (s.length == 1) break
        if (script == null && s.length == 4 && s.all { it in 'a'..'z' }) script = s
        if (region == null && (s.length == 2 && s.all { it in 'a'..'z' } || s.length == 3 && s.all { it in '0'..'9' })) region = s
    }
    return when (val lang = sub[0]) {
        "zh" -> if (script != "hans" && (script == "hant" || region in setOf("tw", "hk", "mo"))) "zh-Hant" else "zh-Hans"
        "fr" -> if (region == "ca") "fr-CA" else "fr"
        "es" -> if (region != null && region != "es") "es-419" else "es"
        "pt" -> if (region != null && region != "br") "pt-PT" else "pt-BR"
        "no", "nn" -> "nb"
        "in" -> "id"
        else -> lang.takeIf { it in LOCALE_IDS }
    }
}
