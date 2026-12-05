package com.privacymesh.core.routing

/**
 * Manual JSON codec for [AdvancedRoutingConfig]. No kotlinx.serialization dependency.
 *
 * Wire format matches MeshPreferences storage:
 * `{ "advancedRouting": { excludedBearers, forcedEntryBearers, ... } }`.
 *
 * [destinationMeshId] is 32 hex chars (16 bytes). Invalid hex is dropped, not repaired.
 */
object AdvancedRoutingConfigJson {
    const val ROOT_KEY = "advancedRouting"
    const val KEY_EXCLUDED_BEARERS = "excludedBearers"
    const val KEY_FORCED_ENTRY = "forcedEntryBearers"
    const val KEY_FORCED_EXIT = "forcedExitBearers"
    const val KEY_REQUIRE_APPROVAL = "requireRouteApproval"
    const val KEY_TIMEOUT_MS = "approvalTimeoutMs"
    const val KEY_MAX_HOPS = "maxHops"
    const val KEY_TABLES = "routingTables"
    const val KEY_DEST = "destinationMeshId"
    const val KEY_HOP_CONSTRAINTS = "hopConstraints"
    const val KEY_HOP_INDEX = "hopIndex"
    const val KEY_REQUIRED_BEARERS = "requiredBearerTypes"
    const val KEY_EXCLUDED_HOP_BEARERS = "excludedBearerTypes"
    const val KEY_REQUIRED_JURISDICTIONS = "requiredJurisdictions"
    const val KEY_EXCLUDED_JURISDICTIONS = "excludedJurisdictions"
    const val KEY_CIPHER = "cipherSuite"

    /**
     * Encode [config] to the wrapped JSON object. Deterministic key order.
     */
    fun encode(config: AdvancedRoutingConfig): String {
        val inner = StringBuilder()
        inner.append('{')
        appendStringArray(inner, KEY_EXCLUDED_BEARERS, config.globalExcludedBearers.map { it.name })
        inner.append(',')
        appendStringArray(inner, KEY_FORCED_ENTRY, config.globalForcedEntryBearers.map { it.name })
        inner.append(',')
        appendStringArray(inner, KEY_FORCED_EXIT, config.globalForcedExitBearers.map { it.name })
        inner.append(',')
        inner.append('"').append(KEY_REQUIRE_APPROVAL).append("\":")
        inner.append(config.requireRouteApproval)
        inner.append(',')
        inner.append('"').append(KEY_TIMEOUT_MS).append("\":")
        inner.append(config.approvalTimeoutMs)
        inner.append(',')
        inner.append('"').append(KEY_MAX_HOPS).append("\":")
        inner.append(config.maxHops)
        inner.append(',')
        inner.append('"').append(KEY_TABLES).append("\":[")
        config.routingTables.forEachIndexed { ti, table ->
            if (ti > 0) inner.append(',')
            encodeTable(inner, table)
        }
        inner.append("]}")
        return "{\"$ROOT_KEY\":$inner}"
    }

    /**
     * Decode wrapped JSON. Malformed input, unknown enums, and bad mesh-id hex
     * yield [AdvancedRoutingConfig.DEFAULT] or drop the bad table — never throw.
     */
    fun decode(json: String): AdvancedRoutingConfig {
        return try {
            val root = Parser(json).parseValue() as? Map<*, *> ?: return AdvancedRoutingConfig.DEFAULT
            val inner = root[ROOT_KEY] as? Map<*, *> ?: return AdvancedRoutingConfig.DEFAULT
            val excluded = bearerSet(inner[KEY_EXCLUDED_BEARERS])
            val forcedEntry = bearerSet(inner[KEY_FORCED_ENTRY])
            val forcedExit = bearerSet(inner[KEY_FORCED_EXIT])
            val requireApproval = inner[KEY_REQUIRE_APPROVAL] as? Boolean ?: false
            val timeout = (inner[KEY_TIMEOUT_MS] as? Number)?.toLong()
                ?: AdvancedRoutingConfig.DEFAULT_APPROVAL_TIMEOUT_MS
            val maxHops = (inner[KEY_MAX_HOPS] as? Number)?.toInt()
                ?: AdvancedRoutingConfig.DEFAULT_HOPS
            val tables = decodeTables(inner[KEY_TABLES])
            val clampedTimeout = timeout.coerceIn(
                AdvancedRoutingConfig.MIN_TIMEOUT_MS,
                AdvancedRoutingConfig.MAX_TIMEOUT_MS,
            )
            val clampedHops = maxHops.coerceIn(1, RoutingTable.MAX_HOPS)
            AdvancedRoutingConfig(
                globalExcludedBearers = excluded,
                globalForcedEntryBearers = forcedEntry,
                globalForcedExitBearers = forcedExit,
                requireRouteApproval = requireApproval,
                approvalTimeoutMs = clampedTimeout,
                routingTables = tables,
                maxHops = clampedHops,
            )
        } catch (_: Exception) {
            AdvancedRoutingConfig.DEFAULT
        }
    }

    private fun encodeTable(inner: StringBuilder, table: RoutingTable) {
        inner.append('{')
        inner.append('"').append(KEY_DEST).append("\":\"")
        inner.append(RoutingTable.meshIdToHex(table.destinationMeshId))
        inner.append("\",")
        inner.append('"').append(KEY_HOP_CONSTRAINTS).append("\":[")
        table.hopConstraints.forEachIndexed { i, hop ->
            if (i > 0) inner.append(',')
            encodeHop(inner, hop)
        }
        inner.append("]}")
    }

    private fun encodeHop(inner: StringBuilder, hop: HopConstraint) {
        inner.append('{')
        inner.append('"').append(KEY_HOP_INDEX).append("\":").append(hop.hopIndex).append(',')
        appendNullableStringArray(inner, KEY_REQUIRED_BEARERS, hop.requiredBearerTypes?.map { it.name })
        inner.append(',')
        appendNullableStringArray(
            inner,
            KEY_EXCLUDED_HOP_BEARERS,
            hop.excludedBearerTypes?.map { it.name },
        )
        inner.append(',')
        appendNullableStringArray(inner, KEY_REQUIRED_JURISDICTIONS, hop.requiredJurisdictions?.toList())
        inner.append(',')
        appendNullableStringArray(
            inner,
            KEY_EXCLUDED_JURISDICTIONS,
            hop.excludedJurisdictions?.toList(),
        )
        inner.append(',')
        inner.append('"').append(KEY_CIPHER).append("\":")
        val suite = hop.cipherSuite
        if (suite == null) inner.append("null") else inner.append('"').append(suite.name).append('"')
        inner.append('}')
    }

    private fun appendStringArray(sb: StringBuilder, key: String, values: List<String>) {
        sb.append('"').append(key).append("\":[")
        values.forEachIndexed { i, v ->
            if (i > 0) sb.append(',')
            sb.append('"').append(escape(v)).append('"')
        }
        sb.append(']')
    }

    private fun appendNullableStringArray(sb: StringBuilder, key: String, values: List<String>?) {
        sb.append('"').append(key).append("\":")
        if (values == null) {
            sb.append("null")
            return
        }
        sb.append('[')
        values.forEachIndexed { i, v ->
            if (i > 0) sb.append(',')
            sb.append('"').append(escape(v)).append('"')
        }
        sb.append(']')
    }

    private fun escape(value: String): String = buildString(value.length) {
        for (ch in value) {
            when (ch) {
                '\\' -> append("\\\\")
                '"' -> append("\\\"")
                else -> append(ch)
            }
        }
    }

    private fun bearerSet(raw: Any?): Set<BearerType> {
        val list = raw as? List<*> ?: return emptySet()
        return list.mapNotNull { item ->
            val name = item as? String ?: return@mapNotNull null
            runCatching { BearerType.valueOf(name) }.getOrNull()
        }.toSet()
    }

    private fun decodeTables(raw: Any?): List<RoutingTable> {
        val list = raw as? List<*> ?: return emptyList()
        return list.mapNotNull { item ->
            val obj = item as? Map<*, *> ?: return@mapNotNull null
            val hex = obj[KEY_DEST] as? String ?: return@mapNotNull null
            val meshId = RoutingTable.meshIdFromHex(hex) ?: return@mapNotNull null
            val hopsRaw = obj[KEY_HOP_CONSTRAINTS] as? List<*> ?: return@mapNotNull null
            val hops = hopsRaw.mapIndexedNotNull { index, hopItem ->
                decodeHop(hopItem, index)
            }
            if (hops.isEmpty()) return@mapNotNull null
            runCatching { RoutingTable(meshId, hops) }.getOrNull()
        }
    }

    private fun decodeHop(raw: Any?, fallbackIndex: Int): HopConstraint? {
        val obj = raw as? Map<*, *> ?: return null
        val hopIndex = (obj[KEY_HOP_INDEX] as? Number)?.toInt() ?: fallbackIndex
        return HopConstraint(
            hopIndex = hopIndex,
            requiredBearerTypes = optionalBearers(obj[KEY_REQUIRED_BEARERS]),
            excludedBearerTypes = optionalBearers(obj[KEY_EXCLUDED_HOP_BEARERS]),
            requiredJurisdictions = optionalStrings(obj[KEY_REQUIRED_JURISDICTIONS]),
            excludedJurisdictions = optionalStrings(obj[KEY_EXCLUDED_JURISDICTIONS]),
            cipherSuite = optionalSuite(obj[KEY_CIPHER]),
        )
    }

    private fun optionalBearers(raw: Any?): Set<BearerType>? {
        if (raw == null) return null
        return bearerSet(raw)
    }

    private fun optionalStrings(raw: Any?): Set<String>? {
        if (raw == null) return null
        val list = raw as? List<*> ?: return null
        return list.mapNotNull { it as? String }.toSet()
    }

    private fun optionalSuite(raw: Any?): HopCipherSuite? {
        if (raw == null) return null
        val name = raw as? String ?: return null
        return runCatching { HopCipherSuite.valueOf(name) }.getOrNull()
    }

    private class Parser(private val s: String) {
        private var i = 0

        fun parseValue(): Any? {
            skipWs()
            if (i >= s.length) error("unexpected end")
            return when (val c = s[i]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't' -> parseLiteral("true", true)
                'f' -> parseLiteral("false", false)
                'n' -> parseLiteral("null", null)
                '-', in '0'..'9' -> parseNumber()
                else -> error("unexpected '$c'")
            }
        }

        private fun parseObject(): Map<String, Any?> {
            expect('{')
            val out = linkedMapOf<String, Any?>()
            skipWs()
            if (peek('}')) {
                i++
                return out
            }
            while (true) {
                skipWs()
                val key = parseString()
                skipWs()
                expect(':')
                val value = parseValue()
                out[key] = value
                skipWs()
                when {
                    peek(',') -> {
                        i++
                    }
                    peek('}') -> {
                        i++
                        return out
                    }
                    else -> error("expected comma or }")
                }
            }
        }

        private fun parseArray(): List<Any?> {
            expect('[')
            val out = mutableListOf<Any?>()
            skipWs()
            if (peek(']')) {
                i++
                return out
            }
            while (true) {
                out += parseValue()
                skipWs()
                when {
                    peek(',') -> {
                        i++
                    }
                    peek(']') -> {
                        i++
                        return out
                    }
                    else -> error("expected comma or ]")
                }
            }
        }

        private fun parseString(): String {
            expect('"')
            val sb = StringBuilder()
            while (i < s.length) {
                val c = s[i++]
                when (c) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (i >= s.length) error("unterminated escape")
                        sb.append(s[i++])
                    }
                    else -> sb.append(c)
                }
            }
            error("unterminated string")
        }

        private fun parseNumber(): Number {
            val start = i
            if (peek('-')) i++
            while (i < s.length && s[i] in '0'..'9') i++
            val text = s.substring(start, i)
            val asLong = text.toLong()
            return if (asLong in Int.MIN_VALUE.toLong()..Int.MAX_VALUE.toLong()) asLong.toInt() else asLong
        }

        private fun parseLiteral(lit: String, value: Any?): Any? {
            if (!s.startsWith(lit, i)) error("expected $lit")
            i += lit.length
            return value
        }

        private fun expect(c: Char) {
            skipWs()
            if (i >= s.length || s[i] != c) error("expected $c")
            i++
        }

        private fun peek(c: Char): Boolean = i < s.length && s[i] == c

        private fun skipWs() {
            while (i < s.length && s[i].isWhitespace()) i++
        }
    }
}
