package dev.fogline.jetbrains

import java.nio.file.Files
import java.nio.file.Path
import kotlin.math.floor
import kotlin.math.max

/**
 * Per-module entry inside `.fogline/ide-snapshot.json`.
 *
 * Strictly allowlists aggregate metadata plus the local `git config user.email`'s own [mySignals].
 * Teammate names, emails, signals, scores, `best_score`, and source snippets are never retained.
 */
data class IdeModuleSnapshot(
    val rootPath: String,
    val language: String,
    val files: List<String>,
    val lineCount: Long,
    val aiShare: Double,
    val fanIn: Int,
    val criticalityInputs: CriticalityInputs,
    val listedCritical: Boolean,
    val experts: Int,
    val minExperts: Int,
    val expertThreshold: Double,
    val mySignals: List<Signal>,
)

data class IdeSnapshot(
    val schemaVersion: Int,
    val generatedAt: Long,
    val repoName: String,
    val scoringConfig: ScoringConfig,
    val modules: List<IdeModuleSnapshot>,
)

object SnapshotLoader {
    const val SUPPORTED_SCHEMA_VERSION = 1
    const val DEFAULT_SNAPSHOT_RELATIVE_PATH = ".fogline/ide-snapshot.json"

    /** Load and validate `.fogline/ide-snapshot.json` from [filePath]. Returns `null` if absent. */
    fun loadFile(filePath: Path): IdeSnapshot? {
        if (!Files.isRegularFile(filePath)) return null
        return parse(Files.readString(filePath, Charsets.UTF_8))
    }

    /** Parse and strictly validate an offline IDE snapshot JSON string. */
    fun parse(rawJson: String): IdeSnapshot {
        val root = JsonParser(rawJson).parseValue().asObject("root")
        val version = root.requireFiniteDouble("schema_version").toInt()
        if (version != SUPPORTED_SCHEMA_VERSION) {
            throw IllegalArgumentException(
                "Unsupported IDE snapshot schema_version $version; expected $SUPPORTED_SCHEMA_VERSION.",
            )
        }
        val scoringConfig = parseScoringConfig(root.requireObject("scoring_config"))
        val generatedAt = root.optionalFiniteDouble("generated_at")?.toLong() ?: 0L
        val repoName = root.requireString("repo_name")
        val rawModules = root.requireArray("modules")
        val modules = rawModules.mapIndexed { idx, value ->
            parseModule(value.asObject("modules[$idx]"), idx, scoringConfig)
        }
        return IdeSnapshot(
            schemaVersion = version,
            generatedAt = generatedAt,
            repoName = repoName,
            scoringConfig = scoringConfig,
            modules = modules,
        )
    }

    /** Normalize a repository-relative path to forward slashes with no leading `./` or trailing `/`. */
    fun normalizeRelPath(input: String): String {
        var s = input.replace('\\', '/')
        while (s.startsWith("./")) s = s.removePrefix("./")
        s = s.trimEnd('/')
        return if (s.isEmpty()) "." else s
    }

    /**
     * Resolve a repo-relative file path to its owning module:
     * 1. Exact membership in `module.files`.
     * 2. Longest matching `module.rootPath` on a segment boundary (`"."` has lowest priority).
     */
    fun resolveModuleForFile(snapshot: IdeSnapshot, relativeFilePath: String): IdeModuleSnapshot? {
        val target = normalizeRelPath(relativeFilePath)
        if (target == "." || target.startsWith("../") || target.contains("/../")) return null

        for (mod in snapshot.modules) {
            if (mod.files.any { normalizeRelPath(it) == target }) {
                return mod
            }
        }

        var best: IdeModuleSnapshot? = null
        var bestRank = -1
        for (mod in snapshot.modules) {
            val root = normalizeRelPath(mod.rootPath)
            val matches = root == "." || target == root || target.startsWith("$root/")
            if (!matches) continue
            val rank = if (root == ".") 0 else root.length
            if (rank > bestRank) {
                bestRank = rank
                best = mod
            }
        }
        return best
    }

    private fun parseScoringConfig(obj: JsonObject): ScoringConfig {
        val weightsObj = obj.requireObject("weights")
        val weights = weightsObj.entries.mapValues { (k, v) ->
            v.asFiniteDouble("scoring_config.weights.$k")
        }
        val critWeightsObj = obj.requireObject("criticality_weights")
        val critPaths = obj.optionalArray("critical_paths")
            ?.mapIndexed { idx, v -> v.asString("scoring_config.critical_paths[$idx]") }
            ?: emptyList()
        val criticalThreshold = obj.requireFiniteDouble("critical_threshold")
        return ScoringConfig(
            halfLifeDays = obj.requireFiniteDouble("half_life_days"),
            tau = obj.requireFiniteDouble("tau"),
            expertThreshold = obj.requireFiniteDouble("expert_threshold"),
            minExperts = max(1, floor(obj.requireFiniteDouble("min_experts")).toInt()),
            criticalThreshold = criticalThreshold,
            criticalPaths = critPaths,
            weights = weights,
            criticalityWeights = CriticalityWeights(
                churn = critWeightsObj.requireFiniteDouble("churn"),
                incidents = critWeightsObj.requireFiniteDouble("incidents"),
                fanin = critWeightsObj.requireFiniteDouble("fanin"),
            ),
        )
    }

    private fun parseModule(
        obj: JsonObject,
        idx: Int,
        fallbackConfig: ScoringConfig,
    ): IdeModuleSnapshot {
        val label = "modules[$idx]"
        val critObj = obj.requireObject("criticality_inputs")
        val files = obj.requireArray("files").mapIndexed { fi, v ->
            normalizeRelPath(v.asString("$label.files[$fi]"))
        }
        val mySignals = obj.requireArray("my_signals").mapIndexed { si, v ->
            val sObj = v.asObject("$label.my_signals[$si]")
            Signal(
                kind = sObj.requireString("kind"),
                quality = sObj.requireFiniteDouble("quality").coerceIn(0.0, 1.0),
                ageDays = max(0.0, sObj.requireFiniteDouble("age_days")),
                linesChangedSince = max(0L, floor(sObj.requireFiniteDouble("lines_changed_since")).toLong()),
            )
        }
        return IdeModuleSnapshot(
            rootPath = normalizeRelPath(obj.requireString("root_path")),
            language = obj.optionalString("language") ?: "unknown",
            files = files,
            lineCount = max(0L, floor(obj.requireFiniteDouble("line_count")).toLong()),
            aiShare = obj.requireFiniteDouble("ai_share").coerceIn(0.0, 1.0),
            fanIn = max(0, floor(obj.requireFiniteDouble("fan_in")).toInt()),
            criticalityInputs = CriticalityInputs(
                churn = critObj.requireFiniteDouble("churn"),
                incidents = critObj.requireFiniteDouble("incidents"),
                fanin = critObj.requireFiniteDouble("fanin"),
                overrideBoost = critObj.requireFiniteDouble("override_boost"),
            ),
            listedCritical = obj.requireBoolean("listed_critical"),
            experts = max(0, floor(obj.requireFiniteDouble("experts")).toInt()),
            minExperts = obj.optionalFiniteDouble("min_experts")
                ?.let { max(1, floor(it).toInt()) }
                ?: fallbackConfig.minExperts,
            expertThreshold = obj.optionalFiniteDouble("expert_threshold")
                ?: fallbackConfig.expertThreshold,
            mySignals = mySignals,
        )
    }

    // Minimal strict RFC 8259 JSON parser (zero external dependencies).
    private sealed class JsonValue {
        fun asObject(label: String): JsonObject =
            this as? JsonObject ?: throw IllegalArgumentException("Invalid snapshot: expected object for $label.")

        fun asString(label: String): String =
            (this as? JsonString)?.value
                ?: throw IllegalArgumentException("Invalid snapshot: expected string for $label.")

        fun asFiniteDouble(label: String): Double {
            val n = (this as? JsonNumber)?.value
                ?: throw IllegalArgumentException("Invalid snapshot: expected finite number for $label.")
            if (!n.isFinite()) {
                throw IllegalArgumentException("Invalid snapshot: non-finite number for $label.")
            }
            return n
        }

        fun asBoolean(label: String): Boolean =
            (this as? JsonBoolean)?.value
                ?: throw IllegalArgumentException("Invalid snapshot: expected boolean for $label.")

        fun asArray(label: String): List<JsonValue> =
            (this as? JsonArray)?.items
                ?: throw IllegalArgumentException("Invalid snapshot: expected array for $label.")
    }

    private data class JsonObject(val entries: Map<String, JsonValue>) : JsonValue() {
        fun requireString(key: String): String =
            (entries[key] ?: throw IllegalArgumentException("Invalid snapshot: missing `$key`.")).asString(key)

        fun optionalString(key: String): String? = (entries[key] as? JsonString)?.value

        fun requireFiniteDouble(key: String): Double =
            (entries[key] ?: throw IllegalArgumentException("Invalid snapshot: missing `$key`.")).asFiniteDouble(key)

        fun optionalFiniteDouble(key: String): Double? {
            val value = entries[key] ?: return null
            if (value === JsonNull) return null
            return value.asFiniteDouble(key)
        }

        fun requireBoolean(key: String): Boolean =
            (entries[key] ?: throw IllegalArgumentException("Invalid snapshot: missing `$key`.")).asBoolean(key)

        fun requireObject(key: String): JsonObject =
            (entries[key] ?: throw IllegalArgumentException("Invalid snapshot: missing `$key`.")).asObject(key)

        fun requireArray(key: String): List<JsonValue> =
            (entries[key] ?: throw IllegalArgumentException("Invalid snapshot: missing `$key`.")).asArray(key)

        fun optionalArray(key: String): List<JsonValue>? {
            val value = entries[key] ?: return null
            if (value === JsonNull) return null
            return value.asArray(key)
        }
    }

    private data class JsonArray(val items: List<JsonValue>) : JsonValue()
    private data class JsonString(val value: String) : JsonValue()
    private data class JsonNumber(val value: Double) : JsonValue()
    private data class JsonBoolean(val value: Boolean) : JsonValue()
    private data object JsonNull : JsonValue()

    private class JsonParser(private val src: String) {
        private var pos = 0

        fun parseValue(): JsonValue {
            val value = readValue(0)
            skipWs()
            if (pos != src.length) {
                throw IllegalArgumentException("Invalid snapshot JSON: trailing content at index $pos.")
            }
            return value
        }

        private fun readValue(depth: Int): JsonValue {
            if (depth > 64) {
                throw IllegalArgumentException("Invalid snapshot JSON: nesting too deep.")
            }
            skipWs()
            if (pos >= src.length) {
                throw IllegalArgumentException("Invalid snapshot JSON: unexpected end of input.")
            }
            return when (src[pos]) {
                '{' -> readObject(depth + 1)
                '[' -> readArray(depth + 1)
                '"' -> JsonString(readString())
                't' -> expectLiteral("true", JsonBoolean(true))
                'f' -> expectLiteral("false", JsonBoolean(false))
                'n' -> expectLiteral("null", JsonNull)
                '-', in '0'..'9' -> JsonNumber(readNumber())
                else -> throw IllegalArgumentException("Invalid snapshot JSON: unexpected char '${src[pos]}' at $pos.")
            }
        }

        private fun readObject(depth: Int): JsonObject {
            pos++ // '{'
            skipWs()
            val map = LinkedHashMap<String, JsonValue>()
            if (pos < src.length && src[pos] == '}') {
                pos++
                return JsonObject(map)
            }
            while (true) {
                skipWs()
                if (pos >= src.length || src[pos] != '"') {
                    throw IllegalArgumentException("Invalid snapshot JSON: expected object key at $pos.")
                }
                val key = readString()
                skipWs()
                if (pos >= src.length || src[pos] != ':') {
                    throw IllegalArgumentException("Invalid snapshot JSON: expected ':' at $pos.")
                }
                pos++
                map[key] = readValue(depth)
                skipWs()
                if (pos >= src.length) {
                    throw IllegalArgumentException("Invalid snapshot JSON: unterminated object.")
                }
                when (src[pos]) {
                    ',' -> pos++
                    '}' -> {
                        pos++
                        return JsonObject(map)
                    }
                    else -> throw IllegalArgumentException("Invalid snapshot JSON: expected ',' or '}' at $pos.")
                }
            }
        }

        private fun readArray(depth: Int): JsonArray {
            pos++ // '['
            skipWs()
            val items = ArrayList<JsonValue>()
            if (pos < src.length && src[pos] == ']') {
                pos++
                return JsonArray(items)
            }
            while (true) {
                items.add(readValue(depth))
                skipWs()
                if (pos >= src.length) {
                    throw IllegalArgumentException("Invalid snapshot JSON: unterminated array.")
                }
                when (src[pos]) {
                    ',' -> pos++
                    ']' -> {
                        pos++
                        return JsonArray(items)
                    }
                    else -> throw IllegalArgumentException("Invalid snapshot JSON: expected ',' or ']' at $pos.")
                }
            }
        }

        private fun readString(): String {
            pos++ // '"'
            val sb = StringBuilder()
            while (pos < src.length) {
                val ch = src[pos++]
                if (ch == '"') return sb.toString()
                if (ch == '\\') {
                    if (pos >= src.length) {
                        throw IllegalArgumentException("Invalid snapshot JSON: incomplete escape.")
                    }
                    when (val esc = src[pos++]) {
                        '"', '\\', '/' -> sb.append(esc)
                        'b' -> sb.append('\b')
                        'f' -> sb.append('\u000C')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        'u' -> {
                            if (pos + 4 > src.length) {
                                throw IllegalArgumentException("Invalid snapshot JSON: short \\u escape.")
                            }
                            val code = src.substring(pos, pos + 4).toInt(16)
                            sb.append(code.toChar())
                            pos += 4
                        }
                        else -> throw IllegalArgumentException("Invalid snapshot JSON: invalid escape '\\$esc'.")
                    }
                } else {
                    sb.append(ch)
                }
            }
            throw IllegalArgumentException("Invalid snapshot JSON: unterminated string.")
        }

        private fun readNumber(): Double {
            val start = pos
            if (src[pos] == '-') pos++
            while (pos < src.length && src[pos] in '0'..'9') pos++
            if (pos < src.length && src[pos] == '.') {
                pos++
                while (pos < src.length && src[pos] in '0'..'9') pos++
            }
            if (pos < src.length && (src[pos] == 'e' || src[pos] == 'E')) {
                pos++
                if (pos < src.length && (src[pos] == '+' || src[pos] == '-')) pos++
                while (pos < src.length && src[pos] in '0'..'9') pos++
            }
            val token = src.substring(start, pos)
            return token.toDoubleOrNull()
                ?: throw IllegalArgumentException("Invalid snapshot JSON: bad number '$token'.")
        }

        private fun expectLiteral(lit: String, value: JsonValue): JsonValue {
            if (!src.startsWith(lit, pos)) {
                throw IllegalArgumentException("Invalid snapshot JSON: expected '$lit' at $pos.")
            }
            pos += lit.length
            return value
        }

        private fun skipWs() {
            while (pos < src.length && src[pos] in " \t\r\n") pos++
        }
    }
}
