package com.ssojet.internal

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.longOrNull

/** Parses [text] as a JSON object, or returns null. */
internal fun parseJsonObject(text: String): JsonObject? =
    try {
        Json.parseToJsonElement(text) as? JsonObject
    } catch (_: IllegalArgumentException) {
        // SerializationException is an IllegalArgumentException.
        null
    }

/** The string value of [key], or null if absent or not a string. */
internal fun JsonObject.string(key: String): String? {
    val v = this[key] as? JsonPrimitive ?: return null
    return if (v.isString) v.content else null
}

/** The numeric value of [key], or null if absent or not a JSON number. */
internal fun JsonObject.number(key: String): Double? {
    val v = this[key] as? JsonPrimitive ?: return null
    if (v.isString || v is JsonNull) return null
    return v.doubleOrNull
}

/** Converts JSON to plain Kotlin values for [com.ssojet.SSOJetUser.claims]. */
internal fun JsonElement.toKotlin(): Any? =
    when (this) {
        is JsonNull -> {
            null
        }

        is JsonPrimitive -> {
            when {
                isString -> content
                booleanOrNull != null -> booleanOrNull
                longOrNull != null -> longOrNull
                else -> doubleOrNull
            }
        }

        is JsonArray -> {
            map { it.toKotlin() }
        }

        is JsonObject -> {
            entries.associate { (k, v) -> k to v.toKotlin() }
        }
    }
