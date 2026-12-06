package com.wgtunnel.backend

/** Bounded UTF-8 request and response. Use a background dispatcher for parsing. */
object GeoDatNative {
    private val loaded by lazy { loadBackendNativeLibrary() }

    fun request(json: ByteArray): ByteArray? {
        if (!loaded || json.size > 256 * 1024) return null
        return requestNative(json)
    }

    private external fun requestNative(json: ByteArray): ByteArray?
}
