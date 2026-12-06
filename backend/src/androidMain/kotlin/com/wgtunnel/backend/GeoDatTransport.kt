package com.wgtunnel.backend

import java.io.DataInputStream
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.SocketAddress
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.net.SocketFactory

class GeoDatDestinationRejected : IOException()

/** In-process access to the current Geo ingress for DAT HTTPS requests. */
object GeoDatTransport {
    @Volatile private var current = Snapshot(null, null)
    private val random = SecureRandom()

    fun snapshot(): Snapshot = current

    @Synchronized internal fun begin(owner: Any) {
        current = Snapshot(owner, null)
    }

    @Synchronized internal fun activate(owner: Any, port: Int, password: String) {
        if (current.owner === owner) {
            val key = MessageDigest.getInstance("SHA-256").digest("WG Tunnel DAT:$password".encodeToByteArray())
            current = Snapshot(owner, Endpoint(port, key))
        }
    }

    @Synchronized internal fun pause(owner: Any) {
        if (current.owner === owner) current = Snapshot(owner, null)
    }

    @Synchronized internal fun end(owner: Any) {
        if (current.owner === owner) current = Snapshot(null, null)
    }

    internal class Endpoint(val port: Int, val key: ByteArray)

    class Snapshot internal constructor(internal val owner: Any?, private val endpoint: Endpoint?) {
        fun requireCurrent() {
            if (current !== this || (owner != null && endpoint == null)) {
                throw IOException("Geo Routing changed or is unavailable")
            }
        }

        fun socketFactory(host: String, port: Int): SocketFactory? {
            requireCurrent()
            return endpoint?.let { BridgeSocketFactory(this, it, host, port) }
        }
    }

    private class BridgeSocketFactory(
        private val snapshot: Snapshot,
        private val bridge: Endpoint,
        private val host: String,
        private val destinationPort: Int,
    ) : SocketFactory() {
        override fun createSocket(): Socket = object : Socket(Proxy.NO_PROXY) {
            override fun connect(endpoint: SocketAddress) = connect(endpoint, 10_000)

            override fun connect(endpoint: SocketAddress, timeout: Int) {
                snapshot.requireCurrent()
                if (endpoint !is InetSocketAddress || endpoint.port != destinationPort) {
                    throw IOException("Unexpected DAT route")
                }
                val name = host.encodeToByteArray()
                if (name.size !in 1..255) throw GeoDatDestinationRejected()
                val readTimeout = soTimeout
                try {
                    super.connect(InetSocketAddress("127.0.0.1", bridge.port), timeout)
                    soTimeout = if (timeout > 0) timeout else 10_000
                    val input = DataInputStream(getInputStream())
                    val output = getOutputStream()
                    output.write(byteArrayOf(5, 1, 0x80.toByte()))
                    if (input.readUnsignedShort() != 0x0580) throw IOException("DAT bridge authentication unavailable")

                    val nonces = ByteArray(64)
                    val clientNonce = ByteArray(32).also(random::nextBytes)
                    clientNonce.copyInto(nonces)
                    output.write(clientNonce)
                    input.readFully(nonces, 32, 32)
                    val serverProof = ByteArray(32).also(input::readFully)
                    fun proof(role: String): ByteArray = Mac.getInstance("HmacSHA256").run {
                        init(SecretKeySpec(bridge.key, "HmacSHA256"))
                        update(role.encodeToByteArray())
                        doFinal(nonces)
                    }
                    if (!MessageDigest.isEqual(serverProof, proof("server"))) throw IOException("Untrusted DAT bridge")
                    output.write(proof("client"))
                    if (input.readUnsignedByte() != 0) throw IOException("DAT bridge authentication rejected")
                    snapshot.requireCurrent()

                    output.write(byteArrayOf(5, 1, 0, 3, name.size.toByte()) + name +
                        byteArrayOf((destinationPort ushr 8).toByte(), destinationPort.toByte()))
                    if (input.readUnsignedByte() != 5) throw IOException("Invalid DAT bridge response")
                    when (input.readUnsignedByte()) {
                        0 -> Unit
                        2 -> throw GeoDatDestinationRejected()
                        else -> throw IOException("DAT destination unavailable")
                    }
                    if (input.readUnsignedByte() != 0) throw IOException("Invalid DAT bridge response")
                    val length = when (input.readUnsignedByte()) {
                        1 -> 4
                        4 -> 16
                        else -> throw IOException("Invalid DAT bridge address")
                    }
                    input.readFully(ByteArray(length + 2))
                    snapshot.requireCurrent()
                    soTimeout = readTimeout
                } catch (failure: Exception) {
                    runCatching { close() }
                    throw failure
                }
            }
        }

        override fun createSocket(host: String, port: Int): Socket = unsupported()
        override fun createSocket(host: String, port: Int, local: InetAddress, localPort: Int): Socket = unsupported()
        override fun createSocket(address: InetAddress, port: Int): Socket = unsupported()
        override fun createSocket(address: InetAddress, port: Int, local: InetAddress, localPort: Int): Socket = unsupported()

        private fun unsupported(): Nothing = throw IOException("Create an unconnected DAT socket")
    }
}
