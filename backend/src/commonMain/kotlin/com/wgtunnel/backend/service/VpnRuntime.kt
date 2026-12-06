package com.wgtunnel.backend.service

import com.wgtunnel.backend.Tunnel
import com.wgtunnel.backend.model.GeoRoutingLease
import com.wgtunnel.parser.Config

interface VpnRuntime {
    /**
     * [extraRoutes] are routed into the tunnel on top of [config]'s AllowedIPs: a multihop entry's
     * AllowedIPs, which the native side sends straight through the entry.
     */
    suspend fun createTunInterface(
        tunnel: Tunnel,
        config: Config,
        fakeDns: Boolean,
        extraRoutes: List<String> = emptyList(),
        geoRouting: Boolean = false,
    )

    fun requireRoutedVpn() {
        error("Routed VPN is supported on Android only")
    }

    suspend fun startRoutedHev(port: Int, password: String, mtu: Int?, udpSourceLease: Boolean) =
        requireRoutedVpn()

    suspend fun startGeoRouting(
        handle: Int,
        config: Config,
        lease: GeoRoutingLease?,
        ensureStartActive: () -> Unit,
    ): Unit = requireRoutedVpn()

    fun isCapturingGeoFailure(): Boolean = false

    suspend fun stopRoutedHev() = Unit

    suspend fun detachVpnTunnelFd(): Int?

    suspend fun startHevSocks5Bridge(port: Int, password: String)

    suspend fun stopHevSocks5Bridge()

    // Windows only
    // Applies config's peers to the running tunnel, reopens its sockets and starts new
    // handshakes without recreating the tun adapter. False when the platform does not support it,
    // or
    // it failed.
    suspend fun refreshInPlace(handle: Int, config: Config): Boolean = false

    companion object {
        const val HEV_BRIDGE_TRAFFIC_TAG = 0xF00D
    }
}
