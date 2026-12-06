package com.wgtunnel.backend.service

import com.wgtunnel.backend.ApplicationProvider
import com.wgtunnel.backend.model.GeoRoutingLease
import com.wgtunnel.backend.model.KillSwitchConfig

expect class RuntimeManager(applicationProvider: ApplicationProvider) {
    suspend fun getOrCreateVpnRuntime(): VpnRuntime

    internal suspend fun applyGeoRoutingProfile(handle: Int, profile: String, lease: GeoRoutingLease?)

    internal suspend fun stopRoutedHev()

    suspend fun getOrCreateTunnelRuntime(): TunnelRuntime

    suspend fun destroyTunnelRuntime()

    suspend fun destroyVpnRuntime(tunnelIds: List<Int>)

    // null to disable
    suspend fun setKillSwitch(config: KillSwitchConfig?)

    suspend fun isKillSwitchEnabled(): Boolean

    suspend fun setAllowedLocalNetworks(networks: Set<String>)

    val vpnUsesOsTunFd: Boolean
    val uapiPath: String
}
