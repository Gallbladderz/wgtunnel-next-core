package com.wgtunnel.backend

internal object ProxyBackend {
    external fun startProxy(
        handle: Int,
        ifName: String,
        config: String,
        uapiPath: String,
        bypass: Int,
        dnsConfigJson: String?,
        outerConfig: String?,
        routingRules: String? = null,
        routingPassword: String? = null,
        geoConfig: ByteArray? = null,
    ): Int

    external fun replaceGeoRoutingProfile(handle: Int, profile: ByteArray): Boolean

    external fun prepareGeoRouting(handle: Int, environment: ByteArray, password: String): Int

    external fun activateGeoRouting(handle: Int): Boolean

    external fun suspendGeoRouting(handle: Int)

    external fun geoFakeIPStats(handle: Int): String?

    external fun updateProxyTunnelPeers(handle: Int, settings: String): Int

    external fun turnProxyTunnelOff(handle: Int)

    external fun getProxyConfig(handle: Int): String
}
