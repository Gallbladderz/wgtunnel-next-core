package com.wgtunnel.backend.model

import com.wgtunnel.parser.Config

/** Lifetime of the files referenced by an immutable Geo Routing configuration. */
interface GeoRoutingLease : AutoCloseable {
    fun updateState(state: GeoRoutingState)

    fun markActive() = updateState(GeoRoutingState.Active)
}

enum class GeoRoutingState { Preparing, WaitingForNetwork, Reconnecting, Blocked, Active }

sealed class BackendMode {
    abstract val config: Config

    abstract fun withConfig(config: Config): BackendMode

    sealed class Proxy : BackendMode() {

        data class Standard(override val config: Config, val proxyConfig: ProxyConfig) : Proxy() {
            override fun withConfig(config: Config) = copy(config = config)
        }

        data class KillSwitchPrimary(
            override val config: Config,
            val killSwitchConfig: KillSwitchConfig,
        ) : Proxy() {
            override fun withConfig(config: Config) = copy(config = config)
        }
    }

    data class Vpn(
        override val config: Config,
        val routingPocRules: String? = null,
        val geoRoutingConfig: String? = null,
        val geoRoutingLease: GeoRoutingLease? = null,
    ) : BackendMode() {
        val usesRoutedIngress: Boolean
            get() = routingPocRules != null || geoRoutingConfig != null

        override fun withConfig(config: Config) = copy(config = config)
    }
}
