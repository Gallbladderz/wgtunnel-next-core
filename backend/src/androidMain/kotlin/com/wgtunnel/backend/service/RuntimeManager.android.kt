package com.wgtunnel.backend.service

import android.content.Intent
import co.touchlab.kermit.Logger
import com.wgtunnel.backend.AndroidApplicationProvider
import com.wgtunnel.backend.ApplicationProvider
import com.wgtunnel.backend.BypassSocket
import com.wgtunnel.backend.exception.BackendException
import com.wgtunnel.backend.model.GeoRoutingLease
import com.wgtunnel.backend.model.KillSwitchConfig
import kotlin.time.Duration.Companion.milliseconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull

actual class RuntimeManager actual constructor(applicationProvider: ApplicationProvider) {

    private val log = Logger.withTag("AndroidServiceManager")

    private val context = (applicationProvider as AndroidApplicationProvider).context

    actual val uapiPath: String
        get() = context.dataDir.absolutePath

    actual val vpnUsesOsTunFd: Boolean
        get() = true

    private val vpnRetirementScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @Volatile private var vpnRetirement: Deferred<Unit>? = null
    private val _vpnService = MutableStateFlow<VpnService?>(null)
    internal val vpnServiceFlow: StateFlow<VpnService?> = _vpnService.asStateFlow()

    private val _tunnelService = MutableStateFlow<TunnelService?>(null)
    internal val tunnelServiceFlow: StateFlow<TunnelService?> = _tunnelService.asStateFlow()

    private val _companionService = MutableStateFlow<VpnCompanionService?>(null)
    internal val companionServiceFlow: StateFlow<VpnCompanionService?> =
        _companionService.asStateFlow()

    @Synchronized
    internal fun set(service: VpnService) {
        _vpnService.value = service
        BypassSocket.setSocketProtector(service)
    }

    internal fun set(service: TunnelService) {
        _tunnelService.value = service
    }

    internal fun set(service: VpnCompanionService) {
        _companionService.value = service
    }

    @Synchronized
    internal fun clearVpnProtector(service: VpnService) {
        if (_vpnService.value === service) BypassSocket.setSocketProtector(null)
    }

    @Synchronized
    internal fun retireVpnService(service: VpnService, teardown: suspend () -> Unit) {
        clearVpnProtector(service)
        val previous = vpnRetirement
        val retirement = vpnRetirementScope.async(start = CoroutineStart.LAZY) {
            previous?.await()
            try {
                teardown()
            } catch (failure: Exception) {
                log.e(failure) { "VPN service teardown failed" }
                throw failure
            }
            clearVpnService(service)
        }
        vpnRetirement = retirement
        retirement.start()
    }

    @Synchronized
    private fun clearVpnService(service: VpnService) {
        if (_vpnService.value === service) _vpnService.value = null
    }

    fun clearTunnelService() {
        _tunnelService.value = null
    }

    fun clearCompanionService() {
        _companionService.value = null
    }

    actual suspend fun getOrCreateVpnRuntime(): VpnRuntime {
        // companion is required for foreground notification
        getCompanionService()
        val vpnService = getVpnService()
        synchronized(this) {
            check(_vpnService.value === vpnService && !vpnService.isClosing) { "VPN service changed during startup" }
            BypassSocket.setSocketProtector(vpnService)
        }
        delay(JNI_PROP_DELAY_MILLIS.milliseconds)
        return vpnService
    }

    internal actual suspend fun applyGeoRoutingProfile(handle: Int, profile: String, lease: GeoRoutingLease?) {
        val service = checkNotNull(_vpnService.value) { "Geo Routing VPN service is unavailable" }
        service.applyGeoRoutingProfile(handle, profile, lease)
    }

    internal actual suspend fun stopRoutedHev() {
        _vpnService.value?.stopRoutedHev()
    }

    actual suspend fun getOrCreateTunnelRuntime(): TunnelRuntime {
        return getTunnelServiceInternal()
    }

    suspend fun stopVpnService() {
        val service = _vpnService.value ?: return
        // don't shut down the vpn if we have kill switch active
        if (service.isKillSwitchActive) return
        service.shutdown()
        // The Android callback publishes retirement only after HEV and the service FDs are closed.
        withTimeout(SERVICE_SHUTDOWN_TIMEOUT_MILLIS.milliseconds) {
            vpnServiceFlow.first { it !== service }
        }
    }

    actual suspend fun destroyTunnelRuntime() {
        val service = _tunnelService.value ?: return
        try {
            service.shutdown()
            withTimeoutOrNull(SERVICE_SHUTDOWN_TIMEOUT_MILLIS.milliseconds) {
                tunnelServiceFlow.first { it == null }
            }
        } finally {
            clearTunnelService()
        }
    }

    suspend fun stopCompanionService() {
        val service = _companionService.value ?: return
        try {
            service.shutdown()
            withTimeoutOrNull(SERVICE_SHUTDOWN_TIMEOUT_MILLIS.milliseconds) {
                companionServiceFlow.first { it == null }
            }
        } finally {
            clearCompanionService()
        }
    }

    actual suspend fun destroyVpnRuntime(tunnelIds: List<Int>) {
        stopVpnService()
        stopCompanionService()
    }

    internal suspend fun getVpnService(): VpnService {
        if (android.net.VpnService.prepare(context) != null) {
            throw BackendException.Unauthorized("Permission unavailable to use VpnService")
        }
        vpnRetirement?.await()
        if (_vpnService.value == null) {
            VpnService.start(context, VpnService::class.java)
        }
        val service = withTimeoutOrThrow(SERVICE_START_TIMEOUT_MILLIS) {
            vpnServiceFlow.filterNotNull().first { !it.isClosing }
        }
        // onCreate may publish a successor while the old service still owns native resources.
        vpnRetirement?.await()
        check(!service.isClosing && _vpnService.value === service) { "VPN service changed during startup" }
        return service
    }

    internal suspend fun getCompanionService(): VpnCompanionService {
        if (_companionService.value == null) {
            context.startForegroundService(Intent(context, VpnCompanionService::class.java))
        }
        return withTimeoutOrThrow(SERVICE_START_TIMEOUT_MILLIS) {
            companionServiceFlow.filterNotNull().first()
        }
    }

    private suspend fun getTunnelServiceInternal(): TunnelService {
        if (_tunnelService.value == null) {
            context.startForegroundService(Intent(context, TunnelService::class.java))
        }
        return withTimeoutOrThrow(SERVICE_START_TIMEOUT_MILLIS) {
            tunnelServiceFlow.filterNotNull().first()
        }
    }

    // Android lockdown takes its LAN networks from KillSwitchConfig
    actual suspend fun setAllowedLocalNetworks(networks: Set<String>) = Unit

    actual suspend fun setKillSwitch(config: KillSwitchConfig?) {
        if (config == null) {
            val service = _vpnService.value ?: return
            service.setKillSwitch(null)
            // Lockdown held the VPN session open past its tunnels, so release it unless a
            // VPN tunnel still uses it
            if (!service.hasVpnTunnel) destroyVpnRuntime(emptyList())
            return
        }
        getCompanionService()
        getVpnService().setKillSwitch(config)
    }

    actual suspend fun isKillSwitchEnabled(): Boolean {
        return _vpnService.value == null || getVpnService().currentKillSwitchConfig != null
    }

    private suspend inline fun <T> withTimeoutOrThrow(
        timeoutMs: Long,
        crossinline block: suspend () -> T,
    ): T {
        return try {
            withTimeout(timeoutMs.milliseconds) { block() }
        } catch (e: TimeoutCancellationException) {
            log.e(e) { "Timed out waiting for service" }
            throw BackendException.InternalError("Failed to acquire service")
        }
    }

    companion object {
        const val JNI_PROP_DELAY_MILLIS = 50L
        const val SERVICE_START_TIMEOUT_MILLIS = 3_000L
        const val SERVICE_SHUTDOWN_TIMEOUT_MILLIS = 1_500L
        const val SPECIAL_USE_SERVICE_TYPE_ID = 1 shl 30
        const val DEFAULT_MTU = 1280

        // Android-only
        var alwaysOnCallback: AlwaysOnCallback? = null
    }
}
