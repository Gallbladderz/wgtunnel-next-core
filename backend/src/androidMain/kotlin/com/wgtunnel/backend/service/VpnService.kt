package com.wgtunnel.backend.service

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.TrafficStats
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import co.touchlab.kermit.Logger
import com.wgtunnel.backend.AndroidApplicationProvider
import com.wgtunnel.backend.BackendRuntime
import com.wgtunnel.backend.BypassSocket
import com.wgtunnel.backend.FakeIPWarning
import com.wgtunnel.backend.ProxyBackend
import com.wgtunnel.backend.GeoDatTransport
import com.wgtunnel.backend.SocketProtector
import com.wgtunnel.backend.StrictSplitBridge
import com.wgtunnel.backend.Tunnel
import com.wgtunnel.backend.TunnelBackend
import com.wgtunnel.backend.dns.UnderlayDnsBridge
import com.wgtunnel.backend.model.GeoRoutingLease
import com.wgtunnel.backend.model.GeoRoutingState
import com.wgtunnel.backend.model.KillSwitchConfig
import com.wgtunnel.backend.model.dns.TunnelDnsConfig
import com.wgtunnel.backend.service.RuntimeManager.Companion.DEFAULT_MTU
import com.wgtunnel.backend.util.NetworkUtils
import com.wgtunnel.hevtunnel.HevTunnelConfig
import com.wgtunnel.hevtunnel.TProxyService
import com.wgtunnel.parser.Config
import java.io.File
import java.io.IOException
import java.util.UUID
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray

internal class VpnService : android.net.VpnService(), SocketProtector, VpnRuntime {

    private val log = Logger.withTag("VpnService")

    private val serviceManager
        get() = BackendRuntime.requireManager()

    private val backend
        get() = BackendRuntime.requireBackend()

    private val provider
        get() = BackendRuntime.requireProvider() as AndroidApplicationProvider

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val shutdownScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    // Platform callbacks use the network lock and never wait for HEV or the VPN lifecycle.
    private val vpnNetworkLock = Any()
    private val lifecycleMutex = Mutex()
    private var hevBridgeJob: Job? = null
    private var legacyHevConfig: File? = null
    @Volatile private var hevBridgeFd: ParcelFileDescriptor? = null
    @Volatile private var hevBridgeTarget: HevBridgeTarget? = null
    @Volatile private var routedBridgeActive = false
    @Volatile private var geoNetwork: GeoNetwork? = null
    private var geoSession: GeoSession? = null
    @Volatile private var geoWatch: Job? = null
    @Volatile internal var isClosing = false
        private set
    private var fakeIPWarning = Pair<FakeIPWarning?, FakeIPWarning?>(null, null)
    private var routedHevConfig: File? = null
    private var stopRoutedHevWorker: () -> Boolean = { TProxyService.TProxyStopService() }
    @Volatile private var vpnTunFd: ParcelFileDescriptor? = null
    @Volatile private var ourVpnNetwork: Network? = null
    // The network invalidated by the most recent beginVpnNetworkAttempt()
    @Volatile private var staleVpnNetwork: Network? = null
    private var vpnNetworkCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile private var vpnNetworkDeferred: CompletableDeferred<Network>? = null
    @Volatile private var vpnAttemptGeneration = 0
    private var vpnNetworkPollJob: Job? = null
    @Volatile private var loggedHandleFailure = false

    @Volatile internal var currentKillSwitchConfig: KillSwitchConfig? = null

    @Volatile var isKillSwitchActive = false

    internal val hasVpnTunnel: Boolean
        get() = vpnTunFd != null

    @Volatile private var userActivatedShutdown = false

    override fun onCreate() {
        StrictSplitBridge.attach(this)
        serviceManager.set(this)
        super.onCreate()
    }

    override fun onDestroy() {
        isClosing = true
        log.d { "VpnService destroyed" }
        try {
            unregisterVpnNetworkCallback()
            StrictSplitBridge.clear()
            serviceManager.retireVpnService(this) {
                try {
                    val session = finishVpnTeardown()
                    if (session != null) {
                        // This job may take the backend mutex while the retirement job completes independently.
                        shutdownScope.launch {
                            (backend as TunnelBackend).releaseDestroyedGeoRuntime(session.handle, session.lease)
                        }
                    }
                } finally {
                    serviceScope.cancel()
                }
            }
        } finally {
            super.onDestroy()
        }
    }

    override fun onRevoke() {
        isClosing = true
        serviceManager.clearVpnProtector(this)
        log.w { "VPN revoked by user via system settings" }
        RuntimeManager.alwaysOnCallback?.onVpnRevoked()
        unregisterVpnNetworkCallback()
        shutdownScope.launch {
            try {
                finishVpnTeardown()
                backend.stopAllActiveTunnels().getOrThrow()
            } finally {
                stopService(Intent(this@VpnService, VpnCompanionService::class.java))
                stopSelf()
                shutdownScope.cancel()
            }
        }
        // The default implementation calls stopSelf immediately. Keep this instance until cleanup finishes.
    }

    private suspend fun finishVpnTeardown(): GeoSession? = withLifecycle {
        val session = geoSession
        closeVpnTunnelFd()
        disableKillSwitch()
        session
    }

    private suspend fun <T> withLifecycle(action: suspend () -> T): T =
        withContext(Dispatchers.IO) { lifecycleMutex.withLock { action() } }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (userActivatedShutdown) {
            // A start that lands before this instance is destroyed reaches it, not a new one.
            // Ignoring it left the service started but never registered, so every later start
            // timed out until the process died.
            if (intent == null) return START_NOT_STICKY
            log.d { "VpnService started again after shutdown, reviving" }
            userActivatedShutdown = false
            isClosing = false
        }
        if (isClosing) return START_NOT_STICKY
        serviceManager.set(this)

        serviceScope.launch { serviceManager.getCompanionService() }

        // Process death restore is owned by VpnCompanionService (the FGS)
        if (intent == null) {
            return START_NOT_STICKY
        }

        val isUserLaunch = intent.getBooleanExtra(getUserLaunchExtraKey(this), false)

        val platformSaysAlwaysOn =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                isAlwaysOn
            } else {
                false
            }

        val isAlwaysOnTrigger =
            !isUserLaunch && (intent.action == SERVICE_INTERFACE || platformSaysAlwaysOn)

        if (isAlwaysOnTrigger) {
            log.d { "VpnService started by system (Always-On trigger)" }
            RuntimeManager.alwaysOnCallback?.alwaysOnTriggered()
        }

        return START_NOT_STICKY
    }

    suspend fun shutdown() = withContext(NonCancellable) {
        isClosing = true
        finishVpnTeardown()
        withContext(Dispatchers.Main.immediate) {
            userActivatedShutdown = true
            stopSelf()
        }
    }

    private fun startHevBridge(target: HevBridgeTarget): Job {
        log.d { "Starting hev-socks5-tunnel bridge..." }
        val port = target.port
        return serviceScope.launch {
            TrafficStats.setThreadStatsTag(VpnRuntime.HEV_BRIDGE_TRAFFIC_TAG)
            try {
                repeat(60) { attempt ->
                    try {
                        java.net.Socket().use { socket ->
                            socket.connect(java.net.InetSocketAddress(LOCALHOST, port), 800)
                        }

                        log.d {
                            "SOCKS5 proxy is ready on port $port, starting HEV bridge (attempt ${attempt + 1})"
                        }

                        lifecycleMutex.withLock {
                            ensureActive()
                            if (isClosing || hevBridgeTarget !== target) return@launch
                            val vpnFd = checkNotNull(hevBridgeFd) { "No VPN interface fd available" }
                            check(routedHevConfig == null && legacyHevConfig == null) {
                                "HEV already owns a TUN"
                            }
                            val config = HevTunnelConfig(
                                port = port,
                                mtu = DEFAULT_MTU,
                                ipv4 = IPV4_INTERFACE_ADDRESS,
                                ipv6 = IPV6_INTERFACE_ADDRESS,
                                address = LOCALHOST,
                                username = LOCKDOWN_USERNAME,
                                password = target.password,
                            )
                            val file = TProxyService.createHevTunnelConfig(config, cacheDir)
                            if (!TProxyService.TProxyStartService(file.absolutePath, vpnFd.fd)) {
                                file.delete()
                                error("HEV bridge start failed")
                            }
                            legacyHevConfig = file
                            hevBridgeJob = null
                        }

                        log.d { "HEV bridge started successfully, exiting coroutine" }
                        return@launch // safe to exit as hev handles own threading internally
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (e: Exception) {
                        log.w(e) { "SOCKS5 connect failed (attempt ${attempt + 1})" }
                        if (attempt % 5 == 0) {
                            log.d { "SOCKS5 not ready yet, retrying..." }
                        }
                        delay(300.milliseconds)
                    }
                }
                log.e { "Timed out waiting for SOCKS5 proxy to be ready" }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (e: Exception) {
                log.e(e) { "Failed to start HEV bridge" }
            } finally {
                TrafficStats.clearThreadStatsTag()
            }
        }
    }

    private fun disableKillSwitch() {
        stopHevNative()
        hevBridgeTarget = null
        hevBridgeFd?.close()
        hevBridgeFd = null
        currentKillSwitchConfig = null
        isKillSwitchActive = false
        if (vpnTunFd == null) resetVpnNetwork()
    }

    suspend fun setKillSwitch(config: KillSwitchConfig?) = withLifecycle {
        if (config == null) return@withLifecycle disableKillSwitch()
        check(!isClosing) { "VPN service is closing" }
        check(geoSession == null && routedHevConfig == null) {
            "Stop routed VPN before enabling Lockdown"
        }

        if (hevBridgeFd != null && currentKillSwitchConfig == config) {
            log.d { "Kill Switch already active with identical config, skipping" }
            return@withLifecycle
        }

        val intent = provider.createVpnConfigurePendingIntent(this@VpnService)
        ensureVpnNetworkCallback()
        beginVpnNetworkAttempt()
        // Establish the replacement TUN first so a failed rebuild leaves the
        // existing session and hev intact. Android replaces the VPN session
        // on a successful establish, which invalidates the old fd.
        val newFd =
            Builder()
                .apply {
                    setSession(LOCKDOWN_SESSION_NAME)
                    setConfigureIntent(intent)
                    addAddress(IPV4_INTERFACE_ADDRESS, 32)
                    if (config.dualStack) addAddress(IPV6_INTERFACE_ADDRESS, 128)
                    if (config.allowedIps.isEmpty()) {
                        addRoute(IPV4_DEFAULT_ROUTE, 0)
                    } else {
                        config.allowedIps.forEach { net ->
                            log.d { "Adding allowedIp to kill switch: $net" }
                            val (address, prefix) = NetworkUtils.parseInetNetwork(net)
                            addRoute(address, prefix)
                        }
                    }
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        setMetered(config.metered)
                    }
                    addRoute(IPV6_DEFAULT_ROUTE, 0)
                    setMtu(DEFAULT_MTU)
                    addDnsServer(TunnelDnsConfig.FAKE_DNS_V4)
                    if (config.dualStack) addDnsServer(TunnelDnsConfig.FAKE_DNS_V6)
                }
                .establish() ?: throw IOException("Failed to establish kill switch TUN")

        awaitOurVpnNetwork()

        log.d {
            "Kill switch TUN replaced (dualStack=${config.dualStack}, metered=${config.metered}, " +
                "allowedIps=${config.allowedIps.size}); rebinding HEV to the new fd"
        }
        val oldFd = hevBridgeFd
        // HEV is bound to the previous VpnService fd. Stop the native bridge
        // so we can attach it to the new fd
        stopHevNative()
        oldFd?.close()
        hevBridgeFd = newFd
        isKillSwitchActive = true
        currentKillSwitchConfig = config
        rebindHevSocks5Bridge()
    }

    override suspend fun createTunInterface(
        tunnel: Tunnel,
        config: Config,
        fakeDns: Boolean,
        extraRoutes: List<String>,
        geoRouting: Boolean,
    ) = withLifecycle {
        check(!isClosing) { "VPN service is closing" }
        check(routedHevConfig == null && geoSession == null) { "The previous Geo Routing runtime is still owned" }
        if (geoRouting) GeoDatTransport.begin(this)
        ensureVpnNetworkCallback()
        beginVpnNetworkAttempt()
        val intent = provider.createVpnConfigurePendingIntent(this)
        vpnTunFd?.close()
        vpnTunFd = null
        vpnTunFd =
            Builder()
                .apply {
                    setSession(tunnel.name)
                    setConfigureIntent(intent)
                    setMtu(config.`interface`.mtu ?: DEFAULT_MTU)
                    setBlocking(!geoRouting)
                    setUnderlyingNetworks(null)

                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        setMetered(tunnel.isMetered)
                    }

                    config.`interface`.includedApplications?.forEach { addAllowedApplication(it) }
                    config.`interface`.excludedApplications?.forEach {
                        addDisallowedApplication(it)
                    }

                    var hasIpv4 = false
                    var hasIpv6 = false
                    var sawDefaultRoute = false

                    config.`interface`.address
                        ?.split(",")
                        ?.map { it.trim() }
                        ?.filter { it.isNotEmpty() }
                        ?.forEach { rawAddress ->
                            val net = NetworkUtils.parseInetNetwork(rawAddress)
                            addAddress(net.hostAddress, net.prefixLength)
                            if (net.isIpv4) hasIpv4 = true else hasIpv6 = true
                        }

                    // Parse peer routes, plus a multihop entry's
                    val peerRoutes =
                        config.peers.flatMap { peer ->
                            peer.allowedIPs?.split(",").orEmpty().map { it.trim() }
                        }
                    (peerRoutes + extraRoutes)
                        .filter { it.isNotEmpty() }
                        .distinct()
                        .forEach { entry ->
                            val net = NetworkUtils.parseInetNetwork(entry)
                            addRoute(net.hostAddress, net.prefixLength)
                            if (net.prefixLength == 0) sawDefaultRoute = true
                            if (net.isIpv4) hasIpv4 = true else hasIpv6 = true
                        }

                    // "Kill-switch" semantics (mirrors wireguard-android)
                    val isKillSwitchRouting = sawDefaultRoute && config.peers.size == 1

                    if (!isKillSwitchRouting) {
                        allowFamily(OsConstants.AF_INET)
                        allowFamily(OsConstants.AF_INET6)
                    }

                    // Always add routes for fakeDNS to support split tunnels
                    if (fakeDns) {
                        if (hasIpv4) {
                            addDnsServer(TunnelDnsConfig.FAKE_DNS_V4)
                            addRoute(TunnelDnsConfig.FAKE_DNS_V4, 32)
                        }
                        if (hasIpv6) {
                            addDnsServer(TunnelDnsConfig.FAKE_DNS_V6)
                            addRoute(TunnelDnsConfig.FAKE_DNS_V6, 128)
                        }
                    }

                    // Only add DNS servers whose family is supported
                    config.`interface`.dns?.let { rawDns ->
                        val dnsConfig = NetworkUtils.parseDns(rawDns)
                        if (!fakeDns)
                            dnsConfig.dnsServers.forEach { dnsServer ->
                                val isIpv6 = ':' in dnsServer
                                if ((isIpv6 && hasIpv6) || (!isIpv6 && hasIpv4)) {
                                    addDnsServer(dnsServer)
                                } else {
                                    log.w {
                                        "Dropped DNS server $dnsServer: IP family not allowed by interface/routes"
                                    }
                                }
                            }
                        dnsConfig.searchDomains.forEach { addSearchDomain(it) }
                    }
                }
                .establish()
        if (!geoRouting) GeoDatTransport.end(this)
        awaitOurVpnNetwork()
    }

    // The VPN Network (for getNetworkHandle()) is published async, and a split-tunnel VPN is never
    // the default network. The request below only requires TRANSPORT_VPN. On Android 12+ it also
    // includes networks
    // that do not apply to this UID. Below that there is no public API for the UID scope, so
    // allNetworks is polled instead. Those OEMs also drop the callback.
    // onAvailable soft-checks owner UID (see isLikelyOurs) to avoid binding to a different
    // VPN, and skips staleVpnNetwork from beginVpnNetworkAttempt.
    private fun ensureVpnNetworkCallback() = synchronized(vpnNetworkLock) {
        if (vpnNetworkCallback != null || isClosing) return@synchronized
        val cm = getSystemService(ConnectivityManager::class.java) ?: return@synchronized
        val cb =
            object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    considerVpnNetwork(network, "callback", callback = this)
                }

                override fun onCapabilitiesChanged(
                    network: Network,
                    networkCapabilities: NetworkCapabilities,
                ) {
                    considerVpnNetwork(network, "callback", callback = this)
                }

                override fun onLost(network: Network) {
                    synchronized(vpnNetworkLock) {
                        if (vpnNetworkCallback !== this) return
                        if (ourVpnNetwork != network) return
                        ourVpnNetwork = null
                        UnderlayDnsBridge.setVpnNetwork(null)
                        log.d { "VPN network lost" }
                    }
                }
            }
        val handler = Handler(Looper.getMainLooper())
        try {
            cm.registerNetworkCallback(vpnNetworkRequest(), cb, handler)
        } catch (e: SecurityException) {
            // setIncludeOtherUidNetworks is rejected on some builds. The allNetworks poll
            // still covers a split tunnel the narrower request cannot see.
            log.w(e) { "VPN network callback rejected; retrying without other UID networks" }
            cm.registerNetworkCallback(
                NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
                    .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build(),
                cb,
                handler,
            )
        }
        vpnNetworkCallback = cb
    }

    // Only TRANSPORT_VPN is required. Default capabilities hide a split tunnel that is not
    // INTERNET, TRUSTED, or NOT_RESTRICTED. clearCapabilities() is public on Android 12+.
    // Older releases only expose removeCapability for the defaults Builder() installs.
    private fun vpnNetworkRequest(): NetworkRequest {
        val builder = NetworkRequest.Builder()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            builder.clearCapabilities()
            builder.addTransportType(NetworkCapabilities.TRANSPORT_VPN)
            runCatching { builder.setIncludeOtherUidNetworks(true) }
                .onFailure { e -> log.w(e) { "VPN request cannot include other UID networks" } }
        } else {
            builder
                .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_TRUSTED)
        }
        return builder.build()
    }

    private fun considerVpnNetwork(
        network: Network,
        source: String,
        callback: ConnectivityManager.NetworkCallback? = null,
        generation: Int = vpnAttemptGeneration,
    ) {
        synchronized(vpnNetworkLock) {
            if (isClosing || vpnNetworkCallback == null || generation != vpnAttemptGeneration) return
            if (callback != null && callback !== vpnNetworkCallback) return
            if (network == staleVpnNetwork) return
            if (!isLikelyOurs(network)) return
            val handle = vpnNetworkHandle(network)
            if (handle == 0L) return
            if (ourVpnNetwork == network) return
            applyVpnNetwork(network, handle, source)
            val pending = vpnNetworkDeferred
            if (pending != null && !pending.isCompleted) pending.complete(network)
        }
    }

    private fun isLikelyOurs(network: Network): Boolean {
        // getOwnerUid() is API 30+ so older devices accept any TRANSPORT_VPN.
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return true
        val cm = getSystemService(ConnectivityManager::class.java) ?: return true
        val ownerUid = cm.getNetworkCapabilities(network)?.ownerUid ?: return true
        // <=0 is redacted/unavailable on many OEMs/API levels, not a confirmed foreign owner.
        if (ownerUid <= 0) return true
        return ownerUid == Process.myUid()
    }

    // Skip the network beginVpnNetworkAttempt just invalidated. A reconnect can briefly list
    // both the old and new VPN here, and nothing else distinguishes them.
    @Suppress("DEPRECATION")
    private fun findOurVpnNetwork(): Network? {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return null
        return cm.allNetworks.firstOrNull { network ->
            if (network == staleVpnNetwork) return@firstOrNull false
            val caps = cm.getNetworkCapabilities(network) ?: return@firstOrNull false
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                isLikelyOurs(network) &&
                vpnNetworkHandle(network) != 0L
        }
    }

    private fun vpnNetworkHandle(network: Network): Long {
        return try {
            network.networkHandle
        } catch (e: Throwable) {
            if (!loggedHandleFailure) {
                loggedHandleFailure = true
                log.w(e) { "getNetworkHandle failed" }
            }
            0L
        }
    }

    private fun unregisterVpnNetworkCallback() = synchronized(vpnNetworkLock) {
        stopVpnNetworkPoll()
        vpnNetworkCallback?.let { cb ->
            try {
                getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
            } catch (_: Exception) {}
        }
        vpnNetworkCallback = null
        ourVpnNetwork = null
        staleVpnNetwork = null
        UnderlayDnsBridge.setVpnNetwork(null)
    }

    private fun applyVpnNetwork(network: Network, handle: Long, source: String) {
        ourVpnNetwork = network
        UnderlayDnsBridge.setVpnNetwork(network)
        log.d { "VPN network handle=$handle ($source)" }
    }

    // Call before a new establish() (fresh tunnel, switch, or KS TUN replace). Clears the handle
    // and remembers it as staleVpnNetwork so a late event for the old network can't complete
    // this attempt's deferred.
    private fun beginVpnNetworkAttempt() = synchronized(vpnNetworkLock) {
        stopVpnNetworkPoll()
        vpnAttemptGeneration++
        loggedHandleFailure = false
        staleVpnNetwork = ourVpnNetwork
        ourVpnNetwork = null
        UnderlayDnsBridge.setVpnNetwork(null)
        vpnNetworkDeferred = CompletableDeferred()
    }

    private suspend fun awaitOurVpnNetwork() {
        val pending = vpnNetworkDeferred ?: return
        val generation = vpnAttemptGeneration
        startVpnNetworkPoll(generation)
        val network = withTimeoutOrNull(3.seconds) { pending.await() }
        if (network == null) {
            log.w { "VPN network not published within 3s; DNS stays black-holed until it is" }
        }
    }

    private fun startVpnNetworkPoll(generation: Int) {
        val job = serviceScope.launch {
            var elapsed = 0
            while (isActive && generation == vpnAttemptGeneration && ourVpnNetwork == null) {
                findOurVpnNetwork()?.let { considerVpnNetwork(it, "allNetworks", generation = generation) }
                if (ourVpnNetwork != null || generation != vpnAttemptGeneration) return@launch
                val step =
                    when {
                        elapsed < 3_000 -> 150
                        elapsed < 20_000 -> 500
                        else -> 2_000
                    }
                delay(step.milliseconds)
                elapsed += step
                if (elapsed >= 60_000) {
                    log.w { "VPN network still missing after ${elapsed}ms; DNS stays black-holed" }
                    return@launch
                }
            }
        }
        synchronized(vpnNetworkLock) {
            if (generation != vpnAttemptGeneration) {
                job.cancel()
                return
            }
            vpnNetworkPollJob?.cancel()
            vpnNetworkPollJob = job
        }
    }

    private fun stopVpnNetworkPoll() = synchronized(vpnNetworkLock) {
        vpnNetworkPollJob?.cancel()
        vpnNetworkPollJob = null
    }

    private fun resetVpnNetwork() = synchronized(vpnNetworkLock) {
        stopVpnNetworkPoll()
        vpnAttemptGeneration++
        ourVpnNetwork = null
        UnderlayDnsBridge.setVpnNetwork(null)
    }

    override suspend fun detachVpnTunnelFd(): Int? = withLifecycle {
        check(!isClosing) { "VPN service is closing" }
        vpnTunFd?.dup()?.detachFd()
    }

    private fun closeVpnTunnelFd() {
        stopRoutedHevLocked()
        try {
            vpnTunFd?.close()
        } catch (e: Exception) {
            log.e(throwable = e) { "Failed to close VPN fd" }
        }
        vpnTunFd = null
        GeoDatTransport.end(this)
        if (hevBridgeFd == null) resetVpnNetwork()
    }

    override suspend fun startHevSocks5Bridge(port: Int, password: String) = withLifecycle {
        check(!isClosing) { "VPN service is closing" }
        val target = HevBridgeTarget(port, password)
        if (hevBridgeTarget == target && (legacyHevConfig != null || hevBridgeJob?.isActive == true)) {
            return@withLifecycle
        }
        stopHevNative()
        hevBridgeTarget = target
        hevBridgeJob = startHevBridge(target)
    }

    override suspend fun stopHevSocks5Bridge() = withContext(NonCancellable) {
        withLifecycle {
            stopHevNative()
            hevBridgeTarget = null
        }
    }

    // Stop HEV without dropping the SOCKS target so a Lockdown TUN replacement can reattach.
    private fun stopHevNative() {
        hevBridgeJob?.cancel()
        hevBridgeJob = null
        val file = legacyHevConfig ?: return
        check(TProxyService.TProxyStopService()) { "Lockdown HEV worker did not stop" }
        file.delete()
        legacyHevConfig = null
    }

    private fun rebindHevSocks5Bridge() {
        val target = hevBridgeTarget ?: return
        hevBridgeJob = startHevBridge(target)
    }

    private fun routingAllowed(): Boolean =
        !isClosing && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            !isAlwaysOn && !isLockdownEnabled && !isKillSwitchActive

    override fun requireRoutedVpn() {
        check(routingAllowed()) { "Routed VPN requires Android 10+ with Always-on and Lockdown off" }
    }

    override suspend fun startRoutedHev(port: Int, password: String, mtu: Int?, udpSourceLease: Boolean) =
        withLifecycle { startRoutedHevLocked(port, password, mtu, udpSourceLease) }

    private fun startRoutedHevLocked(port: Int, password: String, mtu: Int?, udpSourceLease: Boolean) {
        requireRoutedVpn()
        val fd = checkNotNull(vpnTunFd) { "Routed VPN has no TUN" }
        check(routedHevConfig == null && hevBridgeTarget == null) { "HEV already owns a TUN" }
        val config = HevTunnelConfig(
            port = port,
            mtu = mtu ?: DEFAULT_MTU,
            ipv4 = IPV4_INTERFACE_ADDRESS,
            ipv6 = IPV6_INTERFACE_ADDRESS,
            address = LOCALHOST,
            username = LOCKDOWN_USERNAME,
            password = password,
            udpSourceLease = udpSourceLease,
        )
        val configFile = TProxyService.createHevTunnelConfig(config, cacheDir)
        routedHevConfig = configFile
        routedBridgeActive = true
        try {
            check(TProxyService.TProxyStartService(configFile.absolutePath, fd.fd)) {
                "Routed HEV worker start failed"
            }
        } catch (t: Throwable) {
            routedBridgeActive = false
            routedHevConfig = null
            configFile.delete()
            throw t
        }
    }

    private fun geoRoutingEnvironment(config: Config, network: GeoNetwork): ByteArray {
        val cm = checkNotNull(getSystemService(ConnectivityManager::class.java))
        val vpn = network.vpn
        val captured = checkNotNull(cm.getLinkProperties(vpn)) { "VPN routes are unavailable" }
            .routes.map { it.destination.toString() }.distinct()
        val peer = config.peers.single()
        return buildJsonObject {
            put("assetsDir", File(noBackupFilesDir, "geo-routing-dat").absolutePath)
            put("managedAssetsDir", File(noBackupFilesDir, "geo-routing-dat-manager/versions").absolutePath)
            put("stateDir", noBackupFilesDir.absolutePath)
            put("networkHandle", network.handle)
            put("networkGeneration", network.generation)
            putJsonArray("captured") { captured.forEach { add(it) } }
            putJsonArray("allowedIPs") { prefixList(peer.allowedIPs).forEach { add(it) } }
            putJsonArray("tunnelAddresses") {
                prefixList(config.`interface`.address).forEach { add(it) }
            }
            putJsonArray("peerEndpoints") { add(checkNotNull(peer.endpoint).trim()) }
            putJsonArray("conflicts") { network.conflicts.forEach { add(it) } }
            putJsonArray("nat64") { network.nat64?.let { add(it) } }
        }.toString().encodeToByteArray()
    }

    private fun prefixList(value: String?): List<String> =
        value.orEmpty().split(",").filter { it.isNotBlank() }.map {
            val (address, prefix) = NetworkUtils.parseInetNetwork(it)
            "$address/$prefix"
        }

    private data class GeoNetwork(
        val vpn: Network,
        val handle: Long,
        val generation: Long,
        val conflicts: List<String>,
        val nat64: String?,
        val routes: List<String>,
        val dns: List<String>,
        val privateDns: Pair<Boolean, String?>,
    )

    private class GeoSession(val handle: Int, val config: Config, var lease: GeoRoutingLease?) {
        var recover = true
        var attemptedNetwork: GeoNetwork? = null
        var candidateNetwork: GeoNetwork? = null
        var candidateSince = 0L
        var nextStats = 0L
    }

    private fun currentGeoNetwork(): GeoNetwork? {
        val vpn = ourVpnNetwork ?: return null
        val (network, generation) = UnderlayDnsBridge.underlaySnapshot()
        val physical = network ?: return null
        val cm = getSystemService(ConnectivityManager::class.java) ?: return null
        val caps = cm.getNetworkCapabilities(physical) ?: return null
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED)) return null
        val link = cm.getLinkProperties(physical) ?: return null
        val conflicts =
            link.linkAddresses.map { address ->
                "${address.address.hostAddress?.substringBefore('%')}/${address.prefixLength}"
            } + link.routes.filterNot { it.isDefaultRoute }.map { it.destination.toString() }
        val nat64 = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            link.nat64Prefix?.toString()
        } else null
        return GeoNetwork(
            vpn, physical.networkHandle, generation, conflicts.distinct().sorted(), nat64,
            link.routes.map { it.toString() }.sorted(),
            link.dnsServers.mapNotNull { it.hostAddress },
            link.isPrivateDnsActive to link.privateDnsServerName,
        )
    }

    override suspend fun startGeoRouting(
        handle: Int,
        config: Config,
        lease: GeoRoutingLease?,
        ensureStartActive: () -> Unit,
    ) = withLifecycle {
        requireRoutedVpn()
        check(vpnTunFd != null && geoSession == null && routedHevConfig == null) {
            "Geo Routing requires an unowned TUN"
        }
        val session = GeoSession(handle, config, lease)
        geoSession = session
        val network = currentGeoNetwork()
        if (network != null && ourVpnNetwork != null) {
            try {
                openGeoIngress(session, network, ensureStartActive)
            } catch (failure: Exception) {
                ensureStartActive()
                // If this topology is still current, report the initial configuration error.
                if (network == currentGeoNetwork() || !routingAllowed()) throw failure
                lease?.updateState(GeoRoutingState.Reconnecting)
            }
        } else {
            lease?.updateState(GeoRoutingState.WaitingForNetwork)
        }
        ensureStartActive()
        geoWatch = serviceScope.launch {
            val checkActive = { coroutineContext.ensureActive() }
            while (isActive) {
                lifecycleMutex.withLock { tickGeoRouting(session, checkActive) }
                delay(200.milliseconds)
            }
        }
    }

    internal suspend fun applyGeoRoutingProfile(handle: Int, profile: String, lease: GeoRoutingLease?) =
        withLifecycle {
            requireRoutedVpn()
            val session = checkNotNull(geoSession?.takeIf { it.handle == handle && vpnTunFd != null }) {
                "Geo Routing capture is unavailable"
            }
            // Keep the Android TUN capturing. An interrupted or failed replacement leaves it blocked.
            session.recover = false
            session.lease?.updateState(GeoRoutingState.Reconnecting)
            try {
                closeGeoIngress(handle)
                requireRoutedVpn()
                check(ProxyBackend.replaceGeoRoutingProfile(handle, profile.encodeToByteArray())) {
                    "Geo Routing rejected the new profile"
                }
                session.lease = lease
                session.attemptedNetwork = null
                session.candidateNetwork = null
                session.recover = true
                lease?.updateState(GeoRoutingState.Reconnecting)
            } catch (failure: Exception) {
                session.lease?.updateState(GeoRoutingState.Blocked)
                throw failure
            }
        }

    private fun openGeoIngress(session: GeoSession, network: GeoNetwork, ensureActive: () -> Unit) {
        session.attemptedNetwork = network
        val handle = session.handle
        val password = UUID.randomUUID().toString()
        ensureActive()
        try {
            val port = ProxyBackend.prepareGeoRouting(handle, geoRoutingEnvironment(session.config, network), password)
            check(port > 0) { "Geo Routing rejected the current network or runtime configuration" }
            ensureActive()
            check(routingAllowed() && network == currentGeoNetwork()) { "Geo Routing network changed during start" }
            discardCapturedPackets(ensureActive)
            check(routingAllowed() && network == currentGeoNetwork()) { "Geo Routing network changed while draining TUN" }
            geoNetwork = network
            startRoutedHevLocked(port, password, session.config.`interface`.mtu, udpSourceLease = true)
            ensureActive()
            check(routedUnderlayIsCurrent() && TProxyService.TProxyIsRunning()) {
                "Geo Routing network or HEV changed during start"
            }
            check(ProxyBackend.activateGeoRouting(handle)) { "Geo Routing native ingress is unavailable" }
            check(routedUnderlayIsCurrent()) { "Geo Routing network changed during activation" }
            GeoDatTransport.activate(this, port, password)
            session.lease?.markActive()
            log.i { "Geo Routing ingress armed for Android TUN, generation ${network.generation}" }
        } catch (failure: Throwable) {
            closeGeoIngress(handle)
            throw failure
        }
    }

    private fun discardCapturedPackets(ensureActive: () -> Unit) {
        val fd = checkNotNull(vpnTunFd).fileDescriptor
        val packet = ByteArray(65_535)
        // The dormant TUN still captures packets. Drop its backlog before the
        // new worker starts so it cannot replay traffic from the blocked period.
        repeat(2_048) {
            ensureActive()
            try {
                check(Os.read(fd, packet, 0, packet.size) > 0) { "Geo Routing TUN closed while draining" }
            } catch (failure: ErrnoException) {
                if (failure.errno == OsConstants.EAGAIN) return
                if (failure.errno != OsConstants.EINTR) throw failure
            }
        }
        error("Geo Routing TUN backlog did not drain")
    }

    private fun tickGeoRouting(session: GeoSession, ensureActive: () -> Unit) {
        ensureActive()
        if (isClosing || geoSession !== session || !session.recover || vpnTunFd == null) return
        val network = currentGeoNetwork()
        if (routedBridgeActive) {
            if (routingAllowed() && ourVpnNetwork != null &&
                network == geoNetwork && TProxyService.TProxyIsRunning()) {
                val now = SystemClock.elapsedRealtime()
                if (now >= session.nextStats) {
                    updateFakeIPWarning(session.handle)
                    session.nextStats = now + 5_000
                }
                return
            }
            try {
                closeGeoIngress(session.handle)
            } catch (failure: Exception) {
                session.recover = false
                session.lease?.updateState(GeoRoutingState.Blocked)
                log.w(failure) { "Geo Routing ingress shutdown failed; Android TUN remains blocked" }
                return
            }
            session.candidateNetwork = null
            log.w { "Geo Routing ingress suspended; Android TUN remains open" }
        }

        // A loss clears the attempted topology even if Android later reuses the same Network.
        if (!routingAllowed()) {
            session.lease?.updateState(GeoRoutingState.Blocked)
            return
        }
        if (network == null || ourVpnNetwork == null) {
            session.attemptedNetwork = null
            session.candidateNetwork = null
            session.lease?.updateState(GeoRoutingState.WaitingForNetwork)
            return
        }
        if (network == session.attemptedNetwork) {
            session.lease?.updateState(GeoRoutingState.Blocked)
            return
        }
        session.lease?.updateState(GeoRoutingState.Reconnecting)
        val now = SystemClock.elapsedRealtime()
        if (network != session.candidateNetwork) {
            session.candidateNetwork = network
            session.candidateSince = now
            return
        }
        if (now - session.candidateSince < GEO_NETWORK_SETTLE_MILLIS) return
        try {
            openGeoIngress(session, network, ensureActive)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            session.lease?.updateState(GeoRoutingState.Blocked)
            log.w(failure) { "Geo Routing recovery failed; Android TUN remains blocked" }
        }
    }

    private fun updateFakeIPWarning(handle: Int) {
        val raw = ProxyBackend.geoFakeIPStats(handle) ?: return
        val snapshot = Json.parseToJsonElement(raw) as JsonObject
        setFakeIPWarning(fakeIPWarningFor(snapshot["IPv4"]), fakeIPWarningFor(snapshot["IPv6"]))
    }

    private fun fakeIPWarningFor(family: JsonElement?): FakeIPWarning? {
        val status = family as? JsonObject ?: return null
        fun has(key: String) = (status[key] as? JsonPrimitive)?.booleanOrNull == true
        return when {
            has("Exhausted") -> FakeIPWarning.Exhausted
            has("CatalogFull") -> FakeIPWarning.CatalogFull
            has("LowSpace") -> FakeIPWarning.LowSpace
            else -> null
        }
    }

    private fun setFakeIPWarning(ipv4: FakeIPWarning?, ipv6: FakeIPWarning?) {
        val updated = Pair(ipv4, ipv6)
        if (updated != fakeIPWarning) {
            fakeIPWarning = updated
            provider.onFakeIPWarning(ipv4, ipv6)
        }
    }

    override fun isCapturingGeoFailure(): Boolean = vpnTunFd != null

    override suspend fun stopRoutedHev() = withContext(NonCancellable) {
        withLifecycle { stopRoutedHevLocked() }
    }

    private fun stopRoutedHevLocked() {
        geoWatch?.cancel()
        geoWatch = null
        val session = geoSession
        closeGeoIngress(session?.handle)
        geoSession = null
    }

    private fun closeGeoIngress(handle: Int?) {
        GeoDatTransport.pause(this)
        routedBridgeActive = false
        geoNetwork = null
        setFakeIPWarning(null, null)
        try {
            if (handle != null) ProxyBackend.suspendGeoRouting(handle)
        } finally {
            routedHevConfig?.let { file ->
                val started = SystemClock.elapsedRealtime()
                try {
                    check(stopRoutedHevWorker()) { "Routed HEV worker did not stop" }
                } finally {
                    log.i { "Routed HEV stop waited ${SystemClock.elapsedRealtime() - started} ms" }
                }
                file.delete()
                routedHevConfig = null
            }
        }
    }

    private fun routedUnderlayIsCurrent(): Boolean =
        routedBridgeActive && routingAllowed() && geoNetwork?.let { it == currentGeoNetwork() } == true

    override fun allowRoutedUnderlay(): Int = if (routedUnderlayIsCurrent()) 1 else 0

    override fun protectRouted(fd: Int): Int {
        if (!routedBridgeActive || !routingAllowed()) return 0
        if (geoNetwork != null && !routedUnderlayIsCurrent()) return 0
        val underlay = UnderlayDnsBridge.currentUnderlayNetwork() ?: return 0
        return try {
            val cm = getSystemService(ConnectivityManager::class.java)
            val caps = cm?.getNetworkCapabilities(underlay) ?: return 0
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) return 0
            ParcelFileDescriptor.fromFd(fd).use { underlay.bindSocket(it.fileDescriptor) }
            if (routedBridgeActive && routingAllowed() && underlay == UnderlayDnsBridge.currentUnderlayNetwork() &&
                (geoNetwork == null || routedUnderlayIsCurrent())) {
                bypass(fd)
            } else 0
        } catch (_: Exception) {
            0
        }
    }

    override fun bypass(fd: Int): Int {
        return try {
            if (protect(fd)) 1 else 0
        } catch (e: Exception) {
            log.e(e) { "Failed to protect/bypass fd=$fd" }
            0
        }
    }

    companion object {

        private fun getUserLaunchExtraKey(context: Context): String {
            return "${context.packageName}.EXTRA_IS_USER_LAUNCH"
        }

        @JvmStatic
        fun start(context: Context, serviceClass: Class<out VpnService>) {
            val intent =
                Intent(context, serviceClass).apply {
                    action = SERVICE_INTERFACE
                    putExtra(getUserLaunchExtraKey(context), true)
                }
            context.startService(intent)
        }

        private data class HevBridgeTarget(val port: Int, val password: String)

        private const val GEO_NETWORK_SETTLE_MILLIS = 700L
        private const val LOCKDOWN_SESSION_NAME = "Lockdown"
        private const val LOCALHOST = "127.0.0.1"
        private const val IPV4_INTERFACE_ADDRESS = "10.0.0.1"
        private const val IPV6_INTERFACE_ADDRESS = "2001:db8::1"
        const val LOCKDOWN_USERNAME = "local"
        private const val IPV4_DEFAULT_ROUTE = "0.0.0.0"
        private const val IPV6_DEFAULT_ROUTE = "::"
    }
}
