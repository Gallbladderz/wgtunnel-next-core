package proxy

/*
#include "vpn_jni.h"
*/
import "C"
import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	wireproxyawg "github.com/artem-russkikh/wireproxy-awg"
	"github.com/wgtunnel/backend/constants"
	"github.com/wgtunnel/backend/georuntime"
	handlepkg "github.com/wgtunnel/backend/handle"
	"github.com/wgtunnel/backend/hop"
	"github.com/wgtunnel/backend/ipc"
	"github.com/wgtunnel/backend/log"
	"github.com/wgtunnel/backend/roaming"
	"github.com/wgtunnel/backend/routing"
	"github.com/wgtunnel/backend/statusnotify"
	"github.com/wgtunnel/backend/tunwrap"
	tundns "github.com/wgtunnel/backend/tunwrap/dns"
	"github.com/wgtunnel/backend/util"
)

const tag = "ProxyBackend"

var (
	cancelFuncs          map[int32]context.CancelFunc
	virtualTunnelHandles map[int32]*wireproxyawg.VirtualTun
	tunnelMu             sync.RWMutex
	geoSessions          = make(map[int32]*geoTunnel)
)

type geoTunnel struct {
	// Service calls are serialized with HEV start/stop. The mutex also makes
	// native device teardown wait for preparation and cancel publication.
	mu        sync.Mutex
	closed    bool
	session   atomic.Pointer[georuntime.Session]
	transport atomic.Int32
	config    georuntime.Config
	dns       *tundns.TunnelDNSConfig
	dial      routing.DialFunc
}

func init() {
	virtualTunnelHandles = make(map[int32]*wireproxyawg.VirtualTun)
	cancelFuncs = make(map[int32]context.CancelFunc)
}

// startProxy uses an already allocated handle so Kotlin can map status before start.
// On failure the handle stays reserved — the caller must release it.
// On success ownership transfers to the tunnel map and turnProxyTunnelOff releases it.
//
//export startProxy
func startProxy(handle int32, ifName string, config string, uapiPath string, bypass int32, dnsConfig string, outerConfig string, rules string, password string, geoConfig string) int32 {
	if handle < 0 || !handlepkg.IsReserved(handle) {
		log.Error(tag, "startProxy: invalid/unreserved handle %d", handle)
		return -1
	}

	geo := geoConfig != ""
	var routed *geoTunnel
	if geo {
		if !routedPlatform || bypass != 1 || outerConfig != "" || rules != "" || password != "" {
			return -1
		}
		cfg, err := georuntime.DecodeConfig([]byte(geoConfig))
		if err != nil {
			log.Error(tag, "Geo Routing configuration rejected: %v", err)
			return -1
		}
		dns, err := tundns.ParseTunnelDNSConfig(strings.Clone(dnsConfig))
		if err != nil {
			log.Error(tag, "Geo Routing DNS configuration rejected: %v", err)
			return -1
		}
		routed = &geoTunnel{config: cfg, dns: dns}
		routed.transport.Store(-1)
		config = strings.Clone(config)
		ifName = strings.Clone(ifName)
	}

	var router routing.CIDRRouter
	if password != "" && !geo {
		if bypass != 1 || outerConfig != "" || !routedPlatform {
			return -1
		}
		var err error
		// The JNI bridge releases its UTF strings when startProxy returns.
		router, err = routing.ParseRules(strings.Clone(rules))
		if err != nil {
			log.Error(tag, "Invalid routing configuration: %v", err)
			return -1
		}
	}

	conf, err := wireproxyawg.ParseConfigString(config)
	if err != nil {
		log.Error(tag, "Invalid config file: %v", err)
		return -1
	}

	if geo && len(conf.Routines) != 0 {
		return -1
	}
	outer, innerBind, err := hop.StartOuterIfSet(outerConfig, bypass == 1)
	if err != nil {
		log.Error(tag, "outer hop: %v", err)
		return -1
	}
	if outer != nil {
		hop.PermitUnderlayPeers(outerConfig)
	}
	outerAttached := false
	defer func() {
		if outer != nil && !outerAttached {
			outer.Close()
		}
	}()
	hop.AdjustInnerMTU(conf.Device, outer)

	setting, err := wireproxyawg.CreateIPCRequest(conf.Device, false)
	if err != nil {
		log.Error(tag, "Create IPC request failed")
		return -1
	}

	tun, tnet, err := netstack.CreateNetTUN(
		setting.DeviceAddr,
		setting.DNS,
		setting.MTU,
	)
	if err != nil {
		log.Error(tag, "Create TUN failed")
		return -1
	}

	wrapperDNS := dnsConfig
	if geo {
		wrapperDNS = ""
	}
	deviceTUN, err := tunwrap.MaybeWrapTUNDial(tun, wrapperDNS, tnet.DialContext)
	if err != nil {
		log.Error(tag, "DNS wrap: %v", err)
		_ = tun.Close()
		return -1
	}

	tunName, err := tun.Name()
	if err != nil {
		log.Error(tag, "Failed to get TUN name: %v", err)
		_ = deviceTUN.Close()
		return -1
	}

	statusCB := func(code device.StatusCode) {
		if routed != nil {
			routed.transport.Store(int32(code))
			session := routed.session.Load()
			if session == nil || session.State() != georuntime.Ready {
				return
			}
		}
		statusnotify.Report(handle, int32(code))
	}

	tunDevice := device.NewDevice(
		deviceTUN,
		innerBind,
		log.WithTag("ProxyTun/"+ifName).DeviceLogger(),
		statusCB,
	)

	roaming.ApplyRoaming(tunDevice)

	if err = tunDevice.IpcSet(setting.IpcRequest); err != nil {
		log.Error(tag, "Ipc setting failed")
		tunDevice.Close()
		return -1
	}

	var uapi net.Listener
	if !geo {
		uapi, err = ipc.SetupIPC(tunName, uapiPath)
	}
	if err != nil {
		log.Error(tag, "SetupIPC: %v", err)
	} else if uapi != nil {
		go func() {
			for {
				connection, err := uapi.Accept()
				if err != nil {
					return
				}
				go tunDevice.IpcHandle(connection)
			}
		}()
	}

	if err = tunDevice.Up(); err != nil {
		log.Error(tag, "Failed to bring up device")

		if uapi != nil {
			uapi.Close()
		}
		tunDevice.Close()
		return -1
	}
	var bridge *routing.Bridge
	if routed != nil {
		routed.dial = tnet.DialContext
	}

	if password != "" {
		bridge, err = routing.StartBridge(routing.Dispatcher{
			Router:            router,
			VPN:               tnet.DialContext,
			Direct:            routedDirectDial,
			PreserveTunnelDNS: dnsConfig != "",
		}, strings.Clone(password))
		if err != nil {
			if uapi != nil {
				_ = uapi.Close()
			}
			tunDevice.Close()
			return -1
		}
	}

	util.KickHandshakes(tunDevice, conf.Device.Peers, tag)
	// Without a hop this device owns OS sockets, with one it sends through the outer netstack
	role := util.RoleDirect
	if outer != nil {
		role = util.RoleInner
	}
	util.RegisterDevice(tunDevice, role)

	virtualTun := &wireproxyawg.VirtualTun{
		Tnet:           tnet,
		Dev:            tunDevice,
		Logger:         log.WithTag("Proxy").DeviceLogger(),
		Uapi:           uapi,
		Conf:           conf.Device,
		PingRecord:     make(map[string]uint64),
		PingRecordLock: new(sync.Mutex),
	}

	tunnelCtx, tunnelCancel := context.WithCancel(context.Background())

	tunnelMu.Lock()
	virtualTunnelHandles[handle] = virtualTun
	if routed != nil {
		geoSessions[handle] = routed
	}
	cancelFuncs[handle] = func() {
		tunnelCancel()
		if bridge != nil {
			bridge.Close()
		}
		if routed != nil {
			routed.mu.Lock()
			routed.closed = true
			routed.closeSession()
			routed.mu.Unlock()
		}
	}
	tunnelMu.Unlock()

	for _, spawner := range conf.Routines {
		go func(s wireproxyawg.RoutineSpawner) {
			if err := s.SpawnRoutine(tunnelCtx, virtualTun); err != nil {
				log.Error(tag, "Routine failed: %v", err)
			}
		}(spawner)
	}

	log.Debug(tag, "Started proxy tunnel for handle %d", handle)
	hop.Attach(handle, outer)
	outerAttached = true
	if bridge != nil {
		return int32(bridge.Port())
	}
	return 0
}

func geoTunnelFor(handle int32) *geoTunnel {
	tunnelMu.RLock()
	defer tunnelMu.RUnlock()
	return geoSessions[handle]
}

//export replaceGeoRoutingProfile
func replaceGeoRoutingProfile(handle int32, profile string) int32 {
	current := geoTunnelFor(handle)
	if current == nil {
		return 0
	}
	cfg, err := georuntime.DecodeConfig([]byte(profile))
	if err != nil {
		log.Error(tag, "Geo Routing profile rejected: %v", err)
		return 0
	}
	current.mu.Lock()
	defer current.mu.Unlock()
	if current.closed {
		return 0
	}
	if current.closeSession() {
		statusnotify.Report(handle, 1)
	}
	current.config = cfg
	return 1
}

//export prepareGeoRouting
func prepareGeoRouting(handle int32, environment string, password string) int32 {
	current := geoTunnelFor(handle)
	if current == nil || password == "" {
		return -1
	}
	current.mu.Lock()
	defer current.mu.Unlock()
	if current.closed || current.session.Load() != nil {
		return -1
	}
	env, err := georuntime.DecodeEnvironment(current.config, []byte(environment))
	if err != nil {
		log.Error(tag, "Geo Routing environment rejected: %v", err)
		return -1
	}
	session, err := georuntime.Start(context.Background(), current.config, env, current.dns,
		geoPaths(current.dial, env.NetworkHandle), strings.Clone(password))
	if err != nil {
		log.Error(tag, "Geo Routing startup failed: %v", err)
		return -1
	}
	current.config.InitializeLedger = false
	current.session.Store(session)
	if session.RecoveredFakeIP() {
		log.Debug(tag, "Geo Routing recovered interrupted FakeIP state")
	}
	log.Debug(tag, "Geo Routing capturing: timings=%+v pool=%+v", session.Timings(), session.Stats())
	return int32(session.Port())
}

//export activateGeoRouting
func activateGeoRouting(handle int32) int32 {
	current := geoTunnelFor(handle)
	if current == nil {
		return 0
	}
	current.mu.Lock()
	defer current.mu.Unlock()
	if session := current.session.Load(); session != nil && session.Activate() {
		if code := current.transport.Load(); code >= 0 {
			statusnotify.Report(handle, code)
		}
		return 1
	}
	return 0
}

//export suspendGeoRouting
func suspendGeoRouting(handle int32) {
	current := geoTunnelFor(handle)
	if current == nil {
		return
	}
	current.mu.Lock()
	defer current.mu.Unlock()
	if !current.closed && current.closeSession() {
		statusnotify.Report(handle, 1)
	}
}

func (g *geoTunnel) closeSession() bool {
	session := g.session.Swap(nil)
	if session == nil {
		return false
	}
	session.Close()
	log.Debug(tag, "Geo Routing blocked: %+v", session.Stats())
	return true
}

//export geoFakeIPStats
func geoFakeIPStats(handle int32) *C.char {
	current := geoTunnelFor(handle)
	if current == nil {
		return nil
	}
	session := current.session.Load()
	if session == nil || session.State() != georuntime.Ready {
		return nil
	}
	// This fixed-size payload contains only counters and status flags.
	data, err := json.Marshal(session.Stats())
	if err != nil {
		return nil
	}
	return C.CString(string(data))
}

//export updateProxyTunnelPeers
func updateProxyTunnelPeers(tunnelHandle int32, settings string) int32 {
	tunnelMu.RLock()
	virtualTun, ok := virtualTunnelHandles[tunnelHandle]
	geo := geoSessions[tunnelHandle] != nil
	tunnelMu.RUnlock()
	if geo {
		log.Error(tag, "Geo Routing peer replacement requires a restart")
		return -1
	}
	if !ok {
		log.Error(tag, "Tunnel is not up")
		return -1
	}

	conf, err := wireproxyawg.ParseConfigString(settings)
	if err != nil {
		log.Error(tag, "Invalid config file: %v", err)
		return -1
	}

	ipcRequest, err := wireproxyawg.CreatePeerIPCRequest(conf.Device)
	if err != nil {
		log.Error(tag, "CreateIPCRequest: %v", err)
		return -1
	}

	err = virtualTun.Dev.IpcSet(ipcRequest.IpcRequest)
	if err != nil {
		log.Error(tag, "IpcSet: %v", err)
		return -1
	}
	// A new endpoint needs a new handshake. Some servers drop data from an address the
	// session didn't start on, so a keepalive there waits for the 2 minute rekey.
	util.ForceHandshakes(virtualTun.Dev, tag)

	log.Debug(tag, "Configuration updated successfully")
	return 0
}

//export getProxyConfig
func getProxyConfig(tunnelHandle int32) *C.char {
	tunnelMu.RLock()
	handle, ok := virtualTunnelHandles[tunnelHandle]
	tunnelMu.RUnlock()
	if !ok {
		log.Error(tag, "Tunnel is not up")
		return nil
	}
	settings, err := handle.Dev.IpcGet()
	if err != nil {
		log.Error(tag, "Failed to get device config: %v", err)
		return nil
	}
	return C.CString(settings)
}

//export turnProxyTunnelOff
func turnProxyTunnelOff(virtualTunnelHandle int32) {

	tunnelMu.Lock()

	virtualTun, ok := virtualTunnelHandles[virtualTunnelHandle]
	if !ok {
		tunnelMu.Unlock()

		log.Error(
			tag,
			"Tunnel handle %d not found",
			virtualTunnelHandle,
		)
		return
	}

	cancel := cancelFuncs[virtualTunnelHandle]

	delete(virtualTunnelHandles, virtualTunnelHandle)
	delete(geoSessions, virtualTunnelHandle)
	delete(cancelFuncs, virtualTunnelHandle)

	tunnelMu.Unlock()

	log.Debug(
		tag,
		"Tearing down tunnel %d",
		virtualTunnelHandle,
	)

	if cancel != nil {
		cancel()
	}

	if virtualTun.Uapi != nil {
		virtualTun.Uapi.Close()
	}

	if virtualTun.Dev != nil {
		util.UnregisterDevice(virtualTun.Dev)
		virtualTun.Dev.Close()
	}
	hop.CloseAttached(virtualTunnelHandle)

	statusnotify.Clear(virtualTunnelHandle)
	handlepkg.ReleaseHandle(virtualTunnelHandle)

	statusnotify.NotifyOnce(virtualTunnelHandle, int32(constants.StatusStop))

	log.Debug(
		tag,
		"Tunnel handle %d fully closed",
		virtualTunnelHandle,
	)
}
