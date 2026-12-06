package proxy

import "C"

import "github.com/wgtunnel/backend/georuntime"

//export inspectGeoDAT
func inspectGeoDAT(request string) *C.char {
	return C.CString(string(georuntime.InspectDAT([]byte(request))))
}
