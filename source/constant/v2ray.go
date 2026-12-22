package constant

const (
	V2RayTransportTypeHTTP        = "http"
	V2RayTransportTypeWebsocket   = "ws"
	V2RayTransportTypeQUIC        = "quic"
	V2RayTransportTypeGRPC        = "grpc"
	V2RayTransportTypeHTTPUpgrade = "httpupgrade"
	V2RayTransportTypeXHTTP       = "xhttp"       // XHTTP/SplitHTTP 传输类型 (Xray-core 兼容)
	V2RayTransportTypeSplitHTTP   = "splithttp"   // SplitHTTP 别名
)
