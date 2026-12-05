package oauth

import (
	"net/http"
	"net/http/httptest"
	"time"
)

// CIMDForTest returns a CIMD configuration that fetches documents from
// srv, a local TLS server, which production configurations can't do.
func CIMDForTest(mode CIMDMode, hosts []string, srv *httptest.Server, timeout time.Duration) CIMDConfig {
	return CIMDConfig{
		Mode: mode, Hosts: hosts, allowLoopback: true, timeout: timeout,
		tlsConfig: func(t *http.Transport) {
			if tr, ok := srv.Client().Transport.(*http.Transport); ok {
				t.TLSClientConfig = tr.TLSClientConfig.Clone()
			}
		},
	}
}

// CIMDNoLoopbackForTest is CIMDForTest without the loopback exception,
// so fetches from srv must be refused.
func CIMDNoLoopbackForTest(mode CIMDMode, hosts []string, srv *httptest.Server) CIMDConfig {
	c := CIMDForTest(mode, hosts, srv, 0)
	c.allowLoopback = false
	return c
}
