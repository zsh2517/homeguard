package tlsfallback

import (
	"io"
	"net"
)

// WriteProxyHeader uses the same on-wire addresses and framing for general TCP
// routes and the original HTTPS fallback.
func WriteProxyHeader(w io.Writer, version string, src, dst net.Addr) error {
	return writeProxyHeader(w, version, src, dst)
}
