package nodelink

import (
	"io"
	"net/http"
	"strconv"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"homelab-gateway/internal/store"
)

// ServeInstallBinary authenticates a node that has been created in the
// directory, before its executable is installed and its gRPC session exists.
// The enclosing listener enforces TLS for a non-loopback installer.
func (s *Server) ServeInstallBinary(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id, err := s.identifyNode(r.Context(), r.Header.Values("Authorization"))
	if status.Code(err) == codes.Unauthenticated {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "valid node token required", http.StatusUnauthorized)
		return
	}
	if err != nil {
		http.Error(w, "node directory unavailable", http.StatusServiceUnavailable)
		return
	}
	if id == store.SelfNodeID {
		http.Error(w, "reserved node does not support remote installation", http.StatusForbidden)
		return
	}
	source := s.upgradeSource
	if source == nil {
		http.Error(w, "controller executable unavailable", http.StatusServiceUnavailable)
		return
	}
	platform := r.Header.Values("X-HomeGuard-Platform")
	if len(platform) != 1 || platform[0] != source.offer.OS+"/"+source.offer.Arch {
		http.Error(w, "node and controller platforms do not match", http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-HomeGuard-SHA256", source.offer.SHA256)
	w.Header().Set("Content-Length", strconv.FormatInt(source.offer.Size, 10))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = io.Copy(w, io.NewSectionReader(source.file, 0, source.offer.Size))
	}
}
