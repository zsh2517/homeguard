package main

import (
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"

	"homelab-gateway/internal/store"
)

const forceCacheAge = 24 * 60 * 60

func applyResponseCachePolicy(resp *http.Response, r *http.Request, rule store.CacheRule) {
	if rule.Mode == "follow" {
		return
	}
	h := resp.Header
	h.Del("Expires")
	h.Del("Pragma")
	h.Set("Cache-Control", "private, no-store")
	// Never give mutations, redirects or error responses a freshness lifetime.
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return
	}
	switch resp.StatusCode {
	case http.StatusOK, http.StatusPartialContent, http.StatusNotModified:
	default:
		return
	}
	switch rule.Mode {
	case "media", "static":
		typ := h.Get("Content-Type")
		if !cacheableAsset(r.URL.Path, typ, rule.Mode == "static") {
			// A 304 for an extensionless preview often omits Content-Type.
			// Keep the policy of the cached representation in that case.
			if typ == "" && resp.StatusCode == http.StatusNotModified && path.Ext(r.URL.Path) == "" {
				h.Del("Cache-Control")
			}
			return
		}
		fallthrough
	case "force":
		rule.MaxAge = forceCacheAge
	case "custom":
	default:
		return
	}
	control := "private, max-age=" + strconv.Itoa(rule.MaxAge)
	if rule.MustRevalidate {
		control += ", must-revalidate"
	}
	h.Set("Cache-Control", control)
}

// Prefer the response type, including on extensionless preview endpoints.
// Never infer an asset from a .jpg or .js URL returning HTML or JSON.
func cacheableAsset(requestPath, contentType string, includeCode bool) bool {
	if contentType != "" {
		typ, _, err := mime.ParseMediaType(contentType)
		if err != nil {
			return false
		}
		if strings.HasPrefix(typ, "image/") || strings.HasPrefix(typ, "video/") || strings.HasPrefix(typ, "font/") {
			return true
		}
		switch typ {
		case "application/font-woff", "application/font-woff2", "application/font-sfnt",
			"application/vnd.ms-fontobject", "application/x-font-woff", "application/x-font-ttf", "application/x-font-opentype":
			return true
		case "text/javascript", "application/javascript", "application/x-javascript", "application/ecmascript", "text/ecmascript", "text/css":
			return includeCode
		case "application/octet-stream":
		default:
			return false
		}
	}
	// Use a fixed fallback list so nodes don't depend on OS MIME tables.
	switch strings.ToLower(path.Ext(requestPath)) {
	case ".avif", ".bmp", ".gif", ".heic", ".heif", ".ico", ".jfif", ".jpeg", ".jpg", ".jxl", ".png", ".svg", ".tif", ".tiff", ".webp",
		".avi", ".m4v", ".mkv", ".mov", ".mp4", ".mpeg", ".mpg", ".ogv", ".webm",
		".eot", ".otf", ".ttc", ".ttf", ".woff", ".woff2":
		return true
	case ".css", ".js", ".mjs", ".cjs":
		return includeCode
	}
	return false
}
