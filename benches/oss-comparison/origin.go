package main

import (
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

func body(size int) string {
	// Repeated 32-byte pattern, with no request-specific computation.
	return strings.Repeat(hex.EncodeToString([]byte("gateaegis-oss-v1")), size/32)
}

func originHandler() http.Handler {
	payloads := map[string]string{"/4k": body(4096), "/64k": body(65536)}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload, ok := payloads[r.URL.Path]
		if !ok || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}

		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		fmt.Fprint(w, payload)
	})
}

func proxyHandler(target string) http.Handler {
	origin := &url.URL{Scheme: "http", Host: target}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DisableCompression = true
	transport.ForceAttemptHTTP2 = false
	transport.MaxIdleConnsPerHost = 128
	return &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(request *httputil.ProxyRequest) {
			request.SetURL(origin)
		},
	}
}

func main() {
	handler := originHandler()
	if len(os.Args) == 2 && os.Args[1] == "proxy" {
		target := os.Getenv("BENCH_ORIGIN")
		if target == "" {
			log.Fatal("BENCH_ORIGIN must be set")
		}
		handler = proxyHandler(target)
	}
	server := &http.Server{
		Addr: ":8080", Handler: handler,
		ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second,
	}
	log.Fatal(server.ListenAndServe())
}
