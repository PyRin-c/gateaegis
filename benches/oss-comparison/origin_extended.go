package main

import (
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

func body(size int) string {
	return strings.Repeat(hex.EncodeToString([]byte("gateaegis-oss-v1")), size/32)
}

func main() {
	payload4k := body(4096)
	payload64k := body(65536)

	var hits4k atomic.Int64
	var hits64k atomic.Int64
	var cache4k atomic.Int64
	var cache64k atomic.Int64

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_stats" {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			fmt.Fprintf(w, `{"no_store_4k":%d,"no_store_64k":%d,"cache_4k":%d,"cache_64k":%d}`,
				hits4k.Load(), hits64k.Load(), cache4k.Load(), cache64k.Load())
			return
		}
		if r.URL.Path == "/_reset" {
			hits4k.Store(0)
			hits64k.Store(0)
			cache4k.Store(0)
			cache64k.Store(0)
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		switch r.URL.Path {
		case "/4k":
			hits4k.Add(1)
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Length", strconv.Itoa(len(payload4k)))
			fmt.Fprint(w, payload4k)
		case "/64k":
			hits64k.Add(1)
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Length", strconv.Itoa(len(payload64k)))
			fmt.Fprint(w, payload64k)
		case "/cache/4k":
			cache4k.Add(1)
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Cache-Control", "public, max-age=300")
			w.Header().Set("ETag", `"ga-cache-4k-v1"`)
			w.Header().Set("Content-Length", strconv.Itoa(len(payload4k)))
			fmt.Fprint(w, payload4k)
		case "/cache/64k":
			cache64k.Add(1)
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Cache-Control", "public, max-age=300")
			w.Header().Set("ETag", `"ga-cache-64k-v1"`)
			w.Header().Set("Content-Length", strconv.Itoa(len(payload64k)))
			fmt.Fprint(w, payload64k)
		default:
			http.NotFound(w, r)
		}
	})

	server := &http.Server{
		Addr:              ":8080",
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Fatal(server.ListenAndServe())
}
