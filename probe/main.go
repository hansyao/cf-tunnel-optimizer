// The optional one-shot preflight uses the same probe SNI as cloudflared.
// There is deliberately no arbitrary destination, port, credential or stream API.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/quic"
)

//go:embed origin-ca.pem
var roots []byte

//go:embed endpoints.txt
var endpoints string

type candidate struct {
	IP          string  `json:"ip"`
	Protocol    string  `json:"protocol"`
	ALPN        string  `json:"alpn"`
	ALPNOK      int     `json:"alpn_ok"`
	Attempts    int     `json:"attempts"`
	OK          int     `json:"ok"`
	TCP         []int64 `json:"tcp_ms,omitempty"`
	TLS         []int64 `json:"tls_ms,omitempty"`
	Total       []int64 `json:"total_ms,omitempty"`
	LastFailure string  `json:"last_failure,omitempty"`
	P50         *int64  `json:"p50_ms"`
	P95         *int64  `json:"p95_ms"`
	Max         *int64  `json:"max_ms"`
	Jitter      *int64  `json:"spread_ms"`
	Score       *int    `json:"score"`
}

func (c *candidate) summarize() {
	if c.OK == 0 {
		return
	}
	sort.Slice(c.Total, func(i, j int) bool { return c.Total[i] < c.Total[j] })
	c.P50 = &c.Total[(c.OK-1)/2]
	c.P95 = &c.Total[(95*c.OK+99)/100-1]
	c.Max = &c.Total[c.OK-1]
	spread := *c.P95 - *c.P50
	c.Jitter = &spread
	if c.Attempts >= 3 && c.OK >= 2 {
		score := max(0, 100*c.OK/c.Attempts-min(40, int(*c.P95/20))-min(10, int(spread/10)))
		c.Score = &score
	}
}

func (c *candidate) attempt(pool *x509.CertPool, udp *quic.Endpoint) {
	c.Attempts++
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dst := net.JoinHostPort(c.IP, "7844")
	cfg := &tls.Config{RootCAs: pool, ServerName: "probe.cftunnel.com", MinVersion: tls.VersionTLS12}
	start := time.Now()
	if c.Protocol == "quic" {
		if udp == nil {
			c.LastFailure = "udp_unavailable"
			return
		}
		cfg.NextProtos = []string{"argotunnel"}
		conn, err := udp.Dial(ctx, "udp4", dst, &quic.Config{TLSConfig: cfg})
		if err != nil {
			c.LastFailure = "quic_or_certificate"
			return
		}
		defer conn.Abort(nil)
		c.ALPN = conn.ConnectionState().NegotiatedProtocol
		if c.ALPN != "argotunnel" {
			c.LastFailure = "alpn"
			return
		}
	} else {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", dst)
		if err != nil {
			c.LastFailure = "tcp"
			return
		}
		defer conn.Close()
		handshake := time.Now()
		c.TCP = append(c.TCP, handshake.Sub(start).Milliseconds())
		cfg.NextProtos = []string{"h2"}
		client := tls.Client(conn, cfg)
		if client.HandshakeContext(ctx) != nil {
			c.LastFailure = "tls_or_certificate"
			return
		}
		c.TLS = append(c.TLS, time.Since(handshake).Milliseconds())
		// The official TCP probe can complete verified TLS without ALPN.
		// Report this separately; it is not a proven HTTP/2 session.
		c.ALPN = client.ConnectionState().NegotiatedProtocol
		if c.ALPN != "" && c.ALPN != "h2" {
			c.LastFailure = "alpn"
			return
		}
	}
	if c.ALPN != "" {
		c.ALPNOK++
	}
	c.OK++
	c.Total = append(c.Total, time.Since(start).Milliseconds())
}

func main() {
	if len(os.Args) != 3 {
		os.Exit(2)
	}
	mode := os.Args[1]
	n, err := strconv.Atoi(os.Args[2])
	if err != nil || n < 1 || n > 5 || (mode != "quic" && mode != "http2" && mode != "both") {
		os.Exit(2)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(roots) {
		panic("invalid embedded Cloudflare roots")
	}
	var udp *quic.Endpoint
	if mode != "http2" {
		udp, err = quic.Listen("udp4", "0.0.0.0:0", nil)
		if err == nil {
			defer func() {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				udp.Close(ctx)
			}()
		}
	}
	var results []candidate
	for _, ip := range strings.Fields(endpoints) {
		for _, p := range []string{"quic", "http2"} {
			if p == mode || mode == "both" {
				results = append(results, candidate{IP: ip, Protocol: p})
			}
		}
	}
	for range n {
		for i := range results {
			results[i].attempt(pool, udp)
			time.Sleep(time.Second)
		}
	}
	for i := range results {
		results[i].summarize()
	}
	sort.SliceStable(results, func(i, j int) bool {
		a, b := results[i], results[j]
		if a.Score == nil || b.Score == nil {
			return a.Score != nil
		}
		if *a.Score != *b.Score {
			return *a.Score > *b.Score
		}
		return *a.P95 < *b.P95
	})
	if err := json.NewEncoder(os.Stdout).Encode(results); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
