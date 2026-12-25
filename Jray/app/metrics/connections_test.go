package metrics_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/metrics"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/geodata"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
)

type blockingOutboundHandler struct {
	tag        string
	dispatched chan struct{}
	closed     chan struct{}
}

func (h *blockingOutboundHandler) Tag() string                       { return h.tag }
func (h *blockingOutboundHandler) Start() error                      { return nil }
func (h *blockingOutboundHandler) Close() error                      { return nil }
func (h *blockingOutboundHandler) SenderSettings() *serial.TypedMessage { return nil }
func (h *blockingOutboundHandler) ProxySettings() *serial.TypedMessage  { return nil }
func (h *blockingOutboundHandler) Dispatch(ctx context.Context, link *buf.Link) {
	select {
	case h.dispatched <- struct{}{}:
	default:
	}
	defer func() {
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
		select {
		case h.closed <- struct{}{}:
		default:
		}
	}()
	<-ctx.Done()
}

type connectionsPayload struct {
	DownloadTotal uint64                          `json:"downloadTotal"`
	UploadTotal   uint64                          `json:"uploadTotal"`
	Connections   []dispatcher.ConnectionSnapshot `json:"connections"`
}

func fetchConnections(t *testing.T, listen string) connectionsPayload {
	t.Helper()
	resp, err := http.Get("http://" + listen + "/connections")
	if err != nil {
		t.Fatalf("GET /connections failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /connections status = %d, want 200", resp.StatusCode)
	}
	var payload connectionsPayload
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode /connections failed: %v", err)
	}
	return payload
}

func deleteConnections(t *testing.T, url string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodDelete, url, nil)
	if err != nil {
		t.Fatalf("new DELETE request failed: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DELETE %s failed: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE %s status = %d, want 204", url, resp.StatusCode)
	}
}

func TestMetricsConnectionsLifecycleAndClose(t *testing.T) {
	listen := pickMetricsListenAddress(t)
	server := startMetricsTestServerWithMetricsConfig(t, &metrics.Config{
		Listen: listen,
	})
	t.Cleanup(func() {
		_ = server.Close()
	})

	proxyHandler := &blockingOutboundHandler{
		tag:        "proxy",
		dispatched: make(chan struct{}, 4),
		closed:     make(chan struct{}, 4),
	}
	if err := server.Outbound.AddHandler(context.Background(), proxyHandler); err != nil {
		t.Fatalf("add handler failed: %v", err)
	}

	// Initially empty
	initial := fetchConnections(t, listen)
	if len(initial.Connections) != 0 {
		t.Fatalf("expected 0 initial connections, got %d", len(initial.Connections))
	}

	// Dispatch two tracked connections
	ctx1 := session.ContextWithInbound(context.Background(), &session.Inbound{
		Name:   "socks",
		Tag:    "socks",
		Source: xnet.TCPDestination(xnet.LocalHostIP, 51234),
	})
	link1, err := server.Dispatcher.Dispatch(ctx1, xnet.TCPDestination(xnet.DomainAddress("example.com"), 443))
	if err != nil {
		t.Fatalf("dispatch 1 failed: %v", err)
	}
	defer common.Interrupt(link1.Reader)
	defer common.Interrupt(link1.Writer)

	ctx2 := session.ContextWithInbound(context.Background(), &session.Inbound{
		Name:   "http",
		Tag:    "socks",
		Source: xnet.TCPDestination(xnet.LocalHostIP, 51235),
	})
	link2, err := server.Dispatcher.Dispatch(ctx2, xnet.TCPDestination(xnet.DomainAddress("github.com"), 443))
	if err != nil {
		t.Fatalf("dispatch 2 failed: %v", err)
	}
	defer common.Interrupt(link2.Reader)
	defer common.Interrupt(link2.Writer)

	for i := 0; i < 2; i++ {
		select {
		case <-proxyHandler.dispatched:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for dispatched connections")
		}
	}

	active := fetchConnections(t, listen)
	if len(active.Connections) != 2 {
		t.Fatalf("expected 2 active connections, got %d", len(active.Connections))
	}

	// Verify newest-first ordering and metadata
	var firstID string
	foundExample := false
	foundGithub := false
	for _, c := range active.Connections {
		if c.Metadata.Host == "example.com" {
			foundExample = true
			firstID = c.ID
			if c.Metadata.DestinationPort != "443" || c.Metadata.Network != "tcp" || c.Metadata.Type != "socks" {
				t.Fatalf("unexpected example.com metadata: %+v", c.Metadata)
			}
			if len(c.Chains) != 1 || c.Chains[0] != "proxy" {
				t.Fatalf("unexpected chains: %+v", c.Chains)
			}
		}
		if c.Metadata.Host == "github.com" {
			foundGithub = true
			if c.Metadata.Type != "http/socks" {
				t.Fatalf("unexpected github.com type: %q", c.Metadata.Type)
			}
		}
	}
	if !foundExample || !foundGithub {
		t.Fatalf("missing expected hosts in connections: %+v", active.Connections)
	}

	// Close single connection by ID
	deleteConnections(t, "http://"+listen+"/connections/"+firstID)
	select {
	case <-proxyHandler.closed:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for single connection close")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		afterSingle := fetchConnections(t, listen)
		if len(afterSingle.Connections) == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	afterSingle := fetchConnections(t, listen)
	if len(afterSingle.Connections) != 1 || afterSingle.Connections[0].Metadata.Host != "github.com" {
		t.Fatalf("unexpected connections after single close: %+v", afterSingle.Connections)
	}

	// Close all remaining connections (trailing slash, matching v2rayN DELETE /connections/)
	deleteConnections(t, "http://"+listen+"/connections/")
	select {
	case <-proxyHandler.closed:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for close all")
	}

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		afterAll := fetchConnections(t, listen)
		if len(afterAll.Connections) == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	afterAll := fetchConnections(t, listen)
	if len(afterAll.Connections) != 0 {
		t.Fatalf("expected 0 connections after close all, got %d", len(afterAll.Connections))
	}
}

func TestRoutingRuleSummary(t *testing.T) {
	var _ outbound.Handler = (*blockingOutboundHandler)(nil)

	r1 := &router.RoutingRule{
		RuleTag: "my-rule",
		Domain:  []*geodata.DomainRule{{Value: &geodata.DomainRule_Geosite{Geosite: &geodata.GeoSiteRule{Code: "cn"}}}},
	}
	if got := r1.SummarizeRule(); got != "my-rule" {
		t.Fatalf("RuleTag summary = %q, want my-rule", got)
	}

	r2 := &router.RoutingRule{
		Domain: []*geodata.DomainRule{{Value: &geodata.DomainRule_Geosite{Geosite: &geodata.GeoSiteRule{Code: "cn"}}}},
	}
	if got := r2.SummarizeRule(); got != "domain:geosite:cn" {
		t.Fatalf("geosite summary = %q, want domain:geosite:cn", got)
	}

	r3 := &router.RoutingRule{
		Networks: []xnet.Network{xnet.Network_TCP, xnet.Network_UDP},
	}
	if got := r3.SummarizeRule(); got != "final" {
		t.Fatalf("final summary = %q, want final", got)
	}
}
