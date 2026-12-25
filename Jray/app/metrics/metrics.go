package metrics

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"expvar"
	stdnet "net"
	"net/http"
	"net/http/pprof"
	"strings"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/app/outbound"
	feature_stats "github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal/done"
)

type ConnectionManager interface {
	ListConnections() []dispatcher.ConnectionSnapshot
	CloseConnection(id string) bool
	CloseAllConnections()
}

type connectionsResponse struct {
	DownloadTotal uint64                          `json:"downloadTotal"`
	UploadTotal   uint64                          `json:"uploadTotal"`
	Connections   []dispatcher.ConnectionSnapshot `json:"connections"`
}

type MetricsHandler struct {
	ctx          context.Context
	ohm          outbound.Manager
	statsManager *feature_stats.Instance
	observer     observatory.Observatory
	connManager  ConnectionManager
	tag          string
	listen       string
	tcpListener  xnet.Listener
	listener     *OutboundListener
	server       *http.Server
}

// SetConnectionManager attaches an active connection tracker for /connections endpoints.
func (p *MetricsHandler) SetConnectionManager(cm ConnectionManager) {
	p.connManager = cm
}

// NewMetricsHandler creates a new MetricsHandler based on the given config.
func NewMetricsHandler(ctx context.Context, config *Config, manager outbound.Manager, stats *feature_stats.Instance, observer observatory.Observatory) *MetricsHandler {
	return &MetricsHandler{
		ctx:          ctx,
		ohm:          manager,
		statsManager: stats,
		observer:     observer,
		tag:          config.Tag,
		listen:       config.Listen,
	}
}

func (p *MetricsHandler) Start() error {
	server := &http.Server{Handler: p.httpHandler()}
	p.server = server

	// direct listen a port if listen is set
	if p.listen != "" {
		TCPlistener, err := xnet.Listen("tcp", p.listen)
		if err != nil {
			return err
		}
		p.tcpListener = TCPlistener
		errors.LogInfo(p.ctx, "Metrics server listening on ", p.listen)

		go p.serve(TCPlistener, server)
	}

	if p.tag == "" {
		if p.tcpListener == nil {
			return errors.New("metrics must have a tag or listen address")
		}
		return nil
	}

	listener := &OutboundListener{
		buffer: make(chan xnet.Conn, 4),
		done:   done.New(),
	}
	p.listener = listener

	go p.serve(listener, server)

	if err := p.ohm.RemoveHandler(p.ctx, p.tag); err != nil {
		errors.LogInfo(p.ctx, "failed to remove existing handler")
	}

	if err := p.ohm.AddHandler(p.ctx, &Outbound{
		tag:      p.tag,
		listener: listener,
	}); err != nil {
		if closeErr := p.Close(); closeErr != nil {
			errors.LogErrorInner(p.ctx, closeErr, "failed to close metrics server after start failure")
		}
		return err
	}

	return nil
}

func (p *MetricsHandler) Close() error {
	var errs []error
	if p.tcpListener != nil {
		errs = append(errs, p.tcpListener.Close())
		p.tcpListener = nil
	}
	if p.listener != nil {
		errs = append(errs, p.listener.Close())
		p.listener = nil
	}
	if p.server != nil {
		if err := p.server.Close(); !isClosedListenerError(err) {
			errs = append(errs, err)
		}
		p.server = nil
	}
	if p.ohm != nil && p.tag != "" {
		if err := p.ohm.RemoveHandler(p.ctx, p.tag); err != nil {
			errors.LogInfo(p.ctx, "failed to remove metrics handler")
		}
	}
	return errors.Combine(errs...)
}

func (p *MetricsHandler) serve(listener xnet.Listener, server *http.Server) {
	if err := server.Serve(listener); err != nil && !isClosedListenerError(err) {
		errors.LogErrorInner(p.ctx, err, "failed to start metrics server")
	}
}

func isClosedListenerError(err error) bool {
	if err == nil {
		return true
	}
	if stderrors.Is(err, stdnet.ErrClosed) || stderrors.Is(err, http.ErrServerClosed) {
		return true
	}
	errText := err.Error()
	return strings.Contains(errText, "listen closed") ||
		strings.Contains(errText, "use of closed network connection")
}

func (p *MetricsHandler) httpHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/vars", p.handleDebugVars)
	mux.HandleFunc("/connections", p.handleConnections)
	mux.HandleFunc("/connections/", p.handleConnectionByID)
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	return mux
}

func writeCORSHeaders(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
}

func (p *MetricsHandler) handleConnections(w http.ResponseWriter, r *http.Request) {
	writeCORSHeaders(w)
	switch r.Method {
	case http.MethodOptions:
		w.WriteHeader(http.StatusNoContent)
	case http.MethodGet:
		p.writeConnectionsSnapshot(w)
	case http.MethodDelete:
		if p.connManager != nil {
			p.connManager.CloseAllConnections()
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (p *MetricsHandler) handleConnectionByID(w http.ResponseWriter, r *http.Request) {
	writeCORSHeaders(w)
	id := strings.TrimPrefix(r.URL.Path, "/connections/")
	id = strings.Trim(id, "/")
	switch r.Method {
	case http.MethodOptions:
		w.WriteHeader(http.StatusNoContent)
	case http.MethodGet:
		if id == "" {
			p.writeConnectionsSnapshot(w)
			return
		}
		http.NotFound(w, r)
	case http.MethodDelete:
		if p.connManager != nil {
			if id == "" {
				p.connManager.CloseAllConnections()
			} else {
				p.connManager.CloseConnection(id)
			}
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (p *MetricsHandler) writeConnectionsSnapshot(w http.ResponseWriter) {
	conns := []dispatcher.ConnectionSnapshot{}
	if p.connManager != nil {
		if list := p.connManager.ListConnections(); list != nil {
			conns = list
		}
	}
	var upTotal, downTotal uint64
	if p.statsManager != nil {
		p.statsManager.VisitCounters(func(name string, counter feature_stats.Counter) bool {
			parts := strings.Split(name, ">>>")
			if len(parts) < 4 || parts[0] != "outbound" {
				return true
			}
			val := counter.Value()
			if val <= 0 {
				return true
			}
			switch parts[3] {
			case "uplink":
				upTotal += uint64(val)
			case "downlink":
				downTotal += uint64(val)
			}
			return true
		})
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	payload, err := json.Marshal(connectionsResponse{
		DownloadTotal: downTotal,
		UploadTotal:   upTotal,
		Connections:   conns,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(payload)
}

func (p *MetricsHandler) handleDebugVars(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	vars := map[string]json.RawMessage{}
	expvar.Do(func(kv expvar.KeyValue) {
		value := json.RawMessage(kv.Value.String())
		if !json.Valid(value) {
			value = json.RawMessage("null")
		}
		vars[kv.Key] = value
	})
	vars["stats"] = marshalJSON(p.stats())
	vars["observatory"] = marshalJSON(p.observatoryStatus())

	payload, err := json.Marshal(vars)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Write(payload)
}

func marshalJSON(value interface{}) json.RawMessage {
	data, err := json.Marshal(value)
	if err != nil {
		return json.RawMessage("null")
	}
	return data
}

func (p *MetricsHandler) stats() map[string]map[string]map[string]int64 {
	resp := map[string]map[string]map[string]int64{
		"inbound":  {},
		"outbound": {},
		"user":     {},
	}
	p.statsManager.VisitCounters(func(name string, counter feature_stats.Counter) bool {
		nameSplit := strings.Split(name, ">>>")
		if len(nameSplit) < 4 {
			return true
		}
		typeName, tagOrUser, direction := nameSplit[0], nameSplit[1], nameSplit[3]
		items, found := resp[typeName]
		if !found {
			items = map[string]map[string]int64{}
			resp[typeName] = items
		}
		if item, found := items[tagOrUser]; found {
			item[direction] = counter.Value()
		} else {
			items[tagOrUser] = map[string]int64{
				direction: counter.Value(),
			}
		}
		return true
	})
	return resp
}

func (p *MetricsHandler) observatoryStatus() interface{} {
	if p.observer == nil {
		return nil
	}
	resp := map[string]*observatory.OutboundStatus{}
	if o, err := p.observer.GetObservation(p.ctx); err != nil {
		return err
	} else {
		for _, x := range o.(*observatory.ObservationResult).GetStatus() {
			resp[x.OutboundTag] = x
		}
	}
	return resp
}
