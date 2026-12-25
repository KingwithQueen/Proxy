package dispatcher

import (
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/net"
)

// ConnectionMetadata matches the Clash API /connections metadata schema used by v2rayN.
type ConnectionMetadata struct {
	Network           string `json:"network"`
	Type              string `json:"type"`
	SourceIP          string `json:"sourceIP"`
	DestinationIP     string `json:"destinationIP"`
	SourcePort        string `json:"sourcePort"`
	DestinationPort   string `json:"destinationPort"`
	Host              string `json:"host"`
	Process           string `json:"process"`
	ProcessPath       string `json:"processPath"`
	RemoteDestination string `json:"remoteDestination,omitempty"`
	SniffHost         string `json:"sniffHost,omitempty"`
}

// ConnectionSnapshot represents a single active connection for Clash API consumers.
type ConnectionSnapshot struct {
	ID          string             `json:"id"`
	Metadata    ConnectionMetadata `json:"metadata"`
	Upload      uint64             `json:"upload"`
	Download    uint64             `json:"download"`
	Start       time.Time          `json:"start"`
	Chains      []string           `json:"chains"`
	Rule        string             `json:"rule"`
	RulePayload string             `json:"rulePayload"`
}

type trackedConnection struct {
	id          uint64
	start       time.Time
	metadata    ConnectionMetadata
	chains      []string
	rule        string
	rulePayload string

	network string
	srcIP   string
	srcPort uint16
	dstIP   string
	dstPort uint16

	procOnce    sync.Once
	process     string
	processPath string

	closeOnce sync.Once
	closeFn   func()
}

func (c *trackedConnection) close() {
	c.closeOnce.Do(func() {
		if c.closeFn != nil {
			c.closeFn()
		}
	})
}

func (c *trackedConnection) resolveProcess() (string, string) {
	c.procOnce.Do(func() {
		if (c.network != "tcp" && c.network != "udp") || c.srcIP == "" || c.srcPort == 0 {
			return
		}
		_, name, absPath, err := net.FindProcess(c.network, c.srcIP, c.srcPort, c.dstIP, c.dstPort)
		if err != nil {
			return
		}
		c.process = name
		if absPath != "" {
			c.processPath = absPath
		} else {
			c.processPath = name
		}
	})
	return c.process, c.processPath
}

func (c *trackedConnection) snapshot() ConnectionSnapshot {
	procName, procPath := c.resolveProcess()
	meta := c.metadata
	meta.Process = procName
	meta.ProcessPath = procPath

	return ConnectionSnapshot{
		ID:          strconv.FormatUint(c.id, 10),
		Metadata:    meta,
		Start:       c.start,
		Chains:      c.chains,
		Rule:        c.rule,
		RulePayload: c.rulePayload,
	}
}

// ConnectionTracker tracks active dispatched connections.
type ConnectionTracker struct {
	nextID atomic.Uint64
	mu     sync.RWMutex
	active map[uint64]*trackedConnection
}

func newConnectionTracker() *ConnectionTracker {
	return &ConnectionTracker{
		active: make(map[uint64]*trackedConnection),
	}
}

func (t *ConnectionTracker) add(entry *trackedConnection) uint64 {
	id := t.nextID.Add(1)
	entry.id = id
	t.mu.Lock()
	if t.active == nil {
		t.active = make(map[uint64]*trackedConnection)
	}
	t.active[id] = entry
	t.mu.Unlock()
	return id
}

func (t *ConnectionTracker) remove(id uint64) {
	t.mu.Lock()
	delete(t.active, id)
	t.mu.Unlock()
}

func (t *ConnectionTracker) list() []ConnectionSnapshot {
	t.mu.RLock()
	entries := make([]*trackedConnection, 0, len(t.active))
	for _, entry := range t.active {
		entries = append(entries, entry)
	}
	t.mu.RUnlock()

	slices.SortFunc(entries, func(a, b *trackedConnection) int {
		switch {
		case a.id > b.id:
			return -1
		case a.id < b.id:
			return 1
		default:
			return 0
		}
	})

	result := make([]ConnectionSnapshot, 0, len(entries))
	for _, entry := range entries {
		result = append(result, entry.snapshot())
	}
	return result
}

func (t *ConnectionTracker) closeByID(idStr string) bool {
	id, err := strconv.ParseUint(idStr, 10, 64)
	if err != nil {
		return false
	}
	t.mu.RLock()
	entry, ok := t.active[id]
	t.mu.RUnlock()
	if !ok {
		return false
	}
	entry.close()
	return true
}

func (t *ConnectionTracker) closeAll() {
	t.mu.RLock()
	entries := make([]*trackedConnection, 0, len(t.active))
	for _, entry := range t.active {
		entries = append(entries, entry)
	}
	t.mu.RUnlock()

	for _, entry := range entries {
		entry.close()
	}
}
