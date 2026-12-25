package lease

import (
	"sync"
	"time"
)

type Holder struct {
	Name  string
	Email string
}

func (h Holder) DisplayName() string {
	if h.Name != "" {
		return h.Name
	}
	return h.Email
}

type Lease struct {
	Holder    Holder
	StartedAt time.Time
}

// Manager enforces the single active VNC session. It is deliberately
// in-memory: the gateway runs as one container and a restart drops all
// WebSocket connections anyway.
type Manager struct {
	mu     sync.Mutex
	active *Lease
}

func New() *Manager {
	return &Manager{}
}

func (m *Manager) TryAcquire(holder Holder) (*Lease, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active != nil {
		return nil, false
	}
	record := &Lease{Holder: holder, StartedAt: time.Now()}
	m.active = record
	return record, true
}

func (m *Manager) Release(record *Lease) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active == record {
		m.active = nil
	}
}

func (m *Manager) Current() (Lease, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active == nil {
		return Lease{}, false
	}
	return *m.active, true
}
