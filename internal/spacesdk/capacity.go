//go:build capacity

package spacesdk

import (
	"context"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
)

// CapacityMetrics measures reservations, including paired calls' network wait.
// Use only with a quiescent pool when reading the final values.
type CapacityMetrics struct {
	mu           sync.Mutex
	Calls        int     `json:"calls"`
	QueueSeconds float64 `json:"queue_seconds"`
	BusySeconds  float64 `json:"busy_seconds"`
}
type capacityKey struct{}

var capacityReservations sync.Map

func WithCapacityMetrics(ctx context.Context, metrics *CapacityMetrics) context.Context {
	return context.WithValue(ctx, capacityKey{}, metrics)
}

type capacityObservation struct {
	metrics           *CapacityMetrics
	started, reserved time.Time
}

func capacityAcquire(ctx context.Context) *capacityObservation {
	m, _ := ctx.Value(capacityKey{}).(*CapacityMetrics)
	return &capacityObservation{metrics: m, started: time.Now()}
}
func (o *capacityObservation) acquired() { o.reserved = time.Now() }
func (o *capacityObservation) finish(w *sdkWorker) {
	m := o.metrics
	if m == nil {
		return
	}
	end := o.reserved
	if end.IsZero() {
		end = time.Now()
	}
	m.mu.Lock()
	m.Calls++
	m.QueueSeconds += end.Sub(o.started).Seconds()
	m.mu.Unlock()
	if w != nil {
		capacityReservations.Store(w, func() { m.mu.Lock(); m.BusySeconds += time.Since(o.reserved).Seconds(); m.mu.Unlock() })
	}
}
func capacityRelease(w *sdkWorker) {
	if done, ok := capacityReservations.LoadAndDelete(w); ok {
		done.(func())()
	}
}

// CloseCapacityWorkers reaps idle Node workers so RUSAGE_CHILDREN includes them.
// The caller must first drain all HTTP requests.
func CloseCapacityWorkers() {
	p := defaultPool()
	p.mu.Lock()
	workers := p.idle
	p.idle = nil
	p.mu.Unlock()
	for _, w := range workers {
		w.close()
	}
}

// CapacityWorkerUsage retains only resource counts, never SDK inputs or outputs.
type CapacityWorkerUsage struct {
	PID        int     `json:"pid"`
	PeakRSS    int64   `json:"peak_rss_bytes"`
	CPUSeconds float64 `json:"cpu_seconds"`
}

var capacityUsage struct {
	sync.Mutex
	workers []CapacityWorkerUsage
}

func capacityWorkerReaped(w *sdkWorker, state *os.ProcessState) {
	if state == nil {
		return
	}
	usage, ok := state.SysUsage().(*syscall.Rusage)
	if !ok {
		return
	}
	rss := usage.Maxrss
	if runtime.GOOS != "darwin" {
		rss *= 1024
	}
	capacityUsage.Lock()
	defer capacityUsage.Unlock()
	capacityUsage.workers = append(capacityUsage.workers, CapacityWorkerUsage{w.process.Pid, rss, state.UserTime().Seconds() + state.SystemTime().Seconds()})
}
func CapacityWorkers() []CapacityWorkerUsage {
	capacityUsage.Lock()
	defer capacityUsage.Unlock()
	return append([]CapacityWorkerUsage(nil), capacityUsage.workers...)
}

func capacityReusedCall(ctx context.Context) {
	if m, ok := ctx.Value(capacityKey{}).(*CapacityMetrics); ok {
		m.mu.Lock()
		m.Calls++
		m.mu.Unlock()
	}
}
