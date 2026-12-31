package main

import (
	"net/http"
	"slices"
	"time"

	"github.com/comail-atproto/space-host/internal/messageread"
	"github.com/comail-atproto/space-host/internal/onboardingbroker"
	"github.com/comail-atproto/space-host/internal/outboundmetrics"
	"github.com/comail-atproto/space-host/internal/spacesdk"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Surface labels come from handler registration, never request paths or account
// data. Scrapes and liveness checks are excluded from product request counts.
func newObservedRootHandler(reg *prometheus.Registry, broker, authority, certificationRelay, calendar, contacts, files http.Handler, atmail ...http.Handler) http.Handler {
	requests := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "comail_space_host_http_requests_total", Help: "Space Host requests by fixed surface, method and response code."}, []string{"surface", "method", "code"})
	// Complete mailbox reads have a two-minute work budget plus transfer time.
	duration := prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "comail_space_host_http_request_duration_seconds", Help: "Space Host request duration by fixed surface and method.", Buckets: slices.Concat(prometheus.DefBuckets, []float64{30, 60, 90, 120, 135, 180})}, []string{"surface", "method"})
	inflight := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "comail_space_host_http_requests_in_flight", Help: "Active Space Host requests by fixed surface."}, []string{"surface"})
	busy := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "comail_space_host_sdk_workers_busy", Help: "Verification slots held by SDK calls or Go STAR checks."}, func() float64 { busy, _ := spacesdk.WorkerCounts(); return float64(busy) })
	limit := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "comail_space_host_sdk_workers_limit", Help: "SDK worker pool size."}, func() float64 { _, limit := spacesdk.WorkerCounts(); return float64(limit) })
	steps := prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "comail_space_host_message_read_step_duration_seconds", Help: "Message read step duration by fixed step.", Buckets: []float64{.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10}}, []string{"step"})
	queueWait := prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "comail_space_host_sdk_queue_wait_seconds", Help: "Verification queue wait by fixed workload class.", Buckets: []float64{.001, .005, .01, .025, .05, .1, .25, .5, 1, 2, 5}}, []string{"class"})
	shed := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "comail_space_host_sdk_shed_total", Help: "SDK admissions refused by fixed workload class."}, []string{"class"})
	for _, class := range []spacesdk.Class{spacesdk.Interactive, spacesdk.Background, spacesdk.Delivery} {
		queueWait.WithLabelValues(string(class))
		shed.WithLabelValues(string(class))
	}
	reg.MustRegister(queueWait, shed, outboundmetrics.Collector())
	reg.MustRegister(requests, duration, inflight, busy, limit, steps, collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	if onboarding, ok := broker.(*onboardingbroker.Handler); ok {
		admitted := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "comail_space_host_admitted_accounts", Help: "Inbox accounts admitted to this broker."}, func() float64 { return float64(onboarding.AdmittedAccounts()) })
		admittedLimit := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "comail_space_host_admitted_accounts_limit", Help: "Account count from which new people wait."}, func() float64 { return float64(onboarding.AdmissionLimit()) })
		deferred := prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "comail_space_host_deferred_accounts", Help: "Saved accounts that startup left out because they could not be prepared."}, func() float64 { return float64(onboarding.DeferredAccounts()) })
		reg.MustRegister(admitted, admittedLimit, deferred)
	}
	observe := func(surface string, next http.Handler) http.Handler {
		if next == nil {
			return nil
		}
		labels := prometheus.Labels{"surface": surface}
		handler := next
		next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := spacesdk.WithQueueObserver(r.Context(), func(class spacesdk.Class, elapsed time.Duration, refused bool) {
				queueWait.WithLabelValues(string(class)).Observe(elapsed.Seconds())
				if refused {
					shed.WithLabelValues(string(class)).Inc()
				}
			})
			r = r.WithContext(ctx)
			if surface == "authority" {
				handler.ServeHTTP(w, r)
				return
			}
			spacesdk.AdmissionHandler(spacesdk.Interactive, handler).ServeHTTP(w, r)
		})
		return promhttp.InstrumentHandlerInFlight(inflight.WithLabelValues(surface),
			promhttp.InstrumentHandlerDuration(duration.MustCurryWith(labels),
				promhttp.InstrumentHandlerCounter(requests.MustCurryWith(labels), next)))
	}
	if authority != nil {
		next := authority
		authority = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v3/messages/read" || r.URL.Path == "/v3/imap/messages/read" {
				ctx := messageread.WithObserver(r.Context(), func(step messageread.Step, elapsed time.Duration) {
					switch step {
					case messageread.Origin, messageread.Credential, messageread.CommitFirst, messageread.State, messageread.Blob, messageread.CommitLast, messageread.Validation, messageread.WorkerWait:
						steps.WithLabelValues(string(step)).Observe(elapsed.Seconds())
					}
				})
				r = r.WithContext(ctx)
			}
			next.ServeHTTP(w, r)
		})
	}
	var atmailHandler http.Handler
	if len(atmail) > 0 {
		atmailHandler = observe("atmail", atmail[0])
	}
	root := newRootHandler(observe("onboarding", broker), observe("authority", authority),
		observe("certification", certificationRelay), observe("calendar", calendar),
		observe("contacts", contacts), observe("files", files), atmailHandler)
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	mux.Handle("/", root)
	return mux
}
