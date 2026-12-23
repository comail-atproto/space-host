// Package spacesync turns events from a private jetstream-spaces service into
// change hints for Inbox. The PDS stays the only source of mail: an event only
// says which mailbox to read again through the verified authority routes.
package spacesync

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/bluesky-social/jetstream-spaces/appclient"
	"github.com/bluesky-social/jetstream-spaces/jetstream"
	"github.com/comail-atproto/space-host/internal/authorityv3"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"github.com/prometheus/client_golang/prometheus"
)

const (
	connectionCheck = time.Second
	firstRetry      = time.Second
	lastRetry       = 30 * time.Second
)

// Mailboxes lists the mailboxes that can lend read access.
type Mailboxes interface {
	SyncSources() map[string]authorityv3.SyncSource
	SyncSource(space string) (authorityv3.SyncSource, bool)
}

// Members selects the accounts to sync.
type Members struct {
	all  bool
	dids map[string]struct{}
}

// ParseMembers reads a comma-separated list of DIDs, or * for every signed-in
// personal mailbox. An empty list selects no one.
func ParseMembers(list string) (Members, error) {
	if list == "*" {
		return Members{all: true}, nil
	}
	members := Members{dids: make(map[string]struct{})}
	if list == "" {
		return members, nil
	}
	for item := range strings.SplitSeq(list, ",") {
		did, err := syntax.ParseDID(item)
		if err != nil {
			return Members{}, errors.New("spacesync: member list must contain DIDs or a single *")
		}
		members.dids[did.String()] = struct{}{}
	}
	return members, nil
}

func (m Members) include(space syntax.SpaceRef) bool {
	_, listed := m.dids[space.SpaceAuthority().String()]
	return m.all || listed
}

// Stream connects one broker to its private sync service.
type Stream struct {
	url       string
	app       *appclient.Client
	feed      *Feed
	connected prometheus.Gauge
	managed   prometheus.Gauge
	lastEvent prometheus.Gauge
	events    prometheus.Counter
	resets    prometheus.Counter
	failures  prometheus.Counter
	lent      *prometheus.CounterVec
}

// New requires a loopback service because its event stream has no credentials
// of its own and joins the records of every synced mailbox.
func New(serviceURL, secret string, members Members, mailboxes Mailboxes, feed *Feed, metrics prometheus.Registerer) (*Stream, error) {
	target, err := url.Parse(serviceURL)
	if err != nil || target.Scheme != "http" || target.Port() == "" {
		return nil, errors.New("spacesync: service must be an http loopback address with a port")
	}
	if address, err := netip.ParseAddr(target.Hostname()); err != nil || !address.IsLoopback() {
		return nil, errors.New("spacesync: service must be an http loopback address with a port")
	}
	s := &Stream{
		url: serviceURL, feed: feed,
		connected: prometheus.NewGauge(prometheus.GaugeOpts{Name: "comail_space_host_sync_connected", Help: "Whether the private Spaces event stream is connected."}),
		managed:   prometheus.NewGauge(prometheus.GaugeOpts{Name: "comail_space_host_sync_mailboxes", Help: "Signed-in mailboxes last offered to the sync service."}),
		lastEvent: prometheus.NewGauge(prometheus.GaugeOpts{Name: "comail_space_host_sync_last_event_timestamp_seconds", Help: "Time of the last mailbox event."}),
		events:    prometheus.NewCounter(prometheus.CounterOpts{Name: "comail_space_host_sync_events_total", Help: "Mailbox events received."}),
		resets:    prometheus.NewCounter(prometheus.CounterOpts{Name: "comail_space_host_sync_resets_total", Help: "Times Inbox was told to check every open mailbox."}),
		failures:  prometheus.NewCounter(prometheus.CounterOpts{Name: "comail_space_host_sync_stream_failures_total", Help: "Event stream sessions that ended with an error."}),
		lent:      prometheus.NewCounterVec(prometheus.CounterOpts{Name: "comail_space_host_sync_authorizations_total", Help: "Sync service authorization requests by fixed result."}, []string{"result"}),
	}
	for _, result := range []string{"lent", "no_grant", "not_managed", "unavailable"} {
		s.lent.WithLabelValues(result)
	}
	s.app, err = appclient.New(appclient.Config{SyncURL: serviceURL, BrokerSecret: secret, Backend: broker{members: members, mailboxes: mailboxes, stream: s}})
	if err != nil {
		return nil, errors.New("spacesync: service address or secret is invalid")
	}
	metrics.MustRegister(s.connected, s.managed, s.lastEvent, s.events, s.resets, s.failures, s.lent)
	return s, nil
}

// Run serves authorization requests and reads events until ctx ends.
func (s *Stream) Run(ctx context.Context) {
	go func() {
		if err := s.app.Run(ctx); err != nil && ctx.Err() == nil {
			slog.Error("Spaces sync control connection stopped")
		}
	}()
	retry := firstRetry
	for ctx.Err() == nil {
		if s.read(ctx) {
			retry = firstRetry
		}
		select {
		case <-ctx.Done():
		case <-time.After(retry):
		}
		retry = min(2*retry, lastRetry)
	}
}

// read follows the live stream until it fails and reports whether it connected.
// It keeps no cursor. Each connection resets the feed after it is live, so Inbox
// checks its open mailboxes for anything that changed while nobody listened.
//
// A lost connection must end the client. Its own reconnect resumes from the last
// sequence number, and a service with a new archive counts from one again, so the
// client would wait in silence for the old number.
func (s *Stream) read(parent context.Context) (connected bool) {
	client, err := jetstream.Subscribe(s.url, jetstream.WithSpaces(), jetstream.WithRawRecords(),
		jetstream.WithSpaceTypes([]string{mailbox.MailboxSpaceType}), jetstream.WithLogger(slog.New(slog.DiscardHandler)))
	if err != nil {
		s.failures.Inc()
		return false
	}
	ctx, cancel := context.WithCancel(parent)
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		connected = s.watch(ctx, func() bool { return client.Stats().LiveConnected })
		cancel()
	}()
	for batch, err := range client.Events(ctx) {
		if err != nil {
			break
		}
		s.apply(batch.Events())
	}
	if parent.Err() == nil {
		s.failures.Inc()
	}
	cancel()
	<-watched
	_ = client.Close()
	return connected
}

// watch resets the feed when the stream becomes live and returns when it ends.
func (s *Stream) watch(ctx context.Context, live func() bool) (connected bool) {
	ticker := time.NewTicker(connectionCheck)
	defer ticker.Stop()
	defer s.connected.Set(0)
	for {
		switch now := live(); {
		case now && !connected:
			connected = true
			s.connected.Set(1)
			s.resets.Inc()
			s.feed.Reset()
		case !now && connected:
			return connected
		}
		select {
		case <-ctx.Done():
			return connected
		case <-ticker.C:
		}
	}
}

// apply merges a batch so that a burst wakes Inbox once per mailbox.
func (s *Stream) apply(events []jetstream.Event) {
	changed := make(map[string]bool)
	for _, event := range events {
		space, err := syntax.ParseSpaceRef(event.Space)
		if err != nil || space.SpaceType().String() != mailbox.MailboxSpaceType {
			continue
		}
		owner := space.SpaceAuthority().String()
		// Only the owner writes to a personal mailbox. A Space-wide event has no author.
		if event.DID != "" && event.DID != owner {
			continue
		}
		s.events.Inc()
		changed[owner] = changed[owner] || event.Commit != nil && event.Commit.Operation != jetstream.OpDelete &&
			event.Commit.Collection == mailbox.SubmissionIntentCollection
	}
	if len(changed) > 0 {
		s.lastEvent.SetToCurrentTime()
	}
	for did, submission := range changed {
		s.feed.Changed(did, submission)
	}
}

type broker struct {
	members   Members
	mailboxes Mailboxes
	stream    *Stream
}

func (b broker) ListManagedSpaces(ctx context.Context) ([]syntax.SpaceRef, error) {
	spaces := []syntax.SpaceRef{}
	for stored, source := range b.mailboxes.SyncSources() {
		space := syntax.SpaceRef(spaceuri.Wire(stored))
		if !b.members.include(space) {
			continue
		}
		ready, err := source.SyncReady(ctx)
		if err != nil {
			// A partial list would look like members disconnecting.
			return nil, appclient.ErrUnavailable
		}
		if ready {
			spaces = append(spaces, space)
		}
	}
	b.stream.managed.Set(float64(len(spaces)))
	return spaces, nil
}

func (b broker) Authorize(ctx context.Context, request appclient.AuthorizationRequest, respond func(appclient.Authorization) error) error {
	result, err := b.authorize(ctx, request, respond)
	b.stream.lent.WithLabelValues(result).Inc()
	return err
}

func (b broker) authorize(ctx context.Context, request appclient.AuthorizationRequest, respond func(appclient.Authorization) error) (string, error) {
	source, ok := b.mailboxes.SyncSource(spaceuri.Internal(request.Space.String()))
	if !ok || !b.members.include(request.Space) {
		return "not_managed", appclient.ErrSpaceNotManaged
	}
	err := source.LendDelegation(ctx, request.ExcludeGrantIDs, func(grant, token string) error {
		return respond(appclient.Authorization{GrantID: grant, DelegationToken: token})
	})
	switch {
	case err == nil:
		return "lent", nil
	case errors.Is(err, authorityv3.ErrNoSyncGrant), errors.Is(err, oauthclient.ErrReauthorizationRequired), errors.Is(err, repository.ErrUnauthorized):
		return "no_grant", appclient.ErrNoEligibleGrant
	default:
		return "unavailable", appclient.ErrUnavailable
	}
}
