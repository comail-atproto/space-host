package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comail-atproto/space-host/internal/contactapi"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/oauthclient"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/spacecredential"
)

type sharedAccountSession struct {
	calendarSessionFake
	release func()
	do      func(context.Context, *http.Request, string) (*http.Response, error)
}

func (s *sharedAccountSession) Close() { s.release() }

func (s *sharedAccountSession) Do(ctx context.Context, r *http.Request, endpoint string) (*http.Response, error) {
	if s.do != nil {
		return s.do(ctx, r, endpoint)
	}
	return s.calendarSessionFake.Do(ctx, r, endpoint)
}

func TestContactsReadDoesNotBlockMailOutsideOAuth(t *testing.T) {
	for _, phase := range []string{"host verification", "credential exchange", "credential verification", "snapshot"} {
		t.Run(phase, func(t *testing.T) {
			lease := make(chan struct{}, 1)
			lease <- struct{}{}
			acquire := func(ctx context.Context) (calendarOwnerSession, error) {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-lease:
					return &sharedAccountSession{release: sync.OnceFunc(func() { lease <- struct{}{} })}, nil
				}
			}
			entered, resume := make(chan struct{}), make(chan struct{})
			block := func(at string) {
				if at == phase {
					close(entered)
					<-resume
				}
			}
			target := officialspaces.Target{Origin: "https://owner.example", RepoDID: testAccountDID, SpaceURI: "at://" + testAccountDID + "/space/" + contacts.SpaceType + "/personal", Epoch: contacts.PinnedEpoch}
			source := &calendarOwnerSource{target: target, acquire: acquire, exchange: func(ctx context.Context, member spacecredential.DelegationSource) (officialspaces.ScopedDoer, error) {
				block("host verification")
				if err := member.WithDelegation(ctx, func(string) error {
					block("credential exchange")
					return nil
				}); err != nil {
					return nil, err
				}
				block("credential verification")
				return &calendarSessionFake{}, nil
			}}
			done := make(chan error, 1)
			go func() {
				reader, err := source.AcquireReader(t.Context(), target)
				if err == nil {
					defer reader.Close()
					block("snapshot")
				}
				done <- err
			}()
			defer func() {
				close(resume)
				if err := <-done; err != nil {
					t.Errorf("contacts read: %v", err)
				}
			}()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("contacts read did not reach the slow phase")
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			mail, err := acquire(ctx)
			if err != nil {
				t.Fatalf("mail waited for contacts %s: %v", phase, err)
			}
			defer mail.Close()
			response, err := mail.Do(ctx, nil, "com.atproto.space.getRepo")
			if err != nil || response.StatusCode != http.StatusOK {
				t.Fatalf("mail read: response=%v err=%v", response, err)
			}
			response.Body.Close()
		})
	}
}

type blockingContactsBody struct {
	io.ReadCloser
	entered chan struct{}
	resume  chan struct{}
	once    sync.Once
}

func (b *blockingContactsBody) Read(p []byte) (int, error) {
	b.once.Do(func() {
		close(b.entered)
		<-b.resume
	})
	return b.ReadCloser.Read(p)
}

func TestContactsACLResponseDoesNotHoldAccountLease(t *testing.T) {
	f := newInboxSpaceFixture(contacts.SpaceType, "personal")
	f.existing = true
	lease := make(chan struct{}, 1)
	lease <- struct{}{}
	entered, resume := make(chan struct{}), make(chan struct{})
	access := &contactsPersonalAccess{
		target: officialspaces.Target{Origin: "https://pds.example", SpaceURI: f.spaceURI, RepoDID: inboxTestDID, Epoch: contacts.PinnedEpoch},
		acquire: func(ctx context.Context) (officialspaces.ScopedDoer, error) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-lease:
			}
			return &sharedAccountSession{
				release: sync.OnceFunc(func() { lease <- struct{}{} }),
				do: func(ctx context.Context, r *http.Request, endpoint string) (*http.Response, error) {
					response, err := f.Do(ctx, r, endpoint)
					if err == nil && strings.HasSuffix(endpoint, ".getSpace") {
						response.Body = &blockingContactsBody{ReadCloser: response.Body, entered: entered, resume: resume}
					}
					return response, err
				},
			}, nil
		},
	}
	done := make(chan error, 1)
	go func() { done <- access.Verify(t.Context()) }()
	defer func() {
		close(resume)
		if err := <-done; err != nil {
			t.Errorf("contacts ACL verification: %v", err)
		}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("contacts did not start reading the ACL response")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	mail, err := access.acquire(ctx)
	if err != nil {
		t.Fatalf("mail waited for the contacts ACL response: %v", err)
	}
	mail.Close()
}

func TestContactsACLRechecksGrantForEachRequest(t *testing.T) {
	f := newInboxSpaceFixture(contacts.SpaceType, "personal")
	f.existing = true
	acquisitions := 0
	access := &contactsPersonalAccess{
		target: officialspaces.Target{Origin: "https://pds.example", SpaceURI: f.spaceURI, RepoDID: inboxTestDID, Epoch: contacts.PinnedEpoch},
		acquire: func(context.Context) (officialspaces.ScopedDoer, error) {
			acquisitions++
			if acquisitions > 1 {
				return nil, oauthclient.ErrReauthorizationRequired
			}
			return f, nil
		},
	}
	if err := access.Verify(t.Context()); !errors.Is(err, contactapi.ErrAuthorizationRequired) {
		t.Fatalf("grant lost between ACL requests was accepted: %v", err)
	}
}
