package authorityv3

import (
	"context"
	"errors"
	"testing"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
)

const (
	liveCheckRepoDID = "did:web:mail.example.com"
	liveCheckOrigin  = "https://pds.example.com"
)

func liveCheckProviderID() string {
	return "official-spaces-transport@" + officialspaces.PinnedEpoch
}

func liveCheckWireTarget() officialspaces.Target {
	return officialspaces.Target{
		Origin:   liveCheckOrigin,
		SpaceURI: "at://" + liveCheckRepoDID + "/space/" + mailbox.MailboxSpaceType + "/primary",
		RepoDID:  liveCheckRepoDID, Epoch: officialspaces.PinnedEpoch,
	}
}

// liveCheckStubClient pins only the wire identity the engine constructor
// checks; no test in this file performs a network operation.
type liveCheckStubClient struct {
	target officialspaces.Target
}

func (c *liveCheckStubClient) TransportID() string           { return liveCheckProviderID() }
func (c *liveCheckStubClient) Target() officialspaces.Target { return c.target }
func (c *liveCheckStubClient) UploadMessageBlob(context.Context, []byte) (mailbox.BlobRef, error) {
	return mailbox.BlobRef{}, errors.New("unused")
}
func (c *liveCheckStubClient) CreateBatch(context.Context, []officialspaces.Create) ([]officialspaces.CreateResult, error) {
	return nil, errors.New("unused")
}
func (c *liveCheckStubClient) InspectRecord(context.Context, string, string) (officialspaces.UnverifiedRecord, error) {
	return officialspaces.UnverifiedRecord{}, errors.New("unused")
}
func (c *liveCheckStubClient) ReadSourceAuthenticatedRecords(context.Context) (officialspaces.Target, []officialspaces.SourceAuthenticatedRecord, error) {
	return officialspaces.Target{}, nil, errors.New("unused")
}

func liveCheckAuthorityTarget(certificateSHA256 string) Target {
	return Target{
		ProviderID: liveCheckProviderID(), Origin: liveCheckOrigin,
		SpaceURI: liveCheckWireTarget().SpaceURI, RepoDID: liveCheckRepoDID,
		Epoch:                          officialspaces.PinnedEpoch,
		AuthorityCertificateSHA256:     certificateSHA256,
		AuthorityCertificateGeneration: AuthorityGeneration,
	}
}

// A live-check admission carries no destructive-conformance certificate. The
// engine must still pin every other exact field and must report the same
// absent certificate in its capabilities rather than inventing a digest.
func TestOfficialEngineAcceptsLiveCheckTargetWithoutCertificate(t *testing.T) {
	target := liveCheckAuthorityTarget("")
	engine, err := newMailboxEngine(&liveCheckStubClient{target: liveCheckWireTarget()}, target, nil, officialspaces.PinnedEpoch, true)
	if err != nil {
		t.Fatalf("live-check target rejected: %v", err)
	}
	if engine.target != target {
		t.Fatalf("engine target = %#v", engine.target)
	}
	capabilities, err := engine.Capabilities(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if capabilities.AuthorityCertificateSHA256 != "" || capabilities.AuthorityGeneration != AuthorityGeneration {
		t.Fatalf("live-check capabilities = %#v", capabilities)
	}
	if !capabilities.supports(target) {
		t.Fatal("live-check capabilities did not support their own exact target")
	}
	if !validTarget(target) {
		t.Fatal("live-check target failed handler validation")
	}
}

func TestOfficialEngineStillRequiresValidPresentCertificate(t *testing.T) {
	for name, certificate := range map[string]string{
		"non-hex":       "uncertified",
		"wrong length":  "abcd",
		"uppercase hex": "ABCDABCDABCDABCDABCDABCDABCDABCDABCDABCDABCDABCDABCDABCDABCDABCD",
	} {
		t.Run(name, func(t *testing.T) {
			target := liveCheckAuthorityTarget(certificate)
			if _, err := newMailboxEngine(&liveCheckStubClient{target: liveCheckWireTarget()}, target, nil, officialspaces.PinnedEpoch, true); err == nil {
				t.Fatal("invalid present certificate was accepted")
			}
			if validTarget(target) {
				t.Fatal("invalid present certificate passed handler validation")
			}
		})
	}
}

// An admission that pinned a real certificate keeps the exact-match rule:
// the engine echoes its pinned digest and any other digest, including empty,
// must not satisfy the capability gate.
func TestOfficialEngineCapabilitiesMatchExactCertificateOrExactAbsence(t *testing.T) {
	certified := liveCheckAuthorityTarget("abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd")
	certifiedEngine, err := newMailboxEngine(&liveCheckStubClient{target: liveCheckWireTarget()}, certified, nil, officialspaces.PinnedEpoch, true)
	if err != nil {
		t.Fatalf("certified target rejected: %v", err)
	}
	capabilities, err := certifiedEngine.Capabilities(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !capabilities.supports(certified) {
		t.Fatal("exact certified capabilities rejected their own target")
	}
	if capabilities.supports(liveCheckAuthorityTarget("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")) {
		t.Fatal("mismatched certificate satisfied the capability gate")
	}
	if capabilities.supports(liveCheckAuthorityTarget("")) {
		t.Fatal("absent certificate satisfied a pinned certified target")
	}

	liveEngine, err := newMailboxEngine(&liveCheckStubClient{target: liveCheckWireTarget()}, liveCheckAuthorityTarget(""), nil, officialspaces.PinnedEpoch, true)
	if err != nil {
		t.Fatal(err)
	}
	liveCapabilities, err := liveEngine.Capabilities(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if liveCapabilities.supports(certified) {
		t.Fatal("live-check capabilities satisfied a certified target")
	}
}

// Certificate absence is the only relaxation: generation, epoch, and target
// binding keep failing closed for live-check admissions.
func TestOfficialEngineLiveCheckStillBindsExactTargetIdentity(t *testing.T) {
	wrongGeneration := liveCheckAuthorityTarget("")
	wrongGeneration.AuthorityCertificateGeneration = "official-v2"
	if _, err := newMailboxEngine(&liveCheckStubClient{target: liveCheckWireTarget()},
		wrongGeneration, nil, officialspaces.PinnedEpoch, true); err == nil {
		t.Fatal("wrong certificate generation was accepted")
	}
	wrongEpoch := liveCheckAuthorityTarget("")
	wrongEpoch.Epoch = "other-epoch"
	if _, err := newMailboxEngine(&liveCheckStubClient{target: liveCheckWireTarget()},
		wrongEpoch, nil, officialspaces.PinnedEpoch, true); err == nil {
		t.Fatal("wrong epoch was accepted")
	}
	wrongDID := liveCheckAuthorityTarget("")
	wrongDID.RepoDID = "did:web:other.example.com"
	if _, err := newMailboxEngine(&liveCheckStubClient{target: liveCheckWireTarget()},
		wrongDID, nil, officialspaces.PinnedEpoch, true); err == nil {
		t.Fatal("cross-repository target was accepted")
	}
}
