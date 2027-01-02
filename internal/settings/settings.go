// Package settings keeps a member's Comail settings in a private Space on
// their own PDS. Each document is one record. Each save replaces it, so no
// history builds up.
package settings

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/repository"
	"github.com/comail-atproto/space-host/internal/spaceuri"
)

const (
	SpaceType  = "email.atmos.settings"
	SpaceKey   = "self"
	Collection = "email.atmos.settingsDocument"
	// PermissionSet names the published words that the consent screen shows.
	PermissionSet = "email.atmos.permissionSettings"
	// Webmail is the document with the settings of Comail webmail.
	Webmail = "webmail"
	// Tasks is the member's task list in Calendar.
	Tasks = "tasks"
	// Notifications says which of the member's devices hear about new mail.
	Notifications = "notifications"
	// Shares says who may open which of the member's files and address books.
	Shares = "shares"
	// SharedWithMe names the members who share something with this one.
	SharedWithMe = "shared-with-me"
	// CalendarImport is a calendar import that is not done yet.
	CalendarImport = "calendar-import"
	// PersonalPolicy lets nobody but the member into the Space.
	PersonalPolicy = "com.atproto.personalspace.policy"

	// A PDS takes a record request of up to 1,000,000 bytes.
	maxRequestBytes  = 990_000
	maxResponseBytes = 2 << 20
)

var (
	// ErrNotConnected means that the member did not allow this permission.
	ErrNotConnected = errors.New("settings: not allowed by the member")
	ErrNotFound     = errors.New("settings: nothing saved yet")
	// ErrConflict means that the saved settings are newer than the caller's.
	ErrConflict    = errors.New("settings: changed since they were read")
	ErrTooLarge    = errors.New("settings: too large for one record")
	ErrInvalid     = errors.New("settings: not a JSON object")
	ErrUnavailable = errors.New("settings: the PDS did not answer")

	errNoSpace = errors.New("settings: no Space yet")
	errExists  = errors.New("settings: already exists")
)

// Doer sends a request with the member's settings permission.
type Doer interface {
	Do(context.Context, *http.Request, string) (*http.Response, error)
}

// Document is the saved settings and the version of the record that has them.
type Document struct {
	Settings string `json:"settings"`
	Revision string `json:"revision"`
}

// Store reads and replaces one document of one member. Spaces have no compare
// and swap, so the caller must let only one Save or Delete run at a time.
type Store struct{ DID, Origin, Key string }

// ValidKey reports whether name is one of the documents that Comail keeps.
func ValidKey(name string) bool {
	return slices.Contains([]string{Webmail, Tasks, Notifications, Shares, SharedWithMe, CalendarImport}, name)
}

func SpaceURI(did string) string { return "at://" + did + "/space/" + SpaceType + "/" + SpaceKey }

func (s Store) target() map[string]any {
	return map[string]any{"space": spaceuri.Wire(SpaceURI(s.DID)), "repo": s.DID, "collection": Collection, "rkey": s.Key}
}

func (s Store) Read(ctx context.Context, doer Doer) (Document, error) {
	query := url.Values{"space": {spaceuri.Wire(SpaceURI(s.DID))}, "repo": {s.DID}, "collection": {Collection}, "rkey": {s.Key}}
	var output struct {
		CID   string `json:"cid"`
		Value struct {
			JSON *string `json:"json"`
		} `json:"value"`
	}
	err := s.send(ctx, doer, http.MethodGet, "com.atproto.space.getRecord", "?"+query.Encode(), nil, &output)
	if errors.Is(err, errNoSpace) {
		return Document{}, ErrNotFound
	}
	if err != nil {
		return Document{}, err
	}
	// Never save over a record that this version cannot read.
	if output.CID == "" || output.Value.JSON == nil || !isObject(*output.Value.JSON) {
		return Document{}, ErrUnavailable
	}
	return Document{Settings: *output.Value.JSON, Revision: output.CID}, nil
}

// Save replaces the settings and returns their new version. An empty revision
// means that the caller saw no saved settings.
func (s Store) Save(ctx context.Context, doer Doer, settings, revision string) (string, error) {
	if !isObject(settings) {
		return "", ErrInvalid
	}
	input := s.target()
	input["record"] = map[string]any{"$type": Collection, "json": settings, "updatedAt": syntax.DatetimeNow().String()}
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	// Signatures are full of HTML, and escaping makes each < six bytes.
	encoder.SetEscapeHTML(false)
	if encoder.Encode(input) != nil {
		return "", ErrInvalid
	}
	body := encoded.Bytes()
	if len(body) > maxRequestBytes {
		return "", ErrTooLarge
	}
	current, err := s.Read(ctx, doer)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return "", err
	}
	if current.Revision != revision {
		return "", ErrConflict
	}
	err = nil
	var output struct {
		CID string `json:"cid"`
	}
	if revision == "" {
		err = s.ensurePrivate(ctx, doer)
	}
	if err == nil {
		err = s.send(ctx, doer, http.MethodPost, "com.atproto.space.putRecord", "", body, &output)
	}
	if err != nil {
		return "", outside(err)
	}
	if output.CID == "" {
		return "", ErrUnavailable
	}
	return output.CID, nil
}

// ensurePrivate creates the Space before the first save. It also reads the
// policy back: another app can have made this Space for others to read, and a
// PDS can keep another policy than the one asked for.
func (s Store) ensurePrivate(ctx context.Context, doer Doer) error {
	var output struct {
		Policy map[string]json.RawMessage `json:"policy"`
	}
	lookup := func() error {
		return s.send(ctx, doer, http.MethodGet, "com.atproto.space.getSpace", "?"+url.Values{"space": {spaceuri.Wire(SpaceURI(s.DID))}}.Encode(), nil, &output)
	}
	err := lookup()
	if errors.Is(err, errNoSpace) {
		create, _ := json.Marshal(map[string]any{"spaceType": SpaceType, "skey": SpaceKey, "policy": map[string]string{"$type": PersonalPolicy}})
		if err = s.send(ctx, doer, http.MethodPost, "com.atproto.space.createSpace", "", create, nil); err == nil || errors.Is(err, errExists) {
			err = lookup()
		}
	}
	if err == nil && (len(output.Policy) != 1 || string(output.Policy["$type"]) != `"`+PersonalPolicy+`"`) {
		return ErrUnavailable
	}
	return err
}

// Delete removes the settings. Nothing saved counts as deleted.
func (s Store) Delete(ctx context.Context, doer Doer) error {
	body, _ := json.Marshal(s.target())
	err := s.send(ctx, doer, http.MethodPost, "com.atproto.space.deleteRecord", "", body, nil)
	if errors.Is(err, ErrNotFound) || errors.Is(err, errNoSpace) {
		return nil
	}
	return outside(err)
}

func outside(err error) error {
	if errors.Is(err, errNoSpace) || errors.Is(err, errExists) {
		return ErrUnavailable
	}
	return err
}

func isObject(value string) bool {
	return json.Valid([]byte(value)) && bytes.HasPrefix(bytes.TrimSpace([]byte(value)), []byte("{"))
}

func (s Store) send(ctx context.Context, doer Doer, method, endpoint, query string, body []byte, output any) error {
	request, err := http.NewRequestWithContext(ctx, method, s.Origin+"/xrpc/"+endpoint+query, bytes.NewReader(body))
	if err != nil {
		return ErrUnavailable
	}
	if method == http.MethodGet {
		request.Body = http.NoBody
	} else {
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	response, err := doer.Do(ctx, request, endpoint)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusTooManyRequests {
		return repository.NewRateLimitError(response.Header)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil || len(data) > maxResponseBytes {
		return ErrUnavailable
	}
	if response.StatusCode == http.StatusOK {
		if output != nil && json.Unmarshal(data, output) != nil {
			return ErrUnavailable
		}
		return nil
	}
	var reply struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(data, &reply)
	switch reply.Error {
	case "SpaceNotFound":
		return errNoSpace
	case "RepoNotFound", "RecordNotFound":
		return ErrNotFound
	case "SpaceAlreadyExists":
		return errExists
	case "ScopeMissingError", "ScopeMissing":
		return ErrNotConnected
	}
	switch response.StatusCode {
	case http.StatusInternalServerError:
		// Creation never changes a Space that exists. See spaceprovision.MayBeMissing.
		if endpoint == "com.atproto.space.getSpace" {
			return errNoSpace
		}
	case http.StatusUnauthorized:
		return ErrNotConnected
	case http.StatusRequestEntityTooLarge:
		return ErrTooLarge
	}
	return ErrUnavailable
}
