package spaceprovision

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/comail-atproto/space-host/internal/spaceuri"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/atmail"
	"github.com/comail-atproto/space-host/internal/calendar"
	"github.com/comail-atproto/space-host/internal/contacts"
	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/incoming"
	"github.com/comail-atproto/space-host/internal/mailbox"
	"github.com/comail-atproto/space-host/internal/repository"
)

const (
	createSpaceEndpoint  = "com.atproto.space.createSpace"
	updateSpaceEndpoint  = "com.atproto.space.updateSpace"
	getSpaceEndpoint     = "com.atproto.space.getSpace"
	listMembersEndpoint  = "com.atproto.memberspace.listMembers"
	memberListPolicyType = "com.atproto.memberspace.policy"
	personalPolicyType   = "com.atproto.personalspace.policy"
	maxJSONResponseBytes = 64 * 1024
)

// ErrUnsupported means the PDS explicitly rejected a Spaces XRPC method.
var ErrUnsupported = errors.New("spaceprovision: PDS does not support Spaces")

// ErrSpaceNotFound identifies a missing Space so callers can create it without
// treating authorization, network, or declaration failures as absence.
var ErrSpaceNotFound = errors.New("spaceprovision: Space not found")

// IsSpaceNotFoundResponse matches a SpaceNotFound XRPC error on HTTP 400 or 404.
// A bare HTTP 404 or a different error code must never be treated as proof that
// a Space is absent.
func IsSpaceNotFoundResponse(status int, body io.Reader) bool {
	return isSpaceNotFound(status, decodeErrorCode(body))
}

func isSpaceNotFound(status int, code string) bool {
	return (status == http.StatusBadRequest || status == http.StatusNotFound) && code == "SpaceNotFound"
}

func isSpaceAlreadyExists(status int, code string) bool {
	return (status == http.StatusBadRequest || status == http.StatusConflict) && code == "SpaceAlreadyExists"
}

func hasStatusCode(err error, match func(int, string) bool) bool {
	var status *StatusError
	return errors.As(err, &status) && match(status.Status, status.Code)
}

// MayBeMissing says whether a failed lookup allows an attempt to create the
// Space. The PDS of a Blacksky member answered the first lookup of a new mailbox
// with HTTP 500 and no reason, where other PDSs say SpaceNotFound. An attempt is
// safe: creation never changes a Space that exists, and Ensure then checks what
// is there. A real failure of the PDS fails Ensure as well.
func MayBeMissing(err error) bool {
	var status *StatusError
	return errors.Is(err, ErrSpaceNotFound) ||
		errors.As(err, &status) && status.Step == "get" &&
			(isSpaceNotFound(status.Status, status.Code) || status.Status == http.StatusInternalServerError && !status.NonceMissing)
}

var errMemberEnumerationForbidden = errors.New("spaceprovision: member enumeration forbidden")

var errReadResponse = errors.New("spaceprovision: read response")

var endpointSteps = map[string]string{createSpaceEndpoint: "create", updateSpaceEndpoint: "update", getSpaceEndpoint: "get", listMembersEndpoint: "list_members", putRecordEndpoint: "put_record", deleteRecordEndpoint: "delete_record"}

// StatusError keeps the failed step, HTTP status and XRPC error name of a
// Spaces reply. It never holds other reply text, so callers may log all fields.
type StatusError struct {
	Step   string
	Status int
	// Code is the reply's XRPC error name when it is a short ASCII
	// identifier, else empty.
	Code string
	// NonceMissing means the reply had no DPoP nonce. A PDS sets the nonce
	// when its OAuth check starts, so the request was refused before that.
	NonceMissing bool
	cause        error
}

// safeErrorName keeps an XRPC error name only if it cannot carry a DID, URL
// or free text into a log line.
func safeErrorName(code string) string {
	if len(code) > 64 {
		return ""
	}
	for _, r := range code {
		if (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			return ""
		}
	}
	return code
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("spaceprovision: %s failed with HTTP %d", e.Step, e.Status)
}

func (e *StatusError) HTTPStatus() int { return e.Status }
func (e *StatusError) Unwrap() error   { return e.cause }

type Doer interface {
	Do(context.Context, *http.Request, string) (*http.Response, error)
}

type Config struct {
	Origin    string
	DID       string
	SpaceKey  string
	SpaceType string
	AllowHTTP bool
}

type Result struct {
	SpaceURI string `json:"spaceUri"`
	Created  bool   `json:"created"`
}

type Client struct {
	origin    string
	did       string
	spaceKey  string
	spaceURI  string
	spaceType string
	doer      Doer
}

func New(config Config, doer Doer) (*Client, error) {
	if doer == nil {
		return nil, errors.New("spaceprovision: authenticated doer is required")
	}
	did, err := syntax.ParseDID(config.DID)
	if err != nil {
		return nil, errors.New("spaceprovision: exact authority DID is required")
	}
	key, err := syntax.ParseRecordKey(config.SpaceKey)
	if err != nil || key.String() == "*" {
		return nil, errors.New("spaceprovision: exact mailbox space key is required")
	}
	origin, err := cleanOrigin(config.Origin, config.AllowHTTP)
	if err != nil {
		return nil, err
	}
	spaceType := config.SpaceType
	if spaceType == "" {
		spaceType = mailbox.MailboxSpaceType
	}
	if spaceType != mailbox.MailboxSpaceType && spaceType != calendar.SpaceType && spaceType != calendar.CanonicalSpaceType && spaceType != calendar.CanonicalPersonalSpaceType && spaceType != contacts.SpaceType && spaceType != fileauthority.PersonalSpaceType && spaceType != atmail.MailboxSpaceType && spaceType != atmail.StoreSpaceType && spaceType != incoming.SpaceType {
		return nil, repository.ErrTarget
	}
	spaceURI := "at://" + did.String() + "/space/" + spaceType + "/" + key.String()
	return &Client{origin: origin, did: did.String(), spaceKey: key.String(), spaceType: spaceType, spaceURI: spaceURI, doer: doer}, nil
}

// Open checks the Space and creates it when it can be missing.
func (c *Client) Open(ctx context.Context) error {
	err := c.Verify(ctx)
	if MayBeMissing(err) {
		_, err = c.Ensure(ctx)
	}
	return err
}

// Ensure tries to create the predetermined mailbox Space. If it already
// exists, check its policy and membership before reuse. It must use
// member-list access for readers and open access for apps. A Space for incoming
// mail also allows public writes. The owner may be implicit or listed as the
// only member.
func (c *Client) Ensure(ctx context.Context) (Result, error) {
	created, err := c.create(ctx)
	if err != nil {
		return Result{}, err
	}
	if err := c.verifyConfig(ctx, c.isMailboxPolicy); err != nil {
		// Opening a closed incoming Space again restores publicWrite: true only
		// if the existing Space is still a private owner-only member Space.
		if c.takesMail() && !created && errors.Is(err, repository.ErrTarget) && c.verifyConfig(ctx, IsPrivateMembersPolicy) == nil {
			if updateErr := c.updateWritePolicy(ctx, true); updateErr != nil {
				return Result{}, updateErr
			}
			if err = c.verifyConfig(ctx, c.isMailboxPolicy); err != nil {
				return Result{}, err
			}
		} else {
			return Result{}, err
		}
	}
	if c.spaceType == atmail.StoreSpaceType {
		return Result{SpaceURI: c.spaceURI, Created: created}, nil
	}
	if err := c.verifyMembers(ctx); err != nil {
		// Some providers require management access to list members. Allow
		// that specific denial only after this call created a Space whose grant
		// cannot add members. The grant for incoming mail can update a Space, so
		// it and existing Spaces must always pass the membership check.
		if c.takesMail() || !created || !errors.Is(err, errMemberEnumerationForbidden) {
			return Result{}, err
		}
	}
	return Result{SpaceURI: c.spaceURI, Created: created}, nil
}

// Verify checks current declaration and membership without creating a Space.
func (c *Client) Verify(ctx context.Context) error {
	if err := c.verifyConfig(ctx, c.isMailboxPolicy); err != nil {
		return err
	}
	if c.spaceType == atmail.StoreSpaceType {
		return nil
	}
	return c.verifyMembers(ctx)
}

func (c *Client) create(ctx context.Context) (bool, error) {
	input := struct {
		SpaceType string `json:"spaceType"`
		SpaceKey  string `json:"skey"`
		Policy    any    `json:"policy"`
	}{
		SpaceType: c.spaceType, SpaceKey: c.spaceKey,
		Policy: unionType{Type: memberListPolicyType},
	}
	if c.takesMail() {
		input.Policy = map[string]any{"$type": memberListPolicyType, "publicRead": false, "publicWrite": true}
	} else if c.spaceType == atmail.StoreSpaceType {
		input.Policy = unionType{Type: personalPolicyType}
	}
	response, err := c.request(ctx, http.MethodPost, createSpaceEndpoint, nil, input)
	if err != nil {
		if hasStatusCode(err, isSpaceAlreadyExists) {
			return false, nil
		}
		return false, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		code := decodeErrorCode(response.Body)
		if unsupportedMethod(response.StatusCode, code) {
			return false, ErrUnsupported
		}
		if isSpaceAlreadyExists(response.StatusCode, code) {
			return false, nil
		}
		return false, &StatusError{Step: "create", Status: response.StatusCode, Code: safeErrorName(code)}
	}
	var output spaceRefResponse
	err = decodeStrictBounded(response.Body, &output)
	if errors.Is(err, errReadResponse) {
		return false, err
	}
	// rsky includes the old at:// URI alongside the current Space reference.
	if err != nil || !MatchesResponseSpace(output.Space, output.URI, c.spaceURI) && !output.matchesPair(c.spaceURI, c.spaceURI) {
		return false, fmt.Errorf("%w: create response target mismatch", repository.ErrTarget)
	}
	return true, nil
}

func (c *Client) verifyConfig(ctx context.Context, allowed func([]byte) bool) error {
	query := url.Values{"space": {spaceuri.Wire(c.spaceURI)}}
	response, err := c.request(ctx, http.MethodGet, getSpaceEndpoint, query, nil)
	if err != nil {
		if hasStatusCode(err, isSpaceNotFound) {
			return fmt.Errorf("%w: get mailbox returned SpaceNotFound", ErrSpaceNotFound)
		}
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		code := decodeErrorCode(response.Body)
		if isSpaceNotFound(response.StatusCode, code) {
			return fmt.Errorf("%w: get mailbox returned SpaceNotFound", ErrSpaceNotFound)
		}
		return &StatusError{Step: "get", Status: response.StatusCode, Code: safeErrorName(code)}
	}
	var output spaceDeclaration
	if err := decodeStrictBounded(response.Body, &output); err != nil {
		return err
	}
	if !output.matches(c.spaceURI) || !allowed(output.Policy) {
		return fmt.Errorf("%w: mailbox declaration drift", repository.ErrTarget)
	}
	return nil
}

func (c *Client) verifyMembers(ctx context.Context) error {
	// Providers differ on whether the authority is implicit or returned as a
	// member, and some return a cursor for every non-empty page. Follow one
	// continuation so the latter cannot hide a foreign member. Member objects
	// may carry non-authority metadata; only their exact DID affects access.
	var cursor string
	ownerSeen := false
	for page := 0; page < 2; page++ {
		query := url.Values{"space": {spaceuri.Wire(c.spaceURI)}, "limit": {"100"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		response, err := c.request(ctx, http.MethodGet, listMembersEndpoint, query, nil)
		if err != nil {
			return err
		}
		if response.StatusCode != http.StatusOK {
			code := safeErrorName(decodeErrorCode(response.Body))
			_ = response.Body.Close()
			if response.StatusCode == http.StatusForbidden {
				return fmt.Errorf("%w: %w", errMemberEnumerationForbidden, &StatusError{Step: "list_members", Status: response.StatusCode, Code: code})
			}
			return &StatusError{Step: "list_members", Status: response.StatusCode, Code: code}
		}
		var output struct {
			Cursor  string            `json:"cursor,omitempty"`
			Members []json.RawMessage `json:"members"`
		}
		decodeErr := decodeStrictBounded(response.Body, &output)
		_ = response.Body.Close()
		if decodeErr != nil {
			return decodeErr
		}
		if output.Members == nil {
			return fmt.Errorf("%w: mailbox member-list drift", repository.ErrTarget)
		}
		for _, encoded := range output.Members {
			var member struct {
				DID string `json:"did"`
			}
			if ownerSeen || json.Unmarshal(encoded, &member) != nil || member.DID != c.did {
				return fmt.Errorf("%w: mailbox member-list drift", repository.ErrTarget)
			}
			ownerSeen = true
		}
		if output.Cursor == "" {
			return nil
		}
		if output.Cursor == cursor {
			return fmt.Errorf("%w: mailbox member-list drift", repository.ErrTarget)
		}
		cursor = output.Cursor
	}
	return fmt.Errorf("%w: mailbox member-list drift", repository.ErrTarget)
}

type spaceRefResponse struct {
	Space json.RawMessage `json:"space"`
	URI   json.RawMessage `json:"uri"`
}

type spaceDeclaration struct {
	spaceRefResponse
	Policy json.RawMessage `json:"policy"`
	Config json.RawMessage `json:"config"`
}

func (d spaceDeclaration) matches(expected string) bool {
	if d.Config != nil {
		// rsky repeats the current URI on lookup and mirrors the policy
		// for older clients. Both descriptions must agree.
		return d.matchesPair(expected, spaceuri.Wire(expected)) && privateLegacyConfig(d.Config)
	}
	return MatchesResponseSpace(d.Space, d.URI, expected)
}

// IsPrivateMembersSpace checks a whole getSpace response: the exact Space, in
// the form of any known PDS, with the private policy used by Comail.
func IsPrivateMembersSpace(response []byte, expected string) bool {
	var declared spaceDeclaration
	return decodeStrictBounded(bytes.NewReader(response), &declared) == nil && declared.matches(expected) && isMembersPolicy(declared.Policy, false)
}

func (r spaceRefResponse) matchesPair(expected, alias string) bool {
	var uri string
	return MatchesResponseSpace(r.Space, nil, expected) && json.Unmarshal(r.URI, &uri) == nil && uri == alias
}

func privateLegacyConfig(raw []byte) bool {
	var config struct {
		Type      string    `json:"$type"`
		Policy    string    `json:"policy"`
		AppAccess unionType `json:"appAccess"`
	}
	return decodeStrictBounded(bytes.NewReader(raw), &config) == nil &&
		config.Type == "com.atproto.simplespace.defs#config" && config.Policy == "member-list" &&
		config.AppAccess.Type == "com.atproto.simplespace.defs#appAccessOpen"
}

// MatchesResponseSpace checks the Space reference returned by either alpha.
// A response must use one field and identify the requested Space in the
// at:space/ form; expected is Comail's internal Space URI.
func MatchesResponseSpace(space, uri json.RawMessage, expected string) bool {
	if space == nil {
		space = uri
	} else if uri != nil {
		return false
	}
	var actual string
	return json.Unmarshal(space, &actual) == nil && actual != "" && actual == spaceuri.Wire(expected)
}

type unionType struct {
	Type string `json:"$type"`
}

// IsPrivateMembersPolicy accepts the private, unrestricted-app policy used by
// Comail. The PDS may omit false defaults or return them explicitly.
func IsPrivateMembersPolicy(raw []byte) bool {
	return isMembersPolicy(raw, false)
}

func (c *Client) isMailboxPolicy(raw []byte) bool {
	if c.spaceType == atmail.StoreSpaceType {
		return isPersonalSpacePolicy(raw)
	}
	return isMembersPolicy(raw, c.takesMail())
}

// takesMail says whether other accounts can write to this Space.
func (c *Client) takesMail() bool {
	return c.spaceType == atmail.MailboxSpaceType || c.spaceType == incoming.SpaceType
}

func isPersonalSpacePolicy(raw []byte) bool {
	var fields map[string]json.RawMessage
	if decodeStrictBounded(bytes.NewReader(raw), &fields) != nil {
		return false
	}
	var policyType string
	if json.Unmarshal(fields["$type"], &policyType) != nil || policyType != personalPolicyType {
		return false
	}
	return len(fields) == 1
}

func isMembersPolicy(raw []byte, publicWrite bool) bool {
	var fields map[string]json.RawMessage
	if decodeStrictBounded(bytes.NewReader(raw), &fields) != nil {
		return false
	}
	var policyType string
	if json.Unmarshal(fields["$type"], &policyType) != nil || policyType != memberListPolicyType {
		return false
	}
	if publicWrite && !bytes.Equal(bytes.TrimSpace(fields["publicWrite"]), []byte("true")) {
		return false
	}
	for name, value := range fields {
		switch name {
		case "$type":
		case "publicWrite":
			want := "false"
			if publicWrite {
				want = "true"
			}
			if !bytes.Equal(bytes.TrimSpace(value), []byte(want)) {
				return false
			}
		case "publicRead", "publishPolicy", "publishMembers":
			if !bytes.Equal(bytes.TrimSpace(value), []byte("false")) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func (c *Client) request(ctx context.Context, method, endpoint string, query url.Values, body any) (*http.Response, error) {
	target, err := url.Parse(c.origin + "/xrpc/" + endpoint)
	if err != nil {
		return nil, errors.New("spaceprovision: construct request target")
	}
	if query != nil {
		target.RawQuery = query.Encode()
	}
	var encoded []byte
	if body != nil {
		encoded, err = json.Marshal(body)
		if err != nil {
			return nil, errors.New("spaceprovision: encode request")
		}
	}
	request, err := http.NewRequestWithContext(ctx, method, target.String(), bytes.NewReader(encoded))
	if err != nil {
		return nil, errors.New("spaceprovision: construct request")
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.doer.Do(ctx, request, endpoint)
	var reply interface {
		HTTPStatus() int
		XRPCErrorName() string
		NonceAbsent() bool
	}
	if errors.As(err, &reply) {
		// The doer rejected a reply it could not use, such as one without a
		// DPoP nonce. Keep the step and error name for diagnostics.
		return nil, &StatusError{Step: endpointSteps[endpoint], Status: reply.HTTPStatus(), Code: safeErrorName(reply.XRPCErrorName()), NonceMissing: reply.NonceAbsent(), cause: err}
	}
	if err != nil {
		return nil, err
	}
	if response == nil || response.Body == nil || response.Request == nil || !sameOrigin(response.Request.URL, c.origin) ||
		(response.Request.Host != "" && !strings.EqualFold(response.Request.Host, response.Request.URL.Host)) {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, repository.ErrTarget
	}
	if response.StatusCode == http.StatusTooManyRequests {
		defer response.Body.Close()
		return nil, repository.NewRateLimitError(response.Header)
	}
	return response, nil
}

func decodeStrictBounded(reader io.Reader, output any) error {
	data, err := io.ReadAll(io.LimitReader(reader, maxJSONResponseBytes+1))
	if err != nil {
		// Transport read errors hold no reply text; keep them so timeouts stay visible.
		return fmt.Errorf("%w: %w", errReadResponse, err)
	}
	if len(data) > maxJSONResponseBytes {
		return errors.New("spaceprovision: JSON response exceeded limit")
	}
	if hasDuplicateJSONField(data) {
		return errors.New("spaceprovision: invalid JSON response")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		return errors.New("spaceprovision: invalid JSON response")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("spaceprovision: JSON response contained trailing data")
	}
	return nil
}

func hasDuplicateJSONField(data []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if scanDuplicateJSONField(decoder, 0) {
		return true
	}
	_, err := decoder.Token()
	return !errors.Is(err, io.EOF)
}

func scanDuplicateJSONField(decoder *json.Decoder, depth int) bool {
	if depth > 128 {
		return true
	}
	token, err := decoder.Token()
	if err != nil {
		return true
	}
	delimiter, composite := token.(json.Delim)
	if !composite {
		return false
	}
	switch delimiter {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, keyErr := decoder.Token()
			key, ok := keyToken.(string)
			if keyErr != nil || !ok {
				return true
			}
			if _, duplicate := seen[key]; duplicate {
				return true
			}
			seen[key] = struct{}{}
			if scanDuplicateJSONField(decoder, depth+1) {
				return true
			}
		}
		closeToken, closeErr := decoder.Token()
		return closeErr != nil || closeToken != json.Delim('}')
	case '[':
		for decoder.More() {
			if scanDuplicateJSONField(decoder, depth+1) {
				return true
			}
		}
		closeToken, closeErr := decoder.Token()
		return closeErr != nil || closeToken != json.Delim(']')
	default:
		return true
	}
}

func decodeErrorCode(reader io.Reader) string {
	if reader == nil {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(reader, maxJSONResponseBytes+1))
	if err != nil || len(data) > maxJSONResponseBytes {
		return ""
	}
	var output struct {
		Error string `json:"error"`
	}
	if hasDuplicateJSONField(data) || json.Unmarshal(data, &output) != nil || len(output.Error) > 128 || strings.ContainsAny(output.Error, " \t\r\n") {
		return ""
	}
	return output.Error
}

// IsUnsupportedResponse consumes a bounded XRPC error body. Bare 404s, grant
// denials and server outages do not establish that Spaces is unsupported.
func IsUnsupportedResponse(response *http.Response) bool {
	_, unsupported := ReadErrorCode(response)
	return unsupported
}

// ReadErrorCode consumes one bounded XRPC error and reports whether the
// provider explicitly rejected the method.
func ReadErrorCode(response *http.Response) (code string, unsupported bool) {
	if response == nil || response.Body == nil {
		return "", false
	}
	switch response.StatusCode {
	case 400, 404, 501:
		code = safeErrorName(decodeErrorCode(response.Body))
		return code, unsupportedMethod(response.StatusCode, code)
	default:
		return "", false
	}
}

// IsEmptyWriterList requires an explicit empty list with no further pages.
func IsEmptyWriterList(body io.Reader) bool {
	var fields map[string][]json.RawMessage
	return decodeStrictBounded(body, &fields) == nil && len(fields) == 1 &&
		fields["repos"] != nil && len(fields["repos"]) == 0
}

func unsupportedMethod(status int, code string) bool {
	return (status == 400 || status == 404 || status == 501) && (code == "UnknownXRPCMethod" || code == "MethodNotImplemented")
}

func cleanOrigin(raw string, allowHTTP bool) (string, error) {
	origin, err := url.Parse(raw)
	if err != nil || origin.Hostname() == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || (origin.Path != "" && origin.Path != "/") {
		return "", errors.New("spaceprovision: provider must be a clean origin")
	}
	if origin.Scheme == "http" {
		ip := net.ParseIP(origin.Hostname())
		if !allowHTTP || origin.Port() == "" || ip == nil || !ip.IsLoopback() {
			return "", errors.New("spaceprovision: HTTP is allowed only for an explicit loopback test origin")
		}
	} else if origin.Scheme != "https" {
		return "", errors.New("spaceprovision: provider must use HTTPS")
	}
	origin.Scheme = strings.ToLower(origin.Scheme)
	hostname := strings.ToLower(origin.Hostname())
	port := origin.Port()
	if (origin.Scheme == "https" && port == "443") || (origin.Scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		origin.Host = net.JoinHostPort(hostname, port)
	} else if strings.Contains(hostname, ":") {
		origin.Host = "[" + hostname + "]"
	} else {
		origin.Host = hostname
	}
	origin.Path = ""
	origin.RawPath = ""
	return strings.TrimSuffix(origin.String(), "/"), nil
}

func sameOrigin(target *url.URL, expected string) bool {
	want, err := url.Parse(expected)
	if err != nil || target == nil || target.User != nil || target.Opaque != "" || target.Host == "" || target.Fragment != "" {
		return false
	}
	return strings.EqualFold(target.Scheme, want.Scheme) && strings.EqualFold(target.Hostname(), want.Hostname()) && effectivePort(target) == effectivePort(want)
}

func effectivePort(target *url.URL) string {
	if target.Port() != "" {
		return target.Port()
	}
	if target.Scheme == "https" {
		return "443"
	}
	return ""
}
