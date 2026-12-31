package authorityv3

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/comail-atproto/space-host/internal/mailbox"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/htmlindex"
)

const (
	maxInventorySummaryBytes = 32 << 10
	maxShortSummaryField     = 1 << 10
	maxSummaryMIMEDepth      = 32
	maxSummaryMIMEParts      = 1000
)

var (
	bracketedMessageID = regexp.MustCompile(`<[^<>]+>`)
	headerLineBreaks   = regexp.MustCompile(`[\r\n]+`)
	legacyWordCharset  = regexp.MustCompile(`(?i)=\?(?:iso-8859-1|us-ascii)\?`)
	base64Noise        = regexp.MustCompile(`[^A-Za-z0-9+/]`)
	summaryWordDecoder = &mime.WordDecoder{CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
		data, err := io.ReadAll(input)
		if err != nil {
			return nil, err
		}
		return strings.NewReader(decodeSummaryText(data, charset)), nil
	}}
)

// summarizeEmail never refuses a message: one that is too large or too complex
// for a whole summary gets a short one, so that it cannot hide the others.
func summarizeEmail(raw []byte) (parsedEmailSummary, error) {
	summary, err := summarizeWholeEmail(raw)
	if errors.Is(err, mailbox.ErrMessageTooLarge) {
		return shortEmailSummary(raw), nil
	}
	return summary, err
}

// shortEmailSummary holds the sender, subject and date, as far as they stand at
// the start of the message.
func shortEmailSummary(raw []byte) parsedEmailSummary {
	raw = raw[:min(len(raw), maxInventorySummaryBytes/2)]
	raw = raw[:bytes.LastIndexByte(raw, '\n')+1]
	headers, _, _ := readSummaryHeaders(raw)
	short := missingContentSummary()
	short.summary.Preview = ""
	if from := summaryAddresses(headers["from"], true); len(from) > 0 && len(from[0].Email)+len(from[0].Name) <= maxShortSummaryField {
		short.summary.From = from[:1]
	}
	if threadID, found := summaryThreadID(headers); found && len(threadID) <= maxShortSummaryField {
		short.summary.ThreadID, short.logicalThreadID = threadID, false
	}
	short.summary.Subject = decodeSummaryHeader(firstHeader(headers, "subject"))
	if len(short.summary.Subject) > maxShortSummaryField {
		short.summary.Subject = strings.ToValidUTF8(short.summary.Subject[:maxShortSummaryField], "")
	}
	short.summary.SentAt = summarySentAt(headers)
	return short
}

func summarySentAt(headers map[string][]string) string {
	value := firstHeader(headers, "date")
	date, err := mail.ParseDate(value)
	if err != nil {
		date, err = time.Parse(time.RFC3339Nano, value)
	}
	if err != nil {
		return ""
	}
	return date.UTC().Format("2006-01-02T15:04:05.000Z")
}

func summarizeWholeEmail(raw []byte) (parsedEmailSummary, error) {
	headers, body, err := readSummaryHeaders(raw)
	if err != nil {
		return parsedEmailSummary{}, err
	}
	summary := EmailSummary{
		From:    summaryAddresses(headers["from"], true),
		To:      summaryAddresses(headers["to"], false),
		Cc:      summaryAddresses(headers["cc"], false),
		Bcc:     summaryAddresses(headers["bcc"], false),
		Subject: decodeSummaryHeader(firstHeader(headers, "subject")),
		SentAt:  summarySentAt(headers),
		Headers: headers,
	}
	threadID, found := summaryThreadID(headers)
	summary.ThreadID = threadID

	var content summaryMIME
	if err := content.readPart(func(key string) string { return firstHeader(headers, key) }, summaryBody(body), 0, false, nil); err != nil {
		return parsedEmailSummary{}, err
	}
	summary.Preview = content.preview()
	summary.HasAttachment = content.hasAttachment
	encoded, err := json.Marshal(summary)
	size := len(encoded)
	if !found {
		size += len("sha256-") + 64 // Space for the entry's logical thread ID.
	}
	if err != nil || size > maxInventorySummaryBytes {
		return parsedEmailSummary{}, mailbox.ErrMessageTooLarge
	}
	return parsedEmailSummary{summary: summary, logicalThreadID: !found}, nil
}

func firstHeader(headers map[string][]string, name string) string {
	if values := headers[strings.ToLower(name)]; len(values) != 0 {
		return values[0]
	}
	return ""
}

// Preserve folding whitespace and duplicate values for webmail's header filters.
func readSummaryHeaders(raw []byte) (map[string][]string, []byte, error) {
	headers := make(map[string][]string)
	var key string
	var value strings.Builder
	flush := func() {
		if key != "" {
			unfolded := headerLineBreaks.ReplaceAllString(value.String(), " ")
			headers[key] = append(headers[key], strings.Trim(unfolded, " \t"))
		}
		value.Reset()
	}
	remaining := raw
	for len(remaining) != 0 {
		line, rest, _ := bytes.Cut(remaining, []byte{'\n'})
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(line) == 0 {
			remaining = rest
			break
		}
		field, data, hasColon := bytes.Cut(line, []byte{':'})
		continuation := len(raw) != len(remaining) && (line[0] == ' ' || line[0] == '\t')
		if !continuation && (!hasColon || !validSummaryHeaderName(field)) {
			break
		}
		if len(raw)-len(rest) > maxInventorySummaryBytes {
			return nil, nil, mailbox.ErrMessageTooLarge
		}
		if continuation {
			value.WriteString(decodeSummaryText(line, ""))
		} else {
			flush()
			key = strings.ToLower(string(field))
			value.WriteString(decodeSummaryText(data, ""))
		}
		remaining = rest
	}
	flush()
	return headers, remaining, nil
}

func validSummaryHeaderName(field []byte) bool {
	for _, c := range field {
		if (c < '!' && c != ' ' && c != '\t') || c > '~' {
			return false
		}
	}
	return len(field) != 0
}

func decodeSummaryHeader(value string) string {
	decoded, err := summaryWordDecoder.DecodeHeader(legacyWordCharset.ReplaceAllString(value, "=?windows-1252?"))
	if err != nil {
		return value
	}
	return headerLineBreaks.ReplaceAllString(strings.ToValidUTF8(decoded, "\uFFFD"), " ")
}

func summaryAddresses(values []string, first bool) []EmailAddress {
	result := []EmailAddress{}
	parser := mail.AddressParser{WordDecoder: summaryWordDecoder}
	for _, raw := range values {
		if first {
			raw = firstAddressField(raw)
		}
		addresses, err := parser.ParseList(legacyWordCharset.ReplaceAllString(raw, "=?windows-1252?"))
		if err == nil {
			for _, address := range addresses {
				name := headerLineBreaks.ReplaceAllString(strings.ToValidUTF8(address.Name, "\uFFFD"), " ")
				result = append(result, EmailAddress{Email: address.Address, Name: name})
			}
		}
		if first {
			break
		}
	}
	return result
}

// From uses the first mailbox or group. Keep commas inside that group or a
// quoted display name for net/mail to parse.
func firstAddressField(value string) string {
	var quoted, escaped, group bool
	var comments, address int
	for i, r := range value {
		switch {
		case escaped:
			escaped = false
		case r == '\\' && (quoted || comments > 0):
			escaped = true
		case r == '"' && comments == 0:
			quoted = !quoted
		case quoted:
		case r == '(':
			comments++
		case comments > 0:
			if r == ')' {
				comments--
			}
		case r == '<' || r == '[':
			address++
		case (r == '>' || r == ']') && address > 0:
			address--
		case address > 0:
		case r == ':':
			group = true
		case r == ';' && group:
			return value[:i+1]
		case r == ',' && !group:
			return value[:i]
		}
	}
	return value
}

func summaryThreadID(headers map[string][]string) (string, bool) {
	for _, name := range []string{"references", "in-reply-to"} {
		value := decodeSummaryHeader(firstHeader(headers, name))
		if id := bracketedMessageID.FindString(value); id != "" {
			return id[1 : len(id)-1], true
		}
		if value != "" {
			for id := range strings.FieldsFuncSeq(value, summarySpace) {
				return id, true
			}
			return "", true
		}
	}
	if header := firstHeader(headers, "message-id"); header != "" {
		value := decodeSummaryHeader(header)
		return strings.TrimSuffix(strings.TrimPrefix(value, "<"), ">"), true
	}
	return "", false
}

type summaryMIME struct {
	groups        []*summaryTextGroup
	parts         int
	hasPlain      bool
	hasAttachment bool
}

type summaryTextGroup struct {
	plain, html []string
}

func summaryBody(body []byte) io.Reader {
	reader := bytes.NewReader(body)
	if len(body) == 0 || body[len(body)-1] == '\n' {
		return reader
	}
	// PostalMime supplies a newline at EOF. Use the message's line ending so
	// mime/multipart still recognizes a closing boundary on the last line.
	newline := "\n"
	if first := bytes.IndexByte(body, '\n'); first > 0 && body[first-1] == '\r' && body[len(body)-1] != '\r' {
		newline = "\r\n"
	}
	return io.MultiReader(reader, strings.NewReader(newline))
}

func (content *summaryMIME) readPart(get func(string) string, body io.Reader, depth int, related bool, alternative *summaryTextGroup) error {
	content.parts++
	if depth > maxSummaryMIMEDepth || content.parts > maxSummaryMIMEParts {
		return mailbox.ErrMessageTooLarge
	}
	mediaType, params, _ := mime.ParseMediaType(get("Content-Type"))
	if mediaType == "" {
		mediaType = "text/plain"
	}
	if boundary := params["boundary"]; strings.HasPrefix(mediaType, "multipart/") && boundary != "" {
		related = related || mediaType == "multipart/related"
		if mediaType == "multipart/alternative" {
			alternative = &summaryTextGroup{}
		}
		reader := multipart.NewReader(body, boundary)
		for {
			part, err := reader.NextRawPart()
			if err != nil {
				if errors.Is(err, multipart.ErrMessageTooLarge) {
					return mailbox.ErrMessageTooLarge
				}
				// Retain text from complete or truncated parts already read.
				return nil
			}
			if err := content.readPart(part.Header.Get, part, depth+1, related, alternative); err != nil {
				return err
			}
		}
	}
	disposition, _, _ := mime.ParseMediaType(get("Content-Disposition"))
	if disposition == "attachment" || (mediaType != "text/plain" && mediaType != "text/html") {
		if disposition != "inline" && (!related || get("Content-ID") == "") {
			content.hasAttachment = true
		}
		return nil
	}

	encoding := strings.ToLower(get("Content-Transfer-Encoding"))
	if encoding == "quoted-printable" {
		body = quotedprintable.NewReader(body)
	}
	// Some stored messages have invalid transfer encodings or truncated parts.
	// The bytes decoded before the parse error still make a useful preview.
	data, err := io.ReadAll(body)
	if errors.Is(err, io.ErrUnexpectedEOF) && encoding != "base64" && len(data) > 0 && data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	if encoding == "base64" {
		encoded, _, _ := bytes.Cut(data, []byte{'='})
		encoded = base64Noise.ReplaceAll(encoded, nil)
		decoded := make([]byte, base64.RawStdEncoding.DecodedLen(len(encoded)))
		n, _ := base64.RawStdEncoding.Decode(decoded, encoded)
		data = decoded[:n]
	}
	text := decodeSummaryText(data, params["charset"])
	if alternative == nil {
		alternative = &summaryTextGroup{}
	}
	if len(alternative.plain)+len(alternative.html) == 0 {
		content.groups = append(content.groups, alternative)
	}
	if mediaType == "text/html" {
		alternative.html = append(alternative.html, text)
	} else {
		if strings.EqualFold(params["format"], "flowed") {
			text = unfoldSummaryText(strings.ReplaceAll(text, "\r\n", "\n"), strings.EqualFold(params["delsp"], "yes"))
		}
		alternative.plain = append(alternative.plain, text)
		content.hasPlain = true
	}
	return nil
}

func decodeSummaryText(data []byte, charset string) string {
	if charset != "" {
		if strings.EqualFold(charset, "utf-16") && bytes.HasPrefix(data, []byte{0xfe, 0xff}) {
			charset = "utf-16be"
		}
		if enc, err := htmlindex.Get(charset); err == nil {
			decoded, _ := enc.NewDecoder().Bytes(data)
			return strings.TrimPrefix(string(decoded), "\uFEFF")
		}
	}
	if utf8.Valid(data) {
		return strings.TrimPrefix(string(data), "\uFEFF")
	}
	decoded, _ := charmap.Windows1252.NewDecoder().Bytes(data)
	return string(decoded)
}

func unfoldSummaryText(text string, deleteSpace bool) string {
	var result strings.Builder
	var previous string
	var flowed bool
	var depth int
	first := true
	for line := range strings.SplitSeq(text, "\n") {
		quoteDepth := len(line) - len(strings.TrimLeft(line, ">"))
		content := strings.TrimPrefix(line[quoteDepth:], " ")
		signature := content == "-- "
		if flowed && quoteDepth == depth && !signature {
			if deleteSpace {
				previous = strings.TrimSuffix(previous, " ")
			}
		} else {
			if quoteDepth > 0 {
				content = line
			}
			if !first {
				previous += "\n"
			}
		}
		result.WriteString(previous)
		previous = content
		depth, flowed = quoteDepth, !signature && strings.HasSuffix(content, " ")
		first = false
	}
	result.WriteString(previous)
	return result.String()
}

func (content *summaryMIME) preview() string {
	if !content.hasPlain {
		return ""
	}
	var prefix strings.Builder
	var space bool
	var width int
	appendText := func(text string) {
		for _, r := range text {
			if summarySpace(r) {
				if space {
					continue
				}
				r, space = ' ', true
			} else {
				space = false
			}
			width++
			if r > 0xffff {
				width++
			}
			if width > 256 {
				return
			}
			prefix.WriteRune(r)
		}
	}
	first := true
	for _, group := range content.groups {
		parts := group.plain
		if len(parts) == 0 {
			parts = group.html
		}
		for _, part := range parts {
			if !first {
				appendText("\n")
			}
			first = false
			if len(group.plain) == 0 {
				part = htmlSummaryText(part)
			}
			appendText(part)
			if width >= 256 {
				return prefix.String()
			}
		}
	}
	return prefix.String()
}

func summarySpace(r rune) bool {
	// Match JavaScript's whitespace in Bulwark's preview and bare thread IDs.
	return (unicode.IsSpace(r) && r != '\u0085') || r == '\uFEFF'
}

var (
	htmlSummaryHidden = regexp.MustCompile(`(?is)<!--.*?-->|<script\b[^>]*>.*?</script\b[^>]*>|<style\b[^>]*>.*?</style\b[^>]*>`)
	htmlSummaryStart  = regexp.MustCompile(`(?is)<body\b[^>]*>|</head\b[^>]*>|<!doctype\b[^>]*>`)
	htmlSummaryEnd    = regexp.MustCompile(`(?is)</(?:body|html)\b[^>]*>`)
	htmlSummaryLinks  = regexp.MustCompile(`(?i)<a\b[^>]*?href[\t\n\r ]*=[\t\n\r ]*["']?([^\s"'<>]+)[^>]*>`)
	htmlSummaryInline = regexp.MustCompile(`(?i)</?(?:span|em|i|strong|b|u|a)\b[^>]*>`)
	htmlSummaryList   = regexp.MustCompile(`(?i)<li\b[^>]*>\s*`)
	htmlSummaryRule   = regexp.MustCompile(`<hr\b[^>]*>`)
	htmlSummaryTags   = regexp.MustCompile(`<[^>]*>`)
)

func htmlSummaryText(value string) string {
	value = htmlSummaryHidden.ReplaceAllString(value, " ")
	if starts := htmlSummaryStart.FindAllStringIndex(value, -1); len(starts) != 0 {
		value = value[starts[len(starts)-1][1]:]
	}
	if end := htmlSummaryEnd.FindStringIndex(value); end != nil {
		value = value[:end[0]]
	}
	value = htmlSummaryLinks.ReplaceAllString(value, " (${1}) ")
	value = htmlSummaryInline.ReplaceAllString(value, "")
	value = htmlSummaryList.ReplaceAllString(value, "* ")
	value = htmlSummaryRule.ReplaceAllString(value, " ------------- ")
	value = htmlSummaryTags.ReplaceAllString(value, " ")
	return html.UnescapeString(value)
}
