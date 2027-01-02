package atmail

import (
	"time"
)

// Letter is one message with its files, as Space Host and Inbox hand it to each
// other. Inbox turns it into an email and back, so no email is in here.
type Letter struct {
	MessageID string `json:"messageId"`
	Sender    string `json:"sender,omitempty"`
	// EnvelopeCID is set on the way in. An answer names the message with it.
	EnvelopeCID string `json:"envelopeCid,omitempty"`
	// EmailID is the Message-ID that the email of a Comail member has. Comail adds
	// it to the contents, so that an answer finds its way back to that email.
	EmailID   string    `json:"emailId,omitempty"`
	To        []string  `json:"to"`
	Cc        []string  `json:"cc"`
	Subject   string    `json:"subject"`
	CreatedAt time.Time `json:"createdAt"`
	// Markdown is empty when BodyType names a body that Comail does not know.
	Markdown string       `json:"markdown"`
	BodyType string       `json:"bodyType,omitempty"`
	Parents  []LetterRef  `json:"parents,omitempty"`
	Files    []LetterFile `json:"files,omitempty"`
	Earlier  []Letter     `json:"earlier,omitempty"`
}

// LetterRef names an earlier message. For one that the member sent, EmailID is
// there on the way in, and EnvelopeCID may be missing on the way out.
type LetterRef struct {
	Sender      string `json:"sender"`
	MessageID   string `json:"messageId"`
	EnvelopeCID string `json:"envelopeCid,omitempty"`
	EmailID     string `json:"emailId,omitempty"`
}

type LetterFile struct {
	Name     string `json:"name"`
	MIMEType string `json:"mimeType"`
	Data     []byte `json:"data"`
}

// BridgeLimits is what a Comail mailbox takes: 10 MiB for the whole email. Files grow
// by more than a third in it, and the text is there twice.
func BridgeLimits() Limits {
	limits := Ceilings()
	limits.AttachmentBytes, limits.TotalAttachmentBytes = 6<<20, 6<<20
	return limits
}

// EmailIDField is the field in the contents that holds Letter.EmailID. Apps that
// don't know it keep it, as they keep every field.
const EmailIDField = "email.atmos.messageId"

const maxEmailID = 512

// EmailID returns the Message-ID that a Comail member's message names, or "".
func (r Received) EmailID() string {
	id, _ := r.Message.Extensions[EmailIDField].(string)
	if len(id) > maxEmailID {
		return ""
	}
	return id
}

// Letter returns the message without the content of its files.
func (r Received) Letter() Letter {
	letter := Letter{MessageID: r.Message.ID, Sender: r.Message.Sender, EnvelopeCID: r.EnvelopeCID, To: append([]string{}, r.Message.To...), Cc: append([]string{}, r.Message.Cc...), Subject: r.Message.Subject,
		CreatedAt: r.Message.CreatedAt, Markdown: r.Message.Markdown}
	if r.BodyType != markdownType {
		letter.BodyType = r.BodyType
	}
	for _, ref := range r.Message.Ancestors {
		letter.Parents = append(letter.Parents, LetterRef{Sender: ref.Sender, MessageID: ref.MessageID, EnvelopeCID: ref.EnvelopeCID})
	}
	return letter
}

// KeepAncestors shortens a conversation the way the proposal asks: the first
// message and the newest ones stay.
func KeepAncestors(refs []MessageRef) []MessageRef {
	if len(refs) <= maxAncestors {
		return refs
	}
	return append(append([]MessageRef{}, refs[0]), refs[len(refs)-maxAncestors+1:]...)
}
