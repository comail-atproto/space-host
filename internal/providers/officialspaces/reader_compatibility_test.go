package officialspaces

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/comail-atproto/space-host/internal/mailbox"
)

func TestCreateBatchRefusesNewReaderFormatsBeforeCredentials(t *testing.T) {
	initial := "initial-name-" + strings.Repeat("a", 64)
	tests := []struct {
		name       string
		collection string
		value      string
	}{
		{"subscribe", mailbox.IMAPIdentityCollection, `"kind":"subscribe"`},
		{"unsubscribe", mailbox.IMAPIdentityCollection, `"kind":"unsubscribe"`},
		{"folder-generation-claim", mailbox.FolderOperationCollection, `"operationId":"` + initial + `-g2"`},
		{"folder-generation-revision", mailbox.FolderRevisionCollection, `"operationId":"` + initial + `-g2"`},
	}
	for _, test := range tests {
		for _, mixed := range []bool{false, true} {
			name := test.name
			if mixed {
				name += "/mixed-batch"
			}
			t.Run(name, func(t *testing.T) {
				client := newTestClient(t, &scriptedDoer{}, &scriptedSource{})
				creates := []Create{{Collection: test.collection, RKey: "record-01", Value: json.RawMessage(`{"$type":"` + test.collection + `",` + test.value + `}`)}}
				if mixed {
					creates = append([]Create{{Collection: mailbox.MessageCollection, RKey: "message-01", Value: json.RawMessage(`{"$type":"email.atmos.message"}`)}}, creates...)
				}
				_, err := client.CreateBatch(context.Background(), creates)
				if source := client.writer.(*scriptedWriterSource); source.acquired != 0 {
					t.Fatalf("new reader format borrowed %d writer(s) without provider enforcement; result=%v", source.acquired, err)
				}
				if !errors.Is(err, ErrReaderCompatibilityRequired) {
					t.Fatalf("reader compatibility error = %v", err)
				}
			})
		}
	}
}

func TestCreateBatchKeepsExistingReaderFormatsWritable(t *testing.T) {
	initial := "initial-name-" + strings.Repeat("a", 64)
	for _, test := range []struct{ collection, value string }{
		{mailbox.IMAPIdentityCollection, `"kind":"folder"`},
		{mailbox.IMAPIdentityCollection, `"kind":"message"`},
		{mailbox.FolderOperationCollection, `"operationId":"` + initial + `"`},
		{mailbox.FolderRevisionCollection, `"operationId":"` + initial + `"`},
		{mailbox.FolderRevisionCollection, `"operationId":"rename-01"`},
	} {
		t.Run(test.collection+test.value, func(t *testing.T) {
			uri := testSpaceURI + "/" + testDID + "/" + test.collection + "/record-01"
			client := newTestClient(t, &scriptedDoer{handle: func(request *http.Request, _ string) (*http.Response, error) {
				return jsonResponse(request, http.StatusOK, `{"results":[{"$type":"com.atproto.space.applyWrites#createResult","uri":"`+uri+`","cid":"`+testCID+`"}]}`), nil
			}}, &scriptedSource{})
			results, err := client.CreateBatch(t.Context(), []Create{{Collection: test.collection, RKey: "record-01", Value: json.RawMessage(`{"$type":"` + test.collection + `",` + test.value + `}`)}})
			if err != nil || len(results) != 1 || results[0].URI != uri {
				t.Fatalf("existing format write: results=%+v error=%v", results, err)
			}
		})
	}
}
