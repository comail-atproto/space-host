package spacecredential

import (
	"errors"
	"net/http"
	"strings"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/comail-atproto/space-host/internal/spacesdk"
)

func signSpaceRequest(request *http.Request, key atcrypto.PrivateKey, authorization, audience string) error {
	if request == nil || key == nil || !strings.HasPrefix(authorization, "Atproto-Space-Credential ") || strings.ContainsAny(authorization, "\r\n") {
		return errors.New("spacecredential: invalid signature input")
	}
	if _, err := syntax.ParseDID(audience); err != nil {
		return errors.New("spacecredential: invalid audience")
	}
	private, ok := key.(*atcrypto.PrivateKeyP256)
	if !ok {
		return errors.New("spacecredential: signature key must be P-256")
	}
	var headers map[string]string
	err := spacesdk.Call(request.Context(), map[string]any{
		"action": "sign", "key": private.Bytes(),
		"token": strings.TrimPrefix(authorization, "Atproto-Space-Credential "), "audience": audience,
	}, nil, &headers)
	if err != nil {
		return err
	}
	if request.Header == nil {
		request.Header = make(http.Header)
	}
	request.Header.Del("DPoP")
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	return nil
}
