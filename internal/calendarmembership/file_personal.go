package calendarmembership

import (
	"strings"

	"github.com/comail-atproto/space-host/internal/fileauthority"
	"github.com/comail-atproto/space-host/internal/providers/officialspaces"
	"github.com/comail-atproto/space-host/internal/repository"
)

// NewFilePersonal exposes only fresh actor-private ACL inspection for the exact
// file profile. Its authenticated doer needs a separate file grant.
func NewFilePersonal(cfg Config, actor string, doer Doer) (*PersonalInspector, error) {
	key, ok := strings.CutPrefix(cfg.SpaceURI, "at://"+actor+"/space/"+fileauthority.Namespace(cfg.SpaceURI)+"/")
	target, err := fileauthority.NewTarget(cfg.Origin, actor, key)
	if !ok || err != nil || target.SpaceURI != cfg.SpaceURI || !officialspaces.ValidFilePersonalTarget(cfg.SpaceURI, cfg.Epoch) || doer == nil {
		return nil, repository.ErrTarget
	}
	client, err := newClient(cfg, actor, doer)
	if err != nil {
		return nil, err
	}
	return &PersonalInspector{client: client}, nil
}
