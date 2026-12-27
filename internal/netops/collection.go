package netops

import (
	"path/filepath"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/store"
)

func (r Runtime) latest() string {
	if r.env().Managed() {
		return store.LatestDir(r.env().Paths("").Collections())
	}
	if r.collectionRoot != "" {
		return store.LatestDir(r.collectionRoot)
	}
	if r.profile != nil {
		return store.LatestDir(r.env().ToolDir(r.profile.Name))
	}
	return store.LatestDir(r.env().CollectionDir())
}

func (r Runtime) collectionPath(name string) (string, error) {
	root := r.latest()
	if root == "" {
		return "", bootstrap.ErrConfig
	}
	return filepath.Join(root, name), nil
}
