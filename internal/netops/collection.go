package netops

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/disk"
)

var errCollectionConflict = errors.New("新旧采集目录指向不同的数据，请核对 latest 与原目录")

// collectionPath gives old and new clients access to the same store. A
// custom collection root has no relationship to the user's previous stores.
func collectionPath(env bootstrap.Env, name, oldName string) (string, error) {
	root := env.CollectionDir()
	if root == "" {
		return "", bootstrap.ErrConfig
	}
	latest := store.LatestDir(root)
	current := filepath.Join(latest, name)
	if env.Environ["GATEWORK_COLLECTIONS_DIR"] != "" {
		return current, nil
	}
	if err := disk.PrepareDir(latest); err != nil {
		return "", err
	}
	old := filepath.Join(root, oldName)
	// Adopt the existing store, or use latest as the physical location for
	// a new installation. A link is created exclusively, never replaced.
	dest, link, target := old, current, filepath.Join("..", oldName)
	if _, err := os.Lstat(old); errors.Is(err, fs.ErrNotExist) {
		dest, link, target = current, old, filepath.Join("latest", name)
	} else if err != nil {
		return "", err
	}
	if err := disk.PrepareDir(dest); err != nil {
		return "", err
	}
	if err := os.Symlink(target, link); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", err
	}
	a, err := os.Stat(dest)
	if err != nil {
		return "", err
	}
	b, err := os.Stat(link)
	if err != nil {
		return "", err
	}
	if !os.SameFile(a, b) {
		return "", fmt.Errorf("%w: %s, %s", errCollectionConflict, current, old)
	}
	return current, nil
}

func (r Runtime) latest() string {
	if r.collectionRoot != "" {
		return store.LatestDir(r.collectionRoot)
	}
	if r.profile != nil {
		return store.LatestDir(r.env().ToolDir(r.profile.Name))
	}
	return store.LatestDir(r.env().CollectionDir())
}
func (r Runtime) collectionPath(name, legacy string) (string, error) {
	if r.collectionRoot != "" || r.profile != nil {
		return filepath.Join(r.latest(), name), nil
	}
	return collectionPath(r.env(), name, legacy)
}
