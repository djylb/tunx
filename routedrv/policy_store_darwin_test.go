package routedrv

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/djylb/lifecycle/rt"
)

func TestPolicyStoreWrite(t *testing.T) {
	dir := t.TempDir()
	fsys, err := rt.OpenOSFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := fsys.Close(); err != nil {
			t.Error(err)
		}
	})
	store := policyStore{fsys: fsys, path: "policy.json"}
	if _, err := store.read(); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("read before publication: %v", err)
	}
	for _, data := range [][]byte{[]byte(`{"Table":12345}`), []byte("{}")} {
		if err := store.write(data); err != nil {
			t.Fatal(err)
		}
		got, err := store.read()
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("read %q, %v, want %q", got, err, data)
		}
	}
	info, err := os.Stat(filepath.Join(dir, store.path))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("mode %o, want 600", perm)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("publication left temporary files: %v", entries)
	}
}
