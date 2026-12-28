package embedding

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-i2p/go-i2p/lib/naming"

	"github.com/go-i2p/go-sam-bridge/lib/i2cp"
)

// TestEnsureEmbeddedAddressBook verifies that NAMING LOOKUP knows the names in
// the address book of the embedded router, and that these win over built-in names.
func TestEnsureEmbeddedAddressBook(t *testing.T) {
	workingDir := t.TempDir()
	cfg := DefaultConfig()
	deps := newDependencies(cfg)
	dir, err := ensureEmbeddedAddressBook(cfg, deps, workingDir)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(workingDir, naming.AddressBookDir); dir != want {
		t.Errorf("address book is in %q, want %q", dir, want)
	}

	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "hosts.txt"), []byte("mine.i2p=AAAA\nzzz.i2p=AAAA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"mine.i2p", "zzz.i2p"} {
		dest, err := deps.NamingHosts.Resolve(context.Background(), name)
		if err != nil || dest != "AAAA" {
			t.Errorf("Resolve(%q) = %.10q, %v, want the user's entry", name, dest, err)
		}
	}
}

func TestEnsureEmbeddedAddressBook_KeepsUserTable(t *testing.T) {
	hosts, err := i2cp.NewHostsTxtDestinationResolver()
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.NamingHosts = hosts
	deps := newDependencies(cfg)
	if _, err := ensureEmbeddedAddressBook(cfg, deps, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if deps.NamingHosts != hosts {
		t.Error("the table from WithNamingHosts was replaced")
	}
}
