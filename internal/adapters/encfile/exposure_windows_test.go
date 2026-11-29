package encfile_test

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"golang.org/x/sys/windows"

	"save_pwd/internal/adapters/encfile"
	"save_pwd/internal/app"
	"save_pwd/internal/domain"
)

// inheritedEveryoneACE matches an allow ACE for Everyone (WD) that the file
// inherited (ID) rather than carries explicitly.
var inheritedEveryoneACE = regexp.MustCompile(`\(A;ID;[^;]*;;;WD\)`)

// dirGrantingEveryoneRead returns a temp directory whose DACL gives Everyone
// a read ACE that files created inside it inherit, like a shared or synced
// folder.
func dirGrantingEveryoneRead(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("token user: %v", err)
	}
	everyone, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatalf("Everyone SID: %v", err)
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{
		inheritableGrant(user.User.Sid, windows.GENERIC_ALL),
		inheritableGrant(everyone, windows.FILE_GENERIC_READ),
	}, nil)
	if err != nil {
		t.Fatalf("ACLFromEntries: %v", err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatalf("set DACL of %s: %v", dir, err)
	}
	return dir
}

func inheritableGrant(sid *windows.SID, mask windows.ACCESS_MASK) windows.EXPLICIT_ACCESS {
	return windows.EXPLICIT_ACCESS{
		AccessPermissions: mask,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}
}

// copiedIntoSharedDir writes a save_pwd vault's bytes with os.WriteFile into a
// directory granting Everyone read, so the copy carries only inherited ACEs,
// as after a restore from backup.
func copiedIntoSharedDir(t *testing.T) string {
	t.Helper()
	made := filepath.Join(t.TempDir(), "made.db")
	vaultCreatedAt(t, made)
	raw, err := os.ReadFile(made)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	path := filepath.Join(dirGrantingEveryoneRead(t), "v.db")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("read DACL of %s: %v", path, err)
	}
	if !inheritedEveryoneACE.MatchString(sd.String()) {
		t.Fatalf("copy has DACL %s, want an inherited Everyone allow ACE", sd)
	}
	return path
}

func TestVaultInheritingEveryoneReadIsExposed(t *testing.T) {
	t.Parallel()

	path := copiedIntoSharedDir(t)

	if !exposedAfterLoad(t, path) {
		t.Fatal("Exposed() = false for a vault inheriting an Everyone read ACE, want true")
	}
}

func TestSaveRepairsAVaultInheritingEveryoneRead(t *testing.T) {
	t.Parallel()

	path := copiedIntoSharedDir(t)
	store := encfile.New(path, cheapParams())
	if _, _, err := store.Load(t.Context(), app.MasterCredential(master(exposurePassword))); err != nil {
		t.Fatalf("Load: %v", err)
	}

	if err := store.Save(t.Context(), app.MasterCredential(master(exposurePassword)), domain.NewVault()); err != nil {
		t.Fatalf("Save: %v", err)
	}

	if exposedAfterLoad(t, path) {
		t.Fatal("Exposed() = true after a save, want false: the save writes the protected owner-only DACL")
	}
}
