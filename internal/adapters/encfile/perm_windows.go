package encfile

import (
	"errors"
	"fmt"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

// fileAllAccess is FILE_ALL_ACCESS (SDDL "FA"), which x/sys does not define.
// The specific rights are granted instead of GENERIC_ALL because Windows
// splits an inheritable GENERIC_ALL grant into two ACEs per trustee (an
// effective FA one and an inherit-only GA one); specific rights stay one.
const fileAllAccess windows.ACCESS_MASK = windows.STANDARD_RIGHTS_ALL | 0x1ff

// restrictFile replaces path's DACL with a protected one that grants full
// control only to the current user and SYSTEM, so the vault no longer
// inherits access for Administrators or other users from its directory.
func restrictFile(path string) error {
	return applyOwnerOnlyDACL(path, windows.NO_INHERITANCE)
}

// restrictDir does the same for a directory this store created, and lets
// files and folders created inside it inherit the two ACEs.
func restrictDir(path string) error {
	return applyOwnerOnlyDACL(path, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
}

// applyOwnerOnlyDACL uses the path-based call because Go opens files
// without WRITE_DAC. Volumes without ACLs (FAT/exFAT) report
// ERROR_NOT_SUPPORTED; the vault is still written there, unprotected.
func applyOwnerOnlyDACL(path string, inheritance uint32) error {
	acl, err := ownerOnlyACL(inheritance)
	if err != nil {
		return fmt.Errorf("restrict vault permissions: %w", err)
	}
	err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, acl, nil)
	if errors.Is(err, windows.ERROR_NOT_SUPPORTED) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("restrict vault permissions: %w", err)
	}
	return nil
}

// ownerSIDs are the accounts restrictFile grants: the current user and SYSTEM.
func ownerSIDs() (user, system *windows.SID, err error) {
	token, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, nil, fmt.Errorf("current user: %w", err)
	}
	system, err = windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, nil, fmt.Errorf("SYSTEM account: %w", err)
	}
	return token.User.Sid, system, nil
}

func ownerOnlyACL(inheritance uint32) (*windows.ACL, error) {
	user, system, err := ownerSIDs()
	if err != nil {
		return nil, err
	}
	entries := []windows.EXPLICIT_ACCESS{
		fullControl(user, windows.TRUSTEE_IS_USER, inheritance),
		fullControl(system, windows.TRUSTEE_IS_WELL_KNOWN_GROUP, inheritance),
	}
	return windows.ACLFromEntries(entries, nil)
}

func fullControl(sid *windows.SID, kind windows.TRUSTEE_TYPE, inheritance uint32) windows.EXPLICIT_ACCESS {
	return windows.EXPLICIT_ACCESS{
		AccessPermissions: fileAllAccess,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       inheritance,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  kind,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}
}

// exposedToOthers reports whether path's DACL lets an account other than the
// current user, SYSTEM and BUILTIN\Administrators access the file. Any failure
// to read the volume, the DACL or the trusted SIDs reports false. Volumes that
// keep no ACLs (FAT/exFAT) report a NULL DACL for every file, which no save
// can restrict, so they report false too instead of warning on every command.
func exposedToOthers(path string) bool {
	if !keepsACLs(path) {
		return false
	}
	trusted, err := trustedSIDs()
	if err != nil {
		return false
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return false
	}
	return daclExposes(dacl, trusted)
}

// keepsACLs reports whether the volume holding path stores ACLs at all.
func keepsACLs(path string) bool {
	name, err := windows.UTF16FromString(path)
	if err != nil {
		return false
	}
	// The volume root is a prefix of path plus a trailing separator, so this
	// buffer always fits it.
	root := make([]uint16, len(name)+windows.MAX_PATH)
	if err := windows.GetVolumePathName(&name[0], &root[0], uint32(len(root))); err != nil {
		return false
	}
	var flags uint32
	if err := windows.GetVolumeInformation(&root[0], nil, 0, nil, nil, &flags, nil, 0); err != nil {
		return false
	}
	return flags&windows.FILE_PERSISTENT_ACLS != 0
}

// trustedSIDs are the accounts whose access does not count as exposure: the
// current user and SYSTEM, which restrictFile grants, and
// BUILTIN\Administrators. Administrators are tolerated because the default
// DACL every profile folder passes on includes them, so warning about them
// would fire for nearly every copied or restored vault, and an administrator
// can take any file anyway.
func trustedSIDs() ([]*windows.SID, error) {
	user, system, err := ownerSIDs()
	if err != nil {
		return nil, err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, fmt.Errorf("administrators group: %w", err)
	}
	return []*windows.SID{user, system, admins}, nil
}

// daclExposes is the exposure rule. A NULL DACL grants everyone full access.
// Otherwise only allow ACEs that apply to the file itself count: an
// inherit-only ACE affects only children, and deny ACEs and other ACE types
// never widen access, so they are ignored. An unreadable ACE ends the check
// with false, like any other failure to make it.
func daclExposes(acl *windows.ACL, trusted []*windows.SID) bool {
	if acl == nil {
		return true
	}
	for i := range uint32(acl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return false
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		// The SID is stored inline, starting at SidStart.
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !slices.ContainsFunc(trusted, sid.Equals) {
			return true
		}
	}
	return false
}
