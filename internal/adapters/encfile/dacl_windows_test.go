package encfile

import (
	"testing"

	"golang.org/x/sys/windows"
)

func exposureSID(t *testing.T, kind windows.WELL_KNOWN_SID_TYPE) *windows.SID {
	t.Helper()
	sid, err := windows.CreateWellKnownSid(kind)
	if err != nil {
		t.Fatalf("well-known SID %d: %v", kind, err)
	}
	return sid
}

func exposureUser(t *testing.T) *windows.SID {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("token user: %v", err)
	}
	return user.User.Sid
}

func exposureEntry(sid *windows.SID, mode windows.ACCESS_MODE, mask windows.ACCESS_MASK, inheritance uint32) windows.EXPLICIT_ACCESS {
	return windows.EXPLICIT_ACCESS{
		AccessPermissions: mask,
		AccessMode:        mode,
		Inheritance:       inheritance,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}
}

func exposureACL(t *testing.T, entries ...windows.EXPLICIT_ACCESS) *windows.ACL {
	t.Helper()
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		t.Fatalf("ACLFromEntries: %v", err)
	}
	return acl
}

func TestDACLExposes(t *testing.T) {
	t.Parallel()

	user := exposureUser(t)
	system := exposureSID(t, windows.WinLocalSystemSid)
	admins := exposureSID(t, windows.WinBuiltinAdministratorsSid)
	trusted := []*windows.SID{user, system, admins}
	allow := func(sid *windows.SID) windows.EXPLICIT_ACCESS {
		return exposureEntry(sid, windows.GRANT_ACCESS, windows.FILE_GENERIC_READ, windows.NO_INHERITANCE)
	}
	owner := allow(user)
	local := allow(system)

	tests := []struct {
		name string
		acl  *windows.ACL
		want bool
	}{
		{name: "NULL DACL grants everyone everything", acl: nil, want: true},
		{name: "Everyone read", acl: exposureACL(t, owner, local, allow(exposureSID(t, windows.WinWorldSid))), want: true},
		{name: "Users read", acl: exposureACL(t, owner, local, allow(exposureSID(t, windows.WinBuiltinUsersSid))), want: true},
		{name: "Authenticated Users read", acl: exposureACL(t, owner, local, allow(exposureSID(t, windows.WinAuthenticatedUserSid))), want: true},
		{name: "user SYSTEM and Administrators", acl: exposureACL(t, owner, local, allow(admins)), want: false},
		{name: "user and SYSTEM", acl: exposureACL(t, owner, local), want: false},
		{
			name: "deny-only Everyone",
			acl: exposureACL(t, owner, local,
				exposureEntry(exposureSID(t, windows.WinWorldSid), windows.DENY_ACCESS, windows.FILE_GENERIC_READ, windows.NO_INHERITANCE)),
			want: false,
		},
		{
			name: "inherit-only Everyone",
			acl: exposureACL(t, owner, local,
				exposureEntry(exposureSID(t, windows.WinWorldSid), windows.GRANT_ACCESS, windows.FILE_GENERIC_READ,
					windows.INHERIT_ONLY|windows.SUB_OBJECTS_ONLY_INHERIT)),
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := daclExposes(tt.acl, trusted); got != tt.want {
				t.Fatalf("daclExposes = %v, want %v", got, tt.want)
			}
		})
	}
}
