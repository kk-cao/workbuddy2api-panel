package pool

import (
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

// Old files and manual login imports must use the same canonical region as
// the dispatch guards. Realm() alone intentionally falls back to CN when off.
func TestStoredRealmWhitespaceWithGlobalOff(t *testing.T) {
	was := auth.GlobalEnabled()
	defer auth.SetGlobalEnabled(was)
	for _, tc := range []struct{ name, raw, assign, want string }{
		{"flat", `{"uid":"test","realm":" global ","accessToken":"fixture","expiresAt":4102444800}`, "", "global"},
		{"nested", `{"account":{"uid":"test"},"auth":{"realm":"\tglobal\n","accessToken":"fixture","expiresAt":4102444800}}`, "", "global"},
		{"explicit", `{"uid":"test","accessToken":"fixture","expiresAt":4102444800}`, " global ", "global"},
		{"cn", `{"uid":"test","realm":" cn ","accessToken":"fixture","expiresAt":4102444800}`, "", "cn"},
		{"inferred", `{"uid":"test","realm":"   ","domain":"www.workbuddy.ai","accessToken":"fixture","expiresAt":4102444800}`, "", "global"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth.SetGlobalEnabled(false)
			a, err := auth.Parse([]byte(tc.raw))
			if err != nil {
				t.Fatal(err)
			}
			if tc.assign != "" {
				if _, err := auth.BackfillRealmFor(a, tc.assign); err != nil {
					t.Fatal(err)
				}
			}
			a.BackfillRealm()
			p := New("")
			defer p.Close()
			p.Add(a)
			want := tc.want == "cn"
			if p.DispatchStillAllowed(a) != want || p.CanMaintain(a) != want {
				t.Error("disabled realm gate disagrees with stored region")
			}
			if a.RealmStored() != tc.want {
				t.Error("noncanonical stored realm")
			}
			auth.SetGlobalEnabled(true)
			if a.Realm() != tc.want || !p.CanMaintain(a) || !p.DispatchStillAllowed(a) {
				t.Error("reenabling routing lost the original realm")
			}
		})
	}
}
