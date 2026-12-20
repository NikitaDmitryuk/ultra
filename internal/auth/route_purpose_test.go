package auth

import "testing"

func TestExpandRoutesCarriesPurposeAndStableOwner(t *testing.T) {
	owner := User{UUID: "owner", AccountID: "account", Routes: []RouteCredential{
		{UUID: "ordinary"},
		{UUID: "gaming", Purpose: RouteGaming},
	}}
	expanded := ExpandRoutes([]User{owner})
	if len(expanded) != 3 {
		t.Fatalf("expanded %d identities", len(expanded))
	}
	for i, purpose := range []string{RouteOrdinary, RouteOrdinary, RouteGaming} {
		if expanded[i].RoutePurpose != purpose || expanded[i].AccountID != owner.AccountID {
			t.Fatalf("identity %d lost purpose or owner: %+v", i, expanded[i])
		}
	}
	if owner.RoutePurpose != "" || owner.Routes[0].Purpose != "" {
		t.Fatal("expansion mutated caller data")
	}
}
