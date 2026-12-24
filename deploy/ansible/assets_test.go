package ansibleassets

import "testing"

func TestBundleContainsActiveProbeWebsite(t *testing.T) {
	data, err := Bundle.ReadFile("files/landing.html")
	if err != nil {
		t.Fatal("embedded Ansible bundle is missing the active-probe website", err)
	}
	if len(data) == 0 {
		t.Fatal("embedded active-probe website is empty")
	}
}
