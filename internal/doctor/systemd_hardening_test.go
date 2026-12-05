package doctor

import "testing"

func TestAuditSEC001_SystemdHardeningDriftDetection(t *testing.T) {
	canonical := map[string]string{
		"User":                    "ocliv",
		"NoNewPrivileges":         "yes",
		"ProtectSystem":           "strict",
		"ProtectHome":             "yes",
		"PrivateTmp":              "yes",
		"PrivateDevices":          "yes",
		"ProtectKernelTunables":   "yes",
		"ProtectKernelModules":    "yes",
		"ProtectControlGroups":    "yes",
		"RestrictSUIDSGID":        "yes",
		"CapabilityBoundingSet":   "",
		"UMask":                   "0077",
		"RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6",
	}
	if res := CheckSystemdUnitHardening("ocliv-relay.service", canonical); !res.OK {
		t.Fatalf("canonical systemd properties should pass:\n%s", res.Report())
	}

	// Simulate exact live-Pi drift from SEC-001 audit table.
	drifted := map[string]string{}
	for k, v := range canonical {
		drifted[k] = v
	}
	drifted["PrivateDevices"] = "no"
	drifted["UMask"] = "0022"
	drifted["RestrictAddressFamilies"] = ""
	if res := CheckSystemdUnitHardening("ocliv-relay.service", drifted); res.OK {
		t.Fatal("expected drifted systemd properties to fail closed")
	}
}
