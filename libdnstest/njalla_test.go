package main

import (
	"os"
	"strings"
	"testing"

	"github.com/dweee/libdns-njalla"
	"github.com/libdns/libdns/libdnstest"
)

func TestNjallaProvider(t *testing.T) {
	apiToken := os.Getenv("NJALLA_API_TOKEN")
	testZone := os.Getenv("NJALLA_TEST_ZONE")

	if apiToken == "" || testZone == "" {
		t.Skip("Skipping Njalla provider tests: NJALLA_API_TOKEN and NJALLA_TEST_ZONE must be set")
	}
	if !strings.HasSuffix(testZone, ".") {
		t.Fatal("NJALLA_TEST_ZONE must be a FQDN with a trailing dot")
	}

	suite := libdnstest.NewTestSuite(&njalla.Provider{APIToken: apiToken}, testZone)

	// Two record types cannot be represented through Njalla's API, so they are
	// left out of the conformance run rather than papered over:
	//
	//   SRV  - Njalla validates the *last* two labels of the name, so it
	//          accepts a SRV record only at the zone apex and rejects the
	//          RFC 2782 form _service._proto.name that libdns produces.
	//          Reordering the labels to satisfy the check would publish the
	//          record at the wrong name.
	//   SVCB - libdns names a SVCB record by prefixing the scheme, giving
	//          "_dns.example", and Njalla rejects underscore labels for this
	//          type. HTTPS records carry no such prefix and are covered.
	suite.SkipRRTypes = map[string]bool{"SRV": true, "SVCB": true}

	suite.RunTests(t)
}
