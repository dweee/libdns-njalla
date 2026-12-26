package njalla

import (
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

// TestNjallaRecordToLibdnsRoundTrip converts a Njalla record to libdns and
// back, asserting that nothing is lost or silently rewritten. The fixtures
// mirror what the live API returns for each type.
func TestNjallaRecordToLibdnsRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		in   njallaRecord
		// wantType is the libdns concrete type expected on the way out.
		wantType any
		// wantRRType is the RR type the record reports, which for HTTPS and
		// SVCB is derived from the ServiceBinding scheme.
		wantRRType string
	}{
		{
			name:       "A",
			in:         njallaRecord{ID: "1", Type: "A", Name: "www", Content: "192.0.2.1", TTL: intPtr(3600)},
			wantType:   libdns.Address{},
			wantRRType: "A",
		},
		{
			name:       "AAAA",
			in:         njallaRecord{ID: "2", Type: "AAAA", Name: "www", Content: "2001:db8::1", TTL: intPtr(3600)},
			wantType:   libdns.Address{},
			wantRRType: "AAAA",
		},
		{
			name:       "CNAME keeps trailing dot",
			in:         njallaRecord{ID: "3", Type: "CNAME", Name: "www", Content: "target.example.com.", TTL: intPtr(3600)},
			wantType:   libdns.CNAME{},
			wantRRType: "CNAME",
		},
		{
			name:       "CNAME without trailing dot is not given one",
			in:         njallaRecord{ID: "4", Type: "CNAME", Name: "www", Content: "target.example.com", TTL: intPtr(3600)},
			wantType:   libdns.CNAME{},
			wantRRType: "CNAME",
		},
		{
			name:       "TXT",
			in:         njallaRecord{ID: "5", Type: "TXT", Name: "@", Content: "v=spf1 -all", TTL: intPtr(300)},
			wantType:   libdns.TXT{},
			wantRRType: "TXT",
		},
		{
			name:       "MX",
			in:         njallaRecord{ID: "6", Type: "MX", Name: "@", Content: "mail.example.com.", TTL: intPtr(3600), Prio: intPtr(10)},
			wantType:   libdns.MX{},
			wantRRType: "MX",
		},
		{
			name: "SRV",
			in: njallaRecord{ID: "7", Type: "SRV", Name: "_sip._tcp", Content: "srv.example.com.",
				TTL: intPtr(3600), Prio: intPtr(10), Weight: intPtr(5), Port: intPtr(5060)},
			wantType:   libdns.SRV{},
			wantRRType: "SRV",
		},
		{
			name: "SRV with zero priority weight and port",
			in: njallaRecord{ID: "8", Type: "SRV", Name: "_sip._tcp", Content: "srv.example.com.",
				TTL: intPtr(3600), Prio: intPtr(0), Weight: intPtr(0), Port: intPtr(0)},
			wantType:   libdns.SRV{},
			wantRRType: "SRV",
		},
		{
			name: "HTTPS",
			in: njallaRecord{ID: "9", Type: "HTTPS", Name: "@", Content: "", TTL: intPtr(10800),
				Prio: intPtr(1), Target: "svc.example.com.", Value: "alpn=h2"},
			wantType:   libdns.ServiceBinding{},
			wantRRType: "HTTPS",
		},
		{
			name: "SVCB stays SVCB",
			in: njallaRecord{ID: "10", Type: "SVCB", Name: "_dns.example", Content: "", TTL: intPtr(10800),
				Prio: intPtr(1), Target: "svc.example.com.", Value: "alpn=dot"},
			wantType:   libdns.ServiceBinding{},
			wantRRType: "SVCB",
		},
		{
			name:       "NS",
			in:         njallaRecord{ID: "11", Type: "NS", Name: "sub", Content: "ns1.example.com.", TTL: intPtr(3600)},
			wantType:   libdns.NS{},
			wantRRType: "NS",
		},
		{
			name:       "CAA",
			in:         njallaRecord{ID: "12", Type: "CAA", Name: "@", Content: `0 issue "letsencrypt.org"`, TTL: intPtr(3600)},
			wantType:   libdns.CAA{},
			wantRRType: "CAA",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := njallaRecordToLibdns(tc.in)
			if err != nil {
				t.Fatalf("njallaRecordToLibdns: %v", err)
			}
			if reflect.TypeOf(got) != reflect.TypeOf(tc.wantType) {
				t.Fatalf("got %T, want %T", got, tc.wantType)
			}
			if rrType := got.RR().Type; rrType != tc.wantRRType {
				t.Errorf("RR type = %q, want %q", rrType, tc.wantRRType)
			}
			if id := recordID(got); id != tc.in.ID {
				t.Errorf("record ID = %q, want %q", id, tc.in.ID)
			}

			back, err := libdnsRecordToNjalla(got, "example.com")
			if err != nil {
				t.Fatalf("libdnsRecordToNjalla: %v", err)
			}
			if back.Type != tc.in.Type {
				t.Errorf("type round-trip: %q -> %q", tc.in.Type, back.Type)
			}
			if back.Name != tc.in.Name {
				t.Errorf("name round-trip: %q -> %q", tc.in.Name, back.Name)
			}
			if back.Content != tc.in.Content {
				t.Errorf("content round-trip: %q -> %q", tc.in.Content, back.Content)
			}
			if back.Target != tc.in.Target {
				t.Errorf("target round-trip: %q -> %q", tc.in.Target, back.Target)
			}
			if back.Value != tc.in.Value {
				t.Errorf("value round-trip: %q -> %q", tc.in.Value, back.Value)
			}
			for label, pair := range map[string][2]*int{
				"prio":   {tc.in.Prio, back.Prio},
				"weight": {tc.in.Weight, back.Weight},
				"port":   {tc.in.Port, back.Port},
			} {
				if pair[0] == nil {
					continue
				}
				if pair[1] == nil {
					t.Errorf("%s round-trip: %d -> omitted", label, *pair[0])
					continue
				}
				if *pair[0] != *pair[1] {
					t.Errorf("%s round-trip: %d -> %d", label, *pair[0], *pair[1])
				}
			}
		})
	}
}

// Njalla has proprietary pseudo-types with no DNS equivalent. They must not
// cause an error, and are best represented as the opaque RR.
func TestNjallaProprietaryTypesBecomeOpaqueRR(t *testing.T) {
	for _, rec := range []njallaRecord{
		{ID: "1", Type: "Redirect", Name: "@", Content: "https://example.org", TTL: nil, Prio: intPtr(302)},
		{ID: "2", Type: "Dynamic", Name: "home", Content: "192.0.2.1", TTL: intPtr(300)},
	} {
		got, err := njallaRecordToLibdns(rec)
		if err != nil {
			t.Fatalf("%s: %v", rec.Type, err)
		}
		if _, ok := got.(libdns.RR); !ok {
			t.Errorf("%s: got %T, want libdns.RR", rec.Type, got)
		}
		if got.RR().Type != rec.Type {
			t.Errorf("%s: type = %q", rec.Type, got.RR().Type)
		}
	}
}

// A null ttl must decode to a zero duration rather than failing.
func TestNullTTLDecodes(t *testing.T) {
	got, err := njallaRecordToLibdns(njallaRecord{
		ID: "1", Type: "Redirect", Name: "@", Content: "https://example.org", TTL: nil,
	})
	if err != nil {
		t.Fatalf("njallaRecordToLibdns: %v", err)
	}
	if ttl := got.RR().TTL; ttl != 0 {
		t.Errorf("TTL = %v, want 0", ttl)
	}
}

func TestLibdnsRecordToNjallaNameHandling(t *testing.T) {
	cases := []struct {
		name     string
		record   libdns.Record
		zone     string
		wantName string
	}{
		{"relative name", libdns.TXT{Name: "sub", Text: "v"}, "example.com", "sub"},
		{"apex", libdns.TXT{Name: "@", Text: "v"}, "example.com", "@"},
		{"absolute name is made relative", libdns.TXT{Name: "sub.example.com.", Text: "v"}, "example.com", "sub"},
		{"zone with trailing dot", libdns.TXT{Name: "sub", Text: "v"}, "example.com.", "sub"},
		{"empty name becomes apex", libdns.TXT{Name: "", Text: "v"}, "example.com", "@"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := libdnsRecordToNjalla(tc.record, tc.zone)
			if err != nil {
				t.Fatalf("libdnsRecordToNjalla: %v", err)
			}
			if got.Name != tc.wantName {
				t.Errorf("name = %q, want %q", got.Name, tc.wantName)
			}
		})
	}
}

// A SRV record built the libdns way carries the service and transport
// separately; the name Njalla receives must be the RFC 2782 form.
func TestSRVNameIsFullyQualifiedForNjalla(t *testing.T) {
	got, err := libdnsRecordToNjalla(libdns.SRV{
		Name: "voice", Service: "sip", Transport: "tcp",
		Priority: 10, Weight: 5, Port: 5060, Target: "srv.example.com.",
	}, "example.com")
	if err != nil {
		t.Fatalf("libdnsRecordToNjalla: %v", err)
	}
	if got.Name != "_sip._tcp.voice" {
		t.Errorf("name = %q, want the RFC 2782 ordering", got.Name)
	}
	if got.Content != "srv.example.com." {
		t.Errorf("content = %q, want just the target", got.Content)
	}
	// Njalla will not store this name; the conversion stays faithful and the
	// write-time validation is what reports the limitation.
	if err := got.validateForWrite(); err == nil {
		t.Error("expected a subdomain SRV record to be reported as unsupported")
	}
}

// The scheme decides whether libdns produces an HTTPS or a SVCB record, and
// the conversion must follow it rather than defaulting to HTTPS.
func TestServiceBindingSchemeDecidesType(t *testing.T) {
	params, err := libdns.ParseSvcParams("alpn=h2")
	if err != nil {
		t.Fatalf("ParseSvcParams: %v", err)
	}

	cases := []struct {
		scheme   string
		wantType string
	}{
		{"https", "HTTPS"},
		{"dns", "SVCB"},
	}

	for _, tc := range cases {
		t.Run(tc.scheme, func(t *testing.T) {
			got, err := libdnsRecordToNjalla(libdns.ServiceBinding{
				Name: "example", Scheme: tc.scheme, Priority: 1,
				Target: "svc.example.com.", Params: params,
			}, "example.com")
			if err != nil {
				t.Fatalf("libdnsRecordToNjalla: %v", err)
			}
			if got.Type != tc.wantType {
				t.Errorf("type = %q, want %q", got.Type, tc.wantType)
			}
			if got.Value != "alpn=h2" {
				t.Errorf("value = %q, want the SvcParams", got.Value)
			}
			// Conversion stays faithful for both; only writing SVCB is refused.
			err = got.validateForWrite()
			if tc.wantType == "SVCB" && err == nil {
				t.Error("expected SVCB to be reported as unsupported for writes")
			}
			if tc.wantType == "HTTPS" && err != nil {
				t.Errorf("HTTPS must remain writable, got %v", err)
			}
			if got.Content != "" {
				t.Errorf("content = %q, want empty; Njalla keeps params in value", got.Content)
			}
		})
	}
}

// libdns requires that any Record value be accepted, including the opaque RR.
func TestConcreteParsesOpaqueRR(t *testing.T) {
	cases := []struct {
		name string
		in   libdns.RR
		want any
	}{
		{"MX", libdns.RR{Name: "@", Type: "MX", Data: "10 mail.example.com."}, libdns.MX{}},
		{"TXT", libdns.RR{Name: "t", Type: "TXT", Data: "hello"}, libdns.TXT{}},
		{"CAA", libdns.RR{Name: "@", Type: "CAA", Data: `0 issue "letsencrypt.org"`}, libdns.CAA{}},
		// Unparseable data must be left alone rather than dropped.
		{"unknown type", libdns.RR{Name: "@", Type: "Redirect", Data: "https://example.org"}, libdns.RR{}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := concrete(tc.in)
			if reflect.TypeOf(got) != reflect.TypeOf(tc.want) {
				t.Errorf("got %T, want %T", got, tc.want)
			}
		})
	}
}

func TestValidateForWrite(t *testing.T) {
	cases := []struct {
		name    string
		rec     njallaRecord
		wantErr bool
	}{
		{"valid TXT", njallaRecord{Type: "TXT", Name: "t", Content: "hello"}, false},
		{"empty TXT", njallaRecord{Type: "TXT", Name: "t", Content: ""}, true},
		{"TXT with double quote", njallaRecord{Type: "TXT", Name: "t", Content: `a "b"`}, true},
		{"TXT with single quote is fine", njallaRecord{Type: "TXT", Name: "t", Content: "it's ok"}, false},
		{"MX preference 0", njallaRecord{Type: "MX", Name: "@", Content: "m.example.com", Prio: intPtr(0)}, true},
		{"MX preference missing", njallaRecord{Type: "MX", Name: "@", Content: "m.example.com"}, true},
		{"MX preference 10", njallaRecord{Type: "MX", Name: "@", Content: "m.example.com", Prio: intPtr(10)}, false},
		// SRV priority 0 is valid in DNS and accepted by Njalla.
		{"SRV priority 0", njallaRecord{Type: "SRV", Name: "_sip._tcp", Content: "x.example.com", Prio: intPtr(0)}, false},
		// Njalla rejects the _scheme label libdns generates for SVCB.
		{"SVCB", njallaRecord{Type: "SVCB", Name: "_dns.example", Target: "x.example.com.", Prio: intPtr(1)}, true},
		// HTTPS has no such prefix and is supported.
		{"HTTPS", njallaRecord{Type: "HTTPS", Name: "@", Target: "x.example.com.", Prio: intPtr(1)}, false},
		// Njalla only accepts SRV at the zone apex; see validateForWrite.
		{"SRV at apex", njallaRecord{Type: "SRV", Name: "_sip._tcp", Content: "x.example.com", Prio: intPtr(10)}, false},
		{"SRV under a subdomain", njallaRecord{Type: "SRV", Name: "_sip._tcp.voice", Content: "x.example.com", Prio: intPtr(10)}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.rec.validateForWrite()
			if (err != nil) != tc.wantErr {
				t.Errorf("validateForWrite() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestTTLParam(t *testing.T) {
	cases := []struct {
		name string
		in   time.Duration
		want *int
	}{
		{"zero is unset so Njalla applies its default", 0, nil},
		{"negative is unset", -time.Second, nil},
		{"sub-second means do not cache", 500 * time.Millisecond, intPtr(0)},
		{"whole seconds", 2 * time.Minute, intPtr(120)},
		{"fractional truncates down", 90500 * time.Millisecond, intPtr(90)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ttlParam(tc.in)
			switch {
			case tc.want == nil && got != nil:
				t.Errorf("got %d, want unset", *got)
			case tc.want != nil && got == nil:
				t.Errorf("got unset, want %d", *tc.want)
			case tc.want != nil && *got != *tc.want:
				t.Errorf("got %d, want %d", *got, *tc.want)
			}
		})
	}
}

func TestRecordIDAcceptsPlainString(t *testing.T) {
	// ProviderData is typed as `any`, so tolerate a bare string as well as the
	// RecordID this package attaches.
	rec := libdns.TXT{Name: "t", Text: "v", ProviderData: "1234"}
	if got := recordID(rec); got != "1234" {
		t.Errorf("recordID = %q, want 1234", got)
	}
	rec.ProviderData = RecordID("5678")
	if got := recordID(rec); got != "5678" {
		t.Errorf("recordID = %q, want 5678", got)
	}
	rec.ProviderData = 42
	if got := recordID(rec); got != "" {
		t.Errorf("recordID = %q, want empty for an unrecognised type", got)
	}
}

func TestAddressTypeFollowsIPFamily(t *testing.T) {
	for _, tc := range []struct{ ip, want string }{
		{"192.0.2.1", "A"},
		{"2001:db8::1", "AAAA"},
	} {
		got, err := libdnsRecordToNjalla(
			libdns.Address{Name: "h", IP: netip.MustParseAddr(tc.ip)}, "example.com")
		if err != nil {
			t.Fatalf("libdnsRecordToNjalla: %v", err)
		}
		if got.Type != tc.want {
			t.Errorf("%s: type = %q, want %q", tc.ip, got.Type, tc.want)
		}
		if got.Content != tc.ip {
			t.Errorf("%s: content = %q", tc.ip, got.Content)
		}
	}
}

func TestToggleTrailingDot(t *testing.T) {
	cases := []struct {
		in    string
		want  string
		wantK bool
	}{
		{"example.com.", "example.com", true},
		{"example.com", "example.com.", true},
		{"", "", false},
		{".", "", false},
		// Not hostname-shaped: no meaningful alternative spelling.
		{"hello world", "", false},
		{"single", "", false},
	}

	for _, tc := range cases {
		got, ok := toggleTrailingDot(tc.in)
		if ok != tc.wantK || got != tc.want {
			t.Errorf("toggleTrailingDot(%q) = (%q, %v), want (%q, %v)",
				tc.in, got, ok, tc.want, tc.wantK)
		}
	}
}
