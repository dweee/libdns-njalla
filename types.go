package njalla

import (
	"fmt"
	"strings"
	"time"

	"github.com/libdns/libdns"
)

// RecordID is the Njalla-assigned identifier for a record. It is attached to
// every record this package returns via the libdns ProviderData field, so that
// later calls can address the record directly instead of searching for it.
//
// ProviderData is not portable across providers or zones, and this package
// never depends on it for correctness: every operation works when it is
// absent. Records of types libdns models as the opaque [libdns.RR] struct
// cannot carry it at all, since RR has no ProviderData field.
type RecordID string

// listRecordsRequest is the parameter set for the list-records method.
type listRecordsRequest struct {
	Domain string `json:"domain"`
}

type listRecordsResponse struct {
	Records []njallaRecord `json:"records"`
}

type listDomainsResponse struct {
	Domains []njallaDomain `json:"domains"`
}

type njallaDomain struct {
	Name string `json:"name"`
}

// recordRequest is the parameter set shared by add-record and edit-record.
//
// The numeric fields are pointers so that a meaningful zero is transmitted
// rather than dropped. This matters: Njalla requires prio for MX, HTTPS and
// SVCB records, and accepts a priority, weight or port of 0 for SRV, so a
// plain `int` with omitempty would turn a valid record into the API error
// "Missing required field".
type recordRequest struct {
	ID      string `json:"id,omitempty"`
	Domain  string `json:"domain"`
	Type    string `json:"type,omitempty"`
	Name    string `json:"name,omitempty"`
	Content string `json:"content,omitempty"`
	TTL     *int   `json:"ttl,omitempty"`
	Prio    *int   `json:"prio,omitempty"`
	Weight  *int   `json:"weight,omitempty"`
	Port    *int   `json:"port,omitempty"`
	Target  string `json:"target,omitempty"`
	Value   string `json:"value,omitempty"`
}

// removeRecordRequest removes a record either by id, or by matching on the
// record's fields. Njalla matches name, type, content, and prio exactly, and
// ignores ttl. Omitting content removes every record in the RRset, which is
// what the libdns RecordDeleter contract asks for when the caller leaves the
// value empty.
type removeRecordRequest struct {
	Domain  string `json:"domain"`
	ID      string `json:"id,omitempty"`
	Type    string `json:"type,omitempty"`
	Name    string `json:"name,omitempty"`
	Content string `json:"content,omitempty"`
	Prio    *int   `json:"prio,omitempty"`
	Weight  *int   `json:"weight,omitempty"`
	Port    *int   `json:"port,omitempty"`
	Target  string `json:"target,omitempty"`
	Value   string `json:"value,omitempty"`
}

type removeRecordResponse struct {
	Records []njallaRecord `json:"records"`
	Status  string         `json:"status"`
}

// njallaRecord is a DNS record as Njalla represents it. Nullable and
// type-specific fields are pointers because the API omits them for types they
// do not apply to, and returns ttl as null for some proprietary types.
type njallaRecord struct {
	ID      string `json:"id"`
	Domain  string `json:"domain,omitempty"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     *int   `json:"ttl"`
	Prio    *int   `json:"prio,omitempty"`
	Weight  *int   `json:"weight,omitempty"`
	Port    *int   `json:"port,omitempty"`
	Target  string `json:"target,omitempty"`
	Value   string `json:"value,omitempty"`
}

func intPtr(v int) *int { return &v }

func derefInt(v *int) int {
	if v == nil {
		return 0
	}
	return *v
}

// ttlParam converts a libdns TTL into the API's ttl parameter.
//
// libdns documents a TTL of 0 as "the provider may apply its own default", and
// suggests a sub-second duration for callers who genuinely want no caching.
// Njalla's default is 10800 seconds, so a zero TTL is left unset, while a
// sub-second TTL truncates to 0 and is sent explicitly.
func ttlParam(d time.Duration) *int {
	if d <= 0 {
		return nil
	}
	return intPtr(int(d.Seconds()))
}

// recordTTL converts the API's ttl field into a duration. Njalla returns null
// for record types that do not carry a TTL.
func recordTTL(rec njallaRecord) time.Duration {
	return time.Duration(derefInt(rec.TTL)) * time.Second
}

// njallaData renders a Njalla record's type-specific fields as the RDATA
// string libdns uses in [libdns.RR], so that [libdns.RR.Parse] can produce the
// concrete record struct. Njalla splits this data across content, prio,
// weight, port, target, and value depending on the type.
func njallaData(rec njallaRecord) string {
	switch rec.Type {
	case "MX":
		return fmt.Sprintf("%d %s", derefInt(rec.Prio), rec.Content)
	case "SRV":
		return fmt.Sprintf("%d %d %d %s",
			derefInt(rec.Prio), derefInt(rec.Weight), derefInt(rec.Port), rec.Content)
	case "HTTPS", "SVCB":
		// Njalla keeps the SvcParams in `value` and leaves `content` empty.
		data := fmt.Sprintf("%d %s", derefInt(rec.Prio), rec.Target)
		if rec.Value != "" {
			data += " " + rec.Value
		}
		return data
	default:
		return rec.Content
	}
}

// njallaRecordToLibdns converts a Njalla record into the concrete libdns type
// for its RR type, falling back to the opaque [libdns.RR] when libdns cannot
// parse it. This covers Njalla's proprietary pseudo-types such as Redirect and
// Dynamic, which have no DNS equivalent.
//
// Values are passed through exactly as Njalla stores them. In particular,
// trailing dots on CNAME, NS, MX, and SRV targets are preserved rather than
// normalised, because Njalla stores whatever it was given and matches on it
// byte-for-byte when deleting by field.
func njallaRecordToLibdns(rec njallaRecord) (libdns.Record, error) {
	rr := libdns.RR{
		Name: rec.Name,
		TTL:  recordTTL(rec),
		Type: rec.Type,
		Data: njallaData(rec),
	}

	parsed, err := rr.Parse()
	if err != nil {
		// Not a record type libdns models, or data it cannot interpret.
		// The opaque RR is still a faithful representation.
		return rr, nil
	}

	return withRecordID(parsed, RecordID(rec.ID)), nil
}

// withRecordID attaches the Njalla record ID to a record's ProviderData.
// [libdns.RR] has no ProviderData field, so opaque records are returned as-is.
func withRecordID(record libdns.Record, id RecordID) libdns.Record {
	if id == "" {
		return record
	}
	switch r := record.(type) {
	case libdns.Address:
		r.ProviderData = id
		return r
	case libdns.CAA:
		r.ProviderData = id
		return r
	case libdns.CNAME:
		r.ProviderData = id
		return r
	case libdns.MX:
		r.ProviderData = id
		return r
	case libdns.NS:
		r.ProviderData = id
		return r
	case libdns.SRV:
		r.ProviderData = id
		return r
	case libdns.TXT:
		r.ProviderData = id
		return r
	case libdns.ServiceBinding:
		r.ProviderData = id
		return r
	default:
		return record
	}
}

// recordID extracts the Njalla record ID previously attached by this package.
// It returns an empty string when the record carries none, which is expected
// for records the caller constructed itself.
func recordID(record libdns.Record) string {
	var data any
	switch r := record.(type) {
	case libdns.Address:
		data = r.ProviderData
	case libdns.CAA:
		data = r.ProviderData
	case libdns.CNAME:
		data = r.ProviderData
	case libdns.MX:
		data = r.ProviderData
	case libdns.NS:
		data = r.ProviderData
	case libdns.SRV:
		data = r.ProviderData
	case libdns.TXT:
		data = r.ProviderData
	case libdns.ServiceBinding:
		data = r.ProviderData
	default:
		return ""
	}

	switch v := data.(type) {
	case RecordID:
		return string(v)
	case string:
		return v
	default:
		return ""
	}
}

// concrete resolves an opaque [libdns.RR] into the concrete libdns struct for
// its type, so that callers passing RR values get the same treatment as those
// passing typed records. libdns requires implementations to accept any Record
// value as input. Unparseable data is returned unchanged.
func concrete(record libdns.Record) libdns.Record {
	rr, ok := record.(libdns.RR)
	if !ok {
		return record
	}
	parsed, err := rr.Parse()
	if err != nil {
		return record
	}
	return parsed
}

// libdnsRecordToNjalla converts a libdns record into the Njalla fields needed
// to create or update it. The zone is used only to make the record name
// relative, as libdns records are zone-independent.
func libdnsRecordToNjalla(record libdns.Record, zone string) (njallaRecord, error) {
	record = concrete(record)
	rr := record.RR()

	name := libdns.RelativeName(rr.Name, zone)
	if name == "" {
		name = "@"
	}

	result := njallaRecord{
		Domain: strings.TrimSuffix(zone, "."),
		Type:   rr.Type,
		Name:   name,
		TTL:    ttlParam(rr.TTL),
	}

	switch r := record.(type) {
	case libdns.Address:
		result.Content = r.IP.String()

	case libdns.CNAME:
		result.Content = r.Target

	case libdns.NS:
		result.Content = r.Target

	case libdns.CAA:
		result.Content = rr.Data

	case libdns.TXT:
		result.Content = r.Text

	case libdns.MX:
		result.Content = r.Target
		result.Prio = intPtr(int(r.Preference))

	case libdns.SRV:
		result.Content = r.Target
		result.Prio = intPtr(int(r.Priority))
		result.Weight = intPtr(int(r.Weight))
		result.Port = intPtr(int(r.Port))

	case libdns.ServiceBinding:
		// The RR type carries the scheme mapping: "https" and friends produce
		// an HTTPS record, everything else a SVCB record. Deriving it from
		// rr.Type keeps both types intact instead of collapsing them to HTTPS.
		result.Target = r.Target
		result.Prio = intPtr(int(r.Priority))
		result.Value = r.Params.String()
		// Njalla keeps SvcParams in `value`; `content` is not used.

	case libdns.RR:
		result.Content = r.Data

	default:
		return njallaRecord{}, fmt.Errorf("unsupported record type %T", record)
	}

	return result, nil
}

// validateForWrite rejects records Njalla will not store, so callers get an
// actionable message instead of the API's generic "Invalid DNS record".
//
// These checks apply only when creating or updating a record. Deletion matches
// on whatever the caller supplies, including the empty value that the libdns
// RecordDeleter contract defines as "any value".
func (rec njallaRecord) validateForWrite() error {
	switch rec.Type {
	case "TXT":
		if rec.Content == "" {
			return fmt.Errorf("njalla does not accept empty TXT records (name %q)", rec.Name)
		}
		if strings.Contains(rec.Content, `"`) {
			return fmt.Errorf(
				"njalla does not accept TXT records containing double quotes (name %q)", rec.Name)
		}
	case "MX":
		// Valid in DNS, but Njalla rejects it.
		if derefInt(rec.Prio) == 0 {
			return fmt.Errorf(
				"njalla does not accept MX records with preference 0 (name %q)", rec.Name)
		}
	case "SVCB":
		// libdns derives a SVCB record's name by prefixing the scheme, as
		// "_dns.example". Njalla rejects any name containing an underscore
		// label for this type, so a SVCB record cannot be expressed at all.
		// HTTPS records are unaffected: libdns does not prefix those names.
		return fmt.Errorf(
			"njalla does not accept SVCB records (it rejects the _scheme label in %q); "+
				"an HTTPS record, whose scheme is \"https\", is supported", rec.Name)

	case "SRV":
		// RFC 2782 puts the service and protocol labels first, so a SRV record
		// for host "voice" in zone "example.com" is named
		// "_sip._tcp.voice.example.com.". Njalla instead validates the *last*
		// two labels of the name, so it accepts a record only when nothing
		// follows the protocol: that is, only at the zone apex.
		//
		// Reordering the labels to satisfy the check would publish a record at
		// the wrong name, so this is reported as unsupported instead.
		if labels := strings.Split(rec.Name, "."); len(labels) != 2 {
			return fmt.Errorf(
				"njalla only accepts SRV records at the zone apex, but %q names a subdomain "+
					"(the API rejects the RFC 2782 form _service._proto.name)", rec.Name)
		}
	}
	return nil
}

// addRequest builds the add-record parameters for a converted record.
func (rec njallaRecord) addRequest(zone string) recordRequest {
	return recordRequest{
		Domain:  zone,
		Type:    rec.Type,
		Name:    rec.Name,
		Content: rec.Content,
		TTL:     rec.TTL,
		Prio:    rec.Prio,
		Weight:  rec.Weight,
		Port:    rec.Port,
		Target:  rec.Target,
		Value:   rec.Value,
	}
}

// editRequest builds the edit-record parameters for a converted record.
func (rec njallaRecord) editRequest(zone, id string) recordRequest {
	req := rec.addRequest(zone)
	req.ID = id
	return req
}
