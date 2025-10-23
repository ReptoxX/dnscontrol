package hosttech

import (
	"strconv"
	"strings"

	"github.com/StackExchange/dnscontrol/v4/models"
	"github.com/StackExchange/dnscontrol/v4/pkg/txtutil"
	"golang.org/x/net/idna"
)

type createZoneRequest struct {
	Name        string  `json:"name"`
	Email       string  `json:"email"`
	TTL         int     `json:"ttl"`
	Nameserver  string  `json:"nameserver"`
	DNSSEC      bool    `json:"dnssec"`
	DNSSECEmail *string `json:"dnssec_email,omitempty"`
}

type createZoneResponse struct {
	Zone zone `json:"data"`
}

type getAllRecordsResponse struct {
	Records []record `json:"data"`
}

type getAllZonesResponse struct {
	Zones []zone `json:"data"`
}

type record struct {
	ID         int     `json:"id,omitempty"`
	Name       string  `json:"name,omitempty"`
	TTL        int    `json:"ttl,omitempty"`
	Type       string  `json:"type"`
	IPv4       string `json:"ipv4,omitempty"`
	IPv6       string `json:"ipv6,omitempty"`
	CNAME      string `json:"cname,omitempty"`
	Text       string `json:"text,omitempty"`
	Flag       string `json:"flag,omitempty"`
	Tag        string `json:"tag,omitempty"`
	Value      string `json:"value,omitempty"`
	Ownername  string `json:"ownername,omitempty"`
	Targetname string `json:"targetname,omitempty"`
	Pref       int    `json:"pref,omitempty"`
	Service    string `json:"service,omitempty"`
	Priority   int    `json:"priority,omitempty"`
	Weight     int    `json:"weight,omitempty"`
	Port       int    `json:"port,omitempty"`
	Target     string `json:"target,omitempty"`
	Origin     string `json:"origin,omitempty"`
	Comment    string `json:"comment,omitempty"`
}

type zone struct {
	ID          int      `json:"id"`
	Name        string   `json:"name"`
	Email       string   `json:"email"`
	TTL         int      `json:"ttl"`
	Nameserver  string   `json:"nameserver"`
	DNSSEC      bool     `json:"dnssec"`
	DNSSECEmail *string  `json:"dnssec_email,omitempty"`
	NameServers []string `json:"ns,omitempty"`
}

func fromRecordConfig(in *models.RecordConfig, zone zone) record {
	name := in.GetLabel()
	// weird hack to make punycode work
	name = strings.TrimSuffix(name, zone.Name)
	name = strings.TrimSuffix(name, ".")

	if name == "@" {
		name = ""
	}
	value := in.GetTargetField()
	value = strings.TrimSuffix(value, ".")

	r := record{
		Name: name,
		Type: in.Type,
		TTL:  int(in.TTL),
	}

	switch in.Type {
	case "A":
		r.IPv4 = value
	case "AAAA":
		r.IPv6 = value
	case "CNAME":
		r.CNAME = value
	case "TXT", "TLSA":
		r.Text = value
	case "MX":
		r.Ownername = name
		r.Name = value
		pref := int(in.MxPreference)
		r.Pref = pref
	case "NS":
		r.Ownername = name
		r.Targetname = value
	case "SRV":
		r.Service = name
		r.Priority = int(in.SrvPriority)
		r.Weight = int(in.SrvWeight)
		r.Port = int(in.SrvPort)
		r.Target = value
	case "CAA":
		r.Name = name
		r.Flag = strconv.FormatUint(uint64(in.CaaFlag), 10)
		r.Tag = in.CaaTag
		r.Value = value
	case "PTR":
		r.Origin = name
		r.Name = value
	default:
		r.Name = name
		r.Value = in.GetTargetCombinedFunc(txtutil.EncodeQuoted)
	}

	return r
}

func toRecordConfig(domain string, r *record) (*models.RecordConfig, error) {
	rc := models.RecordConfig{
		Type:     r.Type,
		TTL:      uint32(r.TTL),
		Original: r,
	}
	domain, _ = idna.ToASCII(domain)

	var err error
	switch r.Type {
	case "A":
		rc.SetLabel(r.Name, domain)
		if r.IPv4 != "" {
			err = rc.SetTarget(r.IPv4)
		}
	case "AAAA":
		rc.SetLabel(r.Name, domain)
		if r.IPv6 != "" {
			err = rc.SetTarget(r.IPv6)
		}
	case "CNAME":
		rc.SetLabel(r.Name, domain)
		if r.CNAME != "" {
			err = rc.SetTarget(r.CNAME+".")
		}
	case "TXT", "TLSA":
		rc.SetLabel(r.Name, domain)
		err = rc.SetTargetTXT(r.Text)
	case "MX":
		if r.Ownername != "" {
			rc.SetLabel(r.Ownername, domain)
		} else {
			rc.SetLabel("", domain)
		}
		if r.Pref != 0 && r.Name != "" {
			err = rc.SetTargetMX(uint16(r.Pref), r.Name+".")
		}
	case "NS":
		if r.Ownername != "" {
			rc.SetLabel(r.Ownername, domain)
		} else {
			rc.SetLabel("", domain)
		}
		if r.Targetname != "" {
			err = rc.SetTarget(r.Targetname + ".")
		}
	case "SRV":
		if r.Service != "" {
			rc.SetLabel(r.Service, domain)
		}
		if r.Priority != 0 && r.Weight != 0 && r.Port != 0 && r.Target != "" {
			err = rc.SetTargetSRV(uint16(r.Priority), uint16(r.Weight), uint16(r.Port), r.Target)
		}
	case "CAA":
		rc.SetLabel(r.Name, domain)
		if r.Flag != "" && r.Tag != "" && r.Value != "" {
			flag, parseErr := strconv.ParseUint(r.Flag, 10, 8)
			if parseErr != nil {
				return nil, parseErr
			}
			err = rc.SetTargetCAA(uint8(flag), r.Tag, r.Value)
		}
	case "PTR":
		if r.Origin != "" {
			rc.SetLabel(r.Origin, domain)
		}
		if r.Name != "" {
			err = rc.SetTarget(r.Name)
		}
	default:
		rc.SetLabel(r.Name, domain)
		if r.Value != "" {
			err = rc.PopulateFromStringFunc(r.Type, r.Value, domain, txtutil.ParseQuoted)
		}
	}

	return &rc, err
}
