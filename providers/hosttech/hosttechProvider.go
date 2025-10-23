package hosttech

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/StackExchange/dnscontrol/v4/models"
	"github.com/StackExchange/dnscontrol/v4/pkg/diff"
	"github.com/StackExchange/dnscontrol/v4/pkg/zonecache"
	"github.com/StackExchange/dnscontrol/v4/providers"
	"golang.org/x/net/idna"
)

var features = providers.DocumentationNotes{
	// The default for unlisted capabilities is 'Cannot'.
	// See providers/capabilities.go for the entire list of capabilities.
	providers.CanAutoDNSSEC:          providers.Cannot(),
	providers.CanConcur:              providers.Can(),
	providers.CanGetZones:            providers.Can(),
	providers.CanOnlyDiff1Features:   providers.Can(),
	providers.CanUseAlias:            providers.Cannot(),
	providers.CanUseCAA:              providers.Can(),
	providers.CanUseDS:               providers.Can(),
	providers.CanUseDSForChildren:    providers.Cannot(),
	providers.CanUseLOC:              providers.Cannot(),
	providers.CanUseNAPTR:            providers.Cannot(),
	providers.CanUsePTR:              providers.Cannot(),
	providers.CanUseSOA:              providers.Unimplemented("SOA record is managed on the zone directly. Use the dnsprovider config to manage it. {\"email\": \"hostmaster@{domain}\", \"nameserver\": \"ns1.hosttech.eu\"}"),
	providers.CanUseSRV:              providers.Can(),
	providers.CanUseSSHFP:            providers.Cannot(),
	providers.CanUseTLSA:             providers.Can(),
	providers.DocCreateDomains:       providers.Can(),
	providers.DocDualHost:            providers.Can(),
	providers.DocOfficiallySupported: providers.Cannot(),
}

func init() {
	const providerName = "HOSTTECH"
	const providerMaintainer = "@reptoxx"
	fns := providers.DspFuncs{
		Initializer:   New,
		RecordAuditor: AuditRecords,
	}
	providers.RegisterDomainServiceProviderType(providerName, fns, features)
	providers.RegisterMaintainer(providerName, providerMaintainer)
}

type providerMeta struct {
	Nameserver string `json:"nameserver"`
	Email string `json:"email"`
}

var defaultNameserver = "ns1.hosttech.eu"
var defaultEmail = "hostmaster@%s"

// New creates a new API handle.
func New(settings map[string]string, providermeta json.RawMessage) (providers.DNSServiceProvider, error) {
	apiKey := settings["api_key"]
	if apiKey == "" {
		return nil, errors.New("missing HOSTTECH api_key")
	}

	api := &hosttechProvider{
		apiKey:       apiKey,
		nameserver: defaultNameserver,
		email: defaultEmail,
	}

	if len(providermeta) > 0 {
		var pm providerMeta
		if err := json.Unmarshal(providermeta, &pm); err != nil {
			return nil, fmt.Errorf("hosttech: could not parse providermeta: %w", err)
		}
		if len(pm.Nameserver) > 0 {
			api.nameserver = pm.Nameserver
		}
		if len(pm.Email) > 0 {
			api.email = pm.Email
		}
	}


	api.zoneCache = zonecache.New(api.fetchAllZones)
	return api, nil
}

// EnsureZoneExists creates a zone if it does not exist
func (api *hosttechProvider) EnsureZoneExists(domain string) error {
	if ok, err := api.zoneCache.HasZone(domain); err != nil || ok {
		return err
	}

	if err := api.createZone(domain); err != nil {
		return err
	}
	return nil
}

// GetZoneRecordsCorrections returns a list of corrections that will turn existing records into dc.Records.
func (api *hosttechProvider) GetZoneRecordsCorrections(dc *models.DomainConfig, existingRecords models.Records) ([]*models.Correction, int, error) {
	domain := dc.Name
	domain, _ = idna.ToASCII(domain)

	for _, r := range dc.Records {
		// Ensure TTL is minimum 600 and maximum 1y
		if r.TTL < 600 {
			r.TTL = 600
		}
		if r.TTL > 31556926 {
			r.TTL = 31556926
		}
		// Apex Records get an empty string as name, not @
		if r.Name == "@" {
			r.Name = ""
		}
		// Trailing dots are automatically added by the API, so we need to remove them
		if r.GetTargetField() == "." {
			r.SetTarget(r.GetTargetField()[:len(r.GetTargetField())-1])
		}
	}

	toReport, create, del, modify, actualChangeCount, err := diff.NewCompat(dc).IncrementalDiff(existingRecords)
	if err != nil {
		return nil, 0, err
	}
	// Start corrections with the reports
	corrections := diff.GenerateMessageCorrections(toReport)

	z, err := api.zoneCache.GetZone(domain)
	if err != nil {
		return nil, 0, err
	}

	// remove SOA record from corrections as it is handled separately
	for i, r := range create {
		if r.Desired.Type == "SOA" {
			fmt.Println("SOA record found in create??")
			create = append(create[:i], create[i+1:]...)
			break
		}
	}

	for _, m := range del {
		r := m.Existing.Original.(*record)
		corr := &models.Correction{
			Msg: m.String(),
			F: func() error {
				return api.deleteRecord(domain, r)
			},
		}
		corrections = append(corrections, corr)
	}

	if len(create) > 0 {
		for _, rec := range create {
			corrections = append(corrections, &models.Correction{
				Msg: rec.String(),
				F: func() error {
					return api.createRecord(domain, fromRecordConfig(rec.Desired, z))
				},
			})
		}
	}

	if len(modify) > 0 {
		for _, rec := range modify {
			corrections = append(corrections, &models.Correction{
				Msg: rec.String(),
				F: func() error {
					r := fromRecordConfig(rec.Desired, z);
					r.ID = rec.Existing.Original.(*record).ID
					return api.updateRecord(domain, r)
				},
			})
		}
	}

	return corrections, actualChangeCount, nil
}

// GetNameservers returns the nameservers for a domain.
func (api *hosttechProvider) GetNameservers(domain string) ([]*models.Nameserver, error) {
	z, err := api.zoneCache.GetZone(domain)
	if err != nil {
		return nil, err
	}


	return models.ToNameserversStripTD(z.NameServers)
}

// GetZoneRecords gets the records of a zone and returns them in RecordConfig format.
func (api *hosttechProvider) GetZoneRecords(domain string, meta map[string]string) (models.Records, error) {
	records, err := api.getAllRecords(domain)
	if err != nil {
		return nil, err
	}
	existingRecords := make([]*models.RecordConfig, 0, len(records))
	for i := range records {
		rc, err := toRecordConfig(domain, &records[i])
		if err != nil {
			return nil, err
		}
		if rc != nil {
			existingRecords = append(existingRecords, rc)
		}
	}
	return existingRecords, nil
}

// ListZones lists the zones on this account.
func (api *hosttechProvider) ListZones() ([]string, error) {
	return api.zoneCache.GetZoneNames()
}
