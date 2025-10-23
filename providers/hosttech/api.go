package hosttech

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/StackExchange/dnscontrol/v4/pkg/printer"
	"github.com/StackExchange/dnscontrol/v4/pkg/zonecache"
	"golang.org/x/net/idna"
)

const (
	baseURL = "https://api.ns1.hosttech.eu"
)

type hosttechProvider struct {
	apiKey             string
	zoneCache          zonecache.ZoneCache[zone]
	requestRateLimiter requestRateLimiter
	nameserver         string
	email              string
}

func parseHeaderAsSeconds(header http.Header, headerName string, fallback time.Duration) (time.Duration, error) {
	retryAfter, err := parseHeaderAsInt(header, headerName, int64(fallback/time.Second))
	if err != nil {
		return 0, err
	}
	delay := time.Duration(retryAfter * int64(time.Second))
	return delay, nil
}

func parseHeaderAsInt(headers http.Header, headerName string, fallback int64) (int64, error) {
	v := headers.Get(headerName)
	if v == "" {
		return fallback, nil
	}
	if i, err := strconv.ParseInt(v, 10, 64); err == nil {
		return i, nil
	}
	return 0, fmt.Errorf("expected header %q to contain number, got %q", headerName, v)
}

func (api *hosttechProvider) createRecord(domain string, rec record) error {
	domain, _ = idna.ToASCII(domain)
	url := fmt.Sprintf("/api/user/v1/zones/%s/records", domain)
	if err := api.request(url, "POST", rec, nil, nil); err != nil {
		return err
	}
	return nil
}

func (api *hosttechProvider) updateRecord(domain string, rec record) error {
	domain, _ = idna.ToASCII(domain)
	url := fmt.Sprintf("/api/user/v1/zones/%s/records/%d", domain, rec.ID)
	if rec.CNAME != "" {
		rec.Name = ""
	}
	if err := api.request(url, "PUT", rec, nil, nil); err != nil {
		return err
	}
	return nil
}

func (api *hosttechProvider) createZone(name string) error {
	name, _ = idna.ToASCII(name)
	email := strings.ReplaceAll(api.email, "{domain}", name)
	if email == "" {
		email = "hostmaster@" + name
	}
	request := createZoneRequest{
		Name:       name,
		Email:      email,
		TTL:        10800,
		Nameserver: api.nameserver,
		DNSSEC:     false,
	}
	response := createZoneResponse{}
	err := api.request("/api/user/v1/zones", "POST", request, &response, nil)
	if err != nil {
		return err
	}
	api.zoneCache.SetZone(name, response.Zone)
	return nil
}

func (api *hosttechProvider) deleteRecord(domain string, record *record) error {
	domain, _ = idna.ToASCII(domain)
	url := fmt.Sprintf("/api/user/v1/zones/%s/records/%d", domain, record.ID)
	return api.request(url, "DELETE", nil, nil, nil)
}

func (api *hosttechProvider) getAllRecords(domain string) ([]record, error) {
	z, err := api.zoneCache.GetZone(domain)
	if err != nil {
		return nil, err
	}
	response := getAllRecordsResponse{}
	domain, _ = idna.ToASCII(domain)
	url := fmt.Sprintf("/api/user/v1/zones/%s/records", domain)
	if err = api.request(url, "GET", nil, &response, nil); err != nil {
		return nil, fmt.Errorf("failed fetching zone records for %q: %w", domain, err)
	}
	records := make([]record, 0, len(response.Records))
	for _, r := range response.Records {
		if r.TTL == 0 {
			r.TTL = z.TTL
		}
		if r.Type == "SOA" {
			continue
		}
		records = append(records, r)
	}
	return records, nil
}

func (api *hosttechProvider) fetchAllZones() (map[string]zone, error) {
	var zones map[string]zone
	page := 1
	statusOK := func(code int) bool {
		switch code {
		case http.StatusOK:
			return true
		case http.StatusNotFound:
			return page == 1
		default:
			return false
		}
	}
	for {
		response := getAllZonesResponse{}
		url := fmt.Sprintf("/api/user/v1/zones?limit=100&offset=%d", (page-1)*100)
		if err := api.request(url, "GET", nil, &response, statusOK); err != nil {
			return nil, fmt.Errorf("failed fetching zones: %w", err)
		}
		if zones == nil {
			zones = make(map[string]zone, len(response.Zones))
		}
		for _, z := range response.Zones {
			zones[z.Name] = z
			if decoded, err := idna.ToUnicode(z.Name); err == nil && decoded != z.Name {
				z.Name = decoded
				zones[decoded] = z
			}
		}
		if len(response.Zones) < 100 {
			break
		}
		page++
	}
	return zones, nil
}

func (api *hosttechProvider) request(endpoint string, method string, request interface{}, target interface{}, statusOK func(code int) bool) error {
	if statusOK == nil {
		statusOK = func(code int) bool {
			switch method {
			case "POST":
				return code == http.StatusCreated || code == http.StatusOK
			case "DELETE":
				return code == http.StatusNoContent || code == http.StatusOK
			default:
				return code == http.StatusOK
			}
		}
	}
	for {
		var requestBody io.Reader
		if request != nil {
			requestBodySerialised, err := json.Marshal(request)
			if err != nil {
				return err
			}
			requestBody = bytes.NewBuffer(requestBodySerialised)
		}

		req, err := http.NewRequest(method, baseURL+endpoint, requestBody)
		if err != nil {
			return err
		}
		req.Header.Add("Authorization", fmt.Sprintf("Bearer %s", api.apiKey))
		if request != nil {
			req.Header.Set("Content-Type", "application/json")
		}

		api.requestRateLimiter.delayRequest()
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		cleanupResponseBody := func() {
			err2 := resp.Body.Close()
			if err2 != nil {
				printer.Printf("failed closing response body: %q\n", err2)
			}
		}

		retry, err := api.requestRateLimiter.handleResponse(resp)
		if err != nil {
			cleanupResponseBody()
			return err
		}
		if retry {
			cleanupResponseBody()
			continue
		}

		if !statusOK(resp.StatusCode) {
			cleanupResponseBody()
			return fmt.Errorf("bad status code from HOSTTECH: %d", resp.StatusCode)
		}
		if target == nil {
			cleanupResponseBody()
			return nil
		}
		err = json.NewDecoder(resp.Body).Decode(target)
		cleanupResponseBody()
		return err
	}
}

type requestRateLimiter struct {
	mu          sync.Mutex
	delay       time.Duration
	lastRequest time.Time
	resetAt     time.Time
}

func (rrl *requestRateLimiter) delayRequest() {
	rrl.mu.Lock()
	// When not rate-limited, include network/server latency in delay.
	next := rrl.lastRequest.Add(rrl.delay)
	if next.After(rrl.resetAt) {
		// Do not stack delays past the reset point.
		next = rrl.resetAt
	}
	rrl.lastRequest = next
	rrl.mu.Unlock()
	time.Sleep(time.Until(next))
}

func (rrl *requestRateLimiter) handleResponse(resp *http.Response) (bool, error) {
	rrl.mu.Lock()
	defer rrl.mu.Unlock()
	if resp.StatusCode == http.StatusTooManyRequests {
		printer.Printf("Rate-Limited. Consider contacting the HOSTTECH Support for raising your quota. URL: %q, Headers: %q\n", resp.Request.URL, resp.Header)

		retryAfter, err := parseHeaderAsSeconds(resp.Header, "Retry-After", time.Second)
		if err != nil {
			return false, err
		}
		rrl.delay = retryAfter

		// When rate-limited, exclude network/server latency from delay.
		rrl.lastRequest = time.Now()
		return true, nil
	}

	limit, err := parseHeaderAsInt(resp.Header, "x-ratelimit-limit", 1)
	if err != nil {
		return false, err
	}

	remaining, err := parseHeaderAsInt(resp.Header, "x-ratelimit-remaining", 1)
	if err != nil {
		return false, err
	}

	reset, err := parseHeaderAsSeconds(resp.Header, "x-ratelimit-reset", 0)
	if err != nil {
		return false, err
	}

	if remaining == 0 {
		// Quota exhausted. Wait until quota resets.
		rrl.delay = reset
	} else if remaining > limit/2 {
		// Burst through half of the quota, ...
		rrl.delay = 0
	} else {
		// ... then spread requests evenly throughout the window.
		rrl.delay = reset / time.Duration(remaining+1)
	}
	rrl.resetAt = time.Now().Add(reset)
	return false, nil
}
