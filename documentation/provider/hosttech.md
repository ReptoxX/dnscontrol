## Configuration

To use this provider, add an entry to `creds.json` with `TYPE` set to `HOSTTECH`
along with a [hosttech API-Key](https://www.myhosttech.eu/user/dns/api).

Example:

{% code title="creds.json" %}
```json
{
  "hosttech": {
    "TYPE": "HOSTTECH",
    "api_key": "your-api-key"
  }
}
```
{% endcode %}

## Metadata

You are able to change the SOA values through the use of metadata of the DNS-Provider.
You can use a static email or replace %s with the domain-name like (hostmaster@%s -> hostmaster@example.com)

{% code title="metadata" %}
var DSP_HOSTTECH = NewDnsProvider("hosttech", {
	nameserver: "ns1.hosttech.eu",
    email: "hostmaster@%s",
});
{% endcode %}

## Usage

An example configuration:

{% code title="dnsconfig.js" %}
```javascript
var REG_NONE = NewRegistrar("none");
var DSP_HETZNER = NewDnsProvider("hetzner");

D("example.com", REG_NONE, DnsProvider(DSP_HETZNER),
    A("test", "1.2.3.4"),
);
```
{% endcode %}

## Activation

Create a new API Key in the
[hosttech Kundencenter](https://www.myhosttech.eu/user/dns/api).

## Caveats

### SOA

Hosttech only allows to change the e-mail and primary Nameserver through updating the zone directly.
This provider manages these Values for you, but can't handle SOA properly.
Use metadata to set those values.