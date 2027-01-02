# Superseded lab: see [production decision](DECISION-2027-01-02.md)

The original PowerDNS proof below is retained for audit only; **do not deploy it publicly**. Production now uses Cloudflare GeoEdge.

# GeoDNS / public-only dual origin (REVIEW)
**No production deployment in this branch.** Zero incremental subscription if both existing VPSs are kept. This is not a free availability guarantee or an implementation of API jurisdiction checks.
 
## Architecture
- PowerDNS Authoritative + GeoIP backend + DB-IP country MMDB, same reviewed snapshot on two independently reachable nodes. Reviewed engine version 5.0.2 (Ubuntu package 5.0.2-1build1); verify the distribution security status again before installation.
- Candidate delegation: `geo.maxzolotoy.com`; retain Cloudflare as registrar and authoritative parent for both public website zones. In-bailiwick ns1/ns2 addresses require parent glue; confirm provider support and parent delegation with independent queries. No blanket nameserver migration.
- `route.geo...` selects UK for the versioned country snapshot; all unmapped geographies select Moscow. Absence of ECS means PowerDNS uses resolver source IP; it is NOT guaranteed to identify the visitor. UA country-level classification cannot resolve the listed regional exceptions.
- Only static public website content, no API access control, no health/medical data, no routing sync, TeamSpeak or the SomaVitals website. No VPN/proxy for OpenAI API access.
- Keep existing live A records until real Russian and European probes prove the alias path. Root Cloudflare CNAME flattening can hide the requesting resolver geography: test a delegated child and separate flattened/unflattened canary first. If root behavior cannot be validated, reject this design for apexes; evaluate managed GeoDNS with a properly staged authoritative migration instead. Do not silently accept the wrong country route.
 
## Reproduce the isolated configuration
```sh
python3 -m unittest -v
python3 fetch_db.py /trusted/new-dir/country.mmdb
python3 render.py --serial 2027010201 > /trusted/new-dir/zone.yaml
```
JSON is valid YAML for the chosen backend. The generator defaults to .test and reserved TEST-NET addresses; a real zone and real unicast addresses require explicit `--live` and all five values. This command renders data, not a deployment. Never commit keys, DNS API credentials, or downloaded DB files.
 
Run the authoritative process in a disposable directory with a private DNSSEC key directory; use the installed distribution module path, loopback and nonprivileged port:
```ini
launch=geoip
geoip-database-files=mmdb:/trusted/new-dir/country.mmdb
geoip-zones-file=/trusted/new-dir/zone.yaml
geoip-dnssec-keydir=/trusted/new-dir/keys
local-address=127.0.0.1
local-port=15353
daemon=no
guardian=no
webserver=no
api=no
edns-subnet-processing=yes
query-cache-ttl=0
cache-ttl=0
```
Set isolated socket/config directories and disable inherited include files. Validate with pdns_server --config=check and run local dig UDP/TCP, ECS, unsigned and signed answers. In the actual lab, delv with the ephemeral DNSKEY trust anchor reported fully validated. Unknown and local default returned Moscow fixture; the server returned REFUSED for unrelated zones, with recursion unavailable. RSS ~64.3 MiB. Seven Python tests passed and the full 208-country map was loaded successfully.
 
## Production acceptance gates (all pending)
1. Both servers: authorized privileged setup, package security status, capacity and provider port 53 policies verified. No changes to existing web or other services. Configure authoritative-only process, dedicated uid, restricted filesystem, public DNS only on expected interface TCP/UDP 53, no recursion or AXFR to anonymous clients, no admin HTTP/API, rate limiting (verify actual distribution settings) and traffic/CPU alerts. Open firewall only after local checks; keep rollback independent. Never expose a single DNS node as a production service.
2. Stage identical checksummed config/database and same secure DNSSEC signing keyset (out-of-band protected key custody); independently verify DNSKEY, DS, RRSIG, UDP/TCP, NXDOMAIN, EDNS scopes, no recursion and restart behaviour. Keep key backups and rollover plan. Do not add a DS before both validators pass. Each node rolls back independently to retained known-good files; use a monotonically increased SOA serial for revisions/rollback.
3. Delegate only a child zone. Test both authoritative nodes and actual recursive resolvers from RU/Europe, no VPN. Include ECS and non-ECS, real public recursive DNS, negative cache, both address families (no stale AAAA), and failure of either authority. A single reachable authority is insufficient for full regional redundancy. Existing inter-VPS direct connectivity failed; independent external monitors required.
4. Test actual aliases plus Cloudflare apex-equivalent flattening; a passing direct authority test is insufficient. Verify direct HTTPS SNI/certificate/content on each origin. Before traffic split, migrate independently maintained TLS renewal to tested DNS-01 with minimal zone-scoped credentials or another proven multi-origin challenge strategy. Existing HTTP-01 is not proven when DNS routes different geographies.
5. Export exact A record rollback values and TTL; only after approval and demonstrated canary parity, change public web records in a controlled rollout (one at a time). Do NOT change sync.somavitals.com, ts.zolotoy.dev or somavitals.com. Verify real user-facing networks then retain known-good endpoints. Monitor both origin health and authoritative checks externally; no blind failover to a region known unreachable. If any gate fails, retain/restore original records and choose managed authoritative DNS if needed.
 
## Operating cost and maintenance
No extra subscription assumed; existing VPS costs continue. Two servers are not anycast DDoS protection. Monthly DB-IP snapshot review, package security updates, consistent deployments, DNSSEC key management, backup, regional probes and incident response remain operator responsibilities. The data source is a public geographic routing heuristic, not authoritative user location. Do not change production on automatic data updates; every update requires validation and staged rollout.
 
## Sources (checked 2027-01-02)
- [PowerDNS GeoIP backend](https://doc.powerdns.com/authoritative/backends/geoip.html)
- [DB-IP Lite](https://db-ip.com/db/download/ip-to-country-lite), IP Geolocation by DB-IP, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Snapshot lock uses publisher decompressed SHA-1 and independently computed SHA-256; verify fresh source when updating.
- [OpenAI country list](https://help.openai.com/en/articles/7947663-chatgpt-and-openai-api-supported-countries-and-territories) as public static routing preference only.
- [Child delegation](https://developers.cloudflare.com/dns/manage-dns-records/how-to/subdomains-outside-cloudflare/), [CNAME flattening](https://developers.cloudflare.com/dns/cname-flattening/).
- [Gcore Managed DNS](https://gcore.com/dns) as fallback; free limits and billing must be checked for actual number of zones/dynamic records. [Cloudflare plans](https://www.cloudflare.com/plans/application-services/) for paid load balancing.
