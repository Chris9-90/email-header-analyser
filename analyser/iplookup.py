"""Look up owner (WHOIS-style) and geolocation for IP addresses.

Uses the free ip-api.com batch endpoint (no API key, up to 100 IPs per request,
45 requests/minute). If the lookup fails (no internet, rate limit), the analysis
still works; the IP details are simply left empty.
"""

import requests

from .parser import is_public_ip

API_URL = "http://ip-api.com/batch"
FIELDS = "status,message,query,country,countryCode,regionName,city,lat,lon,isp,org,as,reverse,proxy,hosting"


def lookup_ips(ips, timeout=6):
    """Return {ip: info_dict} for each public IP. Private IPs get a local note."""
    results = {}
    public = []
    for ip in dict.fromkeys(i for i in ips if i):  # unique, keep order
        if is_public_ip(ip):
            public.append(ip)
        else:
            results[ip] = {"private": True, "note": "Private/internal address (not routable on the internet)"}

    if not public:
        return results, None

    try:
        resp = requests.post(
            API_URL,
            params={"fields": FIELDS},
            json=[{"query": ip} for ip in public[:100]],
            timeout=timeout,
        )
        resp.raise_for_status()
        for item in resp.json():
            if item.get("status") == "success":
                results[item["query"]] = {
                    "private": False,
                    "country": item.get("country"),
                    "country_code": item.get("countryCode"),
                    "region": item.get("regionName"),
                    "city": item.get("city"),
                    "lat": item.get("lat"),
                    "lon": item.get("lon"),
                    "isp": item.get("isp"),
                    "org": item.get("org"),
                    "asn": item.get("as"),
                    "reverse_dns": item.get("reverse"),
                    "proxy": item.get("proxy"),
                    "hosting": item.get("hosting"),
                }
        return results, None
    except (requests.RequestException, ValueError) as exc:
        return results, f"IP lookup unavailable ({exc.__class__.__name__}). Check your internet connection."
