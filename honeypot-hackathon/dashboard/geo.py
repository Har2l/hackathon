"""Turn a source IP into a point on the world map.

Two modes, chosen per IP:

1. Real geolocation -- used for public, routable IPs when a MaxMind GeoLite2
   City database is available (set GEOIP_DB_PATH and `pip install geoip2`).
   Download the free DB from https://www.maxmind.com/ (GeoLite2-City.mmdb).

2. Deterministic demo placement -- used for private / loopback / reserved /
   documentation IPs (everything attack_sim.py produces, e.g. 203.0.113.x), and
   as a fallback for public IPs when no GeoLite2 DB is loaded. The same IP always
   lands in the same spot, so the demo map looks like a real threat map instead
   of being empty. These points are marked `approx: true`.

Results are cached per IP: geolocation never runs on the dashboard's 2s poll.
"""
import hashlib
import ipaddress

import config

# Optional real geolocation. Absent library or DB => demo placement only.
_reader = None
try:
    import geoip2.database  # type: ignore

    import os
    if config.GEOIP_DB_PATH and os.path.isfile(config.GEOIP_DB_PATH):
        _reader = geoip2.database.Reader(config.GEOIP_DB_PATH)
except Exception:
    _reader = None

# Spread for demo / unlocatable IPs: major population centres across every region.
# (city, country, iso2, lat, lon)
_CITIES = [
    ("Tel Aviv", "Israel", "IL", 32.08, 34.78),
    ("Moscow", "Russia", "RU", 55.75, 37.62),
    ("Beijing", "China", "CN", 39.90, 116.40),
    ("Shanghai", "China", "CN", 31.23, 121.47),
    ("Hong Kong", "Hong Kong", "HK", 22.32, 114.17),
    ("Seoul", "South Korea", "KR", 37.57, 126.98),
    ("Tokyo", "Japan", "JP", 35.68, 139.69),
    ("Mumbai", "India", "IN", 19.08, 72.88),
    ("Singapore", "Singapore", "SG", 1.35, 103.82),
    ("Jakarta", "Indonesia", "ID", -6.21, 106.85),
    ("Tehran", "Iran", "IR", 35.69, 51.39),
    ("Istanbul", "Turkey", "TR", 41.01, 28.98),
    ("Kyiv", "Ukraine", "UA", 50.45, 30.52),
    ("Bucharest", "Romania", "RO", 44.43, 26.10),
    ("Amsterdam", "Netherlands", "NL", 52.37, 4.90),
    ("Frankfurt", "Germany", "DE", 50.11, 8.68),
    ("Paris", "France", "FR", 48.86, 2.35),
    ("London", "United Kingdom", "GB", 51.51, -0.13),
    ("Madrid", "Spain", "ES", 40.42, -3.70),
    ("Lagos", "Nigeria", "NG", 6.52, 3.38),
    ("Johannesburg", "South Africa", "ZA", -26.20, 28.05),
    ("Cairo", "Egypt", "EG", 30.04, 31.24),
    ("Sao Paulo", "Brazil", "BR", -23.55, -46.63),
    ("Buenos Aires", "Argentina", "AR", -34.60, -58.38),
    ("Bogota", "Colombia", "CO", 4.71, -74.07),
    ("Mexico City", "Mexico", "MX", 19.43, -99.13),
    ("New York", "United States", "US", 40.71, -74.01),
    ("Ashburn", "United States", "US", 39.04, -77.49),
    ("Chicago", "United States", "US", 41.88, -87.63),
    ("Los Angeles", "United States", "US", 34.05, -118.24),
    ("Toronto", "Canada", "CA", 43.65, -79.38),
    ("Sydney", "Australia", "AU", -33.87, 151.21),
]

_cache = {}


def _demo_point(ip):
    """Stable pseudo-location for an IP we cannot (or shouldn't) truly geolocate."""
    h = int(hashlib.sha256(ip.encode()).hexdigest(), 16)
    city, country, iso, lat, lon = _CITIES[h % len(_CITIES)]
    # Deterministic jitter so distinct IPs in the same city don't stack exactly.
    lat += ((h >> 8) % 600) / 100.0 - 3.0
    lon += ((h >> 24) % 800) / 100.0 - 4.0
    return {"lat": round(lat, 4), "lon": round(lon, 4),
            "country": country, "country_code": iso, "city": city, "approx": True}


def _real_point(ip):
    try:
        r = _reader.city(ip)
        if r.location.latitude is None or r.location.longitude is None:
            return None
        return {"lat": r.location.latitude, "lon": r.location.longitude,
                "country": r.country.name or "Unknown",
                "country_code": r.country.iso_code or "",
                "city": r.city.name or "", "approx": False}
    except Exception:
        return None


def locate(ip):
    """Return {lat, lon, country, country_code, city, approx} or None."""
    if not ip:
        return None
    if ip in _cache:
        return _cache[ip]
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        _cache[ip] = None
        return None

    point = None
    if addr.is_global and _reader is not None:
        point = _real_point(ip)
    if point is None:
        point = _demo_point(ip)   # private/reserved IPs, or no DB / lookup miss
    _cache[ip] = point
    return point
