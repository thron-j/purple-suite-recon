#!/usr/bin/env python3
"""
stealth_integration.py - Stealth Engine Integration Layer
==========================================================
Integrates stealth_v2 advanced features into all HTTP-based modules.
Provides a unified interface for:
- JA3/JA3S fingerprint morphing
- Domain fronting
- Browser impersonation
- DoH (DNS over HTTPS)
- Traffic camouflage
"""

import ssl
import socket
import random
import time
import threading
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field
from urllib.parse import urlparse


###############################################################################
# STEALTH PROFILE - Unified configuration
###############################################################################

@dataclass
class StealthConfig:
    """Unified stealth configuration for all modules"""
    # Profile name
    profile: str = "normal"

    # Timing
    min_delay: float = 0.1
    max_delay: float = 0.5
    jitter: float = 0.2
    max_rps: float = 10.0

    # Threading
    max_threads: int = 10

    # User agent rotation
    rotate_user_agents: bool = True

    # JA3 morphing (stealth_v2)
    morph_ja3: bool = False
    ja3_profile: str = "chrome_120"

    # Domain fronting
    use_domain_fronting: bool = False
    fronting_host: str = ""
    fronting_sni: str = ""

    # DNS over HTTPS
    use_doh: bool = False
    doh_provider: str = "cloudflare"

    # Browser impersonation
    impersonate_browser: bool = False
    browser_profile: str = "chrome"

    # Proxy
    use_proxy: bool = False
    proxy_url: str = ""

    # Randomization
    randomize_order: bool = True

    def to_dict(self) -> Dict:
        return {
            "profile": self.profile,
            "min_delay": self.min_delay,
            "max_delay": self.max_delay,
            "jitter": self.jitter,
            "max_rps": self.max_rps,
            "max_threads": self.max_threads,
            "rotate_user_agents": self.rotate_user_agents,
            "morph_ja3": self.morph_ja3,
            "ja3_profile": self.ja3_profile,
            "use_domain_fronting": self.use_domain_fronting,
            "use_doh": self.use_doh,
            "impersonate_browser": self.impersonate_browser
        }


# Predefined stealth profiles
STEALTH_PROFILES = {
    "paranoid": StealthConfig(
        profile="paranoid",
        min_delay=15.0, max_delay=30.0, jitter=0.5, max_rps=0.1, max_threads=1,
        rotate_user_agents=True, morph_ja3=True, ja3_profile="chrome_120",
        use_doh=True, impersonate_browser=True, randomize_order=True
    ),
    "sneaky": StealthConfig(
        profile="sneaky",
        min_delay=5.0, max_delay=15.0, jitter=0.4, max_rps=0.5, max_threads=2,
        rotate_user_agents=True, morph_ja3=True, ja3_profile="firefox_121",
        use_doh=True, impersonate_browser=True, randomize_order=True
    ),
    "polite": StealthConfig(
        profile="polite",
        min_delay=1.0, max_delay=3.0, jitter=0.3, max_rps=2.0, max_threads=5,
        rotate_user_agents=True, morph_ja3=True, randomize_order=True
    ),
    "normal": StealthConfig(
        profile="normal",
        min_delay=0.05, max_delay=0.2, jitter=0.2, max_rps=20.0, max_threads=30,
        rotate_user_agents=True, randomize_order=True
    ),
    "aggressive": StealthConfig(
        profile="aggressive",
        min_delay=0.0, max_delay=0.0, jitter=0.0, max_rps=100.0, max_threads=100,
        rotate_user_agents=False, randomize_order=False
    ),
    "insane": StealthConfig(
        profile="insane",
        min_delay=0.0, max_delay=0.0, jitter=0.0, max_rps=500.0, max_threads=200,
        rotate_user_agents=False, randomize_order=False
    )
}


###############################################################################
# USER AGENTS
###############################################################################

USER_AGENTS = {
    "chrome": [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    ],
    "firefox": [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:121.0) Gecko/20100101 Firefox/121.0",
    ],
    "safari": [
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
    ],
    "edge": [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0",
    ],
    "bot": [
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    ],
    "curl": [
        "curl/8.0.1",
        "python-requests/2.31.0",
    ]
}


###############################################################################
# JA3 FINGERPRINT PROFILES
###############################################################################

JA3_PROFILES = {
    "chrome_120": {
        "version": "0x0303",
        "ciphers": [
            "0x1301", "0x1302", "0x1303", "0xc02b", "0xc02f",
            "0xc02c", "0xc030", "0xcca9", "0xcca8", "0xc013",
            "0xc014", "0x009c", "0x009d", "0x002f", "0x0035"
        ],
        "extensions": [
            "0x0000", "0x0017", "0xff01", "0x000a", "0x000b",
            "0x0023", "0x0010", "0x0005", "0x000d", "0x0012",
            "0x002b", "0x002d", "0x001b"
        ],
        "curves": ["0x001d", "0x0017", "0x001e", "0x0019", "0x0018"],
        "point_formats": ["0x00"]
    },
    "firefox_121": {
        "version": "0x0303",
        "ciphers": [
            "0x1301", "0x1303", "0x1302", "0xc02b", "0xc02f",
            "0xc02c", "0xc030", "0xcca9", "0xcca8", "0xc013",
            "0xc014", "0x009c", "0x009d"
        ],
        "extensions": [
            "0x0000", "0x0017", "0xff01", "0x000a", "0x000b",
            "0x0023", "0x0010", "0x0005", "0x000d", "0x001b"
        ],
        "curves": ["0x001d", "0x0017", "0x0018"],
        "point_formats": ["0x00"]
    },
    "safari_17": {
        "version": "0x0303",
        "ciphers": [
            "0x1301", "0x1302", "0x1303", "0xc02c", "0xc02b",
            "0xc030", "0xc02f", "0x009d", "0x009c"
        ],
        "extensions": [
            "0x0000", "0x000a", "0x000b", "0x000d", "0x0010"
        ],
        "curves": ["0x001d", "0x0017", "0x0018"],
        "point_formats": ["0x00"]
    }
}


###############################################################################
# DOH PROVIDERS
###############################################################################

DOH_PROVIDERS = {
    "cloudflare": "https://cloudflare-dns.com/dns-query",
    "google": "https://dns.google/dns-query",
    "quad9": "https://dns.quad9.net/dns-query",
    "mozilla": "https://mozilla.cloudflare-dns.com/dns-query"
}


###############################################################################
# UNIFIED STEALTH ENGINE
###############################################################################

class UnifiedStealthEngine:
    """
    Unified stealth engine that integrates all stealth capabilities.
    Use this instead of the separate engines in deep_scanner and stealth_v2.
    """

    def __init__(self, config: StealthConfig = None, profile: str = "normal"):
        if config:
            self.config = config
        else:
            self.config = STEALTH_PROFILES.get(profile, STEALTH_PROFILES["normal"])

        self._lock = threading.Lock()
        self._request_count = 0
        self._start_time = time.time()
        self._user_agent_index = 0

        # Try to import stealth_v2 features
        self._stealth_v2 = None
        self._ja3_morpher = None
        self._domain_fronter = None
        self._doh_resolver = None
        self._load_stealth_v2()

    def _load_stealth_v2(self):
        """Try to load advanced stealth features from stealth_v2"""
        try:
            from ..modules.stealth_v2 import (
                StealthManager, JA3Morpher, DomainFronter, DoHResolver
            )
            self._stealth_v2 = StealthManager
            self._ja3_morpher = JA3Morpher()
            self._domain_fronter = DomainFronter()
            self._doh_resolver = DoHResolver()
        except ImportError:
            pass

    # -------------------------------------------------------------------------
    # TIMING / RATE LIMITING
    # -------------------------------------------------------------------------

    def get_delay(self) -> float:
        """Calculate delay with jitter"""
        base = random.uniform(self.config.min_delay, self.config.max_delay)
        if self.config.jitter > 0:
            base += base * self.config.jitter * random.uniform(-1, 1)
        return max(0, base)

    def wait(self):
        """Apply rate limiting and delays"""
        with self._lock:
            # Rate limiting
            elapsed = time.time() - self._start_time
            if elapsed > 0 and self.config.max_rps > 0:
                current_rps = self._request_count / elapsed
                if current_rps > self.config.max_rps:
                    sleep_time = (self._request_count / self.config.max_rps) - elapsed
                    if sleep_time > 0:
                        time.sleep(sleep_time)

            # Apply jittered delay
            delay = self.get_delay()
            if delay > 0:
                time.sleep(delay)

            self._request_count += 1

    def get_max_threads(self) -> int:
        return self.config.max_threads

    def get_timeout(self) -> float:
        """Get appropriate timeout based on profile"""
        timeout_map = {
            "paranoid": 30.0,
            "sneaky": 15.0,
            "polite": 10.0,
            "normal": 5.0,
            "aggressive": 3.0,
            "insane": 2.0
        }
        return timeout_map.get(self.config.profile, 5.0)

    # -------------------------------------------------------------------------
    # USER AGENT MANAGEMENT
    # -------------------------------------------------------------------------

    def get_user_agent(self, browser: str = None) -> str:
        """Get user agent, optionally for specific browser"""
        if not self.config.rotate_user_agents:
            return USER_AGENTS["chrome"][0]

        if browser and browser in USER_AGENTS:
            return random.choice(USER_AGENTS[browser])

        # Rotate through all browsers
        all_agents = []
        for agents in USER_AGENTS.values():
            all_agents.extend(agents)

        with self._lock:
            agent = all_agents[self._user_agent_index % len(all_agents)]
            self._user_agent_index += 1
            return agent

    # -------------------------------------------------------------------------
    # JA3 FINGERPRINT MORPHING
    # -------------------------------------------------------------------------

    def get_ssl_context(self, profile: str = None) -> ssl.SSLContext:
        """
        Get SSL context with JA3 fingerprint matching specified profile.
        """
        profile = profile or self.config.ja3_profile

        if self._ja3_morpher and self.config.morph_ja3:
            try:
                return self._ja3_morpher.get_context(profile)
            except Exception:
                pass

        # Fallback: Create standard context with some customization
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED

        # Try to match cipher ordering
        if profile in JA3_PROFILES:
            try:
                # This is a best-effort attempt
                ctx.set_ciphers("ECDHE+AESGCM:DHE+AESGCM:ECDHE+CHACHA20:DHE+CHACHA20")
            except Exception:
                pass

        return ctx

    def wrap_socket(
        self,
        sock: socket.socket,
        hostname: str,
        profile: str = None
    ) -> ssl.SSLSocket:
        """Wrap socket with stealthy TLS"""
        ctx = self.get_ssl_context(profile)
        return ctx.wrap_socket(sock, server_hostname=hostname)

    # -------------------------------------------------------------------------
    # DOMAIN FRONTING
    # -------------------------------------------------------------------------

    def get_fronting_config(self, target: str) -> Tuple[str, str, Dict]:
        """
        Get domain fronting configuration.

        Returns:
            (actual_host, sni_host, extra_headers)
        """
        if not self.config.use_domain_fronting:
            return target, target, {}

        if self._domain_fronter:
            try:
                return self._domain_fronter.get_front(target)
            except Exception:
                pass

        # Manual fronting config
        if self.config.fronting_host and self.config.fronting_sni:
            return (
                self.config.fronting_host,
                self.config.fronting_sni,
                {"Host": target}
            )

        return target, target, {}

    # -------------------------------------------------------------------------
    # DNS OVER HTTPS
    # -------------------------------------------------------------------------

    def resolve_doh(self, hostname: str) -> Optional[str]:
        """Resolve hostname using DNS over HTTPS"""
        if not self.config.use_doh:
            return None

        if self._doh_resolver:
            try:
                return self._doh_resolver.resolve(hostname, self.config.doh_provider)
            except Exception:
                pass

        # Fallback: Simple DoH query
        try:
            import requests
            doh_url = DOH_PROVIDERS.get(self.config.doh_provider, DOH_PROVIDERS["cloudflare"])

            response = requests.get(
                doh_url,
                params={"name": hostname, "type": "A"},
                headers={"Accept": "application/dns-json"},
                timeout=5
            )

            if response.status_code == 200:
                data = response.json()
                for answer in data.get("Answer", []):
                    if answer.get("type") == 1:  # A record
                        return answer.get("data")
        except Exception:
            pass

        return None

    # -------------------------------------------------------------------------
    # REQUEST PREPARATION
    # -------------------------------------------------------------------------

    def prepare_request_headers(self, base_headers: Dict = None) -> Dict:
        """Prepare request headers with stealth features"""
        headers = base_headers or {}

        # Set user agent
        if "User-Agent" not in headers:
            browser = "chrome" if self.config.impersonate_browser else None
            headers["User-Agent"] = self.get_user_agent(browser)

        # Add realistic browser headers if impersonating
        if self.config.impersonate_browser:
            browser_headers = {
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9",
                "Accept-Encoding": "gzip, deflate, br",
                "Connection": "keep-alive",
                "Upgrade-Insecure-Requests": "1",
                "Sec-Fetch-Dest": "document",
                "Sec-Fetch-Mode": "navigate",
                "Sec-Fetch-Site": "none",
                "Sec-Fetch-User": "?1",
                "Cache-Control": "max-age=0"
            }
            for key, value in browser_headers.items():
                if key not in headers:
                    headers[key] = value

        return headers

    def randomize_list(self, items: list) -> list:
        """Randomize list order if configured"""
        if self.config.randomize_order:
            items = items.copy()
            random.shuffle(items)
        return items

    # -------------------------------------------------------------------------
    # HTTP SESSION FACTORY
    # -------------------------------------------------------------------------

    def get_http_session(self):
        """
        Get a requests Session configured with stealth features.
        """
        try:
            import requests
            from requests.adapters import HTTPAdapter
            from urllib3.util.retry import Retry

            session = requests.Session()

            # Set up retry strategy
            retry = Retry(
                total=3,
                backoff_factor=0.5,
                status_forcelist=[500, 502, 503, 504]
            )
            adapter = HTTPAdapter(max_retries=retry)
            session.mount("http://", adapter)
            session.mount("https://", adapter)

            # Set default headers
            session.headers.update(self.prepare_request_headers())

            # Configure proxy if needed
            if self.config.use_proxy and self.config.proxy_url:
                session.proxies = {
                    "http": self.config.proxy_url,
                    "https": self.config.proxy_url
                }

            return session

        except ImportError:
            return None

    # -------------------------------------------------------------------------
    # STATS
    # -------------------------------------------------------------------------

    def get_stats(self) -> Dict:
        """Get stealth engine statistics"""
        with self._lock:
            elapsed = time.time() - self._start_time
            return {
                "profile": self.config.profile,
                "requests": self._request_count,
                "elapsed_time": elapsed,
                "current_rps": self._request_count / elapsed if elapsed > 0 else 0,
                "config": self.config.to_dict()
            }


###############################################################################
# INTEGRATION FUNCTIONS
###############################################################################

def get_stealth_engine(profile: str = "normal") -> UnifiedStealthEngine:
    """Get a stealth engine with specified profile"""
    return UnifiedStealthEngine(profile=profile)


def get_stealth_config(profile: str = "normal") -> StealthConfig:
    """Get stealth configuration for a profile"""
    return STEALTH_PROFILES.get(profile, STEALTH_PROFILES["normal"])


def create_stealthy_socket(
    host: str,
    port: int,
    profile: str = "normal",
    use_ssl: bool = False
) -> socket.socket:
    """Create a socket with stealth features applied"""
    engine = get_stealth_engine(profile)

    # Wait according to rate limiting
    engine.wait()

    # Resolve via DoH if configured
    resolved_host = engine.resolve_doh(host) or host

    # Create socket
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(engine.get_timeout())
    sock.connect((resolved_host, port))

    # Wrap with TLS if needed
    if use_ssl:
        sock = engine.wrap_socket(sock, host)

    return sock


def stealthy_http_request(
    url: str,
    method: str = "GET",
    profile: str = "normal",
    **kwargs
) -> Optional[Any]:
    """Make an HTTP request with stealth features"""
    engine = get_stealth_engine(profile)

    # Wait according to rate limiting
    engine.wait()

    session = engine.get_http_session()
    if not session:
        return None

    # Apply domain fronting if configured
    parsed = urlparse(url)
    actual_host, sni_host, extra_headers = engine.get_fronting_config(parsed.netloc)

    if extra_headers:
        kwargs.setdefault("headers", {}).update(extra_headers)

    try:
        import requests
        response = session.request(method, url, **kwargs)
        return response
    except Exception:
        return None
