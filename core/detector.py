"""
core/detector.py
----------------
PhishingDetector: four-phase heuristic URL analysis engine.
Uses three user-defined data structures:
  - PatternHashMap   (core/hash_map.py)
  - WeightedScoreLinkedList (core/score_list.py)
  - FeatureResult    (defined below, carries state through phases)

Phase 1: Lexical feature extraction  (string-level checks)
Phase 2: Host-based feature extraction (hostname-level checks)
Phase 3: Pattern matching            (keyword scan via PatternHashMap)
Phase 4: Score normalisation + classification

Time complexity: O(n) where n = URL string length.
All analysis is offline — no network connections made.
"""

import re
from urllib.parse import urlparse

from core.hash_map import PatternHashMap
from core.score_list import WeightedScoreLinkedList


# ── FeatureResult ──────────────────────────────────────────────────────────────

class FeatureResult:
    """
    Carries URL analysis state through all four phases.
    Stores the original URL, the score linked list, final score, and classification.
    """

    def __init__(self, url: str):
        """
        Initialise a result object for a given URL.

        Args:
            url: The raw URL string submitted for analysis.
        """
        self.url = url
        self.scores = WeightedScoreLinkedList()   # Accumulates triggered features
        self.score = 0.0                           # Normalised 0-100 score (set by finalise)
        self.classification = "Safe"               # Set by finalise()

    def add(self, name: str, weight: float, value) -> None:
        """
        Record a triggered feature by appending to the score list.

        Args:
            name:   Feature identifier (e.g. 'ip_as_host').
            weight: Detection weight for this feature.
            value:  Raw value that triggered the feature.
        """
        self.scores.append(name, value, weight, weight)

    def triggered_feature_names(self) -> list:
        """
        Return a list of all triggered feature name strings.
        Used in unit tests to assert which features fired.

        Returns:
            List of feature name strings.
        """
        return [node.name for node in self.scores]

    def finalise(self, max_possible: float) -> None:
        """
        Normalise raw score to 0-100 and assign classification.

        Args:
            max_possible: Sum of all feature weights if every feature triggered.

        Classification bands:
            0-30  -> Safe
            31-60 -> Suspicious
            61-100 -> Phishing
        """
        raw = self.scores.total_score()
        if max_possible > 0:
            normalised = (raw / max_possible) * 100.0
        else:
            normalised = 0.0

        # Clamp to [0, 100] — floating-point can drift slightly outside
        self.score = max(0.0, min(100.0, normalised))

        if self.score <= 30:
            self.classification = "Safe"
        elif self.score <= 60:
            self.classification = "Suspicious"
        else:
            self.classification = "Phishing"


# ── PhishingDetector ───────────────────────────────────────────────────────────

class PhishingDetector:
    """
    Main URL analysis engine using four-phase heuristic detection.
    Initialise once and call analyse() for each URL.
    """

    # ── Class-level constants ──────────────────────────────────────────────────

    SHORTENERS = {
        "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly",
        "is.gd", "buff.ly", "adf.ly", "tr.im", "short.link",
    }

    BRANDS = [
        "paypal", "google", "apple", "amazon", "microsoft",
        "netflix", "facebook", "instagram", "linkedin", "dropbox",
        "wellsfargo", "citibank", "chase", "barclays", "hsbc",
        "ebay", "twitter", "yahoo", "outlook", "office365",
    ]

    SUSPICIOUS_TLDS = [
        ".tk", ".ml", ".ga", ".cf", ".gq",
        ".buzz", ".xyz", ".top", ".club", ".work",
        ".site", ".online", ".live", ".click", ".loan",
    ]

    URL_LENGTH_THRESHOLD  = 75
    SUBDOMAIN_DEPTH_LIMIT = 2
    DOMAIN_LENGTH_LIMIT   = 30
    MAX_URL_LENGTH        = 2048
    HYPHEN_THRESHOLD      = 4
    PATH_DEPTH_THRESHOLD  = 4
    DOT_THRESHOLD         = 4

    # Whitelisted domains — bypass full analysis to reduce false positives
    WHITELIST = {
        "github.com", "stackoverflow.com", "python.org",
        "docs.python.org", "pypi.org", "wikipedia.org",
    }

    def __init__(self):
        """
        Initialise detector: build the PatternHashMap with phishing keywords.
        Called once — reuse the same instance for all URL analyses.
        """
        self._pattern_map = self._build_pattern_map()

    def _build_pattern_map(self) -> PatternHashMap:
        """
        Populate the custom PatternHashMap with phishing keywords and weights.
        Each keyword has an associated weight reflecting its predictive power.

        Returns:
            PatternHashMap instance with 20 patterns loaded.

        Time complexity: O(k) where k = number of patterns (constant 20).
        """
        pm = PatternHashMap(size=1013)   # Prime size for uniform key distribution
        patterns = {
            "login":          2.5,
            "secure":         2.0,
            "update":         2.0,
            "verify":         2.5,
            "confirm":        2.0,
            "account":        1.5,
            "signin":         2.5,
            "webscr":         3.0,
            "cmd=":           2.5,
            "banking":        2.0,
            "password":       2.5,
            "credential":     2.0,
            "authenticate":   2.0,
            "suspend":        2.0,
            "alert":          1.5,
            "@":              2.5,
            "redirect":       1.5,
            "click":          1.0,
            "free":           1.0,
            "prize":          1.5,
        }
        for key, weight in patterns.items():
            pm.insert(key, weight)    # O(1) average per insert
        return pm

    def _max_possible_score(self) -> float:
        """
        Compute the maximum possible raw score if every feature triggered.
        Used to normalise the score to a 0-100 scale.

        Returns:
            Sum of all feature weights as a float.
        """
        lexical_weights  = [3.0, 2.0, 2.0, 1.5, 1.5, 1.0, 1.0]  # 7 lexical features
        host_weights     = [1.5, 2.5, 2.0, 1.0]                   # 4 host features
        pattern_weights  = list(
            self._pattern_map.lookup(k)
            for k in self._pattern_map.keys()
        )                                                           # 20 pattern features
        return sum(lexical_weights) + sum(host_weights) + sum(pattern_weights)

    # ── Public API ─────────────────────────────────────────────────────────────

    def analyse(self, url: str) -> FeatureResult:
        """
        Run full four-phase heuristic analysis on a URL string.

        Args:
            url: The URL string to analyse.

        Returns:
            FeatureResult with score (0-100), classification, and score breakdown.

        Raises:
            ValueError: If url is empty, lacks http/https scheme, or exceeds max length.

        Time complexity: O(n) where n = len(url). No network calls made.
        """
        # ── Input validation — fail fast ───────────────────────────────────────
        if not url or not url.strip():
            raise ValueError("URL must not be empty")
        if len(url) > self.MAX_URL_LENGTH:
            raise ValueError(f"URL exceeds maximum length of {self.MAX_URL_LENGTH} characters")
        if not url.lower().startswith(("http://", "https://")):
            raise ValueError("URL must begin with http:// or https://")

        url = url.strip()
        parsed = urlparse(url)
        host   = parsed.netloc.lower().split(":")[0]   # Strip port if present
        result = FeatureResult(url)

        # ── Whitelist check ────────────────────────────────────────────────────
        if host in self.WHITELIST or any(host.endswith("." + w) for w in self.WHITELIST):
            result.finalise(self._max_possible_score())
            return result

        # ── Four analysis phases ───────────────────────────────────────────────
        self._phase1_lexical(url, parsed, host, result)
        self._phase2_host(host, result)
        self._phase3_patterns(url, result)
        result.finalise(self._max_possible_score())
        return result

    # ── Phase methods ──────────────────────────────────────────────────────────

    def _phase1_lexical(self, url: str, parsed, host: str, result: FeatureResult) -> None:
        """
        Phase 1: Lexical (string-level) feature extraction.
        Checks URL length, dot count, IP hostname, shorteners, HTTPS, path depth.
        No network connections made. All checks are O(n) string operations.

        Args:
            url:    Full URL string.
            parsed: urlparse result object.
            host:   Lowercased hostname string.
            result: FeatureResult to record triggered features into.
        """
        # Long URL — legitimate sites typically use short, memorable URLs
        if len(url) > self.URL_LENGTH_THRESHOLD:
            result.add("url_length", weight=2.0, value=len(url))

        # Raw IP address as hostname — legitimate public sites never use bare IPs
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
            result.add("ip_as_host", weight=3.0, value=1)

        # No HTTPS — absence of TLS is suspicious in combination with other indicators
        if parsed.scheme != "https":
            result.add("no_https", weight=2.0, value=1)

        # Many dots — deep subdomain chains are a common phishing tactic
        if url.count(".") > self.DOT_THRESHOLD:
            result.add("many_dots", weight=1.5, value=url.count("."))

        # Known URL shortener — hides the real destination domain
        if any(s in host for s in self.SHORTENERS):
            result.add("shortener", weight=1.5, value=1)

        # Excessive hyphens in hostname — used to loosely mimic brand names
        if host.count("-") > self.HYPHEN_THRESHOLD:
            result.add("many_hyphens", weight=1.0, value=host.count("-"))

        # Very deep URL path — used to add fake legitimacy or obscure the domain
        if parsed.path.count("/") > self.PATH_DEPTH_THRESHOLD:
            result.add("deep_path", weight=1.0, value=parsed.path.count("/"))

    def _phase2_host(self, host: str, result: FeatureResult) -> None:
        """
        Phase 2: Host-based feature extraction.
        Checks subdomain depth, brand impersonation, suspicious TLDs, long domain.

        Args:
            host:   Lowercased hostname string (port already stripped).
            result: FeatureResult to record triggered features into.
        """
        # Subdomain depth — count dots, subtract 1 for registered domain + TLD
        depth = host.count(".") - 1
        if depth > self.SUBDOMAIN_DEPTH_LIMIT:
            result.add("subdomain_depth", weight=1.5, value=depth)

        # Brand impersonation — brand name present but NOT as the genuine domain
        for brand in self.BRANDS:
            if brand in host and not host.endswith(brand + ".com"):
                result.add("brand_impersonation", weight=2.5, value=1)
                break    # One impersonation hit is sufficient

        # Suspicious TLD — free TLDs heavily abused by phishing campaigns
        for tld in self.SUSPICIOUS_TLDS:
            if host.endswith(tld):
                result.add("suspicious_tld", weight=2.0, value=1)
                break

        # Long registered domain — legitimate brands use short memorable domains
        parts = host.split(".")
        if len(parts) >= 2:
            registered = parts[-2]
            if len(registered) > self.DOMAIN_LENGTH_LIMIT:
                result.add("long_domain", weight=1.0, value=len(registered))

    def _phase3_patterns(self, url: str, result: FeatureResult) -> None:
        """
        Phase 3: Pattern matching using the custom PatternHashMap.
        Searches the full URL for each stored keyword pattern.

        Args:
            url:    Full URL string (will be lowercased internally).
            result: FeatureResult to record triggered features into.

        Time complexity: O(k * n) where k = number of patterns (constant 20),
                         n = URL length. Effectively O(n) since k is constant.
        """
        url_lower = url.lower()
        for pattern in self._pattern_map.keys():           # Iterate all 20 patterns
            weight = self._pattern_map.lookup(pattern)     # O(1) average lookup
            if pattern in url_lower:                       # O(n) substring search
                result.add(f"kw_{pattern}", weight=weight, value=1)
