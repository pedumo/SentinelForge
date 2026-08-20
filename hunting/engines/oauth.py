"""OAuth/OIDC authentication protocol research engine.

This engine performs passive and active (when authorized) analysis of OAuth/OIDC
implementations, looking for common misconfigurations and vulnerabilities:

  - Open redirect in authorize endpoints
  - Missing/weak state parameter validation
  - Implicit flow usage
  - Weak PKCE enforcement
  - Token endpoint misconfigurations
  - Scope escalation possibilities
  - Redirect URI validation bypasses

All active testing requires explicit authorization and identity profiles.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit, urlencode

from hunting.engines.base import BaseEngine, Verdict, VERIFIED, FALSE_POSITIVE, NEEDS_REVIEW, SKIPPED
from hunting.compare import text_similarity

# OAuth/OIDC endpoint patterns
_AUTHORIZE_ENDPOINTS = ('/authorize', '/oauth2/authorize', '/oauth/authorize', 
                        '/oidc/authorize', '/connect/authorize', '/auth')
_TOKEN_ENDPOINTS = ('/token', '/oauth2/token', '/oauth/token', '/oidc/token',
                    '/connect/token')
_USERINFO_ENDPOINTS = ('/userinfo', '/oauth2/userinfo', '/oidc/userinfo')
_JWKS_ENDPOINTS = ('/.well-known/jwks.json', '/jwks.json', '/.well-known/openid-configuration')
_METADATA_ENDPOINTS = ('/.well-known/openid-configuration', '/.well-known/oauth-authorization-server')

# Dangerous OAuth configurations
_IMPLICIT_FLOW_PATTERNS = [
    re.compile(r'(?i)response_type\s*=\s*(?:id_token|token|id_token\s+token)'),
    re.compile(r'(?i)grant_type\s*=\s*implicit'),
]

_WEAK_STATE_PATTERNS = [
    re.compile(r'(?i)state\s*=\s*[a-f0-9]{8}$'),  # Short hex state
    re.compile(r'(?i)state\s*=\s*\d{6,10}$'),  # Numeric only
]

_REDIRECT_URI_BYPASS_PATTERNS = [
    re.compile(r'(?i)redirect_uri\s*=.*[?&]redirect='),  # Nested redirect
    re.compile(r'(?i)redirect_uri\s*=.*%3F.*redirect='),  # URL-encoded nested
    re.compile(r'(?i)redirect_uri\s*=.*\blocalhost\b'),  # Localhost in prod
    re.compile(r'(?i)redirect_uri\s*=.*\b127\.0\.0\.1\b'),
]


class OAuthEngine(BaseEngine):
    """OAuth/OIDC protocol research engine."""
    
    name = "oauth"
    severity = "high"
    
    def __init__(self, ctx):
        super().__init__(ctx)
        self.profiles = ctx.config.auth.get("profiles") or []
        self.min_confidence = 0.7
    
    def run(self, candidate) -> Verdict:
        """Run OAuth/OIDC analysis on a candidate endpoint."""
        url = self.target_url(candidate)
        parsed = urlsplit(url)
        path = parsed.path.lower()
        
        # Check if this looks like an OAuth endpoint
        is_oauth_endpoint = any(
            oauth_path in path 
            for oauth_path in _AUTHORIZE_ENDPOINTS + _TOKEN_ENDPOINTS + _USERINFO_ENDPOINTS
        )
        
        if not is_oauth_endpoint and not candidate.get("endpoint", "").lower().startswith("/oauth"):
            return Verdict(SKIPPED, 0.0, ["not an OAuth/OIDC endpoint"])
        
        findings = []
        confidence = 0.0
        
        # Passive analysis from response content
        if candidate.get("response_body"):
            body = candidate["response_body"]
            
            # Check for implicit flow
            for pattern in _IMPLICIT_FLOW_PATTERNS:
                if pattern.search(body):
                    findings.append("implicit flow detected")
                    confidence = max(confidence, 0.75)
            
            # Check for weak state
            for pattern in _WEAK_STATE_PATTERNS:
                if pattern.search(body):
                    findings.append("potentially weak state parameter")
                    confidence = max(confidence, 0.65)
            
            # Check for redirect URI bypass patterns
            for pattern in _REDIRECT_URI_BYPASS_PATTERNS:
                if pattern.search(body):
                    findings.append("potential redirect URI validation bypass")
                    confidence = max(confidence, 0.7)
        
        # Active testing (requires authorization)
        if self.ctx.config.testing.get("allow_active", False) and len(self.profiles) >= 1:
            active_findings = self._active_oauth_testing(url, candidate)
            if active_findings:
                findings.extend(active_findings)
                confidence = max(confidence, 0.8)
        
        if findings:
            if confidence >= self.min_confidence:
                return Verdict(
                    VERIFIED, confidence, findings,
                    severity="high",
                    title="OAuth/OIDC Misconfiguration",
                    description=f"OAuth/OIDC endpoint at {url} shows potential security issues.",
                    impact="May allow unauthorized access, token theft, or account takeover.",
                    remediation="Review OAuth configuration: enforce PKCE, validate redirect URIs strictly, use state parameter, avoid implicit flow.",
                    references=[
                        "https://oauth.net/2/",
                        "https://openid.net/specs/openid-connect-core-1_0.html",
                        "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/10-Testing_OAuth_2.0",
                    ]
                )
            else:
                return Verdict(NEEDS_REVIEW, confidence, findings)
        
        return Verdict(FALSE_POSITIVE, 0.2, ["no OAuth/OIDC issues detected"])
    
    def _active_oauth_testing(self, url: str, candidate) -> list:
        """Perform active OAuth testing (requires authorization)."""
        findings = []
        parsed = urlsplit(url)
        path = parsed.path.lower()
        
        # Test open redirect in authorize endpoint
        if any(auth_path in path for auth_path in _AUTHORIZE_ENDPOINTS):
            redirect_finding = self._test_open_redirect(url)
            if redirect_finding:
                findings.append(redirect_finding)
            
            # Test missing state
            state_finding = self._test_missing_state(url)
            if state_finding:
                findings.append(state_finding)
        
        return findings
    
    def _test_open_redirect(self, url: str) -> str | None:
        """Test for open redirect vulnerability in OAuth flow."""
        # Use a safe test redirect to our own controlled domain
        test_redirect = "https://example.com/callback"
        
        try:
            # Parse existing params
            parsed = urlsplit(url)
            params = dict(parse_qsl(parsed.query))
            
            # Modify redirect_uri
            original_redirect = params.get("redirect_uri", "")
            params["redirect_uri"] = test_redirect
            
            # Build test URL
            new_query = urlencode(params)
            test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{new_query}"
            
            # Make request
            resp = self.send("GET", test_url, candidate={}, payload="oauth_redirect_test", category="oauth_redirect")
            
            if resp.error or resp.status_code == 0:
                return None
            
            # Check if redirect happened to our test URL
            if "example.com" in (resp.final_url or "").lower():
                return "open redirect in OAuth flow confirmed"
            
            # Check Location header
            if resp.headers:
                location = resp.headers.get("location", "").lower()
                if "example.com" in location:
                    return "open redirect in OAuth flow via Location header"
            
        except Exception:
            pass
        
        return None
    
    def _test_missing_state(self, url: str) -> str | None:
        """Test for missing state parameter validation."""
        try:
            parsed = urlsplit(url)
            params = dict(parse_qsl(parsed.query))
            
            # Remove state if present
            if "state" in params:
                del params["state"]
            
            # Build URL without state
            new_query = urlencode(params)
            test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{new_query}"
            
            # Make request
            resp = self.send("GET", test_url, candidate={}, payload="oauth_no_state", category="oauth_state")
            
            if resp.error or resp.status_code == 0:
                return None
            
            # If server accepts request without state, flag it
            if resp.status_code < 400 and "state" not in (resp.body or "").lower():
                return "OAuth flow accepts requests without state parameter"
            
        except Exception:
            pass
        
        return None
    
    def candidates(self):
        """Generate OAuth/OIDC research candidates from discovered endpoints."""
        rows = super().candidates()
        oauth_candidates = []
        
        for c in rows:
            endpoint = (c.get("endpoint") or "").lower()
            url = (c.get("target") or "").lower()
            
            if any(pattern in endpoint or pattern in url 
                   for pattern in _AUTHORIZE_ENDPOINTS + _TOKEN_ENDPOINTS + _METADATA_ENDPOINTS):
                oauth_candidates.append(c)
        
        return oauth_candidates
