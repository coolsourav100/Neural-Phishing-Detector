/**
 * ShieldSMS — URL Analyzer
 * Extracts and analyzes URLs from SMS messages for phishing indicators.
 * Runs fully on-device — no API calls (API calls are in separate services).
 */

// ─── Suspicious TLD Database ────────────────────────────────────

const SUSPICIOUS_TLDS = new Set([
    '.tk', '.ml', '.ga', '.cf', '.gq',      // Free TLDs, heavily abused
    '.top', '.xyz', '.club', '.work',         // Cheap TLDs, common in phishing
    '.buzz', '.surf', '.icu', '.cam',
    '.rest', '.fit', '.monster', '.quest',
    '.sbs', '.cfd', '.cyou', '.fun',
]);

const URL_SHORTENERS = new Set([
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
    'buff.ly', 'rebrand.ly', 'cutt.ly', 'shorturl.at', 'tiny.cc',
    'rb.gy', 'bl.ink', 'soo.gd', 'clck.ru', 's.id', 'v.gd',
    'qr.ae', 'adf.ly', 'bc.vc', 'j.mp', 'dlvr.it',
]);

const TRUSTED_DOMAINS = new Set([
    'google.com', 'youtube.com', 'facebook.com', 'amazon.com', 'amazon.in',
    'apple.com', 'microsoft.com', 'github.com', 'wikipedia.org',
    'flipkart.com', 'paytm.com', 'phonepe.com', 'gpay.com',
    'sbi.co.in', 'hdfcbank.com', 'icicibank.com', 'axisbank.com',
    'kotak.com', 'rbi.org.in', 'incometax.gov.in', 'india.gov.in',
    'netflix.com', 'spotify.com', 'linkedin.com', 'twitter.com', 'x.com',
    'instagram.com', 'whatsapp.com', 'telegram.org',
    'paypal.com', 'stripe.com', 'razorpay.com',
]);

// ─── Homograph / Lookalike Domain Database ─────────────────────

const BRAND_DOMAINS = {
    'amazon': ['amazon.com', 'amazon.in', 'amazon.co.uk'],
    'paypal': ['paypal.com'],
    'apple': ['apple.com', 'icloud.com'],
    'google': ['google.com', 'gmail.com', 'accounts.google.com'],
    'microsoft': ['microsoft.com', 'outlook.com', 'live.com'],
    'netflix': ['netflix.com'],
    'facebook': ['facebook.com', 'fb.com'],
    'instagram': ['instagram.com'],
    'sbi': ['sbi.co.in', 'onlinesbi.com'],
    'hdfc': ['hdfcbank.com'],
    'icici': ['icicibank.com'],
    'paytm': ['paytm.com'],
    'flipkart': ['flipkart.com'],
};


// ─── URL Extraction ──────────────────────────────────────────

/**
 * Extract all URLs from a text string
 */
export function extractUrls(text) {
    if (!text) return [];

    const urlRegex = /https?:\/\/[^\s\])"'>]+/gi;
    const matches = text.match(urlRegex) || [];

    // Also catch URLs without protocol (www. prefix)
    const wwwRegex = /(?<!\S)www\.[^\s\])"'>]+/gi;
    const wwwMatches = (text.match(wwwRegex) || []).map(u => 'http://' + u);

    // Catch bare domains with common TLDs
    const bareDomainRegex = /(?<!\S)[\w-]+\.(?:com|org|net|co|in|io|me|info|biz|xyz|top|club)(?:\/[^\s]*)?/gi;
    const bareMatches = (text.match(bareDomainRegex) || [])
        .filter(u => !matches.some(m => m.includes(u)) && !wwwMatches.some(m => m.includes(u)))
        .map(u => 'http://' + u);

    return [...new Set([...matches, ...wwwMatches, ...bareMatches])];
}

/**
 * Parse a URL into components
 */
function parseUrl(urlString) {
    try {
        const url = new URL(urlString);
        return {
            full: urlString,
            protocol: url.protocol,
            hostname: url.hostname,
            pathname: url.pathname,
            search: url.search,
            port: url.port,
            domain: url.hostname.replace(/^www\./, ''),
            tld: '.' + url.hostname.split('.').slice(-1)[0],
            subdomains: url.hostname.split('.').slice(0, -2),
            isHttps: url.protocol === 'https:',
        };
    } catch {
        return null;
    }
}


// ─── URL Analysis Functions ──────────────────────────────────

/**
 * Check if URL uses a suspicious TLD
 */
function checkSuspiciousTld(parsed) {
    const flags = [];
    if (SUSPICIOUS_TLDS.has(parsed.tld)) {
        flags.push({
            type: 'suspicious_url',
            severity: 'high',
            weight: 15,
            matched: parsed.tld,
            description: `Suspicious top-level domain "${parsed.tld}" — commonly used in phishing attacks`,
            url: parsed.full,
        });
    }
    return flags;
}

/**
 * Check for URL shorteners (hide real destination)
 */
function checkUrlShortener(parsed) {
    const flags = [];
    if (URL_SHORTENERS.has(parsed.domain) || URL_SHORTENERS.has(parsed.hostname)) {
        flags.push({
            type: 'url_shortener',
            severity: 'medium',
            weight: 10,
            matched: parsed.domain,
            description: `URL shortener "${parsed.domain}" hides the real destination — could lead to a malicious site`,
            url: parsed.full,
        });
    }
    return flags;
}

/**
 * Check for excessive subdomains (e.g., secure.login.paypal.phishing.com)
 */
function checkExcessiveSubdomains(parsed) {
    const flags = [];
    if (parsed.subdomains.length >= 3) {
        flags.push({
            type: 'suspicious_url',
            severity: 'high',
            weight: 12,
            matched: parsed.hostname,
            description: `Excessive subdomains (${parsed.subdomains.length}) — used to make URLs appear legitimate`,
            url: parsed.full,
        });
    }
    return flags;
}

/**
 * Check for brand name in subdomain but different actual domain (phishing pattern)
 * e.g., paypal.com.evil-site.com
 */
function checkBrandInSubdomain(parsed) {
    const flags = [];

    for (const [brand, legitimateDomains] of Object.entries(BRAND_DOMAINS)) {
        const isLegitimate = legitimateDomains.some(d => parsed.domain === d || parsed.hostname.endsWith('.' + d));

        if (isLegitimate) continue;

        // Check if brand name appears in subdomain or full hostname
        const hostnameWithoutTld = parsed.hostname.replace(/\.[^.]+$/, '');
        if (hostnameWithoutTld.includes(brand) || parsed.subdomains.some(s => s.includes(brand))) {
            flags.push({
                type: 'brand_impersonation_url',
                severity: 'critical',
                weight: 25,
                matched: parsed.hostname,
                description: `URL contains "${brand}" but is NOT the real ${brand} domain — this is a phishing URL!`,
                url: parsed.full,
                legitimateDomains: legitimateDomains,
            });
        }
    }

    return flags;
}

/**
 * Check for IP-based URLs (e.g., http://192.168.1.1/login)
 */
function checkIpBasedUrl(parsed) {
    const flags = [];
    const ipv4Regex = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;

    if (ipv4Regex.test(parsed.hostname)) {
        flags.push({
            type: 'suspicious_url',
            severity: 'critical',
            weight: 20,
            matched: parsed.hostname,
            description: 'URL uses an IP address instead of a domain name — strong phishing indicator',
            url: parsed.full,
        });
    }

    return flags;
}

/**
 * Check for HTTP (non-secure) URLs
 */
function checkInsecureProtocol(parsed) {
    const flags = [];
    if (!parsed.isHttps) {
        flags.push({
            type: 'insecure_url',
            severity: 'medium',
            weight: 8,
            matched: 'http://',
            description: 'URL uses insecure HTTP — legitimate services use HTTPS',
            url: parsed.full,
        });
    }
    return flags;
}

/**
 * Check for suspicious URL path patterns
 */
function checkSuspiciousPath(parsed) {
    const flags = [];
    const suspiciousPaths = [
        '/login', '/signin', '/verify', '/confirm', '/update',
        '/secure', '/account', '/banking', '/payment',
        '/wp-admin', '/wp-login', '/.env', '/admin',
    ];

    const lowerPath = parsed.pathname.toLowerCase();
    for (const path of suspiciousPaths) {
        if (lowerPath.includes(path) && !TRUSTED_DOMAINS.has(parsed.domain)) {
            flags.push({
                type: 'suspicious_url',
                severity: 'medium',
                weight: 7,
                matched: path,
                description: `URL path contains "${path}" on an untrusted domain`,
                url: parsed.full,
            });
            break; // One path flag is enough
        }
    }

    // Check for very long URLs (common in phishing)
    if (parsed.full.length > 100 && !TRUSTED_DOMAINS.has(parsed.domain)) {
        flags.push({
            type: 'suspicious_url',
            severity: 'low',
            weight: 5,
            matched: `${parsed.full.length} characters`,
            description: 'Unusually long URL — may be trying to hide the real destination',
            url: parsed.full,
        });
    }

    return flags;
}

/**
 * Check for lookalike/typosquatting domains
 */
function checkTyposquatting(parsed) {
    const flags = [];
    const domain = parsed.domain.toLowerCase();

    for (const [brand, legitimateDomains] of Object.entries(BRAND_DOMAINS)) {
        for (const legit of legitimateDomains) {
            if (domain === legit) continue; // It IS the legitimate domain

            // Calculate simple edit distance
            const distance = levenshteinDistance(domain, legit);
            if (distance > 0 && distance <= 2) {
                flags.push({
                    type: 'typosquatting',
                    severity: 'critical',
                    weight: 22,
                    matched: domain,
                    description: `Domain "${domain}" is very similar to "${legit}" — likely a typosquatting phishing domain!`,
                    url: parsed.full,
                });
            }
        }
    }

    return flags;
}

/**
 * Simple Levenshtein distance for typosquatting detection
 */
function levenshteinDistance(a, b) {
    const matrix = Array.from({ length: a.length + 1 }, (_, i) =>
        Array.from({ length: b.length + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0))
    );

    for (let i = 1; i <= a.length; i++) {
        for (let j = 1; j <= b.length; j++) {
            const cost = a[i - 1] === b[j - 1] ? 0 : 1;
            matrix[i][j] = Math.min(
                matrix[i - 1][j] + 1,
                matrix[i][j - 1] + 1,
                matrix[i - 1][j - 1] + cost
            );
        }
    }

    return matrix[a.length][b.length];
}


// ─── Main Export ──────────────────────────────────────────────

/**
 * Analyze all URLs found in a message
 * @param {string} messageBody - The raw SMS text
 * @returns {{ urls: Array, flags: Array, totalPenalty: number }}
 */
export function analyzeUrls(messageBody) {
    const urls = extractUrls(messageBody);
    const allFlags = [];
    const urlDetails = [];

    for (const url of urls) {
        const parsed = parseUrl(url);
        if (!parsed) continue;

        const urlFlags = [
            ...checkSuspiciousTld(parsed),
            ...checkUrlShortener(parsed),
            ...checkExcessiveSubdomains(parsed),
            ...checkBrandInSubdomain(parsed),
            ...checkIpBasedUrl(parsed),
            ...checkInsecureProtocol(parsed),
            ...checkSuspiciousPath(parsed),
            ...checkTyposquatting(parsed),
        ];

        const isTrusted = TRUSTED_DOMAINS.has(parsed.domain);

        urlDetails.push({
            url: parsed.full,
            domain: parsed.domain,
            isHttps: parsed.isHttps,
            isTrusted,
            flags: urlFlags,
            riskLevel: urlFlags.length === 0 ? 'safe' :
                urlFlags.some(f => f.severity === 'critical') ? 'dangerous' :
                    urlFlags.some(f => f.severity === 'high') ? 'suspicious' : 'caution',
        });

        allFlags.push(...urlFlags);
    }

    // Cap URL penalty at 40
    const totalPenalty = Math.min(allFlags.reduce((sum, f) => sum + f.weight, 0), 40);

    return {
        urls: urlDetails,
        flags: allFlags,
        totalPenalty,
        hasUrls: urls.length > 0,
        urlCount: urls.length,
    };
}

export { TRUSTED_DOMAINS, SUSPICIOUS_TLDS, URL_SHORTENERS, BRAND_DOMAINS };
