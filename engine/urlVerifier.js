/**
 * ShieldSMS — Real-Time URL Verifier
 * 
 * Performs LIVE verification of URLs extracted from SMS messages using:
 *   1. Google Safe Browsing API — checks against Google's phishing/malware database
 *   2. RDAP/WHOIS — checks domain registration age (new domains = suspicious)
 *   3. IP Geolocation — checks where the server is hosted
 *   4. URLhaus — checks against abuse.ch malware URL database
 * 
 * All checks run asynchronously and return within 2-3 seconds.
 * Works in both browser (CORS-friendly APIs) and Node.js/mobile.
 */

// ─── Configuration ──────────────────────────────────────────

let config = {
    googleSafeBrowsingKey: null,   // Set via setApiKey()
    enableSafeBrowsing: false,
    enableDomainAge: true,         // Free, no key needed
    enableGeoIp: true,             // Free, no key needed
    enableUrlhaus: true,           // Free, no key needed
    timeoutMs: 5000,               // Max wait per API call
};

/**
 * Set the Google Safe Browsing API key
 * Get yours free: https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com
 */
export function setApiKey(key) {
    if (key && key.trim().length > 10) {
        config.googleSafeBrowsingKey = key.trim();
        config.enableSafeBrowsing = true;
        return true;
    }
    return false;
}

export function getConfig() {
    return {
        ...config,
        googleSafeBrowsingKey: config.googleSafeBrowsingKey ? '***configured***' : null,
    };
}


// ─── Utility: Fetch with Timeout ─────────────────────────────

async function fetchWithTimeout(url, options = {}, timeoutMs = config.timeoutMs) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
        const response = await fetch(url, {
            ...options,
            signal: controller.signal,
        });
        clearTimeout(timer);
        return response;
    } catch (err) {
        clearTimeout(timer);
        if (err.name === 'AbortError') {
            throw new Error(`Request timed out after ${timeoutMs}ms`);
        }
        throw err;
    }
}


// ─── 1. Google Safe Browsing API ─────────────────────────────

/**
 * Check URL against Google's Safe Browsing threat database.
 * Detects: malware, social engineering, phishing, unwanted software.
 * 
 * Free: 10,000 lookups/day
 * Docs: https://developers.google.com/safe-browsing/v4/lookup-api
 */
async function checkGoogleSafeBrowsing(url) {
    if (!config.enableSafeBrowsing || !config.googleSafeBrowsingKey) {
        return { checked: false, reason: 'API key not configured' };
    }

    const apiUrl = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${config.googleSafeBrowsingKey}`;

    const body = {
        client: {
            clientId: 'shieldsms',
            clientVersion: '1.0.0',
        },
        threatInfo: {
            threatTypes: [
                'MALWARE',
                'SOCIAL_ENGINEERING',
                'UNWANTED_SOFTWARE',
                'POTENTIALLY_HARMFUL_APPLICATION',
            ],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url }],
        },
    };

    try {
        const response = await fetchWithTimeout(apiUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
        });

        const data = await response.json();

        if (data.matches && data.matches.length > 0) {
            const threats = data.matches.map(m => ({
                type: m.threatType,
                platform: m.platformType,
            }));

            return {
                checked: true,
                safe: false,
                threats,
                threatTypes: threats.map(t => t.type),
                penalty: 30, // Heavy penalty — Google confirmed this is dangerous
                description: `⛔ Google Safe Browsing: URL flagged as ${threats.map(t => t.type.replace(/_/g, ' ')).join(', ')}`,
            };
        }

        return {
            checked: true,
            safe: true,
            penalty: 0,
            description: '✅ Google Safe Browsing: No threats found',
        };
    } catch (err) {
        return {
            checked: false,
            reason: `Safe Browsing API error: ${err.message}`,
        };
    }
}


// ─── 2. Domain Age via RDAP ──────────────────────────────────

/**
 * Check domain registration date using RDAP (modern WHOIS replacement).
 * New domains (< 30 days) are highly suspicious for phishing.
 * 
 * Free, no API key needed. CORS-friendly.
 */
async function checkDomainAge(domain) {
    if (!config.enableDomainAge) {
        return { checked: false, reason: 'Domain age check disabled' };
    }

    // Skip IP-based URLs and localhost
    if (/^\d+\.\d+\.\d+\.\d+$/.test(domain) || domain === 'localhost') {
        return { checked: false, reason: 'IP address, not a domain' };
    }

    // Extract registrable domain (e.g., "sub.example.com" → "example.com")
    const parts = domain.split('.');
    const registrableDomain = parts.length > 2
        ? parts.slice(-2).join('.')
        : domain;

    try {
        const response = await fetchWithTimeout(
            `https://rdap.org/domain/${registrableDomain}`,
            { headers: { 'Accept': 'application/rdap+json' } }
        );

        if (!response.ok) {
            return { checked: false, reason: `RDAP lookup failed (${response.status})` };
        }

        const data = await response.json();

        // Find registration date
        let registrationDate = null;
        if (data.events) {
            const regEvent = data.events.find(e => e.eventAction === 'registration');
            if (regEvent) {
                registrationDate = new Date(regEvent.eventDate);
            }
        }

        if (!registrationDate) {
            return {
                checked: true,
                registrationDate: null,
                ageDays: null,
                penalty: 5,
                description: '⚠️ Domain age unknown — could not determine registration date',
            };
        }

        const now = new Date();
        const ageDays = Math.floor((now - registrationDate) / (1000 * 60 * 60 * 24));

        let penalty = 0;
        let verdict = '';

        if (ageDays < 7) {
            penalty = 25;
            verdict = `🔴 Domain registered ${ageDays} day(s) ago — extremely suspicious (likely throwaway)`;
        } else if (ageDays < 30) {
            penalty = 18;
            verdict = `🟠 Domain registered ${ageDays} days ago — very new, high phishing risk`;
        } else if (ageDays < 90) {
            penalty = 10;
            verdict = `🟡 Domain registered ${ageDays} days ago — relatively new`;
        } else if (ageDays < 365) {
            penalty = 3;
            verdict = `🟢 Domain is ${ageDays} days old — somewhat established`;
        } else {
            penalty = 0;
            const years = Math.floor(ageDays / 365);
            verdict = `✅ Domain is ${years}+ year(s) old — well-established`;
        }

        return {
            checked: true,
            registrationDate: registrationDate.toISOString().split('T')[0],
            ageDays,
            penalty,
            description: verdict,
        };
    } catch (err) {
        return { checked: false, reason: `Domain age check error: ${err.message}` };
    }
}


// ─── 3. IP Geolocation ──────────────────────────────────────

/**
 * Get the geographic location of a URL's server.
 * Mismatche between brand country and server country = suspicious.
 * 
 * Free: 45 requests/min, no API key needed.
 * Uses ip-api.com (CORS-friendly for HTTP).
 */
async function checkIpGeolocation(domain) {
    if (!config.enableGeoIp) {
        return { checked: false, reason: 'IP geolocation disabled' };
    }

    try {
        // Use DNS-over-HTTPS to resolve domain → IP (CORS-friendly)
        const dnsResponse = await fetchWithTimeout(
            `https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=A`
        );

        const dnsData = await dnsResponse.json();
        const ipAddress = dnsData.Answer?.[0]?.data;

        if (!ipAddress) {
            return { checked: false, reason: 'Could not resolve domain to IP' };
        }

        // Get geolocation for IP
        const geoResponse = await fetchWithTimeout(
            `http://ip-api.com/json/${ipAddress}?fields=status,country,countryCode,regionName,city,isp,org,hosting`
        );

        const geoData = await geoResponse.json();

        if (geoData.status !== 'success') {
            return { checked: false, reason: 'Geolocation lookup failed' };
        }

        // Hosting providers are often used for phishing
        const isHosting = geoData.hosting === true;
        let penalty = 0;
        let description = '';

        if (isHosting) {
            penalty = 5;
            description = `🌐 Server hosted on cloud/hosting provider (${geoData.org || geoData.isp}) in ${geoData.country}`;
        } else {
            description = `🌐 Server located in ${geoData.city}, ${geoData.country} (${geoData.isp})`;
        }

        return {
            checked: true,
            ip: ipAddress,
            country: geoData.country,
            countryCode: geoData.countryCode,
            city: geoData.city,
            region: geoData.regionName,
            isp: geoData.isp,
            org: geoData.org,
            isHosting,
            penalty,
            description,
        };
    } catch (err) {
        return { checked: false, reason: `Geolocation error: ${err.message}` };
    }
}


// ─── 4. URLhaus (Malware URL Database) ──────────────────────

/**
 * Check URL against URLhaus (abuse.ch) malware database.
 * Contains known malware distribution URLs.
 * 
 * Free, no API key needed.
 */
async function checkUrlhaus(url) {
    if (!config.enableUrlhaus) {
        return { checked: false, reason: 'URLhaus check disabled' };
    }

    try {
        const response = await fetchWithTimeout(
            'https://urlhaus-api.abuse.ch/v1/url/',
            {
                method: 'POST',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                body: `url=${encodeURIComponent(url)}`,
            }
        );

        const data = await response.json();

        if (data.query_status === 'ok' && data.url_status) {
            return {
                checked: true,
                safe: false,
                status: data.url_status,
                threat: data.threat || 'malware',
                tags: data.tags || [],
                penalty: 30,
                description: `⛔ URLhaus: Known malware URL (${data.threat || 'malicious'}) — ${data.url_status}`,
            };
        }

        return {
            checked: true,
            safe: true,
            penalty: 0,
            description: '✅ URLhaus: Not found in malware database',
        };
    } catch (err) {
        return { checked: false, reason: `URLhaus error: ${err.message}` };
    }
}


// ─── Brand-Country Mismatch Detection ───────────────────────

const BRAND_COUNTRIES = {
    'sbi': 'IN', 'hdfc': 'IN', 'icici': 'IN', 'axis': 'IN', 'kotak': 'IN',
    'pnb': 'IN', 'paytm': 'IN', 'phonepe': 'IN', 'flipkart': 'IN',
    'jio': 'IN', 'airtel': 'IN', 'irctc': 'IN', 'aadhaar': 'IN', 'uidai': 'IN',
    'incometax': 'IN', 'epfo': 'IN',
    'amazon': 'US', 'google': 'US', 'apple': 'US', 'microsoft': 'US',
    'netflix': 'US', 'paypal': 'US', 'whatsapp': 'US', 'facebook': 'US',
};

function detectBrandCountryMismatch(url, geoResult) {
    if (!geoResult?.checked || !geoResult?.countryCode) return null;

    const lowerUrl = url.toLowerCase();
    for (const [brand, expectedCountry] of Object.entries(BRAND_COUNTRIES)) {
        if (lowerUrl.includes(brand)) {
            if (geoResult.countryCode !== expectedCountry) {
                return {
                    brand,
                    expectedCountry,
                    actualCountry: geoResult.countryCode,
                    penalty: 15,
                    description: `🔴 Brand "${brand}" is based in ${expectedCountry} but server is in ${geoResult.country} (${geoResult.countryCode}) — possible impersonation`,
                };
            }
        }
    }
    return null;
}


// ─── Main Export: Verify URL ─────────────────────────────────

/**
 * Perform comprehensive real-time verification of a URL.
 * Runs all checks in parallel for speed.
 * 
 * @param {string} url - Full URL to verify
 * @returns {Promise<Object>} Verification result with verdicts and penalties
 */
export async function verifyUrl(url) {
    const startTime = performance.now();

    // Extract domain from URL
    let domain;
    try {
        const parsed = new URL(url);
        domain = parsed.hostname;
    } catch {
        return {
            verified: false,
            url,
            error: 'Invalid URL format',
            checks: [],
            totalPenalty: 0,
            verificationTimeMs: 0,
        };
    }

    // Run all checks in parallel
    const [safeBrowsing, domainAge, geoIp, urlhaus] = await Promise.allSettled([
        checkGoogleSafeBrowsing(url),
        checkDomainAge(domain),
        checkIpGeolocation(domain),
        checkUrlhaus(url),
    ]);

    const results = {
        safeBrowsing: safeBrowsing.status === 'fulfilled' ? safeBrowsing.value : { checked: false, reason: 'Check failed' },
        domainAge: domainAge.status === 'fulfilled' ? domainAge.value : { checked: false, reason: 'Check failed' },
        geoIp: geoIp.status === 'fulfilled' ? geoIp.value : { checked: false, reason: 'Check failed' },
        urlhaus: urlhaus.status === 'fulfilled' ? urlhaus.value : { checked: false, reason: 'Check failed' },
    };

    // Brand-country mismatch
    const brandMismatch = detectBrandCountryMismatch(url, results.geoIp);
    if (brandMismatch) {
        results.brandMismatch = brandMismatch;
    }

    // Calculate total verification penalty
    let totalPenalty = 0;
    const checks = [];

    for (const [name, result] of Object.entries(results)) {
        if (result.checked) {
            totalPenalty += result.penalty || 0;
            checks.push({
                name,
                ...result,
            });
        } else if (result.reason) {
            checks.push({
                name,
                checked: false,
                reason: result.reason,
            });
        }
    }

    const verificationTimeMs = Math.round((performance.now() - startTime) * 100) / 100;

    // Determine overall verdict
    let verdict, riskLevel;
    if (totalPenalty >= 25) {
        verdict = 'dangerous';
        riskLevel = 'high';
    } else if (totalPenalty >= 10) {
        verdict = 'suspicious';
        riskLevel = 'medium';
    } else {
        verdict = 'clean';
        riskLevel = 'low';
    }

    return {
        verified: true,
        url,
        domain,
        verdict,
        riskLevel,
        totalPenalty: Math.min(totalPenalty, 40), // Cap at 40
        checks,
        verificationTimeMs,
        checkedApis: checks.filter(c => c.checked).length,
        totalApis: Object.keys(results).length,
    };
}


/**
 * Verify multiple URLs in parallel
 * @param {string[]} urls - Array of URLs to verify
 * @returns {Promise<Object[]>} Array of verification results
 */
export async function verifyUrls(urls) {
    if (!urls || urls.length === 0) return [];

    // Limit to 5 URLs max to avoid API rate limits
    const urlsToCheck = urls.slice(0, 5);
    const results = await Promise.allSettled(
        urlsToCheck.map(url => verifyUrl(url))
    );

    return results.map((r, i) =>
        r.status === 'fulfilled'
            ? r.value
            : { verified: false, url: urlsToCheck[i], error: 'Verification failed' }
    );
}


// ─── State ──────────────────────────────────────────────────

export function isVerificationAvailable() {
    return config.enableDomainAge || config.enableGeoIp || config.enableUrlhaus || config.enableSafeBrowsing;
}
