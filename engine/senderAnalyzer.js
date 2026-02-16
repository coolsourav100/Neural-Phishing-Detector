/**
 * ShieldSMS — Sender Analyzer
 * Analyzes SMS sender identity for legitimacy.
 * Cross-references against known short-codes and scam databases.
 */

// ─── Known Legitimate Short-Codes (India-focused + Global) ───────

const KNOWN_SHORTCODES = {
    // Indian Banks
    'SBIINB': { name: 'State Bank of India', category: 'banking', trusted: true },
    'SBIPSG': { name: 'SBI Payments', category: 'banking', trusted: true },
    'HDFCBK': { name: 'HDFC Bank', category: 'banking', trusted: true },
    'ICICIB': { name: 'ICICI Bank', category: 'banking', trusted: true },
    'AXISBK': { name: 'Axis Bank', category: 'banking', trusted: true },
    'KOTAKB': { name: 'Kotak Mahindra Bank', category: 'banking', trusted: true },
    'PNBSMS': { name: 'Punjab National Bank', category: 'banking', trusted: true },
    'BOIIND': { name: 'Bank of India', category: 'banking', trusted: true },
    'CANBNK': { name: 'Canara Bank', category: 'banking', trusted: true },
    'UNIONB': { name: 'Union Bank of India', category: 'banking', trusted: true },
    'INDBNK': { name: 'IndusInd Bank', category: 'banking', trusted: true },
    'YESBKL': { name: 'Yes Bank', category: 'banking', trusted: true },
    'IABORB': { name: 'Indian Overseas Bank', category: 'banking', trusted: true },
    'FEDBKK': { name: 'Federal Bank', category: 'banking', trusted: true },

    // Indian Telecom
    'JIOMOB': { name: 'Jio', category: 'telecom', trusted: true },
    'AIRTEL': { name: 'Airtel', category: 'telecom', trusted: true },
    'VIINFO': { name: 'Vi (Vodafone Idea)', category: 'telecom', trusted: true },
    'BSNLMS': { name: 'BSNL', category: 'telecom', trusted: true },

    // Indian UPI & Payments
    'PAYTMB': { name: 'Paytm', category: 'payments', trusted: true },
    'PYTM': { name: 'Paytm', category: 'payments', trusted: true },
    'PHNPE': { name: 'PhonePe', category: 'payments', trusted: true },
    'PHONEPE': { name: 'PhonePe', category: 'payments', trusted: true },
    'GPAYIN': { name: 'Google Pay', category: 'payments', trusted: true },
    'GPAY': { name: 'Google Pay', category: 'payments', trusted: true },
    'BHIMUPI': { name: 'BHIM UPI', category: 'payments', trusted: true },
    'RAZPAY': { name: 'Razorpay', category: 'payments', trusted: true },

    // Indian Government
    'GOVTIN': { name: 'Government of India', category: 'government', trusted: true },
    'ITRFIL': { name: 'Income Tax India', category: 'government', trusted: true },
    'ABORIG': { name: 'Aarogya Setu', category: 'government', trusted: true },
    'NHAINS': { name: 'NHA (Ayushman Bharat)', category: 'government', trusted: true },
    'IRCTCM': { name: 'IRCTC', category: 'government', trusted: true },
    'IRCTCW': { name: 'IRCTC Web', category: 'government', trusted: true },
    'UIDAI': { name: 'UIDAI (Aadhaar)', category: 'government', trusted: true },
    'DIGILOCKER': { name: 'DigiLocker', category: 'government', trusted: true },
    'COWIN': { name: 'CoWIN', category: 'government', trusted: true },
    'EPFOHO': { name: 'EPFO', category: 'government', trusted: true },

    // Verification / OTP
    'VERIFY': { name: 'Verification Service', category: 'verification', trusted: true },
    'AUTHEN': { name: 'Authentication Service', category: 'verification', trusted: true },

    // E-Commerce
    'FLPKRT': { name: 'Flipkart', category: 'ecommerce', trusted: true },
    'AMZN': { name: 'Amazon', category: 'ecommerce', trusted: true },
    'AMAZON': { name: 'Amazon', category: 'ecommerce', trusted: true },
    'MYNTRA': { name: 'Myntra', category: 'ecommerce', trusted: true },

    // Global
    'GOOGLE': { name: 'Google', category: 'tech', trusted: true },
    'MSFT': { name: 'Microsoft', category: 'tech', trusted: true },
    'APPLE': { name: 'Apple', category: 'tech', trusted: true },
    'NFLX': { name: 'Netflix', category: 'entertainment', trusted: true },
    'UBER': { name: 'Uber', category: 'transport', trusted: true },
    'SWIGGY': { name: 'Swiggy', category: 'food', trusted: true },
    'ZOMATO': { name: 'Zomato', category: 'food', trusted: true },
};

// ─── Scam Sender Patterns ────────────────────────────────────

const SCAM_SENDER_PATTERNS = [
    /^(\+?91)?[6-9]\d{9}$/,          // Indian mobile numbers impersonating businesses
    /^\+(?!91)\d{7,15}$/,            // International numbers (non-India calling codes)
    /^[A-Z]{2}-\d{6}$/,              // Unusual alphanumeric format
];

const SUSPICIOUS_SENDER_KEYWORDS = [
    'lottery', 'prize', 'winner', 'lucky', 'claim', 'reward',
    'free', 'offer', 'deal', 'discount', 'promo',
    'alert', 'warning', 'urgent', 'verify',
];


// ─── Analysis Functions ──────────────────────────────────────

/**
 * Classify sender type
 */
function classifySender(senderId) {
    if (!senderId) return 'unknown';

    const cleaned = senderId.trim();

    // Alphanumeric short-code (e.g., "SBIINB", "AD-HDFCBK")
    if (/^[A-Z]{2}-[A-Z0-9]+$/i.test(cleaned)) return 'shortcode';
    if (/^[A-Z]{4,8}$/i.test(cleaned)) return 'shortcode';

    // Phone number
    if (/^\+?\d{7,15}$/.test(cleaned.replace(/[\s-]/g, ''))) return 'phone_number';

    // Email-style
    if (cleaned.includes('@')) return 'email';

    // Mixed alphanumeric
    if (/^[A-Z0-9]+$/i.test(cleaned)) return 'alphanumeric';

    return 'unknown';
}

/**
 * Check if sender is a known legitimate short-code
 */
function checkKnownSender(senderId) {
    const cleaned = senderId.trim().toUpperCase();

    // Direct match
    if (KNOWN_SHORTCODES[cleaned]) {
        return { known: true, ...KNOWN_SHORTCODES[cleaned] };
    }

    // Check with prefix removed (e.g., "AD-SBIINB" → "SBIINB")
    const withoutPrefix = cleaned.replace(/^[A-Z]{2}-/, '');
    if (KNOWN_SHORTCODES[withoutPrefix]) {
        return { known: true, ...KNOWN_SHORTCODES[withoutPrefix] };
    }

    // Partial match (sender contains a known code)
    for (const [code, info] of Object.entries(KNOWN_SHORTCODES)) {
        if (cleaned.includes(code)) {
            return { known: true, ...info, partialMatch: true };
        }
    }

    return { known: false };
}

/**
 * Check for scam sender patterns
 */
function checkScamPatterns(senderId) {
    const flags = [];
    const cleaned = senderId.trim();

    // Phone number pretending to be a business
    for (const pattern of SCAM_SENDER_PATTERNS) {
        if (pattern.test(cleaned)) {
            flags.push({
                type: 'suspicious_sender',
                severity: 'medium',
                weight: 10,
                matched: cleaned,
                description: 'Sender uses a personal phone number — legitimate businesses use registered short-codes',
            });
            break;
        }
    }

    // International number (not matching user's country)
    if (/^\+(?!91)\d+$/.test(cleaned) || /^00(?!91)\d+$/.test(cleaned)) {
        flags.push({
            type: 'suspicious_sender',
            severity: 'high',
            weight: 12,
            matched: cleaned,
            description: 'Message from an international number — verify if you expect communication from abroad',
        });
    }

    // Suspicious keywords in sender ID
    const lowerSender = cleaned.toLowerCase();
    for (const keyword of SUSPICIOUS_SENDER_KEYWORDS) {
        if (lowerSender.includes(keyword)) {
            flags.push({
                type: 'suspicious_sender',
                severity: 'medium',
                weight: 8,
                matched: keyword,
                description: `Sender ID contains suspicious keyword: "${keyword}"`,
            });
            break;
        }
    }

    return flags;
}


// ─── Main Export ──────────────────────────────────────────────

/**
 * Analyze the sender of an SMS message
 * @param {string} senderId - The sender's ID (phone number, short-code, or name)
 * @returns {{ senderType: string, knownSender: Object, flags: Array, totalPenalty: number, trustBoost: number }}
 */
export function analyzeSender(senderId) {
    if (!senderId || typeof senderId !== 'string') {
        return {
            senderType: 'unknown',
            knownSender: { known: false },
            flags: [{
                type: 'unknown_sender',
                severity: 'medium',
                weight: 5,
                matched: 'N/A',
                description: 'Sender information is missing or unavailable',
            }],
            totalPenalty: 5,
            trustBoost: 0,
        };
    }

    const senderType = classifySender(senderId);
    const knownSender = checkKnownSender(senderId);
    const scamFlags = checkScamPatterns(senderId);

    // If sender is known and trusted, they get a trust boost instead of penalty
    let trustBoost = 0;
    if (knownSender.known && knownSender.trusted) {
        trustBoost = 15; // Reduces the final penalty when calculating trust score
    }

    // If sender is unknown short-code format, slight concern
    const allFlags = [...scamFlags];
    if (!knownSender.known && senderType === 'shortcode') {
        allFlags.push({
            type: 'unknown_sender',
            severity: 'low',
            weight: 3,
            matched: senderId,
            description: 'Sender short-code not in our verified database — doesn\'t mean it\'s unsafe, but couldn\'t be verified',
        });
    }

    const totalPenalty = Math.min(allFlags.reduce((sum, f) => sum + f.weight, 0), 25);

    return {
        senderType,
        knownSender,
        flags: allFlags,
        totalPenalty,
        trustBoost,
    };
}

export { KNOWN_SHORTCODES, classifySender };
