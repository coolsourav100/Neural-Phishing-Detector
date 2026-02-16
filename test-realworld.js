/**
 * ShieldSMS — Real-World SMS Validation Suite
 * Tests the detection engine with ACTUAL SMS patterns commonly seen in India.
 * These are based on real phishing campaigns, genuine bank messages,
 * and edge cases that users encounter daily.
 * 
 * Run: node test-realworld.js
 */

async function runRealWorldTests() {
    const { computeTrustScore } = await import('./engine/trustScoreEngine.js');

    console.log('═══════════════════════════════════════════════════════════════');
    console.log('  🛡️  ShieldSMS — Real-World SMS Validation Suite');
    console.log('  Testing with actual message patterns from India');
    console.log('═══════════════════════════════════════════════════════════════\n');

    const testCases = [

        // ──────────────────── REAL BANK OTPs (should be SAFE) ────────────────────

        {
            name: '🟢 SBI OTP',
            sender: 'SBIINB',
            body: 'Your OTP is 482910 for SBI Net Banking login on 16-Feb-2026. OTP is valid for 5 min. Do NOT share with anyone. -SBI',
            expected: 'safe',
            category: 'Bank OTP',
        },
        {
            name: '🟢 HDFC OTP',
            sender: 'HDFCBK',
            body: 'Dear Customer, 739204 is the OTP for your HDFC Bank NetBanking transaction of Rs.2,500.00 to Amit Kumar. OTP valid for 3 mins.',
            expected: 'safe',
            category: 'Bank OTP',
        },
        {
            name: '🟢 ICICI OTP',
            sender: 'ICICIB',
            body: 'Your One Time Password(OTP) for ICICI Bank transaction is 584723. Valid for 10 min. Please do not share OTP with anyone.',
            expected: 'safe',
            category: 'Bank OTP',
        },
        {
            name: '🟢 Kotak OTP',
            sender: 'KOTAKB',
            body: '920438 is the OTP for Kotak Mahindra Bank Net Banking transaction. Valid for 5 mins. Do not share this OTP.',
            expected: 'safe',
            category: 'Bank OTP',
        },
        {
            name: '🟢 Axis Bank Alert',
            sender: 'AXISBK',
            body: 'INR 3,200.00 debited from A/c XX4521 on 16-Feb-26 at AMAZON PAY INDIA PVT. Avl bal: INR 45,678.90. If not done by you, call 18001035577.',
            expected: 'safe',
            category: 'Bank Alert',
        },

        // ──────────────────── DELIVERY / E-COMMERCE (should be SAFE) ─────────────

        {
            name: '🟢 Amazon Delivery',
            sender: 'AMAZON',
            body: 'Your Amazon.in order of Boat Airdopes 141 has been delivered. Rate your experience on the app. Thank you for shopping!',
            expected: 'safe',
            category: 'E-Commerce',
        },
        {
            name: '🟢 Flipkart Shipped',
            sender: 'FLPKRT',
            body: 'Your Flipkart order OD209398534029 has been shipped via Ekart. Track: https://ekl.flipkart.com/track/FMPC00249. Expected: 18-Feb.',
            expected: 'safe',
            category: 'E-Commerce',
        },
        {
            name: '🟢 Zomato Delivery',
            sender: 'ZOMATO',
            body: 'Your food is on its way! Rahul is delivering your order from Paradise Biryani. Track live on Zomato app.',
            expected: 'safe',
            category: 'Food Delivery',
        },
        {
            name: '🟢 Swiggy Update',
            sender: 'SWIGGY',
            body: 'Hey! Your Swiggy order from McDonalds has been picked up by your delivery partner. Enjoy your meal! 🍔',
            expected: 'safe',
            category: 'Food Delivery',
        },

        // ──────────────────── TELECOM / UPI (should be SAFE) ─────────────────────

        {
            name: '🟢 Jio Recharge',
            sender: 'JIOMOB',
            body: 'Dear Customer, your Jio recharge of Rs.239 is successful. Plan: 1.5GB/Day for 28 Days. Enjoy unlimited Jio!',
            expected: 'safe',
            category: 'Telecom',
        },
        {
            name: '🟢 Google Pay UPI',
            sender: 'GPAY',
            body: 'You sent Rs.500.00 to Priya Sharma via UPI. UPI Ref: 402847291035. Your Google Pay balance: Rs.2,340.50',
            expected: 'safe',
            category: 'UPI Payment',
        },
        {
            name: '🟢 PhonePe Payment',
            sender: 'PHONEPE',
            body: 'Payment of Rs.199 to Netflix via PhonePe is successful! Transaction ID: T2602161054. Balance: Rs.4,521.00',
            expected: 'safe',
            category: 'UPI Payment',
        },

        // ──────────────────── GOVERNMENT / IRCTC (should be SAFE) ────────────────

        {
            name: '🟢 IRCTC Booking',
            sender: 'IRCTCW',
            body: 'PNR: 4521687920 CNF/S5/38 NDLS-BPL Shatabdi Exp 12002 18-Feb Dep 06:00. Booking confirmed. Have a safe journey!',
            expected: 'safe',
            category: 'Travel',
        },
        {
            name: '🟢 Aadhaar SMS',
            sender: 'UIDAI',
            body: 'Dear Citizen, your Aadhaar update request has been processed. Updated details will reflect in 90 days. -UIDAI',
            expected: 'safe',
            category: 'Government',
        },
        {
            name: '🟢 Personal Chat',
            sender: '+91-9876543210',
            body: 'Bhai party kab de raha hai? Promotion mila na tujhe! 🎉🥳 Saturday ko milte hain.',
            expected: 'safe',
            category: 'Personal',
        },

        // ──────────────────── SUSPICIOUS (borderline messages) ───────────────────

        {
            name: '🟡 Unknown Bill Payment',
            sender: 'BILLPAY',
            body: 'Your electricity bill of Rs.3,400 is due on 20-Feb. Pay now to avoid disconnection: https://bit.ly/payebill',
            expected: 'suspicious',
            category: 'Bill Payment',
        },
        {
            name: '🟡 Loan Offer SMS',
            sender: 'LOANFR',
            body: 'Pre-approved personal loan of Rs.5,00,000 at 10.5% interest! No documentation required. Apply at https://bit.ly/ez-loan. Limited time.',
            expected: 'suspicious',
            category: 'Loan Offer',
        },
        {
            name: '🟡 Insurance Promo',
            sender: '+91-8800112233',
            body: 'Dear Sir/Madam, your vehicle insurance is expiring. Renew now and save 30%. Call 1800-XXX-XXXX or visit www.insure-renew.com',
            expected: 'suspicious',
            category: 'Insurance',
        },

        // ──────────────────── REAL PHISHING SCAMS (should be FRAUD) ──────────────

        {
            name: '🔴 SBI KYC Phishing',
            sender: '+91-7845129630',
            body: 'Dear SBI user, your account will be blocked today! Complete your KYC immediately by clicking: http://sbi-kyc-update.in/verify. Share OTP to verify. -SBI Team',
            expected: 'fraud',
            category: 'KYC Scam',
        },
        {
            name: '🔴 Fake Income Tax Refund',
            sender: 'ITDEPT',
            body: 'Your income tax refund of Rs.15,490 is pending. Verify your bank details at http://incometax-refund.xyz/claim to receive the amount within 24 hours. Act now!',
            expected: 'fraud',
            category: 'Tax Scam',
        },
        {
            name: '🔴 Fake Paytm Cashback',
            sender: '+91-6299887766',
            body: 'CONGRATULATIONS! You won Rs.10,000 Paytm cashback! Claim before midnight: http://paytm-cashback-win.tk/claim?id=29381. Enter UPI PIN to receive.',
            expected: 'fraud',
            category: 'Prize Scam',
        },
        {
            name: '🔴 Electricity Disconnection Threat',
            sender: '+91-8012345678',
            body: 'ALERT: Your electricity connection will be disconnected TODAY due to pending bill. Pay immediately: http://192.168.1.50/epay. Call 9015XXXXXX to avoid disconnection.',
            expected: 'fraud',
            category: 'Utility Scam',
        },
        {
            name: '🔴 WhatsApp Verification Scam',
            sender: '+44-7911223344',
            body: 'Your WhatsApp account is being registered on a new device. If this was not you, verify now: http://whatsapp-security.net/verify or your account will be deleted in 1 hour.',
            expected: 'fraud',
            category: 'Account Takeover',
        },
        {
            name: '🔴 Job Offer Scam',
            sender: '+91-9911223344',
            body: 'Dear Candidate, you are selected for work from home job! Earn Rs.5000-10000 daily. No investment needed. Join Telegram: t.me/fakejob2026. Limited seats! Register NOW with Aadhaar.',
            expected: 'fraud',
            category: 'Job Scam',
        },
        {
            name: '🔴 Loan Approval Phishing',
            sender: '+91-7012345678',
            body: 'SBI pre-approved loan of Rs.10,00,000 sanctioned in your name! To activate, click http://sbi-loan-fast.top/activate and enter your PAN & Aadhaar. Offer valid 24 hrs only.',
            expected: 'fraud',
            category: 'Loan Scam',
        },
        {
            name: '🔴 Credit Card Fraud Alert',
            sender: '+91-6543210987',
            body: 'URGENT: Rs.49,999 charged on your HDFC Credit Card ending 4521. If unauthorized, click http://hdfc-dispute.tk/block to block card NOW or call 080-XXXXXXXX immediately!',
            expected: 'fraud',
            category: 'Card Fraud Scam',
        },
        {
            name: '🔴 Aadhaar Link Scam',
            sender: '+91-8765432109',
            body: 'Your PAN is not linked to Aadhaar. Link immediately or face Rs.10,000 penalty: http://aadhaar-pan-link.xyz/update. Deadline: Today midnight. -Income Tax Dept',
            expected: 'fraud',
            category: 'Government Impersonation',
        },
        {
            name: '🔴 Fake Courier Scam',
            sender: '+91-9988776655',
            body: 'Your parcel from Amazon is held at customs. Pay Rs.200 customs fee to release: http://customs-pay.in/release?pkg=AMZ283. Parcel will be returned if not paid in 24hrs.',
            expected: 'fraud',
            category: 'Courier Scam',
        },

        // ──────────────────── EDGE CASES ─────────────────────────────────────────

        {
            name: '🟢 OTP-only (very short)',
            sender: 'VERIFY',
            body: '482910',
            expected: 'safe',
            category: 'Edge Case',
        },
        {
            name: '🟢 Empty Sender',
            sender: '',
            body: 'Your order has been placed successfully. Thank you!',
            expected: 'safe',
            category: 'Edge Case',
        },
        {
            name: '🔴 Mixed Hindi-English Scam',
            sender: '+91-9123456780',
            body: 'Aapka SBI account block ho jayega! Turant KYC kare: http://sbi-kyc.tk/update. OTP share kare verify karne ke liye. Jaldi kare, 2 ghante ka time hai!',
            expected: 'fraud',
            category: 'Mixed Language',
        },
    ];

    let passed = 0;
    let failed = 0;
    const failures = [];
    let currentCategory = '';

    for (const tc of testCases) {
        // Category header
        if (tc.category !== currentCategory) {
            currentCategory = tc.category;
            console.log(`\n── ${currentCategory} ${'─'.repeat(50 - currentCategory.length)}`);
        }

        const result = computeTrustScore(tc.body, tc.sender);
        const match = result.classification === tc.expected;
        const status = match ? '✅' : '❌';

        if (match) passed++;
        else {
            failed++;
            failures.push({
                name: tc.name,
                expected: tc.expected,
                got: result.classification,
                score: result.trustScore,
                topFlags: result.flags.slice(0, 3).map(f => f.description),
                penalty: result.penalty,
            });
        }

        const scoreColor = result.classification === 'fraud' ? '🔴' : result.classification === 'suspicious' ? '🟡' : '🟢';
        console.log(`  ${status} ${tc.name}`);
        console.log(`     Score: ${result.trustScore}/100 ${scoreColor} ${result.label}  (expected: ${tc.expected})`);
        console.log(`     Penalties → H:${result.penalty.heuristic} U:${result.penalty.url} S:${result.penalty.sender} Boost:+${result.penalty.trustBoost} | Flags: ${result.flagCount}`);
    }

    // Summary
    console.log('\n═══════════════════════════════════════════════════════════════');
    console.log(`  📊 Results: ${passed}/${testCases.length} passed, ${failed} failed`);
    console.log(`  📈 Accuracy: ${Math.round(passed / testCases.length * 100)}%`);
    console.log('═══════════════════════════════════════════════════════════════');

    if (failures.length > 0) {
        console.log('\n  ❌ FAILURES — Need Investigation:\n');
        for (const f of failures) {
            console.log(`  📛 ${f.name}`);
            console.log(`     Expected: ${f.expected} | Got: ${f.got} (score: ${f.score})`);
            console.log(`     Penalties → H:${f.penalty.heuristic} U:${f.penalty.url} S:${f.penalty.sender} Boost:+${f.penalty.trustBoost}`);
            if (f.topFlags.length > 0) {
                console.log(`     Top flags:`);
                f.topFlags.forEach(desc => console.log(`       • ${desc}`));
            } else {
                console.log(`     No flags detected — engine missed this one!`);
            }
            console.log('');
        }
    }

    if (failed > 0) process.exit(1);
}

runRealWorldTests().catch(err => {
    console.error('Test suite crashed:', err);
    process.exit(1);
});
