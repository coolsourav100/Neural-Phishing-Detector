/**
 * ShieldSMS — Engine Test Script (Node.js)
 * Tests the detection engine with various SMS samples.
 */

// Since Node.js doesn't support ES modules in .js by default without package.json type:module,
// we'll use dynamic import
async function runTests() {
    const { computeTrustScore } = await import('./engine/trustScoreEngine.js');

    console.log('═══════════════════════════════════════════════════════');
    console.log('  🛡️  ShieldSMS Detection Engine — Test Suite');
    console.log('═══════════════════════════════════════════════════════\n');

    const testCases = [
        {
            name: '🔴 Fake Bank Suspension Alert',
            sender: '+91-9876543210',
            body: 'URGENT: Your SBI account has been suspended due to suspicious activity! Verify your identity immediately to avoid permanent closure. Click here: http://sbi-secure-verify.tk/login?id=38291 Enter your OTP and PIN to restore access. Failure to respond within 24 hours will result in legal action.',
            expectedClass: 'fraud',
        },
        {
            name: '🔴 Prize Scam with Fake Link',
            sender: 'LUCKYWN',
            body: 'Congratulations!!! You have WON ₹50,00,000 in the Amazon Lucky Draw!!! Claim your prize NOW before it expires: http://amaz0n-prizes.xyz/claim?winner=true Reply with your Aadhaar number and bank details to receive your reward. ACT NOW!!!',
            expectedClass: 'fraud',
        },
        {
            name: '🔴 IP-Based Phishing URL (Netflix)',
            sender: '+447911123456',
            body: 'Your Netflix payment failed. Update your card details to continue watching: http://192.168.1.100/netflix-update/billing. Your account will be terminated if not updated within 2 hours.',
            expectedClass: 'fraud',
        },
        {
            name: '🔴 OTP Theft via Call',
            sender: '+91-7654321098',
            body: 'Dear Customer, your HDFC Bank account shows unauthorized transaction of Rs.45,000. To block this transaction, share your OTP received on this number. Call immediately: 080-12345678. Your account is at risk!',
            expectedClass: 'fraud',
        },
        {
            name: '🔴 Aggressive Promo Scam',
            sender: 'PROMO',
            body: 'Limited time offer! Get 90% cashback on all purchases. Click here: https://bit.ly/3xYz123. Offer expires today!',
            expectedClass: 'fraud',
        },
        {
            name: '🟢 Bill Payment via URL Shortener',
            sender: 'BILLPAY',
            body: 'Dear customer, your mobile bill of Rs.599 is due. Pay before Feb 20 to avoid late fee. Pay at https://bit.ly/paybill',
            expectedClass: 'safe',
        },
        {
            name: '🟢 Genuine Bank OTP (SBI)',
            sender: 'SBIINB',
            body: 'Your OTP for SBI Internet Banking transaction is 834291. Valid for 10 minutes. Do NOT share this OTP with anyone. - SBI',
            expectedClass: 'safe',
        },
        {
            name: '🟢 Flipkart Delivery Update',
            sender: 'FLPKRT',
            body: 'Your Flipkart order #OD4839201 has been shipped! Expected delivery: Feb 18. Track your order on the Flipkart app.',
            expectedClass: 'safe',
        },
        {
            name: '🟢 Personal Message',
            sender: '+91-9988776655',
            body: 'Hey! Are we still meeting for dinner tonight at 8? Let me know if you need a ride. See you!',
            expectedClass: 'safe',
        },
        {
            name: '🔴 Cyrillic Homograph Attack',
            sender: 'ALERT',
            body: 'Your Аpple ID has been locked. Verify now at http://аpple-verify.com/unlock to restore access immediately!',
            expectedClass: 'fraud',
        },
        {
            name: '🔴 KYC Scam',
            sender: '+91-8888899999',
            body: 'Your PAN card is linked to suspicious activity. Complete KYC verification immediately or your bank account will be frozen. Click: http://pan-kyc-update.top/verify',
            expectedClass: 'fraud',
        },
    ];

    let passed = 0;
    let failed = 0;

    for (const tc of testCases) {
        const result = computeTrustScore(tc.body, tc.sender);

        const match = result.classification === tc.expectedClass;
        const status = match ? '✅ PASS' : '❌ FAIL';

        if (match) passed++;
        else failed++;

        console.log(`${status} | ${tc.name}`);
        console.log(`  Score: ${result.trustScore}/100 | Classification: ${result.icon} ${result.label} (expected: ${tc.expectedClass})`);
        console.log(`  Penalties — Heuristic: -${result.penalty.heuristic} | URL: -${result.penalty.url} | Sender: -${result.penalty.sender} | Boost: +${result.penalty.trustBoost}`);
        console.log(`  Flags: ${result.flagCount} | Analysis Time: ${result.analysisTimeMs}ms`);

        if (result.flags.length > 0) {
            console.log(`  Top flags:`);
            result.flags.slice(0, 3).forEach(f => {
                console.log(`    • [${f.severity}] ${f.description}`);
            });
        }
        console.log('');
    }

    console.log('═══════════════════════════════════════════════════════');
    console.log(`  Results: ${passed}/${testCases.length} passed, ${failed} failed`);
    console.log(`  Pass Rate: ${Math.round(passed / testCases.length * 100)}%`);
    console.log('═══════════════════════════════════════════════════════');

    if (failed > 0) {
        process.exit(1);
    }
}

runTests().catch(err => {
    console.error('Test suite failed:', err);
    process.exit(1);
});
