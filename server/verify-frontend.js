import { chromium } from 'playwright';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

(async () => {
    console.log('🚀 Starting Frontend Verification...');
    const browser = await chromium.launch({ headless: true });
    const context = await browser.newContext({
        viewport: { width: 1280, height: 800 }
    });
    const page = await context.newPage();

    try {
        // 1. Load the dashboard
        console.log('Loading http://localhost:3001...');
        await page.goto('http://localhost:3001', { timeout: 10000 });

        // Wait for title
        await page.waitForSelector('text=ShieldSMS', { timeout: 5000 });
        console.log('✅ Dashboard loaded, title found.');

        // 2. Check Server Status
        try {
            await page.waitForSelector('text=Server Online', { timeout: 5000 });
            console.log('✅ Server Online badge found.');
        } catch (e) {
            console.error('❌ Server Online badge NOT found (backend might be down or not connected).');
        }

        // Take initial screenshot
        const shot1 = path.join(__dirname, 'screenshot_dashboard.png');
        await page.screenshot({ path: shot1 });
        console.log(`📸 Dashboard screenshot saved to ${shot1}`);

        // 3. Perform a Scan
        console.log('Typing URL...');
        await page.fill('input[placeholder*="Enter a URL"]', 'https://example.com');

        console.log('Clicking Scan...');
        await page.click('button:has-text("Scan URL")');

        // Wait for result
        try {
            await page.waitForSelector('text=Risk Score:', { timeout: 15000 });
            console.log('✅ Scan result appeared.');

            await page.waitForSelector('text=CLEAN', { timeout: 5000 });
            console.log('✅ Verdict "CLEAN" found.');
        } catch (e) {
            console.error('❌ Scan result did not appear or timed out.');
        }

        // Take result screenshot
        const shot2 = path.join(__dirname, 'screenshot_result.png');
        await page.screenshot({ path: shot2 });
        console.log(`📸 Result screenshot saved to ${shot2}`);

    } catch (err) {
        console.error('❌ Verification Failed:', err);
    } finally {
        await browser.close();
        console.log('Done.');
    }
})();
