// Runs inside the network-isolated chrome_flow.py test with a new ephemeral profile.
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const [, , port, choice] = process.argv;
const host = 'https://solslot.com';
const wallet = 'https://api.vault.chia.net';
const loopback = '127.0.0.1:' + port;
async function test() {
  const browser = await chromium.launch({
    executablePath: process.env.CHROME_BIN,
    args: [
      '--no-proxy-server',
      '--host-resolver-rules=MAP solslot.com '+loopback+',MAP api.vault.chia.net '+loopback+',MAP * ~NOTFOUND',
    ],
  });
  try {
    const context = await browser.newContext({
      ignoreHTTPSErrors: true, serviceWorkers: 'block',
      viewport: Number(choice) === 2 ? {width:390,height:844} : {width:1280,height:840},
    });
    const page = await context.newPage();
    page.setDefaultTimeout(8000);
    page.on('pageerror', e=>console.error('page error', e.name));
    page.on('response', r=>{
      const url = new URL(r.url());
      if (url.pathname.includes('/chia-cloud/') || url.pathname.includes('/sols/batches/')) {
        console.log(r.status(), r.request().method(), url.pathname.replace(/0x[a-f0-9]{64}/g,'…'));
      }
    });
    const click = name => page.getByRole('button', {name, exact:true}).click();
    const receipt = page.locator('solslot-sols-order .receipt');
    await page.goto(host+'/beta/buy-sols', {waitUntil:'domcontentloaded'});
    await click('Necessary only');
    if (choice === '3') {
      await page.getByText('Mainnet orders are paused.',{exact:true}).waitFor();
      assert.equal(await page.getByRole('button',{name:'Chia Cloud Wallet',exact:true}).count(),0);
      await click('Sign in with Chia Cloud Wallet');
      const allow = page.getByRole('link', {name:'Allow fixture wallet'});
      await allow.waitFor();
      assert.equal(new URL(page.url()).origin, wallet);
      await allow.click();
      const connected = page.getByText('Connected to Chia Cloud Wallet',{exact:true});
      await connected.waitFor();
      await page.reload({waitUntil:'domcontentloaded'});
      await connected.waitFor();
      await page.getByText('Mainnet orders are paused.',{exact:true}).waitFor();
      assert.equal(await page.getByRole('button',{name:'View SOLS quotes'}).count(),0);
      await click('Disconnect Cloud Wallet');
      await page.getByRole('button',{name:'Sign in with Chia Cloud Wallet'}).waitFor();
      console.log('Read-only login, reload and disconnect while purchases stay closed');
      return;
    }
    await click('Chia Cloud Wallet');
    await click('Connect Chia Cloud Wallet');
    const allow = page.getByRole('link', {name:'Allow fixture wallet'});
    await allow.waitFor();
    assert.equal(new URL(page.url()).origin, wallet);
    await allow.click();
    await click('View SOLS quotes');
    await page.getByRole('button',{name:'Review offer',exact:true}).nth(Number(choice)).click();
    await click('Review in Chia');
    await click('Check approval');
    await page.getByText('Waiting for approval.',{exact:true}).waitFor();
    assert.equal(await receipt.count(),0);
    const approval = await page.evaluate(async()=> (await fetch('/synthetic-approval',{method:'POST'})).status);
    assert.equal(approval,204);
    await click('Check approval');
    await click('Place SOLS order');
    await receipt.getByText('Waiting for a matching group',{exact:true}).waitFor();
    assert.ok(await page.evaluate(() => {
      const records=Object.keys(localStorage).filter(k=>k.startsWith('solslot.mainnet.sols.receipt.v1.') && !k.endsWith('.history'));
      return records.length === 1 && Object.keys(JSON.parse(localStorage.getItem(records[0]))).sort().join(',')==='generationId,orderId,receiptKey';
    }));
    await page.reload({waitUntil:'domcontentloaded'});
    await receipt.getByText('Waiting for a matching group',{exact:true}).waitFor();
    assert.equal(await page.getByRole('button',{name:'Place SOLS order'}).count(),0);
    console.log('Recovered one saved order in Chrome', browser.version());
  } finally {
    await browser.close();
  }
}
test().catch(e=>{console.error(e.name, e.message.split('\n').filter(x=>!x.includes('https:')).slice(0,24).join('\n'));process.exitCode=1});
