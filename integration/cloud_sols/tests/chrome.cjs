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
    if (choice === '10' || choice === '11') {
      await page.goto(host+'/protocol-api/mainnet/customer/chia-cloud/session?view=owner');
      await page.setViewportSize({width:340,height:780});
      await page.getByRole('heading',{name:choice === '10' ? 'Check the expired offer' : 'Inspect one unsigned request'}).waitFor();
      assert.equal(await page.getByText(/Wallet Read and Offer Read/).count(),choice === '11' ? 1 : 0);
      await click(choice === '10' ? 'Check signature receipt in Chia' : 'Inspect existing request in Chia');
      await page.getByRole('link',{name:'Allow fixture wallet'}).click();
      await page.getByRole('heading',{name:'Read-only inspection'}).waitFor();
      await page.getByText(/Chia accepted the token revocation/).waitFor();
      await page.getByText(choice === '10' ? /0 of 1 required custody signatures/ : /return assertion missing/).waitFor();
      await page.reload();
      assert.equal(await page.getByRole('button').count(),0);
      assert(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth));
      console.log('Synthetic read-only diagnostics completed without request');
      return;
    }
    if (choice === '9') {
      await page.goto(host+'/protocol-api/mainnet/customer/chia-cloud/session?view=owner');
      await page.setViewportSize({width:340,height:780});
      await click('Review offer permissions in Chia');
      await page.getByRole('link',{name:'Allow fixture wallet'}).click();
      await click('Request one unsigned draft');
      await page.getByText(/generic refusal/).waitFor();
      await page.getByText(/Chia accepted the token revocation/).waitFor();
      await page.reload();
      assert.equal(await page.getByRole('button').count(),0);
      assert(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth));
      console.log('Synthetic primary offer diagnostic stopped');
      return;
    }
    if (choice === '8') {
      await page.goto(host+'/protocol-api/mainnet/customer/chia-cloud/session?view=owner');
      await page.setViewportSize({width:340,height:780});
      await click('Review offer permissions in Chia');
      await page.getByRole('link',{name:'Allow fixture wallet'}).click();
      await click('Request guarded draft');
      await page.getByText(/UNAUTHORIZED/).waitFor();
      await page.reload();
      assert.equal(await page.getByRole('button',{name:'Request guarded draft'}).count(),0);
      assert(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth));
      await page.waitForTimeout(5100);
      await click('I checked Chia. Request standard draft');
      await page.getByRole('heading',{name:'Unsigned draft found'}).waitFor();
      await page.getByText(/Do not sign/).waitFor();
      assert.equal(await page.getByRole('button').count(),0);
      console.log('Synthetic unsigned comparison stopped');
      return;
    }
    if (choice === '7') {
      const check=host+'/protocol-api/mainnet/customer/chia-cloud/session?view=owner';
      await page.goto(check);
      await page.setViewportSize({width:340,height:780});
      await page.getByText(/offer.create/).waitFor();
      assert.equal(await page.getByText(/transfer.create/).count(),0);
      await click('Review offer permissions in Chia');
      await page.getByRole('link',{name:'Allow fixture wallet'}).click();
      await click('Request one offer for review');
      await page.getByRole('heading',{name:'Offer ready for owner review'}).waitFor();
      if (process.argv[4] === 'funding') {
        await page.getByText(/separate BLS signature/).waitFor();
      } else {
        assert.equal(await page.getByText(/separate BLS signature/).count(),0);
      }
      assert(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth));
      await page.reload();
      assert.equal(await page.getByRole('button',{name:'Request one offer for review'}).count(),0);
      // Let the server's two-second polling limit elapse before simulating approval.
      await page.waitForTimeout(2100);
      await click('Verify approved offer');
      if (process.argv[4] === 'funding') {
        await page.getByText(/0 of 1 required custody signatures/).waitFor();
        assert.equal(await page.getByRole('button',{name:'Request one offer for review'}).count(),0);
        await page.reload();
        await page.getByText(/do not sign again/).waitFor();
        await page.waitForTimeout(2100);
        await click('Check signature status');
        console.log('Pending receipt verified without another draft');
      }
      await page.getByRole('heading',{name:'Vault control verified by offer'}).waitFor();
      assert.equal(await page.getByText(/offer1/).count(),0);
      console.log(process.argv[4] === 'funding' ? 'Synthetic funding and vault signatures verified' : 'Synthetic control offer verified');
      return;
    }
    if (choice === '5' || choice === '6') {
      const check=host+'/protocol-api/mainnet/customer/chia-cloud/session?view=owner';
      await page.goto(check);
      await page.setViewportSize({width:340,height:780});
      if (choice==='6') {
        await page.getByText(/transfer.create/).waitFor();
        await page.reload();
        await click('Review permissions in Chia');
      } else {
        assert.equal(await page.getByText(/transfer.create/).count(),0);
        await click('Choose vault in Chia');
      }
      await page.getByRole('link',{name:'Allow fixture wallet'}).click();
      const text=await page.getByRole('textbox',{name:'One-time message'}).inputValue();
      assert(text.startsWith('Solslot Mainnet | solslot.com | Check vault control only. '));
      assert(await page.evaluate(()=> document.documentElement.scrollWidth <= innerWidth));
      assert.equal(page.url(),check);
      const requestName='Request one signature in Chia';
      if (choice==='6') {
        await click(requestName);
        await page.getByRole('heading',{name:'Review the message in Chia'}).waitFor();
        await page.reload();
        assert.equal(await page.getByRole('textbox',{name:'One-time message'}).inputValue(),text);
        assert(await page.evaluate(()=> document.documentElement.scrollWidth <= innerWidth));
      }
      assert.equal(await page.getByRole('button',{name:requestName}).count(),0);
      await click('Check signature');
      await page.getByRole('heading',{name:'Vault control verified'}).waitFor();
      await page.getByText('Chia accepted the token revocation.',{exact:true}).waitFor();
      await page.reload();
      assert.equal(await page.getByRole('textbox').count(),0);
      await page.getByRole('heading',{name:'Vault control verified'}).waitFor();
      if (choice==='6') console.log('Synthetic one-session request verified');
      console.log('Synthetic owner check completed without offer or login session');
      return;
    }
    if (choice === '4') {
      const check=host+'/protocol-api/mainnet/customer/chia-cloud/session?view=compatibility';
      await page.goto(check);
      await page.setViewportSize({width:340,height:780});
      assert(await page.evaluate(()=> document.documentElement.scrollWidth <= innerWidth));
      await click('Review permissions in Chia');
      await page.getByRole('link',{name:'Allow fixture wallet'}).click();
      await page.getByRole('heading',{name:'Vault address matched'}).waitFor();
      await page.getByText('Temporary access ended.',{exact:true}).waitFor();
      assert.equal(page.url(),check);
      await page.reload();
      await page.getByRole('heading',{name:'Vault address matched'}).waitFor();
      assert.equal(await page.getByText('Wallet_test',{exact:true}).count(),0);
      console.log('Consent reviewed without offer or login session');
      return;
    }
    const receipt = page.locator('solslot-sols-order .receipt');
    await page.goto(host+'/beta/buy-sols', {waitUntil:'domcontentloaded'});
    await click('Necessary only');
    if (choice === '3') {
      await page.getByText(/Mainnet orders are paused/).waitFor();
      assert.equal(await page.getByRole('button',{name:'Chia Cloud Wallet',exact:true}).count(),0);
      const reveal=async()=>{
        const button=page.getByRole('button',{name:/Wallet options/});
        await button.waitFor();
        if(await button.getAttribute('aria-expanded')==='false')await button.click()
      };
      await reveal();
      await click('Sign in with Chia Cloud Wallet');
      const allow = page.getByRole('link', {name:'Allow fixture wallet'});
      await allow.waitFor();
      assert.equal(new URL(page.url()).origin, wallet);
      await allow.click();
      const connected = page.getByText('Connected to Chia Cloud Wallet',{exact:true});
      await connected.waitFor();
      await page.reload({waitUntil:'domcontentloaded'});
      await reveal();
      await connected.waitFor();
      await page.getByText(/Mainnet orders are paused/).waitFor();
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
      if(records.length!==1)return false;
      const v=JSON.parse(localStorage.getItem(records[0]));
      const history=JSON.parse(localStorage.getItem(records[0]+'.history'));
      const keys=v.profile==='joint-v1'?'generationId,orderId,profile,receiptKey,terms':'generationId,orderId,receiptKey,terms';
      return Object.keys(v).sort().join(',')===keys &&
        [v.generationId,v.orderId,v.receiptKey,v.terms].every(x=>/^0x[a-f0-9]{64}$/.test(x)) &&
        history.length===1 && JSON.stringify(history[0])===JSON.stringify(v);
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
