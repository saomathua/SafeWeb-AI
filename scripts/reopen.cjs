// Run only against the isolated GitHub Actions compose stack.
const {chromium} = require('playwright');
(async () => {
  const browser = await chromium.launch({channel:'chrome', headless:true});
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(45000);
    await page.goto('http://127.0.0.1:8501/');
    const input = page.getByRole('textbox', {name:'Nhập địa chỉ URL'});
    await input.waitFor();
    await page.reload();
    await input.fill('https://example.org/docs');
    await page.getByText('Lưu URL đầy đủ và kết quả vào lịch sử trên máy này', {exact:true}).click();
    await page.getByRole('button',{name:'Phân tích URL',exact:true}).click();
    await page.getByText('Không lưu vào lịch sử',{exact:true}).waitFor();
    if(await page.locator('[data-testid="stException"]').count()) throw Error('Streamlit exception');
    console.log('Reopen and browser scan OK');
  } finally {
    await browser.close();
  }
})().catch(err => {console.error(err); process.exitCode=1});
