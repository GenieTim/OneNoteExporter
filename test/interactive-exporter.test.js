const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {after, before, beforeEach, test} = require('node:test');

const InteractiveExporter = require('../bin/interactive-exporter');

// A minimal stand-in for OneNote online: the app runs in an iframe, and
// clicking an entry of the page list changes the displayed page.
const OUTER_HTML = '<iframe id="WebApplicationFrame" name="WebApplicationFrame" src="/app"></iframe>';
const APP_HTML = `<!DOCTYPE html>
<div id="NavPane">
  <div id="NavPaneSectionList"><div class="sectionList">
    <div class="sectionItem"><content>My Section</content></div>
  </div></div>
  <div id="PageList">
    <div class="pageNode"><content onclick="show('First Page')">First</content></div>
    <div class="pageNode"><content onclick="show('Second Page')">Second</content></div>
  </div>
</div>
<div id="WACViewPanel" style="height: 50px; overflow: auto">
  <div id="WACDocumentPanelContent"><div id="PageContentContainer">
    <div class="Title"><div class="TitleOutline">Initial Page</div></div>
    <p id="body">Initial Page body</p>
    <span class="DragHandle">drag me</span>
    <span unselectable="on">not selectable</span>
    <p class="HiddenParagraph">hidden</p>
  </div></div>
</div>
<script>
  function show(title) {
    document.querySelector('.TitleOutline').textContent = title;
    document.querySelector('#body').textContent = title + ' body';
  }
</script>`;

const silentLogger = {debug() {}, error() {}, info() {}, log() {}, warn() {}};
const originalCwd = process.cwd();
let server;
let exporter;
let workDir;

before(async () => {
  server = http.createServer((request, response) => {
    response.setHeader('Content-Type', 'text/html; charset=utf-8');
    response.end(request.url === '/app' ? APP_HTML : OUTER_HTML);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));

  // the exporter writes its results and the browser profile to the working directory
  workDir = await fs.mkdtemp(path.join(os.tmpdir(), 'onenote-exporter-'));
  process.chdir(workDir);

  exporter = new InteractiveExporter();
  exporter.logger = silentLogger;
  await exporter.initializeBrowser({
    // the Chrome sandbox is not available on GitHub's Ubuntu runners
    args: process.env.CI ? ['--no-sandbox'] : [],
    headless: true
  });
});

after(async () => {
  if (exporter) {
    await exporter.cleanup();
  }
  server.close();
  process.chdir(originalCwd);
  await fs.rm(workDir, {force: true, maxRetries: 5, recursive: true});
});

beforeEach(async () => {
  await exporter.driver.goto(`http://127.0.0.1:${server.address().port}/`);
});

async function readExports(directory) {
  const files = (await fs.readdir(directory)).filter(file => file.endsWith('.html')).sort();
  return Promise.all(files.map(async file => ({
    content: await fs.readFile(path.join(directory, file), 'utf8'),
    file
  })));
}

test('exports the cleaned content of the current page', async () => {
  await exporter.downloadCurrentPage();

  const [page, ...others] = await readExports('.');
  assert.equal(others.length, 0);
  assert.match(page.file, /^initial_page_[0-9a-f]{16}\.html$/);
  assert.match(page.content, /Initial Page body/);
  assert.doesNotMatch(page.content, /drag me|not selectable|hidden/);
});

test('exports every page of every section of a notebook', async () => {
  await exporter.downloadCurrentNotebook();

  const pages = await readExports('my_section');
  assert.equal(pages.length, 2);
  assert.match(pages[0].file, /^first_page_/);
  assert.match(pages[0].content, /First Page body/);
  assert.match(pages[1].file, /^second_page_/);
  assert.match(pages[1].content, /Second Page body/);
});

test('fails if there is no OneNote frame', async () => {
  await exporter.driver.goto('about:blank');
  await assert.rejects(exporter.downloadCurrentPage(), /Did not find content frame/);
});
