import json, sys, pathlib
from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
URL = (ROOT / "assets" / "index.html").as_uri()
OUT = ROOT / "test" / "shots"
OUT.mkdir(exist_ok=True)

MOCK = r"""
window.__log = []; window.__imgs = {}; window.__logs = []; window.__exports = []; window.__prints = [];
window.VaultBridge = (() => {
  let store = null, pin = null, unlocked = false, fails = 0, theme = 'system';
  const reply = (id, o) => setTimeout(() => window.__resolve(id, JSON.stringify(o)), 20);
  return {
    call(id, m, arg) {
      window.__log.push(m);
      if (m === 'status') return reply(id, {ok: true, setup: store !== null, wait: 0, pinLength: window.__legacy ? 6 : 10, newPinLength: 10, legacy: !!window.__legacy});
      if (m === 'upgradePin') { if (!unlocked || !window.__legacy) return reply(id, {ok: false, error: 'not_needed'}); pin = arg; window.__legacy = false; return reply(id, {ok: true}); }
      if (m === 'prepareTransfer') { if (arg !== pin) { fails++; return reply(id, {ok: false, error: 'wrong_pin', left: 5 - fails, wait: 0}); } window.__xfer = {data: store, pin}; return setTimeout(() => window.__resolve(id, JSON.stringify({ok: true, bytes: 2150000, images: 2})), 150); }
      if (m === 'usbSend') { const r = (window.__usbResults || ['ok']).shift() || 'ok'; return setTimeout(() => window.__resolve(id, JSON.stringify(r === 'ok' ? {ok: true} : {ok: false, error: r})), 150); }
      if (m === 'saveTransfer') { setTimeout(() => window.__transferSaved(true), 100); return reply(id, {ok: true}); }
      if (m === 'endTransfer') { window.__ended = (window.__ended || 0) + 1; return reply(id, {ok: true}); }
      if (m === 'restoreTransfer') { const x = window.__restoreFrom; if (arg !== x.pin) return reply(id, {ok: false, error: 'wrong_pin'}); store = x.data; pin = x.pin; unlocked = true; return reply(id, {ok: true, data: store, deleted: true, from: 'Samsung SM-S918B · Android 14', images: 2}); }
      if (m === 'setup') { const a = JSON.parse(arg); pin = a.pin; store = a.data; unlocked = true; return reply(id, {ok: true}); }
      if (m === 'unlock') { if (arg === pin) { unlocked = true; fails = 0; window.__logs.push({t: Date.now(), e: 'Unlocked', d: 'Samsung SM-S918B · Android 14'}); return reply(id, {ok: true, data: store, upgrade: !!window.__legacy}); }
                            window.__logs.push({t: Date.now(), e: 'Wrong PIN entered', d: 'Samsung SM-S918B · Android 14'});
                            fails++; return reply(id, {ok: false, error: 'wrong_pin', left: Math.max(0, 5 - fails), wait: fails >= 5 ? 30 : 0}); }
      if (m === 'verify') { if (arg === pin) return reply(id, {ok: true}); fails++; return reply(id, {ok: false, error: 'wrong_pin', left: 5 - fails, wait: 0}); }
      if (m === 'save') { if (!unlocked) return reply(id, {ok: false, error: 'locked'}); store = arg; return reply(id, {ok: true}); }
      if (m === 'changePin') { const a = JSON.parse(arg); if (a.old !== pin) return reply(id, {ok: false, error: 'wrong_pin', left: 3, wait: 0}); pin = a.pin; return reply(id, {ok: true}); }
      if (m === 'lock') { unlocked = false; return reply(id, {ok: true}); }
      if (m === 'erase') { store = null; pin = null; unlocked = false; return reply(id, {ok: true}); }
      if (m === 'info') return reply(id, {ok: true, bytes: (store || '').length + 60, hardware: true, imgBytes: Object.values(window.__imgs).reduce((a, x) => a + x.length, 0), imgCount: Object.keys(window.__imgs).length, device: 'Samsung SM-S918B · Android 14'});
      if (m === 'imageInfo') { const o = {}; for (const k in window.__imgs) o[k] = window.__imgs[k].length; return reply(id, {ok: true, sizes: JSON.stringify(o)}); }
      if (m === 'gcImages') { window.__gc = arg; return reply(id, {ok: true, deleted: 0}); }
      if (m === 'getImage') { const d = window.__imgs[arg]; return reply(id, d ? {ok: true, data: d} : {ok: false, error: 'missing'}); }
      if (m === 'logEvent') { window.__logs.push({t: Date.now(), e: arg, d: 'Samsung SM-S918B · Android 14'}); return reply(id, {ok: true}); }
      if (m === 'getLog') return reply(id, {ok: true, log: JSON.stringify(window.__logs)});
      if (m === 'clearLog') { window.__logs = [{t: Date.now(), e: 'Activity log cleared', d: 'x'}]; return reply(id, {ok: true}); }
      if (m === 'export') { window.__exports.push(JSON.parse(arg)); setTimeout(() => window.__exportDone(true), 60); return reply(id, {ok: true}); }
      if (m === 'printPdf') { window.__prints.push(JSON.parse(arg)); return reply(id, {ok: true}); }
      reply(id, {ok: false, error: 'unknown'});
    },
    getTheme() { return theme; }, setTheme(t) { theme = t; }, isSystemDark() { return false; },
    pickTransfer() { setTimeout(() => window.__transferPicked(JSON.stringify(window.__pickResult || {ok: true, name: 'Private Notes transfer 2026-12-08 1830.pnt', pinLength: 10})), 50); },
    setTransferMode(on) { window.__xferMode = on; },
    _store() { return store; }, _pin() { return pin; }, _preset(s, p) { store = s; pin = p; }
  };
})();
"""

errors = []

def pin(page, digits):
    for d in digits:
        page.click(f"#keypad .key:text-is('{d}')")
    page.wait_for_timeout(400)

def shot(page, name):
    page.screenshot(path=str(OUT / f"{name}.png"))

def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        errors.append(msg)

def main():
  with sync_playwright() as p:
      b = p.chromium.launch()
      ctx = b.new_context(viewport={"width": 412, "height": 860}, device_scale_factor=2, has_touch=True, is_mobile=True)
      page = ctx.new_page()
      page.on("pageerror", lambda e: errors.append("JS error: " + str(e)))
      page.on("console", lambda m: m.type == "error" and errors.append("console: " + m.text))
      page.add_init_script(MOCK)
      page.goto(URL)
      page.wait_for_timeout(300)

      # --- setup
      check(page.text_content("#lockTitle") == "Create a PIN", "setup screen shown")
      shot(page, "01_setup")
      pin(page, "1234567890")
      check(page.text_content("#lockTitle") == "Confirm your PIN", "confirm step")
      pin(page, "1111111111")
      check("didn't match" in page.text_content("#lockMsg"), "mismatch error")
      pin(page, "1234567890"); pin(page, "1234567890")
      page.wait_for_timeout(400)
      check(page.is_visible("#home"), "home after setup")
      shot(page, "02_home_first")

      # --- open welcome note
      page.click(".row >> nth=0")
      page.wait_for_timeout(400)
      check(page.input_value("#title") == "Welcome", "welcome note opens")
      check(page.locator("#title").bounding_box()["height"] > 30, "title visible when reopening")
      shot(page, "03_welcome")
      # toggle first todo via mouse on the checkbox
      box = page.locator("#editor .todo").nth(1).bounding_box()
      page.mouse.click(box["x"] + 10, box["y"] + 12)
      check(page.get_attribute("#editor .todo >> nth=1", "data-checked") == "true", "todo toggles on tap")
      page.click("#backBtn"); page.wait_for_timeout(300)

      # --- new note with markdown shortcuts
      page.click("#fab"); page.wait_for_timeout(300)
      page.keyboard.type("Shopping list")
      page.keyboard.press("Enter")
      page.keyboard.type("# Groceries")
      page.keyboard.press("Enter")
      page.keyboard.type("[] Milk")
      page.keyboard.press("Enter")
      page.keyboard.type("Bread")
      page.keyboard.press("Enter")
      page.keyboard.press("Enter")   # empty todo -> plain text
      page.keyboard.type("- apples")
      page.keyboard.press("Enter")
      page.keyboard.type("pears")
      page.keyboard.press("Enter")
      page.keyboard.press("Enter")   # exit list
      page.keyboard.type("> remember the bags")
      page.keyboard.press("Enter")
      page.keyboard.press("Enter")
      page.keyboard.type("/head")
      page.wait_for_timeout(150)
      check(page.is_visible("#slash"), "slash menu opens")
      shot(page, "04_slash")
      page.keyboard.press("Enter")
      page.keyboard.type("Notes")
      page.keyboard.press("Enter")
      page.keyboard.type("---")
      page.keyboard.type("Plain text after divider")
      page.wait_for_timeout(200)
      html = page.inner_html("#editor")
      print(html)
      check("<h1>Groceries</h1>" in html, "# -> heading 1")
      check(html.count('class="todo"') == 2, "two todos via [] shortcut")
      check("<ul><li>apples</li><li>pears</li></ul>" in html, "bullet list")
      check("<blockquote>remember the bags</blockquote>" in html, "quote")
      check("<h1>Notes</h1>" in html, "slash heading")
      check("<hr>" in html, "divider")
      shot(page, "05_editor")
      page.click("#editor h1 >> nth=0")
      page.wait_for_timeout(200)
      shot(page, "05b_toolbar")

      # bold via toolbar
      page.click("#editor div:text('Plain text after divider')", click_count=3)
      page.click("#toolbar .tool[data-cmd=bold]")
      check("<b>" in page.inner_html("#editor"), "bold via toolbar")

      # icon
      page.click("#addIcon"); page.wait_for_timeout(200)
      shot(page, "06_emoji")
      page.click(".emoji-grid button >> text=🛒")
      check(page.text_content("#iconBtn") == "🛒", "icon set")
      page.click("#starBtn")
      page.wait_for_timeout(900)
      page.click("#backBtn"); page.wait_for_timeout(400)

      # more notes for home layout
      for t in ["Ideas for the garden", "Holiday plans"]:
          page.click("#fab"); page.wait_for_timeout(250)
          page.keyboard.type(t); page.keyboard.press("Enter"); page.keyboard.type("Some text about " + t.lower())
          page.click("#backBtn"); page.wait_for_timeout(250)
      # empty note discarded
      page.click("#fab"); page.wait_for_timeout(200); page.click("#backBtn"); page.wait_for_timeout(300)
      data = json.loads(page.evaluate("VaultBridge._store()"))
      check(len(data["notes"]) == 4, "empty note discarded, 4 notes saved (got %d)" % len(data["notes"]))
      shot(page, "07_home")

      # search
      page.click("#searchBtn"); page.keyboard.type("garden"); page.wait_for_timeout(150)
      check(page.locator("#homeList .row").count() == 1, "search filters")
      shot(page, "08_search")
      page.click("#searchClose")

      # long press menu & delete + undo
      row = page.locator("#homeList .row").last
      bb = row.bounding_box()
      page.mouse.move(bb["x"] + 60, bb["y"] + 20); page.mouse.down(); page.wait_for_timeout(650); page.mouse.up()
      page.wait_for_timeout(200)
      check(page.is_visible(".sheet"), "long-press menu")
      shot(page, "09_menu")
      page.click(".sh-item.danger"); page.wait_for_timeout(200)
      check(len(json.loads(page.evaluate("VaultBridge._store()"))["notes"]) == 3, "delete saved")
      page.click(".toast button"); page.wait_for_timeout(200)
      check(len(json.loads(page.evaluate("VaultBridge._store()"))["notes"]) == 4, "undo restores")

      # settings + dark
      page.click("#settingsBtn"); page.wait_for_timeout(300)
      shot(page, "10_settings_light")
      page.click("#themeSeg button[data-t=dark]"); page.wait_for_timeout(200)
      check(page.evaluate("document.documentElement.classList.contains('dark')"), "dark mode on")
      shot(page, "11_settings_dark")

      # change PIN
      page.click("#changePinRow"); page.wait_for_timeout(300)
      pin(page, "0000000000")
      check("Incorrect" in page.text_content("#lockMsg"), "wrong current pin rejected")
      pin(page, "1234567890")
      check(page.text_content("#lockTitle") == "New PIN", "new pin step")
      pin(page, "6543210987"); pin(page, "6543210987"); page.wait_for_timeout(300)
      check(page.evaluate("VaultBridge._pin()") == "6543210987", "pin changed")
      check(page.is_visible("#settings"), "back in settings")
      page.click("#setBack"); page.wait_for_timeout(300)
      shot(page, "12_home_dark")

      # open note in dark
      page.click("#homeList .row >> text=Shopping list"); page.wait_for_timeout(300)
      shot(page, "13_page_dark")

      # lock via app hidden, then unlock
      page.evaluate("__appHidden()"); page.wait_for_timeout(300)
      check(page.is_visible("#lock") and page.text_content("#lockTitle") == "Enter PIN", "locks when hidden")
      check(page.inner_html("#editor") == "", "editor wiped on lock")
      pin(page, "1234567890")
      check("Incorrect" in page.text_content("#lockMsg"), "old pin rejected")
      shot(page, "14_lock_wrong")
      pin(page, "6543210987"); page.wait_for_timeout(300)
      check(page.is_visible("#home"), "unlock with new pin")
      data = json.loads(page.evaluate("VaultBridge._store()"))
      shop = [n for n in data["notes"] if n["title"] == "Shopping list"][0]
      check(shop["fav"] and shop["icon"] == "🛒" and "<h1>Groceries</h1>" in shop["html"], "note content persisted")

      # back button behaviour
      page.click("#homeList .row >> text=Holiday plans"); page.wait_for_timeout(200)
      check(page.evaluate("__back()") is True and page.is_visible("#home"), "back from page")
      check(page.evaluate("__back()") is False, "back at home exits")

      # lockout UI
      page.evaluate("__appHidden()"); page.wait_for_timeout(200)
      for _ in range(5): pin(page, "9999999999")
      check("Too many attempts" in page.text_content("#lockMsg"), "lockout shown")
      shot(page, "15_lockout")

      # light lock screen + erase flow
      page.evaluate("setTheme('light')")
      page.evaluate("Pad.clearLockout()")
      page.click("#forgot"); page.wait_for_timeout(200)
      page.click(".dialog .btn.danger"); page.wait_for_timeout(200)
      page.fill(".dialog input", "erase"); page.click(".dialog .btn.danger"); page.wait_for_timeout(300)
      check(page.text_content("#lockTitle") == "Create a PIN", "erase returns to setup")
      shot(page, "16_after_erase")

      # sanitizer check
      out = page.evaluate("""() => { const f = sanitize('<img src=x onerror=alert(1)><div class="todo evil" data-checked="true" onclick="x()">a<script>bad()</script></div><p style="color:red">b</p><iframe></iframe>'); const d=document.createElement('div'); d.append(f); return d.innerHTML; }""")
      print("sanitized:", out)
      check(out == '<div class="todo" data-checked="true">a</div><div>b</div>', "sanitizer strips unsafe content")
      b.close()

  print("\nERRORS:" if errors else "\nALL PASSED", *errors, sep="\n")
  sys.exit(1 if errors else 0)
  

if __name__ == '__main__':
    main()
