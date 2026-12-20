import json, sys, pathlib
from playwright.sync_api import sync_playwright
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from run_ui_test import MOCK, URL, OUT, pin, shot  # reuses the bridge mock (module run guarded below)

FIX = (pathlib.Path(__file__).parent / "import_fixture.json").read_text(encoding="utf-8")
EXTRA = "window.__fixture = %s;" % json.dumps(FIX) + r"""
(function(){ const b = window.VaultBridge, call = b.call.bind(b); let pending = null;
  b.pickFiles = () => { pending = window.__fixture; setTimeout(() => window.__importPending(), 50); };
  b.call = (id, m, arg) => { if (m === 'takeImport') { const p = pending; pending = null; return setTimeout(() => window.__resolve(id, JSON.stringify({ok: true, import: p || ''})), 10); } call(id, m, arg); };
})();"""
errors = []
def check(c, msg):
    print(("PASS " if c else "FAIL ") + msg)
    if not c: errors.append(msg)

with sync_playwright() as p:
    b = p.chromium.launch()
    page = b.new_context(viewport={"width": 412, "height": 860}, device_scale_factor=2, has_touch=True, is_mobile=True).new_page()
    page.on("pageerror", lambda e: errors.append("JS error: " + str(e)))
    page.add_init_script(MOCK + EXTRA)
    page.goto(URL); page.wait_for_timeout(300)
    pin(page, "1234567890"); pin(page, "1234567890"); page.wait_for_timeout(400)
    # delete welcome note to see the empty state button
    page.evaluate("S.data.notes = []; renderHome()")
    check(page.is_visible("text=Import from Samsung Notes"), "empty state offers import")
    shot(page, "20_empty_import")
    page.click("text=Import from Samsung Notes"); page.wait_for_timeout(250)
    shot(page, "21_import_help")
    page.click(".sheet-actions .btn"); page.wait_for_timeout(400)
    check(page.is_visible(".dialog"), "import preview dialog")
    check(page.text_content(".dialog h3") == "Import 3 notes?", "3 notes offered (got %r)" % page.text_content(".dialog h3"))
    shot(page, "22_import_preview")
    page.click(".dialog .btn.primary"); page.wait_for_timeout(400)
    data = json.loads(page.evaluate("VaultBridge._store()"))
    titles = sorted(n["title"] for n in data["notes"])
    check(titles == ["Holiday plans", "Quick idea", "Shopping list"], "3 notes saved: %s" % titles)
    shop = [n for n in data["notes"] if n["title"] == "Shopping list"][0]
    print(shop["html"])
    check('<ul><li>Milk</li><li>Bread</li></ul>' in shop["html"] and '<div class="todo" data-checked="true">Call mum</div>' in shop["html"]
          and '<b>Bold</b>' in shop["html"] and 'Line one<br>Line two' in shop["html"], "imported structure saved")
    shot(page, "23_after_import")
    page.click("#homeList .row >> text=Shopping list"); page.wait_for_timeout(300)
    shot(page, "24_imported_note")
    page.click("#backBtn"); page.wait_for_timeout(200)
    # second import: all duplicates
    page.click("#settingsBtn"); page.wait_for_timeout(200)
    page.click("#importRow"); page.wait_for_timeout(200)
    page.click(".sheet-actions .btn"); page.wait_for_timeout(400)
    check(page.text_content(".dialog h3") == "Nothing to import", "re-import detects duplicates")
    shot(page, "25_duplicates")
    b.close()
print("\nERRORS:" if errors else "\nALL PASSED", *errors, sep="\n")
sys.exit(1 if errors else 0)
