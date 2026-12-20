import json, sys, re, pathlib
from playwright.sync_api import sync_playwright
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from run_ui_test import MOCK, URL, OUT, pin, shot

EXTRA = r"""
(function(){ const b = window.VaultBridge;
  b.pickImages = () => {
    const c = document.createElement('canvas'); c.width = 400; c.height = 240;
    const g = c.getContext('2d'); const gr = g.createLinearGradient(0,0,400,240); gr.addColorStop(0,'#7cb6ff'); gr.addColorStop(1,'#f5b301');
    g.fillStyle = gr; g.fillRect(0,0,400,240); g.fillStyle = '#fff'; g.font = 'bold 40px sans-serif'; g.fillText('Photo', 140, 135);
    const data = c.toDataURL('image/png'); const id = 'a1b2c3d4e5f60718';
    window.__imgs[id] = data;
    setTimeout(() => window.__imagesAdded(JSON.stringify([{id, pw: 400, ph: 240, size: data.length, data}]), 0), 50);
  };
})();"""
errors = []
def check(c, msg):
    print(("PASS " if c else "FAIL ") + msg)
    if not c: errors.append(msg)

def editor_html(page): return page.evaluate("ED.serialize()")

with sync_playwright() as p:
    b = p.chromium.launch()
    page = b.new_context(viewport={"width": 412, "height": 860}, device_scale_factor=2, has_touch=True, is_mobile=True).new_page()
    page.on("pageerror", lambda e: errors.append("JS error: " + str(e)))
    page.add_init_script(MOCK + EXTRA)
    page.goto(URL); page.wait_for_timeout(300)

    # ---- compatibility with data saved by the previous version
    old = {"v": 1, "notes": [{"id": "abc", "icon": "🛒", "title": "Old note", "html": "<div>kept</div>", "created": 1700000000000, "updated": 1700000000001, "fav": True}]}
    norm = page.evaluate("d => normalizeData(d)", old)
    check(norm["notes"][0]["title"] == "Old note" and norm["notes"][0]["html"] == "<div>kept</div>" and norm["notes"][0]["fav"] and norm["notes"][0]["created"] == 1700000000000
          and norm["folders"] == [] and norm["prefs"]["sort"] == "edited" and norm["notes"][0]["folder"] == "", "v1.1 data loads unchanged")

    pin(page, "1234567890"); pin(page, "1234567890"); page.wait_for_timeout(400)

    # ---- folders
    page.click("#homeList .row.add"); page.wait_for_timeout(200)
    page.fill(".dialog input", "Work"); page.click(".dialog .btn.primary"); page.wait_for_timeout(300)
    check(page.locator("#homeList .row-title", has_text="Work").count() == 1, "folder created")

    page.click("#fab"); page.wait_for_timeout(250)
    page.keyboard.type("Meeting"); page.keyboard.press("Enter")
    page.keyboard.type("We agreed the budget for the garden project. Budget is tight.")
    page.click("#moreBtn"); page.wait_for_timeout(200)
    page.click(".sh-item >> text=Move to…"); page.wait_for_timeout(200)
    page.click(".sh-item >> text=Work"); page.wait_for_timeout(300)
    check(page.text_content("#crumb") == "Work / Meeting", "page moved into folder (crumb)")
    page.click("#backBtn"); page.wait_for_timeout(300)
    check("1 page" in page.text_content("#homeList"), "folder shows page count")
    page.click("#homeList .row >> text=Work"); page.wait_for_timeout(300)
    check(page.text_content("#homeTitle") == "Work" and page.locator("#homeList .row-title", has_text="Meeting").count() == 1, "folder view lists its page")
    shot(page, "30_folder")
    check(page.evaluate("__back()") and page.text_content("#homeTitle") == "Private Notes", "back leaves folder")

    # ---- tables
    page.click("#fab"); page.wait_for_timeout(250)
    page.keyboard.type("Plans"); page.keyboard.press("Enter")
    page.keyboard.type("Intro line")
    page.click("#toolbar .tool[aria-label='Add table']"); page.wait_for_timeout(150)
    page.keyboard.type("Name")
    check(page.evaluate("document.querySelector('#toolbar').classList.contains('in-table')"), "table tools appear inside table")
    page.click("#toolbar .tool[aria-label='row+']"); page.click("#toolbar .tool[aria-label='col+']")
    rows = page.evaluate("document.querySelectorAll('#editor table tr').length"); cols = page.evaluate("document.querySelector('#editor table tr').children.length")
    check(rows == 4 and cols == 4, "add row & column (%dx%d)" % (rows, cols))
    page.click("#editor table tr:nth-child(2) td:nth-child(1)"); page.keyboard.type("Alice")
    page.keyboard.press("Enter"); page.keyboard.type("line2")
    check(page.evaluate("document.querySelectorAll('#editor table tr').length") == 4 and "Alice<br>line2" in page.inner_html("#editor table"), "Enter in a cell adds a line, not a row")
    page.click("#editor table tr:nth-child(2) td:nth-child(4)")
    page.click("#toolbar .tool[aria-label='col-']")
    check(page.evaluate("document.querySelector('#editor table tr').children.length") == 3, "delete column")
    shot(page, "31_table")

    # ---- colours & highlight
    page.click("#editor > div:first-child", click_count=3)
    page.click("#toolbar .tool[aria-label='Colour']"); page.wait_for_timeout(100)
    check(page.is_visible("#colorPanel"), "colour panel opens")
    shot(page, "32_colours")
    page.click("#colorPanel button[aria-label='red text']")
    page.click("#colorPanel button[aria-label='yellow highlight']")
    html = editor_html(page)
    check('data-c="red"' in html and 'data-bg="yellow"' in html and "<font" not in html and "style=" not in html, "text coloured & highlighted (theme-aware)")
    page.click("#colorPanel button[aria-label='default text']")
    check('data-c="red"' not in editor_html(page) and 'data-bg="yellow"' in editor_html(page), "colour removed, highlight kept")
    page.click("#colorPanel button[aria-label='red text']")

    # ---- images
    page.click("#editor > div:first-child"); page.keyboard.press("End")
    page.click("#toolbar .tool[aria-label='Add image']"); page.wait_for_timeout(300)
    check(page.locator("#editor .img img").count() == 1 and page.evaluate("document.querySelector('#editor .img img').src.startsWith('data:image/png')"), "image inserted and shown")
    page.click("#editor .img img"); page.wait_for_timeout(200)
    check(page.is_visible("#imgbar"), "tapping image shows size controls")
    shot(page, "33_image_selected")
    page.click(".ib-btns button[data-w='50']")
    check(page.get_attribute("#editor .img", "data-w") == "50", "resize to medium")
    page.evaluate("document.querySelector('#imgRange').value = 35; document.querySelector('#imgRange').dispatchEvent(new Event('input'))")
    check(page.get_attribute("#editor .img", "data-w") == "35" and page.evaluate("document.querySelector('#editor .img img').style.width") == "35%", "slider resizes")
    page.click("#imgDone")
    html = editor_html(page)
    check('data-img="a1b2c3d4e5f60718"' in html and "src=" not in html and "base64" not in html, "saved page stores image reference only")
    page.click("#backBtn"); page.wait_for_timeout(300)
    page.evaluate("S.imgCache.clear()")
    page.click("#homeList .row >> text=Plans"); page.wait_for_timeout(400)
    check(page.evaluate("(document.querySelector('#editor .img img')||{}).src||''").startswith("data:image/png"), "image reloads from encrypted store")
    shot(page, "34_page_with_everything")

    # ---- export
    page.click("#moreBtn"); page.wait_for_timeout(150); page.click(".sh-item >> text=Export…"); page.wait_for_timeout(150)
    shot(page, "35_export_menu")
    page.click(".sh-item >> text=Word (.docx)"); page.wait_for_timeout(300)
    ex = page.evaluate("window.__exports[window.__exports.length-1]")
    types = [bl["type"] for bl in ex["files"][0]["doc"]["blocks"]]
    check(ex["format"] == "docx" and ex["files"][0]["name"] == "Plans.docx" and "table" in types and "img" in types, "Word export model: %s" % types)
    runs = ex["files"][0]["doc"]["blocks"][0]["runs"]
    check(any(r.get("c") == "#D44C47" and r.get("bg") == "#FBF3DB" for r in runs), "colours carried into Word export")
    check("Saved" in page.text_content(".toast"), "export confirmation shown")
    json.dump(ex, open(pathlib.Path(__file__).parent / "export_fixture.json", "w"), ensure_ascii=False)
    page.click("#moreBtn"); page.wait_for_timeout(150); page.click(".sh-item >> text=Export…"); page.wait_for_timeout(150)
    page.click(".sh-item >> text=Text (.txt)"); page.wait_for_timeout(300)
    txt = page.evaluate("window.__exports[window.__exports.length-1]")["files"][0]["text"]
    print(txt)
    check(txt.startswith("Plans\n") and "Name |" in txt and "[Image]" in txt, "text export")
    page.click("#moreBtn"); page.wait_for_timeout(150); page.click(".sh-item >> text=Export…"); page.wait_for_timeout(150)
    page.click(".sh-item >> text=PDF"); page.wait_for_timeout(500)
    pr = page.evaluate("window.__prints[window.__prints.length-1]")
    check('<img src="data:image/png' in pr["html"] and "<table>" in pr["html"], "PDF export page includes image and table")
    open(OUT / "export_preview.html", "w").write(pr["html"])
    page.click("#backBtn"); page.wait_for_timeout(300)

    # ---- sort
    for t, s in [("Alpha", "a"), ("Zulu", "z" * 400)]:
        page.click("#fab"); page.wait_for_timeout(200); page.keyboard.type(t); page.keyboard.press("Enter"); page.keyboard.type(s); page.click("#backBtn"); page.wait_for_timeout(250)
    def private_titles():
        return page.evaluate("""() => { const labels = [...document.querySelectorAll('#homeList .label')]; const priv = labels.find(l => l.textContent === 'Private');
            const out = []; let el = priv.parentElement.nextElementSibling; while (el) { if (el.classList.contains('row')) out.push(el.querySelector('.row-title').textContent); el = el.nextElementSibling; } return out; }""")
    page.click(".sortbtn"); page.wait_for_timeout(150); shot(page, "36_sort_menu"); page.click(".sh-item >> text=Alphabetical (A–Z)"); page.wait_for_timeout(200)
    t = private_titles(); check(t == sorted(t, key=str.lower), "alphabetical sort %s" % t)
    page.click(".sortbtn"); page.click(".sh-item >> text=Size (largest first)"); page.wait_for_timeout(200)
    t = private_titles(); check(t[0] == "Plans", "size sort puts the page with an image first %s" % t)
    page.click(".sortbtn"); page.click(".sh-item >> text=Oldest first"); page.wait_for_timeout(200)
    t = private_titles(); check(t[0] == "Welcome" and t[-1] == "Zulu", "oldest first %s" % t)
    page.click(".sortbtn"); page.click(".sh-item >> text=Newest first"); page.wait_for_timeout(200)
    check(private_titles()[0] == "Zulu", "newest first")
    page.wait_for_timeout(800)
    check(json.loads(page.evaluate("VaultBridge._store()"))["prefs"]["sort"] == "newest", "sort choice saved")
    shot(page, "37_home")

    # ---- search inside all pages, including folders
    page.click("#searchBtn"); page.keyboard.type("budget garden"); page.wait_for_timeout(200)
    check(page.locator("#homeList .row").count() == 1 and page.locator("#homeList mark").count() >= 2, "multi-word search finds text inside a folder page")
    check("Work" in page.text_content("#homeList .row-meta") and "matches" in page.text_content("#homeList .row-meta"), "result shows folder & match count")
    shot(page, "38_search")
    page.click("#homeList .row"); page.wait_for_timeout(300)
    check(page.evaluate("CSS.highlights.has('search') && CSS.highlights.get('search').size >= 3"), "matches highlighted inside the page")
    shot(page, "39_search_open")
    page.click("#backBtn"); page.wait_for_timeout(200); page.click("#searchClose")

    # ---- activity log & settings
    page.evaluate("__appHidden()"); page.wait_for_timeout(200); pin(page, "0000000000"); pin(page, "1234567890"); page.wait_for_timeout(400)
    page.click("#settingsBtn"); page.wait_for_timeout(300)
    check("Samsung SM-S918B" in page.text_content("#statDevice") and page.text_content("#statImages").startswith("1 ·"), "settings show device and images")
    shot(page, "40_settings")
    page.click("#logRow"); page.wait_for_timeout(300)
    check(page.locator(".log-item").count() >= 2 and "Unlocked" in page.text_content(".sheet") and "Wrong PIN" in page.text_content(".sheet"), "activity log lists access and wrong PIN")
    shot(page, "41_log")
    page.keyboard.press("Escape"); page.evaluate("closeAllOverlays()")
    page.click("#themeSeg button[data-t=dark]"); page.click("#setBack"); page.wait_for_timeout(200)
    page.click("#homeList .row >> text=Plans"); page.wait_for_timeout(400)
    shot(page, "42_page_dark")

    # ---- delete folder keeps its pages
    page.click("#backBtn"); page.wait_for_timeout(200)
    page.click("#homeList .row >> text=Work >> .. >> .. >> .row-more"); page.wait_for_timeout(200)
    page.click(".sh-item >> text=Delete folder"); page.click(".dialog .btn.danger"); page.wait_for_timeout(300)
    data = json.loads(page.evaluate("VaultBridge._store()"))
    m = [n for n in data["notes"] if n["title"] == "Meeting"][0]
    check(data["folders"] == [] and m["folder"] == "", "deleting a folder keeps its pages")
    check(page.evaluate("window.__gc") is not None, "image clean-up only runs after a good unlock")
    b.close()
print("\nERRORS:" if errors else "\nALL PASSED", *errors, sep="\n")
sys.exit(1 if errors else 0)
