import json, sys, pathlib
from playwright.sync_api import sync_playwright
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from run_ui_test import MOCK, URL, OUT, pin, shot

errors = []
def check(c, msg):
    print(("PASS " if c else "FAIL ") + msg)
    if not c: errors.append(msg)

OLD = {"v": 1, "notes": [{"id": "a1", "icon": "🛒", "title": "Shopping list", "html": "<div>milk</div>", "created": 1700000000000, "updated": 1700000000000, "fav": True}]}
LEGACY = "window.__legacy = true; VaultBridge._preset(%s, '482915');" % json.dumps(json.dumps(OLD))

def dots(page): return page.evaluate("document.querySelectorAll('#dots i').length")

with sync_playwright() as p:
    b = p.chromium.launch()
    def new_page(extra=""):
        pg = b.new_context(viewport={"width": 412, "height": 860}, device_scale_factor=2, has_touch=True, is_mobile=True).new_page()
        pg.on("pageerror", lambda e: errors.append("JS error: " + str(e)))
        pg.add_init_script(MOCK + extra)
        return pg

    # ---------------- 1. upgrade from a v1.2 vault (6-digit PIN)
    page = new_page(LEGACY)
    page.goto(URL); page.wait_for_timeout(400)
    check(page.text_content("#lockTitle") == "Enter PIN" and dots(page) == 6, "old vault: unlock screen asks for 6 digits")
    pin(page, "482915"); page.wait_for_timeout(300)
    check(page.text_content("#lockTitle") == "Security upgrade" and dots(page) == 10, "after unlocking, a 10-digit upgrade is required")
    check(page.is_hidden("#padCancel") or page.get_attribute("#padCancel", "disabled") is not None, "upgrade can't be skipped")
    shot(page, "50_upgrade")
    # leaving the app mid-upgrade locks it; the old PIN still works afterwards
    page.evaluate("__appHidden()"); page.wait_for_timeout(200)
    check(page.text_content("#lockTitle") == "Enter PIN" and dots(page) == 6, "leaving mid-upgrade locks; old PIN still needed")
    pin(page, "482915"); page.wait_for_timeout(300)
    pin(page, "5550001112"); pin(page, "5550001113"); page.wait_for_timeout(300)
    check("didn't match" in page.text_content("#lockMsg"), "mismatched new PINs rejected")
    pin(page, "5550001112"); pin(page, "5550001112"); page.wait_for_timeout(500)
    check(page.is_visible("#home") and page.locator("#homeList .row-title", has_text="Shopping list").count() >= 1, "notes open after the upgrade")
    check(page.is_visible(".dialog") and "Argon2id" in page.text_content(".dialog"), "upgrade confirmation shown")
    shot(page, "51_upgrade_done")
    check(page.evaluate("VaultBridge._pin()") == "5550001112", "new PIN saved")
    page.click(".dialog .btn.primary")
    page.evaluate("__appHidden()"); page.wait_for_timeout(200)
    check(dots(page) == 10, "from now on the lock screen asks for 10 digits")
    pin(page, "5550001112"); page.wait_for_timeout(300)
    check(page.is_visible("#home") and not page.is_visible(".dialog"), "unlocks with the new PIN, no further upgrade")
    page.click("#settingsBtn"); page.wait_for_timeout(300)

    # ---------------- 2. transfer from this phone
    page.click("#transferRow"); page.wait_for_timeout(250)
    check(page.is_visible("#transfer") and "iPhone" in page.text_content("#xferBody"), "transfer intro explains requirements and iPhone limit")
    shot(page, "52_transfer_intro")
    page.click("#xferBody .btn.primary"); page.wait_for_timeout(200)
    check(page.text_content("#lockTitle") == "Enter your PIN" and dots(page) == 10, "PIN asked again before transferring")
    pin(page, "1112223334"); page.wait_for_timeout(300)
    check("Incorrect" in page.text_content("#lockMsg"), "wrong PIN refused")
    pin(page, "5550001112"); page.wait_for_timeout(500)
    check(page.is_visible("#transfer") and "Transfer file ready" in page.text_content("#xferBody") and page.evaluate("window.__xferMode") is True, "transfer file ready; app allows a few minutes in USB settings")
    shot(page, "53_transfer_connect")
    page.evaluate("window.__usbResults = ['no_device', 'ok']")
    page.click("#xferBody .btn.primary"); page.wait_for_timeout(60)
    check("Copying" in page.text_content("#xferBody"), "shows progress while copying")
    page.wait_for_timeout(400)
    check("No phone found" in page.text_content("#xferBody .box.err"), "clear instructions when no phone is found")
    shot(page, "54_transfer_error")
    page.click("#xferBody .btn.primary"); page.wait_for_timeout(500)
    check("Copied to the other phone" in page.text_content("#xferBody") and "Restore from another phone" in page.text_content("#xferBody"), "success screen tells you what to do on the other phone")
    shot(page, "55_transfer_done")
    page.click("#xferBody .btn.primary"); page.wait_for_timeout(250)
    check(page.is_visible("#settings") and page.evaluate("window.__ended") >= 1 and page.evaluate("window.__xferMode") is False, "Done cleans up the transfer file")
    # save-to-folder fallback
    page.click("#transferRow"); page.click("#xferBody .btn.primary"); pin(page, "5550001112"); page.wait_for_timeout(500)
    page.click("#xferBody .btn.secondary"); page.wait_for_timeout(400)
    check("Transfer files saved" in page.text_content("#xferBody"), "save-to-folder fallback")
    check(page.evaluate("__back()") and page.is_visible("#settings"), "back button leaves the transfer and cleans up")
    xfer = page.evaluate("window.__xfer")

    # ---------------- 3. restore on a brand-new phone
    page2 = new_page("window.__restoreFrom = %s;" % json.dumps(xfer))
    page2.goto(URL); page2.wait_for_timeout(400)
    check(page2.text_content("#lockTitle") == "Create a PIN" and dots(page2) == 10 and page2.is_visible("#restoreBtn"), "new phone: setup offers Restore from another phone")
    shot(page2, "56_new_phone")
    page2.click("#restoreBtn"); page2.wait_for_timeout(200)
    check(page2.text_content("#lockTitle") == "Restore from another phone" and "transfer" in page2.text_content("#lockSub"), "asks for the PIN of the other phone")
    shot(page2, "57_restore_pin")
    pin(page2, "0000000000"); page2.wait_for_timeout(300)
    check("Incorrect PIN" in page2.text_content("#lockMsg"), "wrong PIN can't restore")
    pin(page2, "5550001112"); page2.wait_for_timeout(500)
    check(page2.is_visible("#home") and page2.locator("#homeList .row-title", has_text="Shopping list").count() >= 1, "restored notes appear")
    check("deleted" in page2.text_content(".dialog"), "tells you the transfer file was deleted")
    shot(page2, "58_restored")
    page2.click(".dialog .btn.primary")
    page2.evaluate("__appHidden()"); page2.wait_for_timeout(200)
    pin(page2, "5550001112"); page2.wait_for_timeout(300)
    check(page2.is_visible("#home"), "new phone unlocks with the same PIN")
    # wrong file chosen
    page3 = new_page("window.__pickResult = {ok:false, error:'not_transfer', name:'holiday.jpg'};")
    page3.goto(URL); page3.wait_for_timeout(400)
    page3.click("#restoreBtn"); page3.wait_for_timeout(200)
    check("isn’t a Private Notes transfer file" in page3.text_content(".toast") and page3.text_content("#lockTitle") == "Create a PIN", "picking the wrong file is explained")
    b.close()
print("\nERRORS:" if errors else "\nALL PASSED", *errors, sep="\n")
sys.exit(1 if errors else 0)
