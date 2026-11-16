"""Offline image acceptance: commands/modules and a local blank browser page."""

import importlib.metadata
import json
import shutil
import subprocess


def main():
    results = {}
    for name, flag in (("nmap", "--version"), ("dalfox", "--version"), ("bbot", "--version")):
        binary = shutil.which(name)
        if not binary:
            raise RuntimeError(f"required capability missing: {name}")
        output = subprocess.run([binary, flag], capture_output=True, text=True, timeout=30)
        if output.returncode:
            raise RuntimeError(f"{name} version check failed ({output.returncode}): {output.stdout}\n{output.stderr}")
        results[name] = output.stdout.splitlines()[:2]
    results["playwright"] = importlib.metadata.version("playwright")
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        page = browser.new_page()
        page.set_content("<title>DEADFALL offline browser check</title>")
        assert page.title() == "DEADFALL offline browser check"
        browser.close()
    results["chromium"] = "local page rendered; no target requests"
    print(json.dumps(results))


if __name__ == "__main__":
    main()
