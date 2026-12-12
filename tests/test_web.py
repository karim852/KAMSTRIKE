"""Dashboard API tests, including the controls that keep it from being a liability."""

import json
import threading
import urllib.error
import urllib.request

import pytest

from kamstrike.web.server import serve


@pytest.fixture(scope="module")
def dashboard(tmp_path_factory):
    results = tmp_path_factory.mktemp("results")
    # a finished report on disk, so listing and fetching have something to return
    scan_dir = results / "20250101-000000-aaaaaa"
    scan_dir.mkdir()
    (scan_dir / "report.json").write_text(json.dumps({
        "tool": "kamstrike",
        "run": {"operator": "tester", "targets": ["10.0.0.1"], "target_count": 1},
        "started_at": 1, "finished_at": 2, "duration_sec": 1,
        "stats": {"findings_total": 1, "by_severity": {"critical": 1}},
        "devices": [{"host": "10.0.0.1", "vendor": "Dahua", "findings": []},
                    {"host": "198.51.100.7", "vendor": "Hikvision", "open_ports": [80],
                     "max_severity": "high", "findings": [{"title": "x"}],
                     "intel": {"latitude": 48.85, "longitude": 2.35, "country": "France",
                               "location": "Paris, France"}}],
    }))
    (scan_dir / "report.md").write_text("# report\n")
    server, token = serve(host="127.0.0.1", port=0, results_dir=results, token="tok-for-tests")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}", token
    server.shutdown()
    server.server_close()


def get(base, path, token=None):
    req = urllib.request.Request(base + path)
    if token:
        req.add_header("X-KAMSTRIKE-Token", token)
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.status, resp.read()


def post(base, path, payload, token=None):
    req = urllib.request.Request(
        base + path, data=json.dumps(payload).encode(), method="POST",
        headers={"Content-Type": "application/json"},
    )
    if token:
        req.add_header("X-KAMSTRIKE-Token", token)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def test_dashboard_page_is_served(dashboard):
    base, _ = dashboard
    status, body = get(base, "/")
    assert status == 200
    text = body.decode()
    assert "KAM" in text and "<script" in text
    assert "http" not in text.split("<script")[0].replace("http-equiv", ""), \
        "the page must not load anything off-host"


def test_meta_reports_capabilities(dashboard):
    base, _ = dashboard
    _, body = get(base, "/api/meta")
    meta = json.loads(body)
    assert meta["counts"]["vendors"] > 20
    assert meta["counts"]["kb_entries"] > 20
    assert set(meta["profiles"]) == {"quick", "standard", "full", "wide"}
    assert meta["templates"]["count"] >= 20


def test_reference_endpoints(dashboard):
    base, _ = dashboard
    for path, check in (
        ("/api/kb", lambda d: any(e["id"] == "hikvision-auth-bypass" for e in d)),
        ("/api/vendors", lambda d: any(v["name"] == "Dahua" for v in d)),
        ("/api/checks", lambda d: any(c["id"] == "default_credentials" for c in d)),
    ):
        status, body = get(base, path)
        assert status == 200
        assert check(json.loads(body)), path


def test_scan_listing_and_report(dashboard):
    base, _ = dashboard
    _, body = get(base, "/api/scans")
    scans = json.loads(body)
    assert scans and scans[0]["id"] == "20250101-000000-aaaaaa"
    assert scans[0]["state"] == "complete"
    _, body = get(base, "/api/scans/20250101-000000-aaaaaa")
    assert json.loads(body)["devices"][0]["vendor"] == "Dahua"


def test_report_file_download(dashboard):
    base, _ = dashboard
    status, body = get(base, "/api/scans/20250101-000000-aaaaaa/report.md")
    assert status == 200 and body.startswith(b"# report")


def test_unknown_routes_404(dashboard):
    base, _ = dashboard
    for path in ("/api/nope", "/api/scans/20250101-000000-aaaaaa/nope"):
        with pytest.raises(urllib.error.HTTPError) as exc:
            get(base, path)
        assert exc.value.code == 404


def test_launching_requires_the_token(dashboard):
    """The token protects the machine running the dashboard from everyone else on it."""
    base, _ = dashboard
    status, body = post(base, "/api/scans", {"targets": ["127.0.0.1"]})
    assert status == 403
    assert "token" in body["error"]


def test_bad_token_rejected(dashboard):
    base, _ = dashboard
    status, _ = post(base, "/api/scans", {"targets": ["127.0.0.1"]}, "wrong")
    assert status == 403


def test_empty_targets_rejected(dashboard):
    base, token = dashboard
    status, body = post(base, "/api/scans", {"targets": []}, token)
    assert status == 400
    assert body["kind"] == "input"


def test_bad_target_spec_rejected(dashboard):
    base, token = dashboard
    status, body = post(base, "/api/scans", {"targets": ["not a target!!"]}, token)
    assert status == 400
    assert body["kind"] == "input"


@pytest.mark.parametrize("bad", ["..%2f..%2fetc", "..", "%2e%2e"])
def test_path_traversal_is_refused(dashboard, bad):
    base, _ = dashboard
    with pytest.raises(urllib.error.HTTPError) as exc:
        get(base, f"/api/scans/{bad}/report.md")
    assert exc.value.code in (400, 404)


def test_scan_runs_through_the_api(dashboard, mock_camera):
    base, token = dashboard
    status, body = post(base, "/api/scans", {
        "targets": ["127.0.0.1"], "label": "WEB-TEST",
        "ports": str(mock_camera.port), "templates": False, "screenshots": False,
        "login_discovery": False, "streams": False,
    }, token)
    assert status == 202
    scan_id = body["id"]

    import time

    for _ in range(80):
        _, raw = get(base, f"/api/scans/{scan_id}/status")
        state = json.loads(raw)["state"]
        if state != "running":
            break
        time.sleep(0.5)
    assert state == "complete", f"scan did not finish: {state}"

    _, raw = get(base, f"/api/scans/{scan_id}")
    report = json.loads(raw)
    assert report["run"]["label"] == "WEB-TEST"
    assert report["devices"][0]["vendor"] == "Hikvision"
    assert report["stats"]["findings_total"] >= 1


def test_brand_assets_are_served(dashboard):
    """The dashboard must render with no off-host requests: assets ship with the tool."""
    base, _ = dashboard
    for path, marker in (
        ("/brand.css", b"--accent"),
        ("/icon.svg", b"<svg"),
        ("/wordmark.svg", b"<svg"),
        ("/logo.svg", b"<svg"),
    ):
        status, body = get(base, path)
        assert status == 200 and marker in body, path


def test_exploit_catalogue(dashboard):
    base, _ = dashboard
    _, body = get(base, "/api/exploits")
    entries = json.loads(body)
    assert len(entries) > 20
    by_id = {e["id"]: e for e in entries}

    hik = by_id["hikvision-auth-bypass"]
    assert hik["check"] == "hikvision_auth_bypass"
    assert hik["check_description"]
    assert all(t["bundled"] for t in hik["templates"])
    assert hik["verification"] == "built-in check plus template"

    rce = by_id["hikvision-webdav-rce"]
    assert rce["intrusive"] is True
    assert "--exploit" in rce["verification"]

    advisory = by_id["dahua-onvif-replay"]
    assert advisory["advisory"] is True
    assert "advisory" in advisory["verification"]


def test_exploit_catalogue_marks_in_the_wild(dashboard):
    base, _ = dashboard
    _, body = get(base, "/api/exploits")
    entries = json.loads(body)
    assert any(e["wild"] for e in entries)
    for entry in entries:
        assert entry["severity"] in ("info", "low", "medium", "high", "critical")
        assert entry["remediation"], entry["id"]


def test_overview_sums_scans_on_disk(dashboard):
    base, _ = dashboard
    status, body = get(base, "/api/overview")
    assert status == 200
    data = json.loads(body)
    # other tests in this module may have finished a scan of their own by now
    assert data["scans"] >= 1
    assert data["by_severity"]["critical"] >= 1
    assert "20250101-000000-aaaaaa" in {h["id"] for h in data["history"]}
    assert set(data["rates"]) == {"identification", "evidence"}


def test_summarise_reports_rates_and_groups():
    from kamstrike.web.server import summarise_reports

    report = {
        "duration_sec": 10,
        "stats": {"hosts_scanned": 4, "hosts_responding": 2, "devices_identified": 1,
                  "findings_total": 4, "findings_confirmed": 3,
                  "by_severity": {"critical": 2, "high": 2}},
        "devices": [{"host": "10.0.0.1", "vendor": "Hikvision", "open_ports": [80],
                     "findings": [{"source": "template", "cve": ["CVE-2017-7921"]},
                                  {"source": "default-credentials"},
                                  {"source": "hikvision-auth-bypass", "cve": ["CVE-2017-7921"]},
                                  {"source": "rtsp-no-auth"}]}],
    }
    data = summarise_reports([report, report])
    assert data["scans"] == 2
    assert data["rates"] == {"identification": 0.5, "evidence": 0.75}
    assert data["speed"]["median_sec_per_host"] == 2.5
    groups = {s["name"]: s["count"] for s in data["sources"]}
    assert groups == {"Templates": 2, "Default credentials": 2, "Vendor checks": 2,
                      "Media exposure": 2}
    assert data["top_cves"][0] == {"name": "CVE-2017-7921", "count": 4}
    assert data["vendors"][0] == {"name": "Hikvision", "count": 2}


def test_empty_overview_has_no_rates():
    from kamstrike.web.server import summarise_reports

    data = summarise_reports([])
    assert data["scans"] == 0
    assert data["rates"] == {"identification": None, "evidence": None}
    assert data["speed"]["median_scan_sec"] is None


def test_classic_page_and_bundle_paths(dashboard):
    base, _ = dashboard
    status, body = get(base, "/classic")
    assert status == 200 and b"<script" in body
    for path in ("/app/../server.py", "/app/%2e%2e/server.py", "/app/nope.js"):
        with pytest.raises(urllib.error.HTTPError) as exc:
            get(base, path)
        assert exc.value.code in (400, 404)


def test_map_lists_only_geolocated_devices(dashboard):
    base, _ = dashboard
    _, body = get(base, "/api/map")
    points = json.loads(body)
    hosts = {p["host"] for p in points}
    assert "198.51.100.7" in hosts and "10.0.0.1" not in hosts
    point = next(p for p in points if p["host"] == "198.51.100.7")
    assert point["lat"] == 48.85 and point["max_severity"] == "high" and point["findings"] == 1


def test_built_dashboard_loads_nothing_off_host(dashboard):
    """The React bundle is served from the package; its page, styles and fonts stay on-host."""
    import re

    base, _ = dashboard
    _, body = get(base, "/")
    page = body.decode()
    assert 'id="root"' in page, "the prebuilt React dashboard should be served at /"
    refs = re.findall(r'(?:src|href)="([^"]+)"', page)
    assert refs and all(r.startswith("/") for r in refs), refs
    for ref in refs:
        status, asset = get(base, ref)
        assert status == 200, ref
        if ref.endswith(".css"):
            urls = re.findall(r"url\(([^)]+)\)", asset.decode())
            assert all(not u.strip("'\"").startswith(("http:", "https:", "//")) for u in urls)
