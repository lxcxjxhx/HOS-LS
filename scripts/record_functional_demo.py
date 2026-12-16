"""Render the functional test report as an HTML dashboard and record a demo video.

Requires the optional Playwright package and a local Chrome/Edge installation.
Run ``python scripts/functional_smoke.py`` first to produce
``artifacts/functional-report.json`` (and optionally run pytest with
``--junitxml=artifacts/pytest-junit.xml`` for full-suite evidence).
"""

from __future__ import annotations

import argparse
import html
import json
import shutil
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]


def _esc(value: Any) -> str:
    return html.escape(str(value or ""), quote=True)


def _render_html(report: Dict[str, Any]) -> str:
    checks = report.get("checks", [])
    summary = report.get("summary", {})
    full = report.get("full_suite") or {}
    full_tests = full.get("tests", "—")
    full_passed = full.get("passed", "—")
    full_skipped = full.get("skipped", "—")
    full_failed = full.get("failed", "—")

    rows: List[str] = []
    for index, check in enumerate(checks, 1):
        status = check.get("status", "unknown")
        status_label = {"passed": "PASS", "failed": "FAIL", "skipped": "SKIP"}.get(
            status, status.upper()
        )
        rows.append(
            f"""
            <article class="check" id="check-{_esc(check.get('id'))}" data-status="{_esc(status)}">
              <div class="check-row">
                <span class="check-index">{index:02d}</span>
                <div class="check-copy">
                  <span class="module">{_esc(check.get('module'))}</span>
                  <h3>{_esc(check.get('name'))}</h3>
                  <p>{_esc(check.get('detail'))}</p>
                </div>
                <span class="check-status { _esc(status) }">{status_label}</span>
                <span class="check-time">{int(check.get('duration_ms', 0))} ms</span>
                <button class="toggle" type="button" aria-expanded="false"
                        aria-controls="evidence-{_esc(check.get('id'))}">查看证据</button>
              </div>
              <pre class="evidence" id="evidence-{_esc(check.get('id'))}" hidden>{_esc(check.get('evidence'))}</pre>
            </article>
            """
        )

    checks_html = "\n".join(rows)
    generated = _esc(report.get("generated_at", ""))
    version = _esc(report.get("version", "unknown"))
    parts = [int(p) for p in str(report.get("version", "0.0.0")).split(".")[:3]] + [0, 0, 0]
    release_code = f"R{parts[0]:02d}F{parts[1]:02d}SP{parts[2]:02d}"
    commit = _esc(report.get("git_commit", "unknown"))
    passed = summary.get("passed", 0)
    total = summary.get("total", len(checks))
    failed = summary.get("failed", 0)
    skipped = summary.get("skipped", 0)
    duration_ms = summary.get("duration_ms", 0)
    stamp_text = "PASS" if failed == 0 else "FAIL"
    modules = list(dict.fromkeys(
        check.get("module", "") for check in checks if check.get("status") == "passed"
    ))
    modules_text = _esc("、".join(modules))
    status_labels = {"passed": "PASSED", "failed": "FAILED", "skipped": "SKIPPED"}
    terminal_lines = []
    for check in checks:
        status = check.get("status", "unknown")
        css = {"passed": "ok", "failed": "fail", "skipped": "warn"}.get(status, "warn")
        terminal_lines.append(
            f'<div class="{css}">[{_esc(status_labels.get(status, status.upper()))}] '
            f'{_esc(check.get("id"))} — {_esc(str(check.get("detail", ""))[:180])}</div>'
        )
    terminal_html = "\n".join(terminal_lines)
    skipped_checks = [check for check in checks if check.get("status") == "skipped"]
    if skipped_checks:
        scope_items = "".join(
            f"<li><b>{_esc(check.get('id'))}</b>：{_esc(check.get('detail'))}</li>"
            for check in skipped_checks
        )
    else:
        scope_items = "<li>本次运行的检查清单无跳过项；逐项结果与证据见左侧台账。</li>"
    scope_html = f"<ul>{scope_items}</ul>"

    return f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HOS-LS {version} — 功能模块实测记录</title>
<style>
  :root {{
    --paper: #e7ecec;
    --paper-deep: #d4dedf;
    --ink: #0f222c;
    --muted: #4f676f;
    --line: rgba(15, 34, 44, .16);
    --signal: #c63d2f;
    --teal: #0f6b67;
    --brass: #b38a2f;
    --white: #f8fbfa;
    --mono: "Cascadia Mono", "Consolas", "SFMono-Regular", monospace;
    --display: "Bahnschrift", "Aptos Display", "Trebuchet MS", sans-serif;
    --body: "Georgia", "Songti SC", serif;
  }}
  * {{ box-sizing: border-box; }}
  html {{ background: var(--paper); }}
  body {{
    margin: 0;
    color: var(--ink);
    font-family: var(--body);
    background:
      linear-gradient(90deg, transparent 0 249px, var(--line) 249px 250px, transparent 250px),
      repeating-linear-gradient(0deg, transparent 0 31px, rgba(15, 34, 44, .035) 31px 32px),
      var(--paper);
  }}
  .rail {{
    position: fixed;
    inset: 0 auto 0 0;
    width: 250px;
    background: var(--ink);
    color: var(--white);
    padding: 34px 24px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    z-index: 5;
  }}
  .brand-mark {{
    width: 48px; height: 48px;
    border: 2px solid var(--brass);
    display: grid; place-items: center;
    font-family: var(--mono); font-size: 14px; letter-spacing: .08em;
    color: var(--brass);
    transform: rotate(-4deg);
  }}
  .rail-title {{ font-family: var(--display); font-size: 30px; line-height: .95; margin: 22px 0 8px; letter-spacing: .01em; }}
  .rail-sub {{ font-family: var(--mono); font-size: 11px; line-height: 1.7; color: rgba(248,251,250,.62); }}
  .rail-meta {{ font-family: var(--mono); font-size: 11px; line-height: 1.9; color: rgba(248,251,250,.76); }}
  .rail-meta b {{ color: var(--brass); font-weight: 500; }}
  .rail-command {{
    font-family: var(--mono); font-size: 10px; color: rgba(248,251,250,.7);
    border-top: 1px solid rgba(248,251,250,.18); padding-top: 16px; word-break: break-all;
  }}
  .page {{ margin-left: 250px; padding: 40px 46px 70px; max-width: 1500px; }}
  .topline {{ display: flex; justify-content: space-between; align-items: baseline; font-family: var(--mono); font-size: 11px; color: var(--muted); letter-spacing: .02em; }}
  .topline strong {{ color: var(--signal); font-weight: 600; }}
  header.hero {{ border-bottom: 2px solid var(--ink); padding: 34px 0 26px; position: relative; }}
  .hero-grid {{ display: grid; grid-template-columns: 1fr auto; gap: 30px; align-items: end; }}
  h1 {{
    font-family: var(--display); font-weight: 700; font-size: clamp(52px, 6.5vw, 96px);
    line-height: .82; margin: 0; letter-spacing: -.025em;
  }}
  h1 span {{ display: block; color: var(--signal); }}
  .hero-note {{ margin: 22px 0 0; max-width: 600px; font-size: 17px; line-height: 1.55; color: var(--muted); }}
  .stamp {{
    border: 3px solid var(--teal); color: var(--teal);
    font-family: var(--display); font-weight: 700; font-size: 36px; line-height: .9;
    padding: 16px 20px; text-align: center; transform: rotate(-5deg);
    min-width: 148px; background: rgba(248,251,250,.3);
  }}
  .stamp small {{ display: block; font-family: var(--mono); font-size: 10px; letter-spacing: .1em; margin-top: 9px; }}
  .metrics {{ display: grid; grid-template-columns: repeat(4, 1fr); border-bottom: 1px solid var(--ink); }}
  .metric {{ padding: 24px 22px 20px; border-right: 1px solid var(--line); }}
  .metric:first-child {{ padding-left: 0; }}
  .metric:last-child {{ border-right: 0; }}
  .metric .num {{ display: block; font-family: var(--display); font-size: 54px; line-height: .9; letter-spacing: -.03em; }}
  .metric .label {{ display: block; margin-top: 9px; font-family: var(--mono); font-size: 11px; color: var(--muted); }}
  .metric.ok .num {{ color: var(--teal); }}
  .metric.alert .num {{ color: var(--signal); }}
  .section-head {{ display: flex; justify-content: space-between; align-items: baseline; margin: 34px 0 12px; }}
  .section-head h2 {{ font-family: var(--display); font-size: 22px; letter-spacing: .01em; margin: 0; }}
  .section-head span {{ font-family: var(--mono); font-size: 11px; color: var(--muted); }}
  .checks {{ border-top: 1px solid var(--ink); }}
  .check {{ border-bottom: 1px solid var(--line); }}
  .check-row {{ display: grid; grid-template-columns: 42px 1fr 74px 74px 92px; gap: 14px; align-items: center; padding: 16px 0; }}
  .check-index {{ font-family: var(--mono); color: var(--muted); font-size: 12px; }}
  .module {{ font-family: var(--mono); font-size: 10px; color: var(--teal); text-transform: uppercase; letter-spacing: .06em; }}
  .check-copy h3 {{ font-family: var(--display); font-size: 20px; margin: 3px 0 4px; font-weight: 600; }}
  .check-copy p {{ margin: 0; color: var(--muted); font-size: 13px; line-height: 1.4; }}
  .check-status {{ font-family: var(--mono); font-size: 11px; padding: 5px 8px; text-align: center; border: 1px solid currentColor; }}
  .check-status.passed {{ color: var(--teal); }}
  .check-status.failed {{ color: var(--signal); }}
  .check-status.skipped {{ color: var(--brass); }}
  .check-time {{ font-family: var(--mono); font-size: 11px; color: var(--muted); text-align: right; }}
  .toggle {{
    font-family: var(--mono); font-size: 11px; background: transparent; color: var(--ink);
    border: 1px solid var(--line); padding: 7px 8px; cursor: pointer;
  }}
  .toggle:hover, .toggle:focus-visible {{ background: var(--ink); color: var(--white); outline: 2px solid var(--brass); outline-offset: 2px; }}
  .evidence {{
    margin: 0 0 18px 56px; padding: 16px 18px; background: #10232b; color: #d8e8e7;
    border-left: 4px solid var(--brass); font-family: var(--mono); font-size: 11px;
    line-height: 1.6; white-space: pre-wrap; overflow: auto; max-height: 320px;
  }}
  .footer-grid {{ display: grid; grid-template-columns: 1.4fr 1fr; gap: 26px; margin-top: 36px; }}
  .terminal {{ background: var(--ink); color: #dbe9e8; padding: 20px 22px; font-family: var(--mono); font-size: 11px; line-height: 1.7; }}
  .terminal .prompt {{ color: var(--brass); }}
  .terminal .ok {{ color: #79c8b9; }}
  .terminal .warn {{ color: var(--brass); }}
  .terminal .fail {{ color: #ff7a66; }}
  .boundary {{ border-top: 1px solid var(--ink); padding-top: 14px; font-size: 13px; line-height: 1.65; color: var(--muted); }}
  .boundary h3 {{ font-family: var(--display); font-size: 18px; color: var(--ink); margin: 0 0 8px; }}
  .boundary ul {{ margin: 0; padding-left: 18px; }}
  @media (max-width: 1000px) {{
    .rail {{ position: static; width: auto; min-height: 0; }}
    body {{ background: var(--paper); }}
    .page {{ margin-left: 0; padding: 24px; }}
    .hero-grid, .footer-grid {{ grid-template-columns: 1fr; }}
    .metrics {{ grid-template-columns: repeat(2, 1fr); }}
    .check-row {{ grid-template-columns: 30px 1fr 64px; }}
    .check-time, .toggle {{ grid-column: 2; justify-self: start; }}
  }}
  @media (prefers-reduced-motion: reduce) {{ * {{ transition: none !important; animation: none !important; }} }}
</style>
</head>
<body>
<aside class="rail">
  <div>
    <div class="brand-mark">HOS</div>
    <div class="rail-title">Functional<br>Test<br>Record</div>
    <div class="rail-sub">HOS-LS Security Scanner<br>可选 Harness · 静态规则 · 供应链检查</div>
  </div>
  <div>
    <div class="rail-meta">
      <div>VERSION <b>v{version}</b></div>
      <div>COMMIT <b>{commit}</b></div>
      <div>RELEASE <b>{_esc(release_code)}</b></div>
      <div>RECORDED <b>{generated}</b></div>
    </div>
    <div class="rail-command">$ python scripts/functional_smoke.py<br>$ python -m pytest -q</div>
  </div>
</aside>
<main class="page">
  <div class="topline">
    <span>END-TO-END MODULE VERIFICATION / LOCAL FIXTURES</span>
    <span><strong>●</strong> LIVE RECORDED REPORT</span>
  </div>
  <header class="hero">
    <div class="hero-grid">
      <div>
        <h1>FUNCTIONAL<br>TEST<span>RECORD.</span></h1>
        <p class="hero-note">本次实际执行 {passed}/{total} 项检查，覆盖：{modules_text}。所有数字与证据均由本次运行生成的报告 JSON 渲染。</p>
      </div>
      <div class="stamp">{stamp_text}<small>{passed} / {total} CHECKS · {skipped} SKIP</small></div>
    </div>
  </header>
  <section class="metrics" aria-label="测试摘要">
    <div class="metric ok"><span class="num">{passed}/{total}</span><span class="label">FUNCTIONAL CHECKS</span></div>
    <div class="metric"><span class="num">{full_tests}</span><span class="label">PYTEST TOTAL</span></div>
    <div class="metric ok"><span class="num">{full_passed}</span><span class="label">PYTEST PASSED</span></div>
    <div class="metric alert"><span class="num">{failed}</span><span class="label">FUNCTIONAL FAILED</span></div>
  </section>
  <div class="section-head">
    <h2>逐模块检查台账</h2>
    <span>{duration_ms} ms · {full_failed} full failures · {full_skipped} full skipped · {skipped} check skips</span>
  </div>
  <section class="checks" aria-label="功能检查列表">
    {checks_html}
  </section>
  <section class="footer-grid">
    <div class="terminal">
      <div><span class="prompt">$</span> python scripts/functional_smoke.py</div>
      {terminal_html}
      <div style="margin-top:10px;color:#9db8b6">Summary: {passed}/{total} passed · {failed} failed · {skipped} skipped</div>
    </div>
    <div class="boundary">
      <h3>未执行项与数据边界</h3>
      {scope_html}
      <p style="margin-top:10px">全量 pytest 记录：{full_passed} 通过 / {full_skipped} 跳过 / {full_failed} 失败，共 {full_tests} 项。在线真实模型 API、CodeQL 外部工具链和真实远程硬件不在本次 smoke 脚本范围内。</p>
    </div>
  </section>
</main>
<script>
  document.querySelectorAll('.toggle').forEach(function (button) {{
    button.addEventListener('click', function () {{
      var target = document.getElementById(button.getAttribute('aria-controls'));
      var expanded = button.getAttribute('aria-expanded') === 'true';
      button.setAttribute('aria-expanded', String(!expanded));
      target.hidden = expanded;
      button.textContent = expanded ? '查看证据' : '收起证据';
      if (!expanded) {{ target.scrollIntoView({{behavior: 'smooth', block: 'nearest'}}); }}
    }});
  }});
</script>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", default=str(ROOT / "artifacts" / "functional-report.json"))
    parser.add_argument("--html", default=str(ROOT / "artifacts" / "functional-dashboard.html"))
    parser.add_argument("--video", default=str(ROOT / "artifacts" / "video" / "hos-ls-full-functional-tests.webm"))
    parser.add_argument("--poster", default=str(ROOT / "artifacts" / "video" / "hos-ls-full-functional-poster.png"))
    args = parser.parse_args()

    report_path = Path(args.report)
    if not report_path.exists():
        raise SystemExit(f"functional report not found: {report_path}; run scripts/functional_smoke.py first")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    html_path = Path(args.html)
    html_path.parent.mkdir(parents=True, exist_ok=True)
    html_path.write_text(_render_html(report), encoding="utf-8")
    print(f"dashboard: {html_path}")

    from playwright.sync_api import sync_playwright

    video_path = Path(args.video)
    video_path.parent.mkdir(parents=True, exist_ok=True)
    raw_dir = video_path.parent / "_raw_recording"
    if raw_dir.exists():
        shutil.rmtree(raw_dir)
    raw_dir.mkdir(parents=True, exist_ok=True)
    poster_path = Path(args.poster)
    poster_path.parent.mkdir(parents=True, exist_ok=True)

    with sync_playwright() as p:
        browser = None
        for channel in ("chrome", "msedge"):
            try:
                browser = p.chromium.launch(channel=channel, headless=True)
                break
            except Exception:
                continue
        if browser is None:
            raise SystemExit("no Chrome/Edge executable available for Playwright video recording")
        context = browser.new_context(
            viewport={"width": 1440, "height": 900},
            device_scale_factor=1,
            record_video_dir=str(raw_dir),
            record_video_size={"width": 1440, "height": 900},
        )
        page = context.new_page()
        page.goto(html_path.resolve().as_uri(), wait_until="load")
        page.wait_for_timeout(2400)
        page.screenshot(path=str(poster_path), full_page=False)
        page.evaluate("window.scrollTo({top: 520, behavior: 'smooth'})")
        page.wait_for_timeout(1600)
        # Drive the recorded walkthrough from the report itself, not a hardcoded
        # list: every passed check is opened once so the evidence shown is the
        # actual run output.
        for check in report.get("checks", []):
            if check.get("status") != "passed":
                continue
            check_id = check.get("id", "")
            row = page.locator(f"#check-{check_id}")
            row.scroll_into_view_if_needed()
            page.wait_for_timeout(350)
            toggle = row.locator(".toggle")
            toggle.click()
            page.wait_for_timeout(1150)
            toggle.click()
            page.wait_for_timeout(220)
        page.evaluate("window.scrollTo({top: document.body.scrollHeight, behavior: 'smooth'})")
        page.wait_for_timeout(2400)
        context.close()
        browser.close()

    videos = sorted(raw_dir.glob("*.webm"), key=lambda p: p.stat().st_mtime)
    if not videos:
        raise SystemExit("Playwright did not produce a webm video")
    shutil.move(str(videos[-1]), str(video_path))
    shutil.rmtree(raw_dir, ignore_errors=True)
    print(f"video: {video_path} ({video_path.stat().st_size} bytes)")
    print(f"poster: {poster_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
