"""Render the Go functional smoke report as an instrument-panel dashboard and
record a data-driven walkthrough video (current release report).

Every number, check row and terminal line comes from
``artifacts/go-functional-report.json`` produced by ``scripts/go_functional_smoke.py``.
No test result is hardcoded here.
"""
from __future__ import annotations

import argparse
import html
import json
import shutil
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REPORT = ROOT / "artifacts" / "go-functional-report.json"
DEFAULT_HTML = ROOT / "artifacts" / "go-functional-dashboard.html"
DEFAULT_VIDEO = ROOT / "artifacts" / "video" / "hos-ls-go-rewrite-functional-tests.webm"
DEFAULT_POSTER = ROOT / "artifacts" / "video" / "hos-ls-go-rewrite-poster.png"


def esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def render_html(report: dict[str, Any]) -> str:
    checks = report.get("checks", [])
    passed = int(report.get("passed", 0))
    failed = int(report.get("failed", 0))
    total = len(checks)
    version = esc(report.get("version", "unknown"))
    release_code = esc(report.get("release_code") or "unknown")
    commit = esc(report.get("commit", "unknown"))
    generated = esc(report.get("generated_at", ""))
    schema = esc(report.get("schema_version", "1"))
    status_word = "PASS" if failed == 0 and total > 0 else "FAIL"
    passed_names = [check.get("name", "") for check in checks if check.get("status") == "passed"]
    coverage = " · ".join(passed_names) if passed_names else "no checks recorded"

    rows = []
    terminal = []
    for index, check in enumerate(checks, 1):
        name = esc(check.get("name", "unnamed"))
        status = check.get("status", "unknown")
        detail = esc(check.get("detail", ""))
        duration = int(check.get("duration_ms", 0) or 0)
        css = {"passed": "pass", "failed": "fail"}.get(status, "unknown")
        label = {"passed": "PASSED", "failed": "FAILED"}.get(status, status.upper())
        evidence = esc(json.dumps(check, ensure_ascii=False, indent=2))
        rows.append(
            f"""
            <article class="check {css}" id="check-{index}" data-status="{esc(status)}">
              <div class="check-line">
                <span class="index">{index:02d}</span>
                <span class="name">{name}</span>
                <span class="time">{duration} ms</span>
                <span class="status">{label}</span>
                <button class="toggle" type="button" aria-expanded="false"
                        aria-controls="detail-{index}">detail</button>
              </div>
              <p class="detail">{detail}</p>
              <pre class="raw" id="detail-{index}" hidden>{evidence}</pre>
            </article>
            """
        )
        terminal.append(
            f'<div class="{css}"><span class="t-mark">[{label}]</span> '
            f'{name} <span class="t-dim">— {detail}</span></div>'
        )

    rows_html = "\n".join(rows)
    terminal_html = "\n".join(terminal)
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HOS-LS Go · {version}</title>
<style>
  :root {{
    --paper: #eef4f0;
    --surface: #f8fbf8;
    --ink: #12282a;
    --muted: #55706d;
    --line: #b9cbc5;
    --signal: #b64a2d;
    --teal: #1d6a66;
    --blue: #2b5c8a;
    --amber: #c59235;
    --mono: "Cascadia Mono", "Consolas", "SFMono-Regular", monospace;
    --display: "Bahnschrift SemiBold", "Aptos Display", "Trebuchet MS", sans-serif;
    --body: "Georgia", "Songti SC", serif;
  }}
  * {{ box-sizing: border-box; }}
  html {{ background: var(--paper); }}
  body {{ margin: 0; color: var(--ink); font-family: var(--body); }}
  .shell {{ display: grid; grid-template-columns: minmax(160px, 19vw) 1fr; min-height: 100vh; }}
  .rail {{
    background: var(--teal); color: var(--paper); padding: 34px 26px;
    display: flex; flex-direction: column; justify-content: space-between;
    border-right: 3px solid var(--ink);
  }}
  .rail .mark {{ font-family: var(--display); font-size: clamp(42px, 7vw, 112px); line-height: .82; letter-spacing: -0.05em; }}
  .rail .mark small {{ display: block; font-family: var(--mono); font-size: 11px; letter-spacing: .08em; margin-top: 16px; }}
  .rail .meta {{ font-family: var(--mono); font-size: 11px; line-height: 1.8; color: #c3dfd8; }}
  main {{ padding: 30px 40px 38px; max-width: 1280px; }}
  .topline {{ display: flex; justify-content: space-between; align-items: baseline; border-bottom: 1px solid var(--line); padding-bottom: 12px; font-family: var(--mono); font-size: 11px; color: var(--muted); }}
  .hero {{ display: grid; grid-template-columns: 1fr auto; gap: 28px; align-items: end; padding: 34px 0 24px; }}
  h1 {{ font-family: var(--display); font-weight: 700; font-size: clamp(42px, 6.2vw, 92px); line-height: .9; letter-spacing: -0.045em; margin: 0; }}
  .hero p {{ max-width: 62ch; font-size: 16px; line-height: 1.55; color: var(--muted); margin: 20px 0 0; }}
  .stamp {{
    border: 2px solid var(--signal); color: var(--signal); padding: 14px 18px;
    font-family: var(--mono); font-size: 12px; line-height: 1.5; text-align: right; transform: rotate(-2deg);
  }}
  .stamp strong {{ display: block; font-family: var(--display); font-size: 30px; letter-spacing: .02em; }}
  .ledger {{ display: grid; grid-template-columns: 1.3fr .7fr; gap: 18px; margin-top: 18px; }}
  .panel {{ background: var(--surface); border: 1px solid var(--line); padding: 20px 22px; }}
  .panel h2 {{ font-family: var(--display); font-size: 17px; letter-spacing: .02em; margin: 0 0 12px; }}
  .big {{ font-family: var(--display); font-size: clamp(48px, 6vw, 82px); line-height: .9; letter-spacing: -0.04em; }}
  .big span {{ color: var(--teal); }}
  .caption {{ font-family: var(--mono); font-size: 11px; color: var(--muted); margin-top: 10px; }}
  .bar {{ height: 12px; background: #d8e4df; border: 1px solid var(--ink); margin-top: 14px; display: flex; }}
  .bar i {{ display: block; height: 100%; background: var(--teal); }}
  .bar b {{ display: block; height: 100%; background: var(--signal); }}
  .scope {{ font-size: 14px; line-height: 1.6; color: var(--muted); }}
  .scope strong {{ color: var(--ink); }}
  .section-title {{ display: flex; justify-content: space-between; align-items: baseline; margin: 34px 0 12px; border-bottom: 2px solid var(--ink); padding-bottom: 8px; }}
  .section-title h2 {{ font-family: var(--display); font-size: 24px; margin: 0; letter-spacing: -0.01em; }}
  .section-title span {{ font-family: var(--mono); font-size: 11px; color: var(--muted); }}
  .checks {{ display: grid; gap: 10px; }}
  .check {{ background: var(--surface); border: 1px solid var(--line); border-left: 6px solid var(--teal); padding: 14px 18px 10px; }}
  .check.fail {{ border-left-color: var(--signal); }}
  .check-line {{ display: grid; grid-template-columns: 40px 1fr 80px 82px 70px; gap: 10px; align-items: baseline; font-family: var(--mono); font-size: 12px; }}
  .check .index {{ color: var(--muted); }}
  .check .name {{ font-family: var(--display); font-size: 21px; letter-spacing: -0.01em; }}
  .check .time {{ color: var(--muted); text-align: right; }}
  .check .status {{ font-weight: 700; color: var(--teal); }}
  .check.fail .status {{ color: var(--signal); }}
  .toggle {{ font-family: var(--mono); font-size: 11px; background: transparent; border: 1px solid var(--ink); color: var(--ink); padding: 5px 9px; cursor: pointer; }}
  .toggle:focus-visible {{ outline: 3px solid var(--blue); outline-offset: 2px; }}
  .detail {{ margin: 7px 0 0 50px; font-size: 14px; line-height: 1.5; color: var(--muted); }}
  .raw {{ margin: 12px 0 2px 50px; background: #e3ece7; border-left: 3px solid var(--amber); padding: 12px 14px; font-family: var(--mono); font-size: 11px; line-height: 1.5; white-space: pre-wrap; color: var(--ink); }}
  .terminal {{ margin-top: 34px; background: #12282a; color: #d6ebe4; padding: 18px 22px; font-family: var(--mono); font-size: 11px; line-height: 1.8; }}
  .terminal .prompt {{ color: var(--amber); }}
  .terminal .ok {{ color: #8fd2c1; }}
  .terminal .fail {{ color: #ff9d82; }}
  .t-dim {{ color: #8da9a2; }}
  .t-mark {{ display: inline-block; width: 78px; }}
  footer {{ margin-top: 16px; display: flex; justify-content: space-between; gap: 20px; font-family: var(--mono); font-size: 10px; color: var(--muted); }}
  @media (max-width: 900px) {{
    .shell {{ grid-template-columns: 1fr; }}
    .rail {{ min-height: auto; padding: 22px 22px 16px; flex-direction: row; align-items: end; gap: 18px; }}
    .rail .mark {{ font-size: 44px; }}
    main {{ padding: 22px; }}
    .hero, .ledger {{ grid-template-columns: 1fr; }}
    .stamp {{ justify-self: start; text-align: left; }}
    .check-line {{ grid-template-columns: 30px 1fr 70px 70px 60px; }}
    .detail, .raw {{ margin-left: 40px; }}
  }}
  @media (prefers-reduced-motion: reduce) {{
    * {{ scroll-behavior: auto !important; transition: none !important; animation: none !important; }}
  }}
</style>
</head>
<body>
<div class="shell">
  <aside class="rail">
    <div class="mark">GO<small>{release_code} / HARNESS-FIRST</small></div>
    <div class="meta">HOS-LS<br>{version}<br>commit {commit}<br>{generated}</div>
  </aside>
  <main>
    <div class="topline"><span>functional smoke / evidence ledger</span><span>schema {schema}</span></div>
    <header class="hero">
      <div>
        <h1>SECURITY<br>WITH A<br>PAPER TRAIL.</h1>
        <p>Go 重写后的 HOS-LS 以真实进程运行，逐项核对静态规则、报告、Harness、审计工作流、本地 mock AI、依赖扫描与 MCP stdio。下面的每一项数字都来自本次运行生成的报告。</p>
      </div>
      <div class="stamp"><strong>{status_word}</strong>{passed} / {total} checks<br>{failed} failed · {esc(commit)}</div>
    </header>
    <section class="ledger">
      <div class="panel">
        <h2>本次运行通过</h2>
        <div class="big">{passed}<span> / {total}</span></div>
        <div class="bar" aria-label="passed {passed} failed {failed}"><i style="width:{0 if total == 0 else passed * 100 / total:.2f}%"></i><b style="width:{0 if total == 0 else failed * 100 / total:.2f}%"></b></div>
        <div class="caption">checks passed / total · {failed} failed</div>
      </div>
      <div class="panel scope">
        <h2>覆盖范围</h2>
        <p><strong>{esc(coverage)}</strong></p>
        <p>本页只展示本次报告中的检查。AI 验证使用本地 OpenAI 兼容 mock provider；外部 Semgrep/Bandit/CodeQL 的真实二进制与 CodeQL 数据库不在本次 smoke 范围内。</p>
      </div>
    </section>
    <div class="section-title"><h2>逐项执行台账</h2><span>{total} checks · dynamic order from report</span></div>
    <section class="checks" aria-label="Go functional checks">
      {rows_html}
    </section>
    <section class="terminal" aria-label="terminal output">
      <div><span class="prompt">$</span> python3 scripts/go_functional_smoke.py</div>
      {terminal_html}
      <div><span class="prompt">summary</span> {passed}/{total} passed · {failed} failed</div>
    </section>
    <footer><span>HOS-LS Go rewrite · {esc(version)}</span><span>report: artifacts/go-functional-report.json</span></footer>
  </main>
</div>
<script>
  document.querySelectorAll('.toggle').forEach(function (button) {{
    button.addEventListener('click', function () {{
      var target = document.getElementById(button.getAttribute('aria-controls'));
      var expanded = button.getAttribute('aria-expanded') === 'true';
      button.setAttribute('aria-expanded', String(!expanded));
      target.hidden = expanded;
      button.textContent = expanded ? 'detail' : 'close';
    }});
  }});
</script>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", default=str(DEFAULT_REPORT))
    parser.add_argument("--html", default=str(DEFAULT_HTML))
    parser.add_argument("--video", default=str(DEFAULT_VIDEO))
    parser.add_argument("--poster", default=str(DEFAULT_POSTER))
    args = parser.parse_args()

    report_path = Path(args.report)
    if not report_path.exists():
        raise SystemExit(f"Go functional report not found: {report_path}; run scripts/go_functional_smoke.py first")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    html_path = Path(args.html)
    html_path.parent.mkdir(parents=True, exist_ok=True)
    html_path.write_text(render_html(report), encoding="utf-8")
    print(f"dashboard: {html_path}")

    from playwright.sync_api import sync_playwright

    video_path = Path(args.video)
    video_path.parent.mkdir(parents=True, exist_ok=True)
    raw_dir = video_path.parent / "_raw_go_recording"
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
        page.wait_for_timeout(2300)
        page.screenshot(path=str(poster_path), full_page=False)
        page.evaluate("window.scrollTo({top: 430, behavior: 'smooth'})")
        page.wait_for_timeout(1400)
        checks = report.get("checks", [])
        for index, check in enumerate(checks, 1):
            row = page.locator(f"#check-{index}")
            row.scroll_into_view_if_needed()
            page.wait_for_timeout(280)
            toggle = row.locator(".toggle")
            toggle.click()
            page.wait_for_timeout(900)
            toggle.click()
            page.wait_for_timeout(180)
        # If the report has no checks, still scroll through the scope/terminal.
        page.evaluate("window.scrollTo({top: document.body.scrollHeight, behavior: 'smooth'})")
        page.wait_for_timeout(2200)
        context.close()
        browser.close()

    videos = sorted(raw_dir.glob("*.webm"), key=lambda item: item.stat().st_mtime)
    if not videos:
        raise SystemExit("Playwright did not produce a webm video")
    shutil.move(str(videos[-1]), str(video_path))
    shutil.rmtree(raw_dir, ignore_errors=True)
    print(f"video: {video_path} ({video_path.stat().st_size} bytes)")
    print(f"poster: {poster_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
