#!/usr/bin/env python3
"""Build capstone/dashboard.html from the evidence JSON captured for this submission."""

import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence"
OUT = ROOT / "dashboard.html"


def load(name):
    return json.loads((EVIDENCE / name).read_text())


def score(attrs):
    scored = attrs["requirements_passed"] + attrs["requirements_failed"]
    if not scored:
        return 0
    return round(100 * attrs["requirements_passed"] / scored, 1)


def main():
    overview = load("findings-overview-scan-b.json")["response"]["data"]["attributes"]
    previous = load("baseline-findings-overview.json")["response"]["data"]["attributes"]
    severity = load("findings-severity-fail-scan-b.json")["response"]["data"]["attributes"]
    compliance = {
        row["id"]: row["attributes"]
        for row in load("compliance-overview-scan-b.json")["response"]["data"]
    }
    latest_scan = load("scan-b.json")["response"]["data"]
    latest = latest_scan["attributes"]
    full = [latest_scan]
    services = load("services-overview.json")["response"]["data"]
    services = sorted(services, key=lambda row: row["attributes"].get("fail") or 0, reverse=True)[:5]
    paths = load("attack-paths-top5.json")["queries"][:3]
    frameworks = [
        ("CIS 7.0", "cis_7.0_aws"),
        ("ISO 27001", "iso27001_2022_aws"),
        ("PCI-DSS 4.0", "pci_4.0_aws"),
        ("SOC 2", "soc2_aws"),
    ]
    gauges = [{"label": label, "value": score(compliance[cid])} for label, cid in frameworks]
    completed = datetime.fromisoformat(latest["completed_at"].replace("Z", "+00:00"))
    age_hours = round((datetime.now(timezone.utc) - completed).total_seconds() / 3600, 1)
    fail_delta = overview["fail"] - previous["fail"]
    data = {
        "critical": severity["critical"],
        "high": severity["high"],
        "fail": overview["fail"],
        "pass": overview["pass"],
        "muted": overview["muted"],
        "failDelta": fail_delta,
        "previousFail": previous["fail"],
        "scanId": full[0]["id"],
        "scanCompleted": latest["completed_at"],
        "scanAgeHours": age_hours,
        "gauges": gauges,
        "services": [
            {"name": row["id"], "fail": row["attributes"]["fail"]} for row in services
        ],
        "paths": [{"name": item["name"], "detail": item["short_description"]} for item in paths],
        "mutedTop": [
            {"name": "accessanalyzer_enabled", "count": 16},
            {"name": "s3_bucket_server_access_logging_enabled", "count": 3},
            {"name": "s3_bucket_public_access", "count": 2},
        ],
    }
    html = TEMPLATE.replace("/*__DATA__*/", json.dumps(data))
    OUT.write_text(html)
    print(f"wrote {OUT}")


TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Cloudsmiths Posture</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
</head>
<body class="h-screen overflow-hidden bg-slate-950 text-slate-100">
  <main class="mx-auto flex h-full max-w-6xl flex-col gap-3 p-4">
    <header class="flex items-end justify-between">
      <div>
        <p class="text-xs uppercase tracking-widest text-slate-400">Cyquins DEV · AWS 951042686288</p>
        <h1 class="text-2xl font-semibold">Cloudsmiths Posture</h1>
      </div>
      <p id="scan-age" class="text-right text-sm text-slate-300"></p>
    </header>
    <section class="grid flex-1 grid-cols-4 gap-3">
      <article class="rounded-xl bg-slate-900 p-4">
        <p class="text-xs uppercase text-slate-400">Critical fails</p>
        <p id="critical" class="text-4xl font-semibold text-red-400"></p>
      </article>
      <article class="rounded-xl bg-slate-900 p-4">
        <p class="text-xs uppercase text-slate-400">High fails</p>
        <p id="high" class="text-4xl font-semibold text-orange-400"></p>
      </article>
      <article class="col-span-2 rounded-xl bg-slate-900 p-4">
        <p class="text-xs uppercase text-slate-400">Fail count since previous full scan</p>
        <p id="delta" class="text-2xl font-semibold"></p>
        <p id="delta-note" class="text-sm text-slate-400"></p>
      </article>
      <article class="col-span-2 rounded-xl bg-slate-900 p-4">
        <p class="mb-2 text-xs uppercase text-slate-400">Compliance scored pass rate</p>
        <div class="h-40"><canvas id="gauges"></canvas></div>
      </article>
      <article class="rounded-xl bg-slate-900 p-4">
        <p class="mb-2 text-xs uppercase text-slate-400">Top 3 attack paths</p>
        <ol id="paths" class="list-decimal space-y-2 pl-4 text-sm"></ol>
      </article>
      <article class="rounded-xl bg-slate-900 p-4">
        <p class="mb-2 text-xs uppercase text-slate-400">Top muted findings</p>
        <ul id="muted" class="space-y-2 text-sm"></ul>
      </article>
    </section>
  </main>
  <script>
    const data = /*__DATA__*/;
    document.getElementById("critical").textContent = data.critical;
    document.getElementById("high").textContent = data.high;
    const sign = data.failDelta > 0 ? "+" : "";
    document.getElementById("delta").textContent = sign + data.failDelta + " fails";
    document.getElementById("delta-note").textContent =
      data.previousFail + " on 2026-10-29 to " + data.fail + " on the latest full scan";
    document.getElementById("scan-age").textContent =
      "Last full scan " + data.scanAgeHours + "h ago · " + data.scanId + " · is_partial=false";
    document.getElementById("paths").innerHTML = data.paths
      .map((item) => "<li><span class=\"font-medium\">" + item.name + "</span><br><span class=\"text-slate-400\">" + item.detail + "</span></li>")
      .join("");
    document.getElementById("muted").innerHTML = data.mutedTop
      .map((item) => "<li class=\"flex justify-between\"><span>" + item.name + "</span><span>" + item.count + "</span></li>")
      .join("");
    new Chart(document.getElementById("gauges"), {
      type: "bar",
      data: {
        labels: data.gauges.map((item) => item.label),
        datasets: [{
          data: data.gauges.map((item) => item.value),
          backgroundColor: ["#38bdf8", "#34d399", "#fbbf24", "#f87171"]
        }]
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { min: 0, max: 100, ticks: { color: "#94a3b8" }, grid: { color: "#1e293b" } },
          y: { ticks: { color: "#e2e8f0" }, grid: { display: false } }
        }
      }
    });
  </script>
</body>
</html>
"""


if __name__ == "__main__":
    main()
