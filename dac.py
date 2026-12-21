"""Detection-as-code tooling: lint, test and build Sigma rules.

    python dac.py lint            check rule metadata and fixtures
    python dac.py show RULE.yml   print the SPL for one rule
    python dac.py build           write the Splunk app and ATT&CK layer to build/
    python dac.py evtx DIR        run the rules over a folder of .evtx files
"""

import argparse
import configparser
import json
import re
import sqlite3
import sys
from collections import Counter
from pathlib import Path

import yaml
from sigma.backends.splunk import SplunkBackend
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.pipelines.splunk import splunk_windows_pipeline
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.processing.pipeline import ProcessingPipeline

ROOT = Path(__file__).resolve().parent
RULES = ROOT / "rules"
FIXTURES = ROOT / "tests" / "fixtures"
BUILD = ROOT / "build"
APP = "threathunt_detections"

REQUIRED = ("title", "id", "status", "description", "references", "author",
            "date", "tags", "falsepositives", "level")
SEVERITY = {"informational": 2, "low": 2, "medium": 3, "high": 4, "critical": 5}
# Only reviewed rules are switched on in Splunk. New rules ship disabled.
ENABLED_STATUS = {"test", "stable"}


# --- loading and conversion -------------------------------------------------

def rule_files():
    return sorted(RULES.rglob("*.yml"))


def load(path):
    return SigmaCollection.from_yaml(Path(path).read_text(encoding="utf-8"))


def alert_rule(path):
    """The rule in a file that raises the alert: the correlation if there is one."""
    rules = load(path).rules
    return next((r for r in rules if isinstance(r, SigmaCorrelationRule)), rules[0])


def to_spl(path):
    pipeline = sysmon_pipeline() + splunk_windows_pipeline()
    for name in ("splunk_aws.yml", "splunk_xml_windows.yml"):
        text = (ROOT / "pipelines" / name).read_text(encoding="utf-8")
        pipeline += ProcessingPipeline.from_yaml(text)
    queries = SplunkBackend(pipeline).convert(load(path))
    if len(queries) != 1:
        raise ValueError(f"{path}: expected 1 query, got {len(queries)}")
    return " ".join(queries[0].split())


def to_sql(path):
    queries = sqliteBackend(sysmon_pipeline()).convert(load(path))
    if len(queries) != 1:
        raise ValueError(f"{path}: expected 1 query, got {len(queries)}")
    return queries[0]


# --- running rules against events -------------------------------------------

def rule_fields(path):
    """Every field name a rule file refers to."""
    found = set()

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                found.add(str(key).split("|")[0])
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    for doc in yaml.safe_load_all(Path(path).read_text(encoding="utf-8")):
        walk({k: v for k, v in doc.get("detection", {}).items() if k != "condition"})
        correlation = doc.get("correlation", {})
        found.update(correlation.get("group-by", []))
        condition = correlation.get("condition", {})
        if "field" in condition:
            found.add(condition["field"])
    return found


def event_db(events, paths):
    """Load events into an in-memory table. NOCASE matches Splunk's behaviour."""
    columns = {"timestamp", "EventID"}
    for path in paths:
        columns |= rule_fields(path)
    columns = sorted(columns)
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE logs (%s)" % ", ".join(f'"{c}" COLLATE NOCASE' for c in columns))
    db.executemany(
        "INSERT INTO logs VALUES (%s)" % ", ".join("?" * len(columns)),
        ([event.get(c) for c in columns] for event in events),
    )
    return db


def run_rule(path, events):
    """Return the number of rows (alerts) a rule produces for these events."""
    return len(event_db(events, [path]).execute(to_sql(path)).fetchall())


def fixture_path(path):
    return FIXTURES / f"{Path(path).stem}.yml"


def expand(case):
    """A case holds `events`, or a `repeat` block that generates numbered events."""
    events = list(case.get("events", []))
    repeat = case.get("repeat")
    if repeat:
        for i in range(repeat["count"]):
            total = repeat.get("start_second", 0) + i * repeat["every_seconds"]
            stamp = f"2026-12-21 10:{total // 60:02d}:{total % 60:02d}"
            event = {k: v.format(i=i) if isinstance(v, str) else v
                     for k, v in repeat["event"].items()}
            events.append({"timestamp": stamp, **event})
    return events


# --- lint -------------------------------------------------------------------

def lint():
    errors, ids = [], Counter()
    for path in rule_files():
        name = path.relative_to(ROOT)
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            missing = [f for f in REQUIRED if not doc.get(f)]
            if missing:
                errors.append(f"{name}: missing {', '.join(missing)}")
            ids[str(doc.get("id"))] += 1
            tags = doc.get("tags") or []
            if not any(re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t) for t in tags):
                errors.append(f"{name}: needs an ATT&CK technique tag")
        if not fixture_path(path).exists():
            errors.append(f"{name}: no fixture at {fixture_path(path).relative_to(ROOT)}")
            continue
        cases = yaml.safe_load(fixture_path(path).read_text(encoding="utf-8"))["cases"]
        kinds = {c["expect"] for c in cases}
        for kind in ("alert", "no_alert"):
            if kind not in kinds:
                errors.append(f"{name}: fixture needs at least one '{kind}' case")
        try:
            to_spl(path)
        except Exception as exc:  # report every broken rule, not just the first
            errors.append(f"{name}: does not convert to SPL: {exc}")
    errors += [f"duplicate rule id {i}" for i, n in ids.items() if n > 1]
    return errors


# --- build ------------------------------------------------------------------

def saved_search(path):
    rule = alert_rule(path)
    correlated = isinstance(rule, SigmaCorrelationRule)
    enabled = rule.status.name.lower() in ENABLED_STATUS
    # Search five to ten minutes back so late events are not missed. The
    # correlation runs on whole 10 minute buckets to line up with `bin span=10m`.
    cron, earliest, latest = (("*/10 * * * *", "-20m@m", "-10m@m") if correlated
                              else ("*/5 * * * *", "-10m@m", "-5m@m"))
    techniques = sorted(t.name.upper() for t in rule.tags if re.match(r"t\d", t.name))
    return f"DAC - {rule.title}", {
        "description": f"{rule.description} [{', '.join(techniques)}] rule_id={rule.id}",
        "search": f"`dac_index` {to_spl(path)}",
        "disabled": "0" if enabled else "1",
        "enableSched": "1",
        "cron_schedule": cron,
        "dispatch.earliest_time": earliest,
        "dispatch.latest_time": latest,
        "counttype": "number of events",
        "relation": "greater than",
        "quantity": "0",
        "alert.track": "1",
        "alert.severity": str(SEVERITY[rule.level.name.lower()]),
    }


def write_conf(path, sections):
    conf = configparser.RawConfigParser()
    conf.optionxform = str
    conf.read_dict(sections)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        conf.write(handle)


def build():
    searches = dict(saved_search(p) for p in rule_files())
    default = BUILD / APP / "default"
    write_conf(default / "savedsearches.conf", searches)
    write_conf(default / "macros.conf", {"dac_index": {"definition": "index=*"}})
    write_conf(default / "app.conf", {
        "install": {"is_configured": "0"},
        "ui": {"is_visible": "0", "label": "ThreatHunt Detections"},
        "launcher": {"author": "Lillian Ting", "version": "0.1.0",
                     "description": "Sigma detections built from source control"},
    })
    scores = Counter(t.name.upper() for p in rule_files() for t in alert_rule(p).tags
                     if re.match(r"t\d", t.name))
    layer = {
        "name": "ThreatHunt Detections", "domain": "enterprise-attack",
        "versions": {"layer": "4.5"},
        "techniques": [{"techniqueID": t, "score": n} for t, n in sorted(scores.items())],
    }
    (BUILD / "attack_layer.json").write_text(json.dumps(layer, indent=2), encoding="utf-8")
    return searches


# --- real event logs --------------------------------------------------------

def read_evtx(path):
    """Flatten Windows events to the field names the rules use."""
    from evtx import PyEvtxParser  # optional: pip install evtx

    for record in PyEvtxParser(str(path)).records_json():
        event = json.loads(record["data"])["Event"]
        system = event["System"]
        event_id = system["EventID"]
        if isinstance(event_id, dict):
            event_id = event_id["#text"]
        yield {**(event.get("EventData") or {}),
               "EventID": event_id,
               "Channel": system.get("Channel"),
               "timestamp": record["timestamp"].replace(" UTC", "")}


def scan_evtx(folder):
    """Return ({rule: Counter(file -> alerts)}, files read, events read, unreadable files)."""
    paths = [p for p in rule_files() if "windows" in p.parts]
    hits, files, total, bad = {p.stem: Counter() for p in paths}, 0, 0, []
    for file in sorted(Path(folder).rglob("*.evtx")):
        try:
            events = list(read_evtx(file))
        except Exception as exc:
            bad.append(f"{file.name}: {exc}")
            continue
        files, total = files + 1, total + len(events)
        for path in paths:
            channel = "Security" if "security" in path.parts else "Microsoft-Windows-Sysmon/Operational"
            subset = [e for e in events if e["Channel"] == channel]
            count = run_rule(path, subset) if subset else 0
            if count:
                hits[path.stem][str(file.relative_to(folder))] = count
    return hits, files, total, bad


# --- command line -----------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("lint")
    commands.add_parser("build")
    commands.add_parser("show").add_argument("rule")
    commands.add_parser("evtx").add_argument("folder")
    args = parser.parse_args()

    if args.command == "lint":
        errors = lint()
        print("\n".join(errors) or f"{len(rule_files())} rule files OK")
        sys.exit(bool(errors))
    if args.command == "show":
        print(to_spl(args.rule))
    if args.command == "build":
        searches = build()
        off = sum(s["disabled"] == "1" for s in searches.values())
        print(f"Built {len(searches)} searches ({off} disabled) in {BUILD}")
    if args.command == "evtx":
        hits, files, total, bad = scan_evtx(args.folder)
        print(f"{files} files, {total} events, {len(bad)} unreadable")
        for rule, found in hits.items():
            print(f"\n{rule}: {len(found)} files")
            for name, count in found.items():
                print(f"  {count:4d}  {name}")


if __name__ == "__main__":
    main()
