# threathunt-detections

Detection rules kept as code. Each rule is written once in Sigma, tested against sample events, and built into a Splunk app by CI.

```
rules/*.yml  ->  lint  ->  test against fixtures  ->  convert to SPL  ->  Splunk app
```

## Rules

| Rule | ATT&CK | Data source | Level |
|---|---|---|---|
| PowerShell encoded command with suspicious options | T1059.001, T1027.010 | Sysmon 1 | high |
| LSASS dump through comsvcs.dll | T1003.001 | Sysmon 1 | critical |
| Scheduled task from a user writable path or remote mshta | T1053.005, T1218.005 | Sysmon 1 | medium |
| Office application starting a shell or script host | T1566.001, T1204.002 | Sysmon 1 | high |
| Volume shadow copy deletion | T1490 | Sysmon 1 | high |
| File download through certutil | T1105 | Sysmon 1 | high |
| Security event log cleared | T1070.001 | Security 1102 | high |
| Password spraying from one source | T1110.003 | Security 4625 | high |
| CloudTrail logging stopped or trail deleted | T1562.008 | CloudTrail | high |

## Run it

Needs Python 3.11 or newer.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python dac.py lint
pytest -q
python dac.py show rules/windows/process_creation/lsass_dump_comsvcs.yml
python dac.py build
```

`build/threathunt_detections/` is a Splunk app. `build/attack_layer.json` opens in ATT&CK Navigator.

## How a rule is tested

Every rule has a file in `tests/fixtures/` with the same name. Each case has one of three expectations:

- `alert`: an attack the rule must catch
- `no_alert`: normal activity it must ignore
- `known_gap`: an attack it misses today. When a change closes the gap, the test fails and asks for the case to become `alert`.

The tests convert the Sigma rule to SQL and run it on the events in an in-memory SQLite database. All `no_alert` events also run against every other rule.

## Check against real attack logs

The fixtures are synthetic. As a second check, the Windows rules were run over [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES): 278 files, 37,364 events.

| Rule | Files with a hit |
|---|---|
| Security event log cleared | 24 |
| Scheduled task from a user writable path or remote mshta | 4 |
| PowerShell encoded command | 1 |
| LSASS dump through comsvcs.dll | 1 |
| Office application starting a shell | 1 |
| Volume shadow copy deletion | 1 |
| File download through certutil | 1 |
| Password spraying | 0 (the set has only one 4625 event) |

The first run missed a scheduled task that runs `mshta.exe` with a URL. The rule now covers it. A task that downloads a script through PowerShell is still missed and is recorded as a `known_gap`.

These samples are mostly attack activity, so they say little about the false positive rate in a real environment.

```bash
pip install evtx
git clone --depth 1 https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES ../evtx-samples
python dac.py evtx ../evtx-samples
```

## Deploying to Splunk

1. Set the `dac_index` macro to your own indexes. It defaults to `index=*`.
2. Check the source names. The searches expect XML events (`XmlWinEventLog:...`), which the field names in the rules depend on.
3. Copy the app to `$SPLUNK_HOME/etc/apps/` and restart Splunk.

Rules with status `experimental` ship disabled. Changing the status to `test` or `stable` in a pull request turns the search on at the next build.

## Limits

- CI checks rule logic through SQLite, not Splunk. All 9 searches were run by hand on Splunk Enterprise 10.9.0.3 against the fixture events and matched ([steps and results](docs/splunk-check/README.md)). The built app and its schedules have not been installed or tested.
- Password spraying uses fixed 10 minute buckets in Splunk (`bin span=10m`) but a sliding window in the tests. A spray split across two buckets can pass the tests and still be missed in Splunk.
- There is no baseline from a production environment, so thresholds and filters are starting points.
