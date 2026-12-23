# Checking the rules in Splunk

The test suite runs the rules through SQLite. This check runs the generated SPL in Splunk itself, using the same test cases as events. The event files are a snapshot of `tests/fixtures/`.

Result on Splunk Enterprise 10.9.0.3 (2026-12-22): all 9 searches returned the expected cases, with no false positives.

## 1. Set up

1. Install the Splunk Enterprise trial (macOS, 60 days): https://www.splunk.com/en_us/download/splunk-enterprise.html
2. In Splunk Web, go to Apps > Find More Apps, install these two add-ons, then restart Splunk:
   - Splunk Add-on for Microsoft Windows
   - Splunk Add-on for Sysmon

   They extract the fields the rules use (CommandLine, Image, LogonType) from the XML. Without them the Windows searches return nothing.

## 2. Load the test events

Run this from the repo root, once. Loading a file twice doubles its results. Change the first line if Splunk is installed somewhere else.

```bash
SPLUNK=/Applications/Splunk/bin/splunk
$SPLUNK add index dac_test
$SPLUNK add oneshot "$PWD/docs/splunk-check/sysmon.xml" -index dac_test -sourcetype XmlWinEventLog -rename-source "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
$SPLUNK add oneshot "$PWD/docs/splunk-check/security.xml" -index dac_test -sourcetype XmlWinEventLog -rename-source "XmlWinEventLog:Security"
$SPLUNK add oneshot "$PWD/docs/splunk-check/cloudtrail.json" -index dac_test -sourcetype aws:cloudtrail
```

## 3. Check the fields first

Set the time range to All time for every search.

```
index=dac_test | stats count by source sourcetype
```

Expected: 39 Sysmon events, 123 Security events and 5 CloudTrail events.

```
index=dac_test source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" | table Computer EventCode Image OriginalFileName CommandLine
```

EventCode, Image and CommandLine should have values. If they are empty, the add-on is not working; fix that before going on. OriginalFileName is empty for some events because those test cases do not set it.

## 4. Run each rule

For Windows rules, Computer holds the name of the test case. For CloudTrail, caseId does. Each search should return exactly the `alert` cases listed. A `no_alert` case in the results is a false positive.

### cloudtrail_logging_disabled

```
index=dac_test sourcetype="aws:cloudtrail" eventSource="cloudtrail.amazonaws.com" (eventName IN ("StopLogging", "DeleteTrail")) NOT errorCode="*" | table caseId eventName
```

Expected: 2 events: `cloudtrail_logging_disabled-01-alert`, `cloudtrail_logging_disabled-02-alert`

### lsass_dump_comsvcs

```
index=dac_test source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 (Image="*\\rundll32.exe" OR OriginalFileName="RUNDLL32.EXE") CommandLine="*comsvcs*" (CommandLine IN ("*MiniDump*", "*#24*", "*#+24*")) | table Computer CommandLine
```

Expected: 2 events: `lsass_dump_comsvcs-01-alert`, `lsass_dump_comsvcs-02-alert`

### office_spawns_script_host

```
index=dac_test source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 (ParentImage IN ("*\\winword.exe", "*\\excel.exe", "*\\powerpnt.exe", "*\\outlook.exe")) (Image IN ("*\\cmd.exe", "*\\powershell.exe", "*\\pwsh.exe", "*\\wscript.exe", "*\\cscript.exe", "*\\mshta.exe", "*\\regsvr32.exe", "*\\rundll32.exe")) | table Computer CommandLine
```

Expected: 2 events: `office_spawns_script_host-01-alert`, `office_spawns_script_host-02-alert`

### powershell_encoded_command

```
index=dac_test source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 (Image IN ("*\\powershell.exe", "*\\pwsh.exe") OR OriginalFileName IN ("PowerShell.EXE", "pwsh.dll")) (CommandLine IN ("* -e *", "* -ec *", "* -en *", "* -enc *", "* -enco *", "* -encod *", "* -encode*")) (CommandLine IN ("* -w hidden*", "* -windowstyle hidden*", "* -nop*", "* -ep bypass*", "* -executionpolicy bypass*")) | table Computer CommandLine
```

Expected: 3 events: `powershell_encoded_command-01-alert`, `powershell_encoded_command-02-alert`, `powershell_encoded_command-03-alert`

### schtasks_user_writable_path

```
index=dac_test source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 (Image="*\\schtasks.exe" OR OriginalFileName="schtasks.exe") CommandLine="*/create*" ((CommandLine="*mshta*" CommandLine="*://*") OR ((CommandLine IN ("*\\AppData\\*", "*\\Users\\Public\\*", "*\\Windows\\Temp\\*", "*%TEMP%*", "*%APPDATA%*")) NOT CommandLine="*\\AppData\\Local\\Microsoft\\OneDrive\\OneDriveStandaloneUpdater.exe*")) | table Computer CommandLine
```

Expected: 4 events: `schtasks_user_writable_path-01-alert`, `schtasks_user_writable_path-02-alert`, `schtasks_user_writable_path-07-alert`, `schtasks_user_writable_path-08-alert`

### shadow_copy_deletion

```
index=dac_test source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 ((Image="*\\vssadmin.exe" CommandLine="*delete*" CommandLine="*shadows*") OR (Image="*\\wmic.exe" CommandLine="*shadowcopy*" CommandLine="*delete*")) | table Computer CommandLine
```

Expected: 2 events: `shadow_copy_deletion-01-alert`, `shadow_copy_deletion-02-alert`

### password_spraying

```
index=dac_test source="XmlWinEventLog:Security" EventCode=4625 LogonType=3 NOT (IpAddress IN ("-", "127.0.0.1", "::1")) | rex "SystemTime='(?<t>[^.']+)" | eval _time=strptime(t, "%Y-%m-%dT%H:%M:%S") | bin _time span=10m | stats dc(TargetUserName) as value_count by _time IpAddress | search value_count >= 10
```

Expected: 2 rows, with `value_count` 12 and 10.

The `rex` and `eval` steps are not part of the rule. When these files were loaded with `add oneshot`, Splunk did not read the event time and set `_time` to the file's modification time. Every logon then fell into one 10 minute bucket, and the rule returned a single row with 21 accounts. The two steps set `_time` from the event itself. The other rules do not use time, so they were not affected.

### security_log_cleared

```
index=dac_test source="XmlWinEventLog:Security" EventCode=1102 | table Computer CommandLine
```

Expected: 1 event: `security_log_cleared-01-alert`

### certutil_download

```
index=dac_test source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 (Image="*\\certutil.exe" OR OriginalFileName="CertUtil.exe") (CommandLine IN ("*urlcache*", "*verifyctl*")) CommandLine="*http*://*" | table Computer CommandLine
```

Expected: 3 events: `certutil_download-01-alert`, `certutil_download-02-alert`, `certutil_download-03-alert`

## 5. If a result does not match

Remove conditions from the search one at a time, starting from the end. The condition whose removal brings the result back points to the field that is wrong. Write down the cause and the fix.
