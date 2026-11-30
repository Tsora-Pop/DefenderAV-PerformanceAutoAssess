# Defender AutoAssess

**Measure whether Microsoft Defender is really slowing a machine down, recommend antivirus exclusions only when the data justifies them, explain the risk in plain language, and prove afterwards whether performance actually got better.**

Two tools, one approach:

| Platform | Script | Built on |
|---|---|---|
| Windows | `Defender-AutoAssess.ps1` | `New-MpPerformanceRecording` + `Get-MpPerformanceReport` |
| macOS | `defender-autoassess-mac.sh` | Real-time protection statistics + `fs_usage` + `ps`/`top` (macOS has no performance recorder, so the script builds one) |

Both include a guided UI and a console mode, executive-level risk acceptance, before/after verification, rollback, and an audit log.

---

## Why this exists

Antivirus exclusions are often added on a hunch: "Defender is slow, exclude the build folder." That trades real protection for a performance gain nobody measured. These tools apply three rules:

1. **Only recommend an exclusion when it is needed.** Defender has to be using meaningful CPU, *and* one specific target has to be responsible for a meaningful share of the scanning. Being at the top of the scan list is not enough.
2. **Make the risk visible to the person approving it.** Every recommendation comes with a short business-risk statement written for executives, not engineers.
3. **Prove the result.** After the exclusion is applied, the same workload is measured again. The answer to *"Is performance better?"* is based on the **total CPU and memory of the whole machine**, not on Defender's own CPU. Any exclusion lowers Defender's CPU because it has less to scan, so that number proves nothing on its own.

---

## How it works

```
 1. Record     Sample total CPU/memory and the combined CPU/memory of ALL Defender
               processes every second, while capturing what Defender scanned.
 2. Analyze    Find the processes, folders, files and file types driving the scans.
 3. Gate       Recommend only if Defender CPU crossed the thresholds AND one target
               carries enough of the scan work.
 4. Rate       Attach a plain-language risk statement. High-risk targets are rated
               CRITICAL, but still shown.
 5. Narrow     Offer a lower-risk alternative where one exists (contextual on Windows,
               scoped file pattern on macOS).
 6. Approve    Risk acceptance, with a second explicit acceptance for CRITICAL items.
 7. Apply      Add the exclusions and confirm they actually took effect.
 8. Verify     Repeat the workload, measure again, answer "Is performance better?"
 9. Rollback   Offered automatically when the answer is NO.
10. Audit      Every step is written to a dated log.
```

### Gate 1: is Defender impactful enough?

The **combined** CPU of every Defender process must reach either threshold. Values are a percentage of the whole machine, across all cores.

| Setting | Default |
|---|---|
| Average Defender CPU | 15% |
| Peak Defender CPU | 30% |

Defender processes counted:

- **Windows:** `MsMpEng`, `MpDefenderCoreService`, `NisSrv`, `MpCmdRun`, `MpCopyAccelerator`, and the Defender for Endpoint `MsSense` / `Sense*` processes. Configurable.
- **macOS:** the `wdavdaemon*` processes, `telemetryd_v*`, the `com.microsoft.wdav.*` system extensions, `mdatp` and the Microsoft Defender app. Configurable by regex.

### Gate 2: is one target responsible?

| Setting | Windows default | macOS default |
|---|---|---|
| Share of total scan work | 20% | 20% |
| Minimum volume | 2,000 ms of scan time | 200 scans |

Each recommendation also shows the **estimated CPU attributable** to it (its share of scans × average Defender CPU).

### Risk ratings

Nothing that *can* be excluded is hidden. Targets that would create a major blind spot are rated **CRITICAL**, with the reason in plain language:

- **Windows:** drive roots, the Windows folder, whole user profiles, AppData, Temp, Downloads, Desktop, Public, all of Program Files or ProgramData, the Recycle Bin.
- **macOS:** `/`, system areas, auto-start (LaunchAgents/LaunchDaemons) folders, `/Applications`, `/Users`, whole home folders, `~/Library`, Downloads, Desktop, `/tmp` and `/var/folders`, the Trash, whole external volumes.
- **Programs (both):** script hosts and shells, browsers, email and Office apps, core OS processes, and Defender itself.
- **macOS only:** any process exclusion by **name only**, because it would match any program with that name anywhere on the Mac.
- **File types (both):** executables, scripts, installers, archives, disk images, macro-enabled documents and other risky types.

CRITICAL items are **unselected by default** and need a **second, explicit acceptance**: a checkbox in the Windows UI, or typing `ACCEPT` in the console and on macOS.

The only items hidden are ones that **can't be excluded at all**, such as scan activity that isn't tied to any program (`pid:NA` on Windows). That activity is usually Defender's own scheduled or background scanning.

### Lower-risk alternatives

| Platform | Alternative | When it's offered |
|---|---|---|
| Windows | **Contextual exclusion**: a path limited to one process and to real-time scanning only, e.g. `C:\Build\:{PathType:folder,ScanTrigger:OnAccess,Process:"C:\Tools\app.exe"}` | One program causes at least 60% of a target's scan time. Needs Defender platform 4.18.2205.7+ and engine 1.1.19300.2+. |
| macOS | **Scoped file pattern**: one file type in one folder, e.g. `/Users/me/proj/build/*.o` | One file type is at least 60% of a folder's scans, or one folder is at least 60% of a file type's scans. |

The lower-risk option is pre-selected in the UI and labelled as recommended in the console.

### "Is performance better?"

| Verdict | Rule |
|---|---|
| **YES** | Total CPU of all programs drops by ≥ 5 points **or** ≥ 15%, **and** total memory rises by less than 5 points |
| **NO: worse** | Total CPU rises by ≥ 5 points, or memory rises by ≥ 5 points |
| **NO: no meaningful change** | Anything in between |

For context only, the report also shows:

- Defender CPU, memory and which Defender process used it
- **Non-Defender CPU**, which reveals when Defender's savings were simply absorbed by other programs
- **Excluded-target scans**, which confirms the exclusion is actually taking effect

> Results are only meaningful if the **same workload** is repeated during both recording windows.

---

## Requirements

### Windows

- Windows 10/11 or Windows Server with Microsoft Defender Antivirus active
- Defender platform **4.18.2108.7 or later** (performance analyzer cmdlets)
- Windows PowerShell **5.1**, run as Administrator (the script elevates itself)
- Contextual exclusions: platform **4.18.2205.7+** and engine **1.1.19300.2+** (detected automatically)

### macOS

- macOS 11 or later with Microsoft Defender for Endpoint **100.90.70 or later**
- Root (the script re-runs itself with `sudo`)
- Nothing to install. It uses the stock `/bin/bash` 3.2, `awk`, `ps`, `top`, `fs_usage` and JavaScript for Automation (`osascript`). No Python or Homebrew needed.
- If **Tamper Protection is in block mode**, use Defender **Troubleshooting mode** for the test. Otherwise real-time protection statistics return nothing.

### Both

- Exclusions are added locally (`Add-MpPreference` / `mdatp exclusion`). If your management platform (Intune, GPO, MDM) doesn't allow local exclusions, or overrides them, the tool reports that the exclusion could not be confirmed.

---

## Quick start

### Windows

```powershell
# Download Defender-AutoAssess.ps1, then:
Unblock-File .\Defender-AutoAssess.ps1
.\Defender-AutoAssess.ps1            # asks: Guided UI or Console
```

Click **Run Assessment**, then reproduce the slow workload while it records.

> Keep the `.ps1` file ASCII-only, or save it as UTF-8 **with BOM**. Windows PowerShell 5.1 reads BOM-less files as ANSI, and characters like em dashes or smart quotes will break parsing.

### macOS

```bash
chmod +x defender-autoassess-mac.sh
sudo ./defender-autoassess-mac.sh    # asks: Guided UI or Console
```

Click **Start**, then reproduce the slow workload while it records.

---

## Usage

### Windows: `Defender-AutoAssess.ps1`

```powershell
.\Defender-AutoAssess.ps1 -UseUI
.\Defender-AutoAssess.ps1 -ConsoleOnly -Seconds 60 -MinAvgCpu 10 -MinPeakCpu 25 -KeepTrace
.\Defender-AutoAssess.ps1 -ShowLog                        # newest audit log
.\Defender-AutoAssess.ps1 -ShowLog -LogDate 2026-11-25    # a specific day
.\Defender-AutoAssess.ps1 -ShowLog -AllLogs               # every log, oldest first
```

| Parameter | Default | Description |
|---|---|---|
| `-UseUI` / `-ConsoleOnly` | prompt | Guided Windows Forms UI or console prompts |
| `-Seconds` | `30` | Recording window (10–900) |
| `-MinAvgCpu` | `15` | Combined Defender average CPU gate (%) |
| `-MinPeakCpu` | `30` | Combined Defender peak CPU gate (%) |
| `-DefenderProcessNames` | Defender + MDE list | Processes summed as "Defender" |
| `-MinScanSharePct` | `20` | Minimum share of scan time for one target |
| `-MinDurationMs` | `2000` | Minimum scan time for one target |
| `-MinContextSharePct` | `60` | One process's share of a target needed to offer a contextual exclusion |
| `-MinCpuImprovementPts` | `5` | Verdict: total CPU drop in points |
| `-MinCpuImprovementPct` | `15` | Verdict: total CPU drop in % |
| `-MaxMemRegressionPts` | `5` | Verdict: allowed memory rise in points |
| `-LogDirectory` | `%ProgramData%\DefenderAutoAssess` | Audit log folder |
| `-KeepTrace` | off | Keep the `.etl` performance traces |
| `-ShowLog` [`-LogDate` \| `-AllLogs`] | | Print the audit log and exit (no elevation needed) |

**UI features:**

- live CPU and memory readout while recording
- a recommendations grid with Apply, Risk and Exclusion Mode (Standard / Contextual) columns
- CRITICAL rows shaded red
- a risk acceptance window
- a resizable before/after report
- a **View Audit Logs** viewer with Refresh, Open Folder and Copy All

### macOS: `defender-autoassess-mac.sh`

```bash
sudo ./defender-autoassess-mac.sh --ui
sudo ./defender-autoassess-mac.sh --console --seconds 60 --min-avg-cpu 10 --keep-trace
./defender-autoassess-mac.sh --show-log                       # newest audit log
./defender-autoassess-mac.sh --show-log --log-date 2026-11-25
./defender-autoassess-mac.sh --show-log --all-logs
```

| Flag | Default | Description |
|---|---|---|
| `--ui` / `--console` | prompt | Native macOS dialogs or terminal prompts |
| `--seconds N` | `30` | Recording window (minimum 10) |
| `--min-avg-cpu N` | `15` | Combined Defender average CPU gate (%) |
| `--min-peak-cpu N` | `30` | Combined Defender peak CPU gate (%) |
| `--min-scan-share N` | `20` | Minimum share of scans for one target |
| `--min-scan-count N` | `200` | Minimum scans for one target |
| `--min-context-share N` | `60` | File-type dominance needed to offer a scoped pattern |
| `--min-cpu-improvement-pts N` | `5` | Verdict: total CPU drop in points |
| `--min-cpu-improvement-pct N` | `15` | Verdict: total CPU drop in % |
| `--max-mem-regression-pts N` | `5` | Verdict: allowed memory rise in points |
| `--defender-regex REGEX` | Defender processes | Which processes count as "Defender" |
| `--log-dir DIR` | `/Library/Logs/DefenderAutoAssess` | Audit log folder |
| `--keep-trace` | off | Keep raw RTP JSON, file events and samples |
| `--show-log` [`--log-date` \| `--all-logs`] | | Print the audit log and exit (no root needed) |

**UI features:**

- a start menu: Run Assessment, View Audit Logs, Open Log Folder
- a checklist of recommendations, with CRITICAL items not pre-selected
- one risk dialog per item (Skip / Standard / Scoped)
- risk acceptance, including typing `ACCEPT` for CRITICAL items
- a before/after summary, with the full report opened in TextEdit

---

## How each platform measures

### Windows

| Data | Source |
|---|---|
| Scan activity | `New-MpPerformanceRecording` (ETW trace) → `Get-MpPerformanceReport -Raw` (top processes, paths, files, extensions, plus the top processes per path/file and top paths per process) |
| Total CPU / memory | `Processor(_Total)\% Processor Time`, `Memory\Available MBytes` |
| Defender CPU / memory | Per-process performance counters for every Defender process, summed (protected processes can't be read reliably through `Get-Process`) |

### macOS

macOS has no `New-MpPerformanceRecording`, so the script builds the equivalent:

| Data | Source |
|---|---|
| Scans per process | `mdatp diagnostic real-time-protection-statistics --output json`. The counters accumulate from when Defender started, so the script snapshots them before and after the window and uses the **difference**. |
| Scans per folder / file / extension | `fs_usage` records which files the **Defender processes themselves open** during the window. Defender's own installation and definition files are ignored. |
| Total CPU / memory | `top -l 2 -n 0 -s 1` (CPU usage and PhysMem lines) |
| Defender CPU / memory | CPU-time differences from `ps` for every Defender process, normalized by core count |

Folder recommendations use the **narrowest folder that still carries the threshold share of scans**, so you get `~/proj/build` rather than your whole home folder.

### Why the numbers differ from Task Manager / Activity Monitor

- **Turbo/frequency scaling:** Windows Task Manager uses `% Processor Utility`, which scales with clock speed and often reads higher under Turbo Boost. These tools use time-based CPU, which is more stable for comparing before and after.
- **Averages vs snapshots:** the tools report the average and peak over the whole window, not a one-second snapshot.
- **Whole machine vs per core:** per-process CPU is a percentage of the whole machine. Activity Monitor and some other tools show per-core percentages, where one process can exceed 100%.

---

## Audit logs

| | Windows | macOS |
|---|---|---|
| Location | `%ProgramData%\DefenderAutoAssess\` | `/Library/Logs/DefenderAutoAssess/` |
| Daily log | `DefenderAssess_yyyyMMdd.log` | `DefenderAssess_YYYYMMDD.log` |
| Extras | `DefenderPerf_*.etl` with `-KeepTrace` | `BeforeAfter_*.txt` reports, `trace_*` folders with `--keep-trace` |

Each entry records the timestamp, machine, user and event:

- `BASELINE ASSESSMENT`: the metrics, every recommendation, and why items were hidden
- `EXCLUSIONS APPLIED (RISK ACCEPTED)`: the exact risk text that was accepted and the exact exclusion values
- `BEFORE VS AFTER VERIFICATION`: the full comparison table and verdict
- `EXCLUSIONS ROLLED BACK`

The log is designed to serve as the change record for the exclusion: who approved what, which risk statement they accepted, and the evidence that it helped.

---

## Example before/after report

```
IS PERFORMANCE BETTER AFTER THE EXCLUSIONS?  YES
BETTER: Total CPU of all programs dropped 14.84 points (26.7%) and total memory did not regress.
Rule: YES only if TOTAL CPU of all programs drops >= 5 pts (or >= 15%) and total memory rises < 5 pts.

Metric                    |         Before |          After | Change (After - Before)
--------------------------+----------------+----------------+--------------------------
Total System CPU (Avg)    |         55.53% |         40.69% | -14.84 pts
Total System CPU (Peak)   |         57.96% |         43.64% | -14.32 pts
Total System Mem (Avg)    |          61.9% |         61.97% | +0.07 pts
-- context only (not used for the verdict) --
All Defender CPU (Avg)    |         27.71% |          8.81% | -18.90 pts
Non-Defender CPU (Avg)    |         27.82% |         31.87% | +4.05 pts
Excluded target scans     |           9800 |             90 | 99.1% lower

Context: Defender's own CPU changed by -18.9 points - expected after any exclusion and NOT counted toward the verdict.
Evidence: Excluded targets are no longer being scanned (scans on them fell 99.1%) - the exclusions are working.
```

*(The table above is from a synthetic test run and shows a subset of rows.)*

---

## Good practice and limitations

- **Test on a representative machine first,** never across a fleet. Then deploy the approved exclusion through your normal management channel (Intune, GPO, MDM) with this tool's audit log attached to the change.
- **Repeat the same workload in both windows.** Builds, scans or updates that happen in only one window will skew the result.
- **Scheduled scans skew results.** If a scheduled or on-demand scan runs during a window, its activity shows up as unattributed scanning. The fix for that is scan scheduling or CPU throttling, not exclusions.
- **Windows:** the `-Raw` property names from `Get-MpPerformanceReport` aren't formally documented. The script handles the likely variations, but if contextual options never appear, inspect the output with `Get-MpPerformanceReport -Path x.etl -TopPaths 3 -TopProcessesPerPath 2 -Raw | ConvertTo-Json -Depth 5`.
- **macOS:**
  - Real-time protection statistics only cover the antivirus component (`wdavdaemon_unprivileged`). EDR load (`wdavdaemon_enterprise`) appears in the CPU breakdown but can't be excluded this way.
  - Microsoft's documentation doesn't say clearly whether wildcard patterns such as `folder/*.ext` match files in subfolders. The scoped option is only offered when most scans are of files directly in that folder. The "Excluded target scans" line in the before/after report shows whether the exclusion worked.
  - The script turns real-time protection statistics on and leaves them on.
- **Exclusions are a last resort.** Where possible, prefer fixing the workload, rescheduling scans, or vendor-recommended exclusions published for the specific application.

---

## Disclaimer

These tools change antivirus configuration. Review every recommendation, follow your organization's change-management process, and test in a non-production environment first. They are provided as-is, without warranty. They are not affiliated with or endorsed by Microsoft. Microsoft Defender is a trademark of Microsoft Corporation.
