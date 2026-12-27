"""Read-only disk, Defender, Firewall, UAC, SMBv1 and recent system error posture auditor."""
import json
import math
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List

from daily_automations.core.config import win_no_window_kwargs
from daily_automations.core.ip_redactor import redact_data, redact_public_ips


def evaluate_host_posture_score(disk_info: Dict[str, Any], security_info: Dict[str, Any]) -> Dict[str, Any]:
    """Deterministically score host defense & disk health with actionable remediations."""
    score = 100
    warnings: List[str] = []
    recommendations: List[str] = []

    free_pct = disk_info.get("free_pct")
    if isinstance(free_pct, (int, float)) and not isinstance(free_pct, bool) and math.isfinite(float(free_pct)):
        if free_pct < 5.0:
            score -= 25
            warnings.append(f"Critically low free disk space ({free_pct}%)")
            recommendations.append("Reclaim temporary/archive disk space immediately (free < 5%).")
        elif free_pct < 10.0:
            score -= 10
            warnings.append(f"Low free disk space ({free_pct}%)")
            recommendations.append("Clean build caches or archive old artifacts to maintain >10% free disk.")

    if security_info.get("status") == "unavailable":
        score -= 20
        warnings.append("Live Windows security telemetry unavailable")
        recommendations.append("Run posture check interactively on Windows with PowerShell telemetry accessible.")
    else:
        defender = security_info.get("defender") or {}
        if isinstance(defender, dict):
            if defender.get("enabled") is not True:
                score -= 25
                warnings.append("Windows Defender antivirus disabled or unknown")
                recommendations.append("Verify Windows Security antivirus service is enabled.")
            if defender.get("realtime") is not True:
                score -= 25
                warnings.append("Defender Real-Time Protection disabled or unknown")
                recommendations.append("Enable Windows Defender Real-Time Protection in Windows Security.")
            if "behavior_enabled" in defender and defender.get("behavior_enabled") is not True:
                score -= 10
                warnings.append("Defender Behavior Monitoring is disabled or unknown")
                recommendations.append("Enable Windows Defender Behavior Monitoring (DisableBehaviorMonitoring=0).")
            if "ioav_enabled" in defender and defender.get("ioav_enabled") is not True:
                score -= 10
                warnings.append("Defender IOAV attachment scanning is disabled or unknown")
                recommendations.append("Enable Windows Defender IOAV scanning for downloaded files (DisableIOAVProtection=0).")
            sig_age = defender.get("signature_age_days")
            if (
                "signature_age_days" in defender
                and not isinstance(sig_age, bool)
                and isinstance(sig_age, (int, float))
                and math.isfinite(float(sig_age))
                and float(sig_age) > 7.0
            ):
                score -= 10
                warnings.append(f"Windows Defender signatures are stale ({int(sig_age)} days old)")
                recommendations.append("Run Update-MpSignature immediately to refresh Defender threat definitions.")

        if "firewall_all_active" in security_info and security_info.get("firewall_all_active") is not True:
            score -= 15
            warnings.append("One or more Windows Firewall profiles are disabled")
            recommendations.append("Enable all Windows Defender Firewall profiles (Domain, Private, Public).")

        if "uac_enabled" in security_info and security_info.get("uac_enabled") is not True:
            score -= 10
            warnings.append("User Account Control (UAC) is disabled")
            recommendations.append("Enable UAC prompt protection (EnableLUA=1).")

        if "smbv1_disabled" in security_info and security_info.get("smbv1_disabled") is not True:
            score -= 10
            warnings.append("Legacy SMBv1 protocol may still be enabled")
            recommendations.append("Disable legacy SMBv1 protocol support to harden LAN attack surface.")

        if security_info.get("lsa_ppl_enabled") is False:
            score -= 10
            warnings.append("LSASS Protected Process Light (RunAsPPL) is disabled")
            recommendations.append(r"Enable LSASS RunAsPPL=1 in HKLM\SYSTEM\CurrentControlSet\Control\Lsa.")

        if security_info.get("wdigest_cleartext_enabled") is True:
            score -= 10
            warnings.append("WDigest cleartext credential caching is enabled")
            recommendations.append(r"Disable WDigest UseLogonCredential=0 in HKLM\SYSTEM\CurrentControlSet\SecurityProviders\WDigest.")

        if security_info.get("tamper_protection_enabled") is False:
            score -= 10
            warnings.append("Microsoft Defender Tamper Protection is disabled")
            recommendations.append("Enable Microsoft Defender Tamper Protection (IsTamperProtected=True) to protect security controls.")

        if security_info.get("script_block_logging_enabled") is False:
            score -= 5
            warnings.append("PowerShell Script Block Logging (Event ID 4104) is disabled")
            recommendations.append("Enable PowerShell Script Block Logging for incident-response command visibility.")

        events = security_info.get("events") or []
        if isinstance(events, list) and len(events) >= 5:
            score -= 5
            warnings.append(f"High count of recent System error events ({len(events)})")
            recommendations.append("Inspect Windows System Event Log for recurring Level=2 driver/service errors.")

        tamper_events = security_info.get("anti_forensics_events") or []
        if isinstance(tamper_events, list) and tamper_events:
            score -= 20
            warnings.append(f"Critical anti-forensics or Defender tamper events detected ({len(tamper_events)})")
            recommendations.append("Investigate Windows Event ID 104/1102 log-clearing or Defender 5010/5012/1117 signals immediately.")

    score = max(0, min(100, score))
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    return {
        "score": score,
        "grade": grade,
        "warnings": warnings,
        "recommendations": recommendations,
    }


def _is_windows_platform() -> bool:
    """Return True when running natively on Windows without mutating global os.name."""
    return os.name == "nt"


def collect_host_posture(workspace_root=None) -> Dict[str, Any]:
    """Collect read-only disk usage, Defender, Firewall, UAC, SMBv1, and redacted error events."""
    root = Path(workspace_root or Path.cwd())
    result: Dict[str, Any] = {"disk": {}, "security": {"status": "unavailable"}}
    try:
        disk = shutil.disk_usage(root)
        used_pct = round((disk.used / disk.total) * 100.0, 1) if disk.total > 0 else 0.0
        free_pct = round((disk.free / disk.total) * 100.0, 1) if disk.total > 0 else 0.0
        result["disk"] = {
            "total_bytes": disk.total,
            "free_bytes": disk.free,
            "used_bytes": disk.used,
            "free_pct": free_pct,
            "used_pct": used_pct,
        }
    except OSError:
        result["disk"] = {"status": "unavailable"}

    if _is_windows_platform():
        script = (
            "$ErrorActionPreference='Stop'; "
            "$d=Get-MpComputerStatus; "
            "$fw=@(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Enabled); "
            "$fwOk=($fw.Count -gt 0 -and ($fw -notcontains $false)); "
            "$uac=(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -ErrorAction SilentlyContinue).EnableLUA -eq 1; "
            "$smb=(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters' -Name SMB1 -ErrorAction SilentlyContinue).SMB1; "
            "$smbSafe=($null -eq $smb -or $smb -eq 0); "
            "$lsa=(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name RunAsPPL -ErrorAction SilentlyContinue); "
            "$lsaPpl=if ($null -ne $lsa -and $null -ne $lsa.RunAsPPL) { [bool]($lsa.RunAsPPL -ge 1) } else { $null }; "
            "$wd=(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\SecurityProviders\\WDigest' -Name UseLogonCredential -ErrorAction SilentlyContinue); "
            "$wdOn=if ($null -ne $wd -and $null -ne $wd.UseLogonCredential) { [bool]($wd.UseLogonCredential -eq 1) } else { $null }; "
            "$tp=if ($d -and $null -ne $d.IsTamperProtected) { [bool]$d.IsTamperProtected } else { $null }; "
            "$psLog=(Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' -Name EnableScriptBlockLogging -ErrorAction SilentlyContinue); "
            "$psOn=if ($null -ne $psLog -and $null -ne $psLog.EnableScriptBlockLogging) { [bool]($psLog.EnableScriptBlockLogging -eq 1) } else { $null }; "
            "$e=@(Get-WinEvent -FilterHashtable @{LogName='System';Level=2;StartTime=(Get-Date).AddDays(-1)} -MaxEvents 10 -ErrorAction SilentlyContinue | Select-Object TimeCreated,Id,ProviderName); "
            "$afSys=@(Get-WinEvent -FilterHashtable @{LogName='System';Id=104;StartTime=(Get-Date).AddDays(-7)} -MaxEvents 5 -ErrorAction SilentlyContinue | Select-Object TimeCreated,Id,ProviderName); "
            "$afSec=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=1102,1100;StartTime=(Get-Date).AddDays(-7)} -MaxEvents 5 -ErrorAction SilentlyContinue | Select-Object TimeCreated,Id,ProviderName); "
            "$afDef=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';Id=1117,1118,1119,5004,5007,5010,5012;StartTime=(Get-Date).AddDays(-7)} -MaxEvents 5 -ErrorAction SilentlyContinue | Select-Object TimeCreated,Id,ProviderName); "
            "$af=@($afSys + $afSec + $afDef); "
            "@{defender=@{enabled=[bool]$d.AntivirusEnabled;realtime=[bool]$d.RealTimeProtectionEnabled;"
            "behavior_enabled=[bool]$d.BehaviorMonitorEnabled;ioav_enabled=[bool]$d.IoavProtectionEnabled;signature_age_days=$d.AntivirusSignatureAge};"
            "firewall_all_active=[bool]$fwOk;uac_enabled=[bool]$uac;smbv1_disabled=[bool]$smbSafe;"
            "lsa_ppl_enabled=$lsaPpl;wdigest_cleartext_enabled=$wdOn;tamper_protection_enabled=$tp;"
            "script_block_logging_enabled=$psOn;events=$e;anti_forensics_events=$af}"
            "|ConvertTo-Json -Depth 5 -Compress"
        )
        try:
            p = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                **win_no_window_kwargs(),
            )
            clean = redact_public_ips(
                re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]|[\x00-\x08\x0b\x0c\x0e-\x1f]", "", p.stdout or "")
            )
            if p.returncode == 0:
                try:
                    parsed_security = json.loads(clean.lstrip("\ufeff"))
                    if isinstance(parsed_security, dict):
                        result["security"] = parsed_security
                    else:
                        result["security"] = {"status": "unavailable", "detail": clean[:2000]}
                except ValueError:
                    result["security"] = {"status": "unavailable", "detail": clean[:2000]}
        except (OSError, subprocess.TimeoutExpired) as exc:
            result["security"] = {"status": "unavailable", "detail": type(exc).__name__}

    result["posture_summary"] = evaluate_host_posture_score(result["disk"], result["security"])
    return redact_data(result)
