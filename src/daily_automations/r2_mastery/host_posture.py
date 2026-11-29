"""Read-only disk, Defender and recent system error snapshot."""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from daily_automations.core.ip_redactor import redact_data, redact_public_ips


def collect_host_posture(workspace_root=None):
    root = Path(workspace_root or Path.cwd())
    result = {'disk': {}, 'security': {'status': 'unavailable'}}
    try:
        disk = shutil.disk_usage(root)
        result['disk'] = {'total_bytes': disk.total, 'free_bytes': disk.free, 'used_bytes': disk.used}
    except OSError:
        result['disk'] = {'status': 'unavailable'}
    if os.name == 'nt':
        script = "$ErrorActionPreference='Stop'; $d=Get-MpComputerStatus; $e=@(Get-WinEvent -FilterHashtable @{LogName='System';Level=2;StartTime=(Get-Date).AddDays(-1)} -MaxEvents 10 -ErrorAction SilentlyContinue | Select-Object TimeCreated,Id,ProviderName); @{defender=@{enabled=$d.AntivirusEnabled;realtime=$d.RealTimeProtectionEnabled};events=$e}|ConvertTo-Json -Depth 5 -Compress"
        try:
            p = subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command', script], capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=8)
            clean = redact_public_ips(re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]|[\x00-\x08\x0b\x0c\x0e-\x1f]', '', p.stdout or ''))
            if p.returncode == 0:
                try:
                    result['security'] = json.loads(clean)
                except ValueError:
                    result['security'] = {'status': 'unavailable', 'detail': clean[:2000]}
        except (OSError, subprocess.TimeoutExpired):
            pass
    return redact_data(result)
