#!/usr/bin/env python3
"""
VQL Query Builder - Generate common VQL queries from templates.

Templates follow the idioms used by Velociraptor's built-in artifacts
(OSPath, glob with accessor="registry", timestamp cutoffs, pslist lookups).
String parameters are emitted as VQL raw string literals and numeric
parameters are validated, so values cannot change the query structure.
"""

import argparse
import json
import re
import sys
from typing import Dict

RAW = "'''"  # VQL raw string delimiter

QUERY_TEMPLATES = {
    "suspicious_processes": {
        "description": "Find suspicious process execution patterns",
        "parameters": ["process_pattern", "cmdline_pattern"],
        "query": """SELECT Pid, Ppid, Name, CommandLine, Username, Exe, CreateTime
FROM pslist()
WHERE Name =~ {process_pattern}
  AND CommandLine =~ {cmdline_pattern}
ORDER BY CreateTime DESC""",
    },
    "network_connections": {
        "description": "List established external connections with process context",
        "parameters": ["exclude_private"],
        "query": """LET processes <= SELECT Pid AS PsId, Name, CommandLine FROM pslist()

SELECT Laddr.IP AS LocalIP, Laddr.Port AS LocalPort,
       Raddr.IP AS RemoteIP, Raddr.Port AS RemotePort, Status, Pid,
       {{ SELECT Name FROM processes WHERE PsId = Pid }} AS ProcessName,
       {{ SELECT CommandLine FROM processes WHERE PsId = Pid }} AS CommandLine
FROM netstat()
WHERE Status = "ESTABLISHED"
  AND Raddr.IP != ""
{exclude_clause}
ORDER BY RemoteIP""",
    },
    "file_timeline": {
        "description": "Timeline file modifications under a glob",
        "parameters": ["glob_pattern", "days_back"],
        "query": """LET cutoff <= timestamp(epoch=now() - {days_back} * 86400)

SELECT OSPath, Size, Mtime, Ctime, Btime,
       hash(path=OSPath).SHA256 AS SHA256
FROM glob(globs={glob_pattern})
WHERE NOT IsDir AND Mtime > cutoff
ORDER BY Mtime DESC""",
    },
    "registry_autorun": {
        "description": "Query Run/RunOnce autorun keys for the machine and every user hive",
        "parameters": [],
        "query": """SELECT OSPath AS RegistryValue, Name AS ValueName, Data.value AS Command, Mtime AS LastModified
FROM glob(globs=[
  "HKEY_LOCAL_MACHINE/SOFTWARE/Microsoft/Windows/CurrentVersion/Run/*",
  "HKEY_LOCAL_MACHINE/SOFTWARE/Microsoft/Windows/CurrentVersion/RunOnce/*",
  "HKEY_USERS/*/SOFTWARE/Microsoft/Windows/CurrentVersion/Run/*",
  "HKEY_USERS/*/SOFTWARE/Microsoft/Windows/CurrentVersion/RunOnce/*"
], accessor="registry")
ORDER BY LastModified DESC""",
    },
    "event_log_hunt": {
        "description": "Search a Windows event log for specific event IDs",
        "parameters": ["log_file", "event_ids", "hours_back"],
        "query": """LET StartTime <= timestamp(epoch=now() - {hours_back} * 3600)

SELECT timestamp(epoch=System.TimeCreated.SystemTime) AS EventTime,
       System.EventID.Value AS EventID,
       System.Computer AS Computer,
       EventData
FROM parse_evtx(filename={log_file})
WHERE EventID in ({event_ids})
  AND EventTime > StartTime
ORDER BY EventTime DESC""",
    },
    "persistence_hunt": {
        "description": "Combined persistence sweep: Run keys, scheduled tasks, services, startup folders",
        "parameters": [],
        "query": """LET RegistryAutoRuns = SELECT "Registry Run" AS Method, OSPath AS Location, Data.value AS Value
FROM glob(globs=["HKEY_LOCAL_MACHINE/SOFTWARE/Microsoft/Windows/CurrentVersion/Run/*",
                 "HKEY_USERS/*/SOFTWARE/Microsoft/Windows/CurrentVersion/Run/*"], accessor="registry")

LET ScheduledTasks = SELECT "Scheduled Task" AS Method, OSPath AS Location, "" AS Value
FROM glob(globs="C:/Windows/System32/Tasks/**")
WHERE NOT IsDir

LET Services = SELECT "Service" AS Method, OSPath AS Location, Data.value AS Value
FROM glob(globs="HKEY_LOCAL_MACHINE/SYSTEM/CurrentControlSet/Services/*/ImagePath", accessor="registry")

LET StartupFolders = SELECT "Startup Folder" AS Method, OSPath AS Location, "" AS Value
FROM glob(globs=[
  "C:/Users/*/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/*",
  "C:/ProgramData/Microsoft/Windows/Start Menu/Programs/Startup/*"
])

SELECT * FROM chain(a=RegistryAutoRuns, b=ScheduledTasks, c=Services, d=StartupFolders)""",
    },
    "webshell_hunt": {
        "description": "Detect potential webshells in a web root",
        "parameters": ["web_root"],
        "query": """SELECT OSPath, Size, Mtime,
       read_file(filename=OSPath, length=2000) AS Content
FROM glob(globs="/**/*.{{asp,aspx,php,jsp}}", root={web_root})
WHERE Content =~ '''(?i)(eval|base64_decode|shell_exec|passthru|WScript\\.Shell|invoke-expression)'''
   OR OSPath =~ '''(?i)(cmd|shell|upload|backdoor|c99)'''
ORDER BY Mtime DESC""",
    },
    "usb_activity": {
        "description": "USB storage device history from the USBSTOR registry key",
        "parameters": [],
        "query": """SELECT OSPath.Dirname.Basename AS DeviceInstance,
       OSPath.Dirname.Dirname.Basename AS DeviceClass,
       Data.value AS FriendlyName,
       Mtime AS LastWritten
FROM glob(globs="HKEY_LOCAL_MACHINE/SYSTEM/CurrentControlSet/Enum/USBSTOR/*/*/FriendlyName",
          accessor="registry")
ORDER BY LastWritten DESC""",
    },
    "lateral_movement": {
        "description": "Lateral movement indicators: RDP logons (4624 type 10) and admin share access (5140)",
        "parameters": ["hours_back"],
        "query": """LET StartTime <= timestamp(epoch=now() - {hours_back} * 3600)

LET RDPLogons = SELECT timestamp(epoch=System.TimeCreated.SystemTime) AS EventTime,
       "RDP" AS Method,
       EventData.TargetUserName AS Username,
       EventData.IpAddress AS SourceIP
FROM parse_evtx(filename="C:/Windows/System32/winevt/Logs/Security.evtx")
WHERE System.EventID.Value = 4624 AND EventData.LogonType = 10

LET SMBAccess = SELECT timestamp(epoch=System.TimeCreated.SystemTime) AS EventTime,
       "SMB" AS Method,
       EventData.SubjectUserName AS Username,
       EventData.IpAddress AS SourceIP
FROM parse_evtx(filename="C:/Windows/System32/winevt/Logs/Security.evtx")
WHERE System.EventID.Value = 5140 AND EventData.ShareName =~ '''(?i)(ADMIN\\$|C\\$)'''

SELECT * FROM chain(a=RDPLogons, b=SMBAccess)
WHERE EventTime > StartTime
ORDER BY EventTime DESC""",
    },
}

INT_PARAMS = {"days_back", "hours_back"}
INT_LIST_PARAMS = {"event_ids"}
BOOL_PARAMS = {"exclude_private"}
PRIVATE_IP_FILTER = (
    "  AND NOT Raddr.IP =~ '''^(10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|192\\.168\\.|127\\.|::1$|fe80:)'''"
)


def vql_string(value: str) -> str:
    """Quote a value as a VQL raw string literal so it cannot alter the query."""
    if RAW in value or "\n" in value or "\r" in value:
        raise ValueError("parameter values may not contain ''' or newlines")
    return f"{RAW}{value}{RAW}"


def list_templates():
    print("Available VQL Query Templates:\n")
    for name, info in QUERY_TEMPLATES.items():
        print(f"  {name}")
        print(f"    Description: {info['description']}")
        if info["parameters"]:
            print(f"    Parameters: {', '.join(info['parameters'])}")
        print()


def generate_query(template_name: str, params: Dict[str, str]) -> str:
    if template_name not in QUERY_TEMPLATES:
        raise ValueError(f"Unknown template: {template_name}")
    template = QUERY_TEMPLATES[template_name]

    values = {}
    for name in template["parameters"]:
        if name in BOOL_PARAMS:
            values[name] = params.get(name, "true").lower()
            if values[name] not in ("true", "false"):
                raise ValueError(f"{name} must be true or false")
            continue
        if name not in params:
            raise ValueError(f"Missing required parameter: {name}")
        value = params[name]
        if name in INT_PARAMS:
            if not re.fullmatch(r"\d{1,6}", value):
                raise ValueError(f"{name} must be a whole number")
            values[name] = value
        elif name in INT_LIST_PARAMS:
            compact = value.replace(" ", "")
            if not re.fullmatch(r"\d{1,6}(,\d{1,6})*", compact):
                raise ValueError(f"{name} must be a comma-separated list of numbers")
            values[name] = compact
        else:
            values[name] = vql_string(value)

    unknown = set(params) - set(template["parameters"])
    if unknown:
        raise ValueError(f"Unknown parameter(s) for {template_name}: {', '.join(sorted(unknown))}")

    if template_name == "network_connections":
        values["exclude_clause"] = PRIVATE_IP_FILTER if values["exclude_private"] == "true" else ""

    return template["query"].format(**values)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate VQL queries from templates for Velociraptor",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --list
  %(prog)s suspicious_processes \\
    --param process_pattern="(?i)(powershell|cmd)" --param cmdline_pattern="(?i)(bypass|hidden)"
  %(prog)s file_timeline --param glob_pattern="C:/Users/*/AppData/**/*.exe" --param days_back=7
  %(prog)s event_log_hunt --param log_file="C:/Windows/System32/winevt/Logs/Security.evtx" \\
    --param event_ids="4624,4625,4672" --param hours_back=24
""",
    )
    parser.add_argument("template", nargs="?", help="Template name")
    parser.add_argument("--list", action="store_true", help="List available templates")
    parser.add_argument("--param", action="append", default=[], help="key=value (repeatable)")
    parser.add_argument("--output", "-o", help="Output file (default: stdout)")
    parser.add_argument("--format", choices=["vql", "json"], default="vql", help="Output format")
    args = parser.parse_args()

    if args.list:
        list_templates()
        return 0
    if not args.template:
        parser.print_help()
        return 1

    params = {}
    for param in args.param:
        if "=" not in param:
            print(f"Error: invalid parameter format: {param} (use key=value)", file=sys.stderr)
            return 1
        key, value = param.split("=", 1)
        params[key] = value

    try:
        query = generate_query(args.template, params)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    if args.format == "json":
        output = json.dumps({"template": args.template,
                             "description": QUERY_TEMPLATES[args.template]["description"],
                             "query": query, "parameters": params}, indent=2)
    else:
        output = f"-- Template: {args.template}\n-- {QUERY_TEMPLATES[args.template]['description']}\n\n{query}"

    if args.output:
        with open(args.output, "w") as f:
            f.write(output + "\n")
        print(f"Query written to: {args.output}", file=sys.stderr)
    else:
        print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
