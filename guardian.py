#!/usr/bin/env python3
# guardian.py - Part 1 WATCH (Week 14)
import csv, os, re, subprocess, time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

import yaml
from netmiko import ConnectHandler

PLAYBOOK = "deploy_golden.yaml"
INVENTORY = "inventory.yaml"
POLICY_FILE = "desired_state.yaml"
ROLES = {"routers": "router", "switches": "switch"}
HEADER = ["timestamp", "cycle", "device", "code", "item",
          "expected", "actual", "status", "action"]


def load_policy():
    with open(POLICY_FILE) as f:
        return yaml.safe_load(f)


def load_devices():
    with open(INVENTORY) as f:
        inv = yaml.safe_load(f)
    v = inv["all"]["vars"]
    devices = []
    for group, role in ROLES.items():
        hosts = inv["all"]["children"][group]["hosts"]
        for name, h in hosts.items():
            devices.append({
                "name": name, "role": role, "ip": h["ansible_host"],
                "netmiko": {
                    "device_type": "cisco_ios", "host": h["ansible_host"],
                    "username": v["ansible_user"],
                    "password": v["ansible_password"],
                    "secret": v["ansible_become_password"],
                    "conn_timeout": 10, "auth_timeout": 10,
                },
            })
    return devices


def row(code, item, expected, actual, ok):
    return {"code": code, "item": item, "expected": expected,
            "actual": actual, "status": "COMPLIANT" if ok else "DRIFT"}


def expected_items(dev, pol):
    x = pol["npm_xyz"]
    items = [("GS-01", "hostname", f"{dev['name']}-{x}"),
             ("GS-02", "syslog", f"logging host {pol['syslog_server']}")]
    if dev["role"] == "router":
        lb = pol["router_policy"]["loopback"]
        items.append(("GS-03", lb["name"],
                      f"up + {lb['ip']} + {lb['description']}"))
    else:
        v = pol["switch_policy"]["critical_vlan"]
        items.append(("GS-04", f"VLAN {v['id']}", v["name"]))
    return items


def check_hostname(c, dev, pol):
    exp = f"{dev['name']}-{pol['npm_xyz']}"
    actual = c.find_prompt().strip().rstrip("#>")
    ok = actual == exp
    return row("GS-01", "hostname", exp,
               actual if ok else f"renamed to {actual}", ok)


def check_syslog(c, dev, pol):
    exp = f"logging host {pol['syslog_server']}"
    out = c.send_command("show running-config | include ^logging host")
    ok = exp in [l.strip() for l in out.splitlines()]
    return row("GS-02", "syslog", exp, "present" if ok else "missing", ok)


def check_loopback(c, dev, pol):
    lb = pol["router_policy"]["loopback"]
    exp = f"up + {lb['ip']} + {lb['description']}"
    out = c.send_command(f"show running-config interface {lb['name']}")
    lines = [l.strip() for l in out.splitlines()]
    ip_line = f"ip address {lb['ip']} {lb['mask']}"
    desc_line = f"description {lb['description']}"
    if f"interface {lb['name']}" not in lines:
        actual = "missing"
    elif "shutdown" in lines:
        actual = "shutdown"
    elif ip_line not in lines:
        f = [l for l in lines if l.startswith("ip address")]
        actual = f[0] if f else "no ip address"
    elif desc_line not in lines:
        f = [l for l in lines if l.startswith("description")]
        actual = f[0] if f else "no description"
    else:
        actual = "OK"
    return row("GS-03", lb["name"], exp, actual, actual == "OK")


def check_vlan(c, dev, pol):
    v = pol["switch_policy"]["critical_vlan"]
    out = c.send_command("show vlan brief")
    m = re.search(rf"^{v['id']}\s+(\S+)", out, re.M)
    actual = m.group(1) if m else "missing"
    return row("GS-04", f"VLAN {v['id']}", v["name"], actual,
               actual == v["name"])


def poll_device(dev, pol):
    # never raises: errors are returned so one dead device cannot stop us
    try:
        with ConnectHandler(**dev["netmiko"]) as c:
            c.enable()
            res = [check_hostname(c, dev, pol), check_syslog(c, dev, pol)]
            if dev["role"] == "router":
                res.append(check_loopback(c, dev, pol))
            else:
                res.append(check_vlan(c, dev, pol))
        return dev, res, None
    except Exception as e:
        return dev, None, e


def poll_all(devices, pol):
    with ThreadPoolExecutor(max_workers=len(devices)) as pool:
        return list(pool.map(lambda d: poll_device(d, pol), devices))


def run_ansible(hosts):
    # heal: run the playbook ONLY on the drifted devices (--limit)
    cmd = ["ansible-playbook", "-i", INVENTORY, PLAYBOOK,
           "--limit", ",".join(hosts)]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return cmd, "timeout", "ansible-playbook timed out after 300s"
    out = p.stdout or ""
    if "PLAY RECAP" in out:
        recap = out.split("PLAY RECAP")[-1].strip("* \n")
    else:
        recap = ((p.stderr or "") + out).strip() or "no output"
    return cmd, p.returncode, recap


def next_incident_no(report_file):
    if not os.path.exists(report_file):
        return 1
    with open(report_file) as f:
        return sum(1 for l in f if l.startswith("## Incident #")) + 1


def write_report(report_file, text):
    with open(report_file, "a") as f:
        f.write(text + "\n")


def main():
    pol = load_policy()
    devices = load_devices()
    xyz = pol["npm_xyz"]
    interval = pol["guardian"]["poll_interval"]
    max_attempts = pol["guardian"]["max_heal_attempts"]
    csv_file = f"monitoring_log_{xyz}.csv"
    report_file = f"incident_report_{xyz}.md"
    if not os.path.exists(csv_file):
        with open(csv_file, "w", newline="") as f:
            csv.writer(f).writerow(HEADER)
    names = ", ".join(d["name"] for d in devices)
    print(f"[GUARDIAN-{xyz}] monitoring {names} every {interval}s", flush=True)
    cycle = 0
    incident = None      # open incident: no, start, attempts, escalated
    prev_drift = set()   # (device, code) that were DRIFT in the last cycle
    try:
        while True:
            cycle += 1
            now_dt = datetime.now()
            now = now_dt.strftime("%Y-%m-%d %H:%M:%S")
            print(f"\n[{now}] === cycle {cycle} ===", flush=True)
            t0 = time.time()
            results = poll_all(devices, pol)
            took = time.time() - t0

            # ---- Part 1: show every check ----
            checks, unreachable = [], []
            for dev, res, err in results:
                if err is not None:
                    unreachable.append(dev["name"])
                    print(f"  [UNREACHABLE] {dev['name']} {dev['ip']}: "
                          f"{type(err).__name__}", flush=True)
                    for code, item, exp in expected_items(dev, pol):
                        checks.append((dev["name"], code, item, exp,
                                       "UNREACHABLE", "UNREACHABLE"))
                    continue
                for r in res:
                    if r["status"] == "COMPLIANT":
                        print(f"  [OK]    {dev['name']} {r['code']} {r['item']}",
                              flush=True)
                    else:
                        print(f"  [DRIFT] {dev['name']} {r['code']} {r['item']}: "
                              f"expected {r['expected']}, actual {r['actual']}",
                              flush=True)
                    checks.append((dev["name"], r["code"], r["item"],
                                   r["expected"], r["actual"], r["status"]))
            print(f"  polled {len(devices)} devices in {took:.1f}s", flush=True)

            # ---- Part 2: decide ----
            drift = [c for c in checks if c[5] == "DRIFT"]
            drifted = [d["name"] for d in devices
                       if any(c[0] == d["name"] for c in drift)]
            mode = "none"
            if drift:
                mode = "heal" if (incident is None or
                                  incident["attempts"] < max_attempts) \
                    else "escalate"
            elif incident is not None and not unreachable:
                mode = "recover"

            # ---- CSV: one row per check ----
            rows = []
            for dev_name, code, item, exp, actual, status in checks:
                if status == "DRIFT":
                    action = "TRIGGER_ANSIBLE" if mode == "heal" \
                        else "ESCALATE_HUMAN"
                elif status == "COMPLIANT" and (dev_name, code) in prev_drift:
                    action = "VERIFIED_RECOVERED"
                else:
                    action = "NONE"
                rows.append([now, cycle, dev_name, code, item, exp, actual,
                             status, action])
            with open(csv_file, "a", newline="") as f:
                csv.writer(f).writerows(rows)

            # ---- act ----
            if mode in ("heal", "escalate") and incident is None:
                incident = {"no": next_incident_no(report_file),
                            "start": now_dt, "attempts": 0,
                            "escalated": False}
                lines = [f"## Incident #{incident['no']} - detected {now}",
                         "| Device | Code | Item | Actual |",
                         "|---|---|---|---|"]
                for c in drift:
                    lines.append(f"| {c[0]} | {c[1]} | {c[2]} | {c[4]} |")
                write_report(report_file, "\n".join(lines))

            if mode == "heal":
                incident["attempts"] += 1
                n = incident["attempts"]
                hosts = ",".join(drifted)
                print(f"  [AUTO-HEAL] attempt {n}/{max_attempts}: "
                      f"{PLAYBOOK} --limit {hosts}", flush=True)
                cmd, code, recap = run_ansible(drifted)
                for line in recap.splitlines():
                    print("    " + line, flush=True)
                write_report(report_file,
                             f"### Remediation attempt {n}\n"
                             f"`{' '.join(cmd)}` -> exit {code}\n"
                             f"```\n{recap}\n```")
            elif mode == "escalate":
                print("  [ESCALATE] auto-heal limit reached, "
                      "waiting for a human", flush=True)
                if not incident["escalated"]:
                    incident["escalated"] = True
                    write_report(report_file,
                                 f"### Escalation ({now})\n"
                                 f"Still drifting after {max_attempts} "
                                 f"remediation attempts.")
            elif mode == "recover":
                ttr = int(round((now_dt - incident["start"]).total_seconds()))
                print(f"  [RECOVERED] incident #{incident['no']} closed, "
                      f"time to recover {ttr}s", flush=True)
                write_report(report_file,
                             f"### Verified recovered ({now_dt.strftime('%H:%M:%S')})\n"
                             f"Time to recover: {ttr} s after "
                             f"{incident['attempts']} attempt(s).")
                incident = None

            prev_drift = {(c[0], c[1]) for c in drift}
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[GUARDIAN] stopped by user", flush=True)


if __name__ == "__main__":
    main()
