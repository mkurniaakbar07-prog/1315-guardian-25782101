#!/usr/bin/env python3
# guardian.py - Part 1 WATCH (Week 14)
import csv, os, re, time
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


def main():
    pol = load_policy()
    devices = load_devices()
    xyz = pol["npm_xyz"]
    interval = pol["guardian"]["poll_interval"]
    csv_file = f"monitoring_log_{xyz}.csv"
    if not os.path.exists(csv_file):
        with open(csv_file, "w", newline="") as f:
            csv.writer(f).writerow(HEADER)
    names = ", ".join(d["name"] for d in devices)
    print(f"[GUARDIAN-{xyz}] monitoring {names} every {interval}s", flush=True)
    cycle = 0
    try:
        while True:
            cycle += 1
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            print(f"\n[{now}] === cycle {cycle} ===", flush=True)
            t0 = time.time()
            results = poll_all(devices, pol)
            took = time.time() - t0
            rows = []
            for dev, res, err in results:
                if err is not None:
                    print(f"  [UNREACHABLE] {dev['name']} {dev['ip']}: "
                          f"{type(err).__name__}", flush=True)
                    for code, item, exp in expected_items(dev, pol):
                        rows.append([now, cycle, dev["name"], code, item, exp,
                                     "UNREACHABLE", "UNREACHABLE", "NONE"])
                    continue
                for r in res:
                    if r["status"] == "COMPLIANT":
                        print(f"  [OK]    {dev['name']} {r['code']} {r['item']}",
                              flush=True)
                    else:
                        print(f"  [DRIFT] {dev['name']} {r['code']} {r['item']}: "
                              f"expected {r['expected']}, actual {r['actual']}",
                              flush=True)
                    rows.append([now, cycle, dev["name"], r["code"], r["item"],
                                 r["expected"], r["actual"], r["status"], "NONE"])
            print(f"  polled {len(devices)} devices in {took:.1f}s", flush=True)
            # >> Part 2 (HEAL) goes here in Week 15
            with open(csv_file, "a", newline="") as f:
                csv.writer(f).writerows(rows)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[GUARDIAN] stopped by user", flush=True)


if __name__ == "__main__":
    main()
