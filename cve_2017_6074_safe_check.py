#!/usr/bin/env python2
# -*- coding: utf-8 -*-

from __future__ import print_function

import os
import re
import sys
import socket
import platform
import subprocess


CVE = "CVE-2017-6074"


def run_cmd(cmd):
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = p.communicate()
        if out is None:
            out = ""
        if err is None:
            err = ""
        return p.returncode, out, err
    except Exception as e:
        return 127, "", str(e)


def read_file(path):
    try:
        f = open(path, "rb")
        try:
            return f.read()
        finally:
            f.close()
    except Exception:
        return ""


def parse_kernel_version(release):
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)", release)
    if not m:
        m = re.match(r"^(\d+)\.(\d+)", release)
        if not m:
            return None
        return (int(m.group(1)), int(m.group(2)), 0)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def version_lt(a, b):
    return a < b


def version_ge(a, b):
    return a >= b


def kernel_in_risk_window(ver):
    if ver is None:
        return False

    if version_ge(ver, (2, 6, 18)) and version_lt(ver, (4, 9, 11)):
        return True

    if version_ge(ver, (4, 10, 0)) and version_lt(ver, (4, 10, 1)):
        return True

    return False


def get_kernel_config(release):
    paths = [
        "/proc/config.gz",
        "/boot/config-%s" % release,
        "/lib/modules/%s/build/.config" % release,
    ]

    for path in paths:
        if path == "/proc/config.gz" and os.path.exists(path):
            rc, out, err = run_cmd(["gzip", "-cd", path])
            if rc == 0 and out:
                return out, path

        if os.path.exists(path):
            data = read_file(path)
            if data:
                return data, path

    return "", ""


def get_config_value(config_text, key):
    for line in config_text.splitlines():
        line = line.strip()
        if line == "%s=y" % key:
            return "y"
        if line == "%s=m" % key:
            return "m"
        if line == "# %s is not set" % key:
            return "n"
    return None


def module_loaded(name):
    data = read_file("/proc/modules")
    target = name.replace("-", "_")
    for line in data.splitlines():
        parts = line.split()
        if parts and parts[0].replace("-", "_") == target:
            return True
    return False


def module_exists(release, pattern):
    base = "/lib/modules/%s" % release
    if not os.path.isdir(base):
        return False

    for root, dirs, files in os.walk(base):
        for name in files:
            if pattern in name:
                return True
    return False


def can_create_dccp_socket():
    # Safe capability check only: create and close a DCCP socket.
    # This does not send packets and does not trigger the vulnerable code path.
    try:
        proto_dccp = socket.getprotobyname("dccp")
    except Exception:
        proto_dccp = 33

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DCCP, proto_dccp)
        s.close()
        return True, "DCCP socket creation succeeded"
    except AttributeError:
        return False, "Python socket module has no SOCK_DCCP constant"
    except socket.error as e:
        return False, "DCCP socket creation failed: %s" % str(e)
    except Exception as e:
        return False, "DCCP socket creation failed: %s" % str(e)


def rpm_changelog_has_fix():
    rc, out, err = run_cmd(["rpm", "-q", "--changelog", "kernel"])
    if rc != 0:
        return False, "rpm changelog unavailable"

    if re.search(r"CVE-2017-6074|6074|DCCP", out, re.I):
        return True, "kernel RPM changelog contains CVE-2017-6074/DCCP reference"

    return False, "kernel RPM changelog has no CVE-2017-6074/DCCP reference"


def dpkg_changelog_has_fix(release):
    candidates = [
        "/usr/share/doc/linux-image-%s/changelog.Debian.gz" % release,
        "/usr/share/doc/linux-image-%s/changelog.gz" % release,
    ]

    for path in candidates:
        if os.path.exists(path):
            rc, out, err = run_cmd(["gzip", "-cd", path])
            if rc == 0 and re.search(r"CVE-2017-6074|6074|DCCP", out, re.I):
                return True, "%s contains CVE-2017-6074/DCCP reference" % path

    return False, "dpkg changelog reference not found"


def main():
    release = platform.release()
    ver = parse_kernel_version(release)

    config_text, config_source = get_kernel_config(release)
    config_dccp = get_config_value(config_text, "CONFIG_IP_DCCP")

    dccp_loaded = module_loaded("dccp")
    dccp_ipv4_loaded = module_loaded("dccp_ipv4")
    dccp_ipv6_loaded = module_loaded("dccp_ipv6")

    dccp_exists = (
        module_exists(release, "dccp") or
        module_exists(release, "dccp_ipv4") or
        module_exists(release, "dccp_ipv6")
    )

    dccp_socket_ok, dccp_socket_msg = can_create_dccp_socket()

    rpm_fix, rpm_msg = rpm_changelog_has_fix()
    dpkg_fix, dpkg_msg = dpkg_changelog_has_fix(release)
    vendor_fix_seen = rpm_fix or dpkg_fix

    score = 0
    reasons = []
    evidence = []

    evidence.append("Kernel release: %s" % release)
    evidence.append("Kernel parsed version: %s" % (str(ver) if ver else "unknown"))
    evidence.append("Kernel config source: %s" % (config_source if config_source else "not found"))
    evidence.append("CONFIG_IP_DCCP: %s" % (config_dccp if config_dccp else "unknown"))
    evidence.append("dccp module loaded: %s" % ("yes" if dccp_loaded else "no"))
    evidence.append("dccp_ipv4 module loaded: %s" % ("yes" if dccp_ipv4_loaded else "no"))
    evidence.append("dccp_ipv6 module loaded: %s" % ("yes" if dccp_ipv6_loaded else "no"))
    evidence.append("dccp module exists: %s" % ("yes" if dccp_exists else "no"))
    evidence.append("DCCP socket check: %s" % dccp_socket_msg)
    evidence.append("RPM changelog check: %s" % rpm_msg)
    evidence.append("DPKG changelog check: %s" % dpkg_msg)

    if kernel_in_risk_window(ver):
        score += 40
        reasons.append("Kernel version is inside the conservative CVE-2017-6074 risk window")
    else:
        reasons.append("Kernel version is outside the built-in conservative CVE-2017-6074 risk window")

    if config_dccp == "y":
        score += 30
        reasons.append("DCCP support is built into the kernel")
    elif config_dccp == "m":
        score += 25
        reasons.append("DCCP support is available as a kernel module")
    elif config_dccp == "n":
        score -= 40
        reasons.append("DCCP support is disabled in kernel config")
    else:
        reasons.append("DCCP kernel config could not be confirmed")

    if dccp_loaded or dccp_ipv4_loaded or dccp_ipv6_loaded:
        score += 25
        reasons.append("DCCP-related module is currently loaded")
    elif dccp_exists:
        score += 15
        reasons.append("DCCP-related module exists and may be autoloadable")
    else:
        score -= 20
        reasons.append("DCCP-related module was not found")

    if dccp_socket_ok:
        score += 15
        reasons.append("A DCCP socket can be created by this user")
    else:
        reasons.append("A DCCP socket could not be created by this user")

    if vendor_fix_seen:
        score -= 60
        reasons.append("A vendor changelog reference suggests the kernel package may include a fix")
    else:
        reasons.append("No vendor changelog fix reference was found by this script")

    if score >= 75:
        verdict = "LIKELY_VULNERABLE_OR_EXPOSED"
    elif score >= 45:
        verdict = "POSSIBLY_VULNERABLE_OR_EXPOSED"
    elif score >= 15:
        verdict = "LOW_SIGNAL"
    elif score <= -20:
        verdict = "LIKELY_PATCHED_OR_NOT_EXPOSED"
    else:
        verdict = "UNKNOWN"

    print("%s safe validation report" % CVE)
    print("=" * 72)
    print("Verdict: %s" % verdict)
    print("Score: %d" % score)
    print("")
    print("Evidence:")
    for item in evidence:
        print("  - %s" % item)
    print("")
    print("Reasons:")
    for item in reasons:
        print("  - %s" % item)
    print("")
    print("Important:")
    print("  - This script does not trigger the vulnerability.")
    print("  - This script does not prove exploitability.")
    print("  - Vendor backports can make an old-looking kernel safe.")
    print("  - If the verdict is likely or possible, confirm with your distro advisory.")
    print("")
    print("Recommended next steps:")
    print("  - Check the exact running kernel package changelog.")
    print("  - Check your vendor CVE advisory for CVE-2017-6074.")
    print("  - Upgrade to a vendor-fixed kernel if no fix can be confirmed.")
    print("  - Disable DCCP if it is not required.")


if __name__ == "__main__":
    main()
