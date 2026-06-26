#!/bin/bash
#
# Linux Host Information Collection Script
# Aggregates comprehensive system intelligence and writes to /tmp/.abc/
# Compatible: CentOS 5/6/7/8, Ubuntu 10/12/14/16/18/20/22, Debian 6/7/8/9/10/11
#

# --- Path hardening ---
PATH=/bin:/usr/bin:/sbin:/usr/sbin:/usr/local/bin:/usr/local/sbin
export PATH

# --- Output configuration ---
OUTDIR="/tmp/.abc"
TIMESTAMP=$(date +%Y%m%d-%H%M%S 2>/dev/null || date '+%Y%m%d-%H%M%S' 2>/dev/null)
OUTFILE="${OUTDIR}/host-info-${TIMESTAMP}.txt"

# --- Signal handling ---
cleanup_exit() {
    echo "" 2>/dev/null
    echo "[!] Script ended at $(date 2>/dev/null)" 2>/dev/null
}
trap cleanup_exit EXIT HUP INT TERM

# --- Ensure output directory ---
mkdir -p "$OUTDIR" 2>/dev/null
if [ ! -d "$OUTDIR" ]; then
    echo "[!] ERROR: Cannot create $OUTDIR. Check permissions." >&2
    exit 1
fi
if [ ! -w "$OUTDIR" ]; then
    echo "[!] ERROR: Cannot write to $OUTDIR. Check permissions." >&2
    exit 1
fi

# --- Duplicate output to both stdout and file (tee fallback) ---
# If tee is available, use it; otherwise only write to file
if command -v tee >/dev/null 2>/dev/null; then
    exec > >(tee -a "$OUTFILE") 2>&1
else
    exec > "$OUTFILE" 2>&1
    echo "[!] tee not available -- output to file only" >&2
fi

# ============================================================
# HELPER FUNCTIONS
# ============================================================

# Print a section header
section() {
    echo ""
    echo "################################################################################"
    echo "# $1"
    echo "################################################################################"
    echo ""
}

# Run a command and capture its output; show [NOT AVAILABLE] on failure
run_cmd() {
    _label="$1"
    _cmd="$2"
    echo "--- $_label ---"
    _output=$(sh -c "$_cmd" 2>/dev/null)
    _rc=$?
    if [ "$_rc" -ne 0 ]; then
        echo "[NOT AVAILABLE]"
    else
        if [ -n "$_output" ]; then
            echo "$_output"
        else
            echo "[NO OUTPUT]"
        fi
    fi
}

# Read a file if it exists and is readable
run_file() {
    _label="$1"
    _path="$2"
    echo "--- $_label ---"
    if [ -r "$_path" ]; then
        cat "$_path" 2>/dev/null
        if [ $? -ne 0 ]; then
            echo "[READ ERROR]"
        fi
    else
        echo "[NOT AVAILABLE]"
    fi
}

# Test if a command exists
have_cmd() {
    command -v "$1" >/dev/null 2>/dev/null
}

# ============================================================
# HEADER
# ============================================================
echo "================================================================================"
echo "  LINUX HOST INFORMATION COLLECTION"
echo "  Generated: $(date 2>/dev/null)"
echo "  Output:    $OUTFILE"
echo "================================================================================"

# ============================================================
# 1. HOSTNAME
# ============================================================
section "1. HOSTNAME"

run_cmd "hostname" "hostname"
run_cmd "hostname -f (FQDN)" "hostname -f"
run_cmd "hostname -s (short)" "hostname -s"
run_cmd "uname -n" "uname -n"
run_file "/etc/hostname" "/etc/hostname"
run_file "/proc/sys/kernel/hostname" "/proc/sys/kernel/hostname"

echo "--- /etc/sysconfig/network (RHEL/CentOS 5/6) ---"
if [ -r /etc/sysconfig/network ]; then
    cat /etc/sysconfig/network 2>/dev/null
    echo ""
    grep -i hostname /etc/sysconfig/network 2>/dev/null || echo "(no HOSTNAME line)"
else
    echo "[NOT AVAILABLE]"
fi

run_file "/etc/HOSTNAME (old SuSE)" "/etc/HOSTNAME"

# ============================================================
# 2. CURRENT USER PRIVILEGES
# ============================================================
section "2. CURRENT USER PRIVILEGES"

run_cmd "whoami" "whoami"
run_cmd "id" "id"
run_cmd "id -u" "id -u"
run_cmd "groups" "groups"

echo "--- Check if uid=0 (root) ---"
_myuid=$(id -u 2>/dev/null)
if [ $? -eq 0 ]; then
    if [ "$_myuid" -eq 0 ]; then
        echo "YES - running as root (uid=0)"
    else
        echo "NO - running as uid=$_myuid (not root)"
    fi
else
    echo "(could not determine uid)"
fi

run_cmd "groups for current user" "u=\$(whoami 2>/dev/null); if [ -n \"\$u\" ]; then groups \"\$u\" 2>/dev/null; else exit 1; fi"

run_cmd "sudo -n -v (passwordless sudo check)" \
    "if command -v sudo >/dev/null 2>/dev/null; then sudo -n -v >/dev/null 2>/dev/null && echo 'passwordless sudo: YES' || echo 'passwordless sudo: NO (needs password)'; else echo 'sudo not installed'; fi"

run_cmd "sudo -n -l" \
    "if command -v sudo >/dev/null 2>/dev/null; then sudo -n -l 2>/dev/null; else exit 1; fi"

echo "--- /etc/sudoers readable check ---"
if [ -r /etc/sudoers ]; then
    echo "YES - /etc/sudoers is readable"
    echo "--- /etc/sudoers content (non-comment lines) ---"
    grep -v '^#' /etc/sudoers 2>/dev/null | grep -v '^$' || echo "(empty or all comments)"
else
    echo "NO - /etc/sudoers is NOT readable"
fi

run_cmd "ls /etc/sudoers.d" "ls -la /etc/sudoers.d 2>/dev/null"

# ============================================================
# 3. KERNEL VERSION
# ============================================================
section "3. KERNEL VERSION"

run_cmd "uname -a" "uname -a"
run_cmd "uname -r (release)" "uname -r"
run_cmd "uname -m (machine)" "uname -m"
run_cmd "uname -s (kernel name)" "uname -s"
run_cmd "arch" "arch"
run_file "/proc/version" "/proc/version"
run_file "/proc/sys/kernel/osrelease" "/proc/sys/kernel/osrelease"
run_file "/proc/sys/kernel/ostype" "/proc/sys/kernel/ostype"

# ============================================================
# 4. OS VERSION / DISTRIBUTION
# ============================================================
section "4. OS VERSION / DISTRIBUTION"

# Modern detection
run_file "/etc/os-release" "/etc/os-release"
run_file "/usr/lib/os-release" "/usr/lib/os-release"

# RHEL family
run_file "/etc/redhat-release" "/etc/redhat-release"
run_file "/etc/centos-release" "/etc/centos-release"
run_file "/etc/fedora-release" "/etc/fedora-release"
run_file "/etc/system-release" "/etc/system-release"

# Debian family
run_file "/etc/debian_version" "/etc/debian_version"
run_file "/etc/lsb-release" "/etc/lsb-release"
run_cmd "lsb_release -a" "if command -v lsb_release >/dev/null 2>/dev/null; then lsb_release -a; else exit 1; fi"

# Generic
run_file "/etc/issue" "/etc/issue"
run_file "/etc/issue.net" "/etc/issue.net"

# Old SuSE
run_file "/etc/SuSE-release" "/etc/SuSE-release"

# Catch-all: dump all /etc/*release and /etc/*version files
run_cmd "release/version files in /etc (catch-all)" \
    "for f in /etc/*release /etc/*version; do if [ -r \"\$f\" ]; then echo \"### \$f\"; cat \"\$f\" 2>/dev/null; fi; done"

# ============================================================
# 5. NETWORK INTERFACES & IPs
# ============================================================
section "5. NETWORK INTERFACES & IPs"

run_cmd "ifconfig -a" "if command -v ifconfig >/dev/null 2>/dev/null; then ifconfig -a; elif [ -x /sbin/ifconfig ]; then /sbin/ifconfig -a; else exit 1; fi"

run_cmd "ip addr show" "if command -v ip >/dev/null 2>/dev/null; then ip addr show; elif [ -x /sbin/ip ]; then /sbin/ip addr show; else exit 1; fi"

run_cmd "ip -6 addr show (IPv6)" "if command -v ip >/dev/null 2>/dev/null; then ip -6 addr show; elif [ -x /sbin/ip ]; then /sbin/ip -6 addr show; else exit 1; fi"

run_cmd "hostname -I" "hostname -I"
run_cmd "hostname -i (old flag)" "hostname -i"

run_file "/proc/net/dev" "/proc/net/dev"
run_file "/proc/net/if_inet6" "/proc/net/if_inet6"

run_cmd "netstat -i (interface stats)" "if command -v netstat >/dev/null 2>/dev/null; then netstat -i; else exit 1; fi"

# Interface details from /sys
echo "--- /sys/class/net interface listing ---"
if [ -d /sys/class/net ]; then
    for _iface in /sys/class/net/*; do
        _ifname=$(basename "$_iface" 2>/dev/null)
        if [ -n "$_ifname" ]; then
            echo "  Interface: $_ifname"
            if [ -r "$_iface/address" ]; then
                echo "    MAC: $(cat $_iface/address 2>/dev/null)"
            fi
            if [ -r "$_iface/carrier" ]; then
                echo "    Carrier: $(cat $_iface/carrier 2>/dev/null)"
            fi
            if [ -r "$_iface/operstate" ]; then
                echo "    State: $(cat $_iface/operstate 2>/dev/null)"
            fi
        fi
    done
else
    echo "[NOT AVAILABLE]"
fi

run_file "/etc/hosts" "/etc/hosts"

# ============================================================
# 6. ARP TABLE & ROUTES
# ============================================================
section "6. ARP TABLE & ROUTES"

# ARP
run_cmd "arp -a" "if command -v arp >/dev/null 2>/dev/null; then arp -a; elif [ -x /sbin/arp ]; then /sbin/arp -a; else exit 1; fi"

run_cmd "arp -an (numeric)" "if command -v arp >/dev/null 2>/dev/null; then arp -an; elif [ -x /sbin/arp ]; then /sbin/arp -an; else exit 1; fi"

run_cmd "ip neigh show" "if command -v ip >/dev/null 2>/dev/null; then ip neigh show; elif [ -x /sbin/ip ]; then /sbin/ip neigh show; else exit 1; fi"

run_file "/proc/net/arp" "/proc/net/arp"

# Routes
run_cmd "route -n" "if command -v route >/dev/null 2>/dev/null; then route -n; elif [ -x /sbin/route ]; then /sbin/route -n; else exit 1; fi"

run_cmd "route (without -n)" "if command -v route >/dev/null 2>/dev/null; then route; elif [ -x /sbin/route ]; then /sbin/route; else exit 1; fi"

run_cmd "netstat -rn" "if command -v netstat >/dev/null 2>/dev/null; then netstat -rn; else exit 1; fi"

run_cmd "ip route show" "if command -v ip >/dev/null 2>/dev/null; then ip route show; elif [ -x /sbin/ip ]; then /sbin/ip route show; else exit 1; fi"

run_cmd "ip route show table all" "if command -v ip >/dev/null 2>/dev/null; then ip route show table all; elif [ -x /sbin/ip ]; then /sbin/ip route show table all; else exit 1; fi"

run_file "/proc/net/route" "/proc/net/route"
run_file "/proc/net/ipv6_route" "/proc/net/ipv6_route"

# ============================================================
# 7. DNS ARTIFACTS
# ============================================================
section "7. DNS ARTIFACTS"

run_file "/etc/resolv.conf" "/etc/resolv.conf"
run_file "/etc/hosts" "/etc/hosts"
run_file "/etc/nsswitch.conf" "/etc/nsswitch.conf"
run_file "/etc/host.conf" "/etc/host.conf"
run_file "/etc/network/interfaces" "/etc/network/interfaces"

echo "--- /etc/nsswitch.conf hosts line ---"
if [ -r /etc/nsswitch.conf ]; then
    grep -i '^hosts:' /etc/nsswitch.conf 2>/dev/null || echo "(no hosts: line)"
else
    echo "[NOT AVAILABLE]"
fi

# Resolution tests
run_cmd "getent hosts localhost" "if command -v getent >/dev/null 2>/dev/null; then getent hosts localhost; else exit 1; fi"

run_cmd "getent hosts \$(hostname)" \
    "if command -v getent >/dev/null 2>/dev/null; then h=\$(hostname 2>/dev/null); if [ -n \"\$h\" ]; then getent hosts \"\$h\"; else exit 1; fi; else exit 1; fi"

run_cmd "host localhost" "if command -v host >/dev/null 2>/dev/null; then host localhost; else exit 1; fi"

run_cmd "host \$(hostname)" \
    "if command -v host >/dev/null 2>/dev/null; then h=\$(hostname 2>/dev/null); if [ -n \"\$h\" ]; then host \"\$h\"; else exit 1; fi; else exit 1; fi"

# nslookup with built-in timeout
echo "--- nslookup 127.0.0.1 (3s timeout) ---"
if command -v nslookup >/dev/null 2>/dev/null; then
    ( nslookup 127.0.0.1 2>/dev/null ) &
    _nspid=$!
    ( sleep 3 && kill -9 $_nspid 2>/dev/null ) &
    wait $_nspid 2>/dev/null
else
    echo "[NOT AVAILABLE]"
fi

run_cmd "dig -v (version check)" "if command -v dig >/dev/null 2>/dev/null; then dig -v; else exit 1; fi"

# ============================================================
# 8. TRUST RELATIONSHIPS
# ============================================================
section "8. TRUST RELATIONSHIPS"

run_file "/etc/hosts.equiv" "/etc/hosts.equiv"
run_file "/etc/shosts.equiv" "/etc/shosts.equiv"

run_file "/etc/ssh/ssh_known_hosts" "/etc/ssh/ssh_known_hosts"
run_file "/etc/ssh/ssh_known_hosts2" "/etc/ssh/ssh_known_hosts2"

# SSH daemon config analysis
echo "--- /etc/ssh/sshd_config key settings ---"
if [ -r /etc/ssh/sshd_config ]; then
    grep -i '^PermitRootLogin' /etc/ssh/sshd_config 2>/dev/null || echo "PermitRootLogin: not explicitly set (defaults vary)"
    grep -i '^PasswordAuthentication' /etc/ssh/sshd_config 2>/dev/null || echo "PasswordAuthentication: not explicitly set"
    grep -i '^PubkeyAuthentication' /etc/ssh/sshd_config 2>/dev/null || echo "PubkeyAuthentication: not explicitly set"
    grep -iE '^(AllowUsers|AllowGroups|DenyUsers|DenyGroups)' /etc/ssh/sshd_config 2>/dev/null || echo "(no user/group restrictions)"
else
    echo "[NOT AVAILABLE]"
fi

run_file "/etc/ssh/ssh_config (client config)" "/etc/ssh/ssh_config"

# Per-user trust files sweep
echo "--- User trust files (/.rhosts, /.shosts, /.netrc, /.ssh/*) ---"
for _homedir in /root /home/*; do
    if [ ! -d "$_homedir" ]; then
        continue
    fi
    for _tf in .rhosts .shosts .netrc .ssh/known_hosts .ssh/known_hosts2 .ssh/authorized_keys .ssh/authorized_keys2 .ssh/config; do
        _tpath="${_homedir}/${_tf}"
        if [ -e "$_tpath" ]; then
            echo "### $_tpath"
            ls -l "$_tpath" 2>/dev/null
            if [ -r "$_tpath" ]; then
                cat "$_tpath" 2>/dev/null
            else
                echo "[NOT READABLE]"
            fi
            echo ""
        fi
    done
done

# Find-based sweep for trust files (deeper search)
run_cmd "find trust files (max depth 4)" \
    "if command -v find >/dev/null 2>/dev/null; then find /root /home /var /opt -maxdepth 4 \\( -name .rhosts -o -name .shosts -o -name .netrc -o -name known_hosts -o -name authorized_keys -o -name authorized_keys2 \\) -print 2>/dev/null; else exit 1; fi"

# ============================================================
# 9. INSTALLED PACKAGES
# ============================================================
section "9. INSTALLED PACKAGES"

# Detect package manager type
PKG_TYPE="unknown"
if command -v rpm >/dev/null 2>/dev/null; then
    PKG_TYPE="rpm"
elif command -v dpkg >/dev/null 2>/dev/null; then
    PKG_TYPE="deb"
fi
echo "Detected package type: $PKG_TYPE"
echo ""

# RPM-based
run_cmd "rpm -qa (all packages)" "if command -v rpm >/dev/null 2>/dev/null; then rpm -qa; else exit 1; fi"
run_cmd "rpm -qa --last (recently installed)" "if command -v rpm >/dev/null 2>/dev/null; then rpm -qa --last 2>/dev/null; else exit 1; fi"
run_cmd "yum list installed" "if command -v yum >/dev/null 2>/dev/null; then yum list installed 2>/dev/null; else exit 1; fi"
run_cmd "yum repolist" "if command -v yum >/dev/null 2>/dev/null; then yum repolist 2>/dev/null; else exit 1; fi"
run_cmd "dnf list installed" "if command -v dnf >/dev/null 2>/dev/null; then dnf list installed 2>/dev/null; else exit 1; fi"

# DEB-based
run_cmd "dpkg -l (all packages)" "if command -v dpkg >/dev/null 2>/dev/null; then dpkg -l; else exit 1; fi"
run_cmd "dpkg --get-selections" "if command -v dpkg >/dev/null 2>/dev/null; then dpkg --get-selections 2>/dev/null; else exit 1; fi"
run_cmd "dpkg-query -W" "if command -v dpkg-query >/dev/null 2>/dev/null; then dpkg-query -W; else exit 1; fi"
run_cmd "apt list --installed" "if command -v apt >/dev/null 2>/dev/null; then apt list --installed 2>/dev/null; else exit 1; fi"
run_cmd "apt-cache policy" "if command -v apt-cache >/dev/null 2>/dev/null; then apt-cache policy 2>/dev/null; else exit 1; fi"
run_cmd "aptitude search ~i" "if command -v aptitude >/dev/null 2>/dev/null; then aptitude search '~i' 2>/dev/null; else exit 1; fi"

# Package manager logs (recent activity)
echo "--- /var/log/yum.log (last 50 lines) ---"
if [ -r /var/log/yum.log ]; then
    tail -50 /var/log/yum.log 2>/dev/null
else
    echo "[NOT AVAILABLE]"
fi

echo "--- /var/log/dnf.log (last 50 lines) ---"
if [ -r /var/log/dnf.log ]; then
    tail -50 /var/log/dnf.log 2>/dev/null
else
    echo "[NOT AVAILABLE]"
fi

echo "--- /var/log/dpkg.log (last 50 lines) ---"
if [ -r /var/log/dpkg.log ]; then
    tail -50 /var/log/dpkg.log 2>/dev/null
else
    echo "[NOT AVAILABLE]"
fi

# ============================================================
# 10. SECURITY SOFTWARE (EDR/AV)
# ============================================================
section "10. SECURITY SOFTWARE (EDR/AV)"

# Unified EDR/AV detection pattern
EDR_PATTERN="crowdstrike|falcon|falcon-sensor|carbon.?black|cbdaemon|cbdefense|cbsensor|microsoft defender|mdatp|defender|sentinelone|sentinelctl|symantec|rtvscand|smc|sep|mcafee|masvc|mfetp|cma|uvscan|trend micro|ds_agent|ds_am|officescan|sophos|savd|sophosd|eset|kaspersky|kesl|kav|clamav|clamd|freshclam|chkrootkit|rkhunter|aide|tripwire|ossec|wazuh|qualys|qualys-cloud-agent|tanium|cylance|cyserver|cyvera|fireeye|xagt|cortex|traps|palo alto|elastic-agent|filebeat|auditbeat|endpoint-security|splunk|splunkd|universalforwarder"

EDR_MOD_PATTERN="falcon|crowdstrike|carbon|cb|cbdefense|mdatp|defender|sentinel|symantec|symev|mcafee|mfe|trend|sophos|eset|kaspersky|kav|klif|clam|ossec|wazuh|qualys|tanium|cylance|fireeye|xagt|cortex|traps|elastic|splunk|audit|fanotify|onaccess|edr|av"

# Process scans
run_cmd "ps aux | grep EDR/AV" \
    "ps aux 2>/dev/null | grep -iE \"$EDR_PATTERN\" | grep -v grep || exit 1"

run_cmd "ps -ef | grep EDR/AV (old-system fallback)" \
    "ps -ef 2>/dev/null | grep -iE \"$EDR_PATTERN\" | grep -v grep || exit 1"

# Service scans (all init systems)
run_cmd "systemctl list-units (EDR/AV services)" \
    "if command -v systemctl >/dev/null 2>/dev/null; then systemctl list-units --type=service --all 2>/dev/null | grep -iE \"$EDR_PATTERN\" | grep -v grep || exit 1; else exit 1; fi"

run_cmd "systemctl list-unit-files (EDR/AV)" \
    "if command -v systemctl >/dev/null 2>/dev/null; then systemctl list-unit-files 2>/dev/null | grep -iE \"$EDR_PATTERN\" | grep -v grep || exit 1; else exit 1; fi"

run_cmd "chkconfig --list (EDR/AV services)" \
    "if command -v chkconfig >/dev/null 2>/dev/null; then chkconfig --list 2>/dev/null | grep -iE \"$EDR_PATTERN\" | grep -v grep || exit 1; else exit 1; fi"

run_cmd "service --status-all (EDR/AV)" \
    "if command -v service >/dev/null 2>/dev/null; then service --status-all 2>/dev/null | grep -iE \"$EDR_PATTERN\" | grep -v grep || exit 1; else exit 1; fi"

run_cmd "/etc/init.d/ EDR/AV scripts" \
    "ls -1 /etc/init.d/ 2>/dev/null | grep -iE \"$EDR_PATTERN\" || exit 1"

# Kernel modules
run_cmd "lsmod | grep EDR/AV" \
    "if command -v lsmod >/dev/null 2>/dev/null; then lsmod 2>/dev/null | grep -iE \"$EDR_MOD_PATTERN\" | grep -v grep || exit 1; else exit 1; fi"

run_cmd "lsmod (full, first 100 lines)" \
    "if command -v lsmod >/dev/null 2>/dev/null; then lsmod 2>/dev/null | head -100; else exit 1; fi"

run_cmd "/proc/modules grep EDR/AV" \
    "grep -iE \"$EDR_MOD_PATTERN\" /proc/modules 2>/dev/null || exit 1"

# Install path sweep (30+ known security product paths)
run_cmd "Security product install paths sweep" \
    "for _sp in /opt/CrowdStrike /opt/crowdstrike /opt/falcon /opt/carbonblack /opt/CarbonBlack /opt/cb /var/opt/carbonblack /opt/microsoft /etc/opt/microsoft /var/opt/microsoft /opt/sentinelone /opt/SentinelOne /opt/symantec /opt/Symantec /opt/McAfee /opt/mcafee /usr/local/McAfee /opt/TrendMicro /opt/trend /opt/ds_agent /opt/sophos-av /opt/Sophos /opt/eset /opt/kaspersky /opt/kaspersky/kesl /var/lib/clamav /etc/clamav /var/ossec /opt/ossec /var/ossec/bin /opt/wazuh-agent /var/ossec/etc /usr/local/qualys /etc/qualys /opt/qualys /opt/Tanium /opt/tanium /opt/Cylance /opt/cylance /opt/fireeye /opt/FireEye /opt/traps /opt/cortex /opt/panw /opt/elastic-agent /opt/Elastic /etc/elastic-agent /opt/splunkforwarder /opt/splunk /opt/aide /etc/aide /etc/tripwire; do if [ -e \"\$_sp\" ]; then echo \"### \$_sp\"; ls -ld \"\$_sp\" 2>/dev/null; fi; done"

# Security package scans (separate from general packages for targeted output)
run_cmd "rpm -qa | grep EDR/AV" \
    "if command -v rpm >/dev/null 2>/dev/null; then rpm -qa 2>/dev/null | grep -iE \"crowdstrike|falcon|carbon.?black|cbdaemon|cbdefense|microsoft|mdatp|defender|sentinelone|symantec|mcafee|trend|sophos|eset|kaspersky|clamav|chkrootkit|rkhunter|aide|tripwire|ossec|wazuh|qualys|tanium|cylance|fireeye|cortex|traps|elastic-agent|splunkforwarder\"; else exit 1; fi"

run_cmd "dpkg-query -W | grep EDR/AV" \
    "if command -v dpkg-query >/dev/null 2>/dev/null; then dpkg-query -W 2>/dev/null | grep -iE \"crowdstrike|falcon|carbon.?black|cbdaemon|cbdefense|microsoft|mdatp|defender|sentinelone|symantec|mcafee|trend|sophos|eset|kaspersky|clamav|chkrootkit|rkhunter|aide|tripwire|ossec|wazuh|qualys|tanium|cylance|fireeye|cortex|traps|elastic-agent|splunkforwarder\"; else exit 1; fi"

# MAC systems (SELinux, AppArmor)
run_cmd "getenforce (SELinux)" "getenforce 2>/dev/null || sestatus 2>/dev/null"
run_cmd "aa-status (AppArmor)" "aa-status 2>/dev/null || apparmor_status 2>/dev/null"
run_cmd "auditd process check" "ps aux 2>/dev/null | grep -i auditd | grep -v grep || exit 1"

# ============================================================
# 11. MOUNTED FILESYSTEMS
# ============================================================
section "11. MOUNTED FILESYSTEMS"

run_cmd "mount" "mount"
run_file "/proc/mounts" "/proc/mounts"
run_file "/etc/mtab" "/etc/mtab"
run_file "/etc/fstab" "/etc/fstab"

run_cmd "df -h" "df -h"
run_cmd "df -k (old system fallback)" "df -k"

run_cmd "lsblk" "if command -v lsblk >/dev/null 2>/dev/null; then lsblk; else exit 1; fi"
run_cmd "lsblk -f (filesystem info)" "if command -v lsblk >/dev/null 2>/dev/null; then lsblk -f 2>/dev/null; else exit 1; fi"
run_cmd "blkid" "blkid 2>/dev/null"

run_cmd "fdisk -l" "if command -v fdisk >/dev/null 2>/dev/null; then fdisk -l 2>/dev/null; elif [ -x /sbin/fdisk ]; then /sbin/fdisk -l 2>/dev/null; else exit 1; fi"

run_file "/proc/partitions" "/proc/partitions"

run_cmd "findmnt" "if command -v findmnt >/dev/null 2>/dev/null; then findmnt; else exit 1; fi"

run_cmd "du -sh / (root disk usage)" "du -sh / 2>/dev/null"

# ============================================================
# BONUS: ADDITIONAL SYSTEM INTELLIGENCE
# ============================================================
section "BONUS: ADDITIONAL SYSTEM INTELLIGENCE"

run_cmd "uptime" "uptime"
run_cmd "w (who is logged in)" "w"
run_cmd "last -20 (recent logins)" "last -20 2>/dev/null || last 2>/dev/null | head -20"
run_cmd "lastlog" "lastlog 2>/dev/null | head -30"

run_file "/etc/passwd" "/etc/passwd"
run_file "/etc/group" "/etc/group"

echo "--- /etc/shadow readable check ---"
if [ -r /etc/shadow ]; then
    echo "WARNING: /etc/shadow is READABLE (privilege escalation vector)"
else
    echo "/etc/shadow is NOT readable (normal)"
fi

# Crontabs
echo "--- crontab entries ---"
run_cmd "Current user crontab" "crontab -l 2>/dev/null"

echo "--- System crontabs ---"
for _cf in /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/*; do
    if [ -f "$_cf" ] 2>/dev/null; then
        echo "### $_cf"
        cat "$_cf" 2>/dev/null
    fi
done 2>/dev/null
echo "(end of crontab scan)"

# Environment
run_cmd "env" "env"
run_cmd "set (first 200 lines)" "set 2>/dev/null | head -200"

# Hardware
run_cmd "/proc/cpuinfo (first 80 lines)" "head -80 /proc/cpuinfo 2>/dev/null"
run_file "/proc/meminfo" "/proc/meminfo"
run_cmd "free -m" "free -m 2>/dev/null || free 2>/dev/null"

# Open ports
run_cmd "netstat -tlnp (TCP listeners)" "if command -v netstat >/dev/null 2>/dev/null; then netstat -tlnp 2>/dev/null; else exit 1; fi"
run_cmd "netstat -ulnp (UDP listeners)" "if command -v netstat >/dev/null 2>/dev/null; then netstat -ulnp 2>/dev/null; else exit 1; fi"
run_cmd "netstat -an (all connections, first 100)" "if command -v netstat >/dev/null 2>/dev/null; then netstat -an 2>/dev/null | head -100; else exit 1; fi"
run_cmd "ss -tlnp" "if command -v ss >/dev/null 2>/dev/null; then ss -tlnp 2>/dev/null; else exit 1; fi"
run_cmd "lsof -i (first 50)" "if command -v lsof >/dev/null 2>/dev/null; then lsof -i 2>/dev/null | head -50; else exit 1; fi"

# Shell profiles
run_file "/etc/profile" "/etc/profile"
run_cmd "~/.bashrc" "if [ -r \"\$HOME/.bashrc\" ]; then cat \"\$HOME/.bashrc\"; else exit 1; fi"
run_cmd "~/.bash_history (last 100)" "if [ -r \"\$HOME/.bash_history\" ]; then tail -100 \"\$HOME/.bash_history\"; else exit 1; fi"

# ============================================================
# FOOTER
# ============================================================
echo ""
echo "################################################################################"
echo "# COLLECTION COMPLETE"
echo "# Finished at: $(date 2>/dev/null)"
echo "# Output saved to: $OUTFILE"
echo "################################################################################"

exit 0
