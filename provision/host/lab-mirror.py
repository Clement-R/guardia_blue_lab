#!/usr/bin/env python3
"""lab-mirror: tc port mirroring of the "detlab" network to the sensor's capture NIC.

Installed as a libvirt qemu hook (/etc/libvirt/hooks/qemu.d/lab-mirror), it runs every time a
lab VM starts (vagrant up, virsh start, snapshot revert) and (re)applies the mirror:

  - ingress of every lab VM tap on detlab (frames the VMs send: east-west + outbound north-south)
  - egress of the detlab bridge itself (frames the host sends in: NAT replies = inbound north-south)
  -> copied with "mirred egress mirror" to the sensor's tap on the isolated "detcap" network.

The sensor's own detlab tap is never mirrored (its log shipping would be captured and shipped
again). Each frame is copied exactly once.

A libvirt hook must not call back into libvirt (virsh): VM interfaces are read from the domain
XML given on stdin and from the live status files in /run/libvirt/qemu/.

Manual use (root):  lab-mirror apply   |   lab-mirror status
"""
import glob, os, subprocess, sys, time
import xml.etree.ElementTree as ET

LAB_NET = os.environ.get("LAB_NET", "detlab")
CAP_NET = os.environ.get("CAP_NET", "detcap")
STATUS_DIR = "/run/libvirt/qemu"
NET_DIRS = ["/run/libvirt/network", "/etc/libvirt/qemu/networks"]
LOG = "/var/log/lab-mirror.log"


def log(msg):
    line = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()) + " " + msg
    try:
        with open(LOG, "a") as f:
            f.write(line + "\n")
    except OSError:
        pass
    if sys.stdout.isatty():
        print(line)


def interfaces(domain_el):
    """[(network, tap)] for every network interface of a <domain> element."""
    out = []
    for i in domain_el.findall("./devices/interface"):
        src, tgt = i.find("source"), i.find("target")
        if src is not None and tgt is not None and src.get("network") and tgt.get("dev"):
            out.append((src.get("network"), tgt.get("dev")))
    return out


def running_domains(stdin_xml=None):
    """{name: [(network, tap)]} from the status files, plus the domain given on stdin."""
    doms = {}
    for path in glob.glob(os.path.join(STATUS_DIR, "*.xml")):
        try:
            root = ET.parse(path).getroot()
        except ET.ParseError:
            continue
        d = root if root.tag == "domain" else root.find("domain")
        if d is not None and d.findtext("name"):
            doms[d.findtext("name")] = interfaces(d)
    if stdin_xml:
        try:
            d = ET.fromstring(stdin_xml)
            d = d if d.tag == "domain" else d.find("domain")
            if d is not None and d.findtext("name"):
                doms[d.findtext("name")] = interfaces(d)
        except ET.ParseError:
            pass
    return doms


def bridge_of(net):
    for d in NET_DIRS:
        p = os.path.join(d, net + ".xml")
        if os.path.exists(p):
            b = ET.parse(p).getroot().find("bridge")
            if b is not None and b.get("name"):
                return b.get("name")
    return None


def tc(*args, check=True):
    r = subprocess.run(["tc", *args], capture_output=True, text=True)
    if check and r.returncode != 0:
        log("tc " + " ".join(args) + " -> " + r.stderr.strip())
    return r


def exists(dev):
    return os.path.exists("/sys/class/net/" + dev)


def mirror(dev, direction, cap):
    tc("qdisc", "replace", "dev", dev, "clsact")
    tc("filter", "del", "dev", dev, direction, check=False)          # idempotent re-apply
    tc("filter", "add", "dev", dev, direction, "matchall",
       "action", "mirred", "egress", "mirror", "dev", cap)


def apply(stdin_xml=None):
    doms = running_domains(stdin_xml)
    caps = [(n, t) for n, ifs in doms.items() for (net, t) in ifs if net == CAP_NET]
    if not caps:
        log("sensor not running (no tap on %s): nothing to mirror" % CAP_NET)
        return 0
    sensor, cap = caps[0]
    if not exists(cap):
        log("capture tap %s of %s does not exist yet" % (cap, sensor))
        return 0
    srcs = [(n, t) for n, ifs in doms.items() if n != sensor
            for (net, t) in ifs if net == LAB_NET and exists(t)]
    for name, tap in srcs:
        mirror(tap, "ingress", cap)
    br = bridge_of(LAB_NET)
    if br and exists(br):
        mirror(br, "egress", cap)
    log("mirror -> %s (%s): ingress %s; egress %s" % (
        cap, sensor, ", ".join("%s(%s)" % (t, n) for n, t in srcs) or "-", br or "-"))
    return 0


def status():
    doms = running_domains()
    br = bridge_of(LAB_NET)
    devs = [t for ifs in doms.values() for (net, t) in ifs if net == LAB_NET] + ([br] if br else [])
    for dev in devs:
        for direction in ("ingress", "egress"):
            out = tc("-s", "filter", "show", "dev", dev, direction, check=False).stdout.strip()
            if "mirred" in out:
                print("== %s %s\n%s\n" % (dev, direction, out))


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] == ["apply"]:
        sys.exit(apply())
    if args[:1] == ["status"]:
        sys.exit(status())
    # libvirt hook call: <domain> <operation> <sub-operation> <extra>, domain XML on stdin
    if len(args) >= 2 and args[1] in ("started", "reconnect"):
        xml = sys.stdin.read() if not sys.stdin.isatty() else None
        try:
            apply(xml)
        except Exception as e:          # never block a VM start
            log("error: %r" % e)
    sys.exit(0)
