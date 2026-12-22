"""Load a .pkt in the installed Packet Tracer and report what its own log says.

Packet Tracer replays every device's saved config through its CLI at load time and logs it, so this
shows crashes and IOS errors ("% Invalid input ...") without touching the GUI.
Usage: python ptcheck.py file.pkt [--show]   (kills only the process it started)
"""
import base64
import glob
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pkt_codec  # noqa: E402

PT = r"C:\Program Files\Cisco Packet Tracer 9.0.1\bin\PacketTracer.exe"
LOGS = os.path.expanduser(r"~\Cisco Packet Tracer 9.0.1\logs")
NOISE = "C:\\jenkins\\workspace\\SGME\\SGME_PT901\\M_SGME_PT901_Release_Win64\\"


def read_log(path):
    pkt_codec.KEY, pkt_codec.IV = bytes([186]) * 16, bytes([190]) * 16
    out = []
    for line in open(path, errors="ignore"):
        line = line.strip()
        if not line:
            continue
        try:
            d = base64.b64decode(line)
            n = len(d)
            s = bytes(d[n - 1 - i] ^ ((n - i * n) & 0xFF) for i in range(n))
            out.append(pkt_codec.eax_decrypt(s).decode("utf8", "replace").replace(NOISE, ""))
        except Exception:
            out.append("?undecodable")
    pkt_codec.KEY, pkt_codec.IV = bytes([137]) * 16, bytes([16]) * 16
    return out


def check(pkt, wait=60, show=False):
    pkt = os.path.abspath(pkt)  # Packet Tracer does not resolve relative paths
    before = set(glob.glob(LOGS + r"\pt_*.log"))
    p = subprocess.Popen([PT, pkt])
    t0 = time.time()
    log = None
    while time.time() - t0 < wait:
        time.sleep(2)
        for f in sorted(set(glob.glob(LOGS + r"\pt_*.log")) - before):
            if any("Opening file:" in l and os.path.basename(pkt) in l for l in read_log(f)):
                log = f
        title = subprocess.run(
            ["powershell", "-NoProfile", "-Command", "(Get-Process -Id %d -ErrorAction SilentlyContinue).MainWindowTitle" % p.pid],
            capture_output=True, text=True).stdout.strip()
        if log and os.path.basename(pkt) in title:
            break
    alive = os.path.basename(pkt) in title  # window opened and shows the file name = loaded for real
    subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True)
    time.sleep(2)
    lines = read_log(log) if log else []
    errs = [l for l in lines if " % " in l or "Invalid" in l or "ERROR" in l or "Incomplete" in l or "Ambiguous" in l]
    loaded = [l.split("to ")[-1] for l in lines if "Changed device name" in l]
    stages = any("Loading Code Testing" in l for l in lines)
    replayed = sum(1 for l in lines if "(config" in l)
    print("log:", os.path.basename(log) if log else None, "| devices loaded:", len(loaded), "| reached end of load:", stages,
          "| WINDOW OPENED:", alive, "| title:", title[:60])
    print("cli lines replayed:", replayed, "| errors:", len(errs))
    for e in errs[:40]:
        print("  ", e[:200])
    if show:
        print("\n".join(lines[-60:]))
    return log, lines


if __name__ == "__main__":
    check(sys.argv[1], show="--show" in sys.argv)
