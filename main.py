"""
Security Control & Internet Blocker  (single file, Windows only)

Run:    python app.py        (pip install PyQt6 first)
Build:  build.bat            (makes one portable .exe with your icon)

Everything lives in this one file, including your icon, so nothing can go missing.
Settings are real Windows state (firewall rules, services, registry), so they stay
after a restart whether the app is installed or only run as a portable .exe.
"""
import sys
import os
import re
import json
import ctypes
import hashlib
import base64
import subprocess
from pathlib import Path

import winreg

from PyQt6.QtCore import Qt, QThread, pyqtSignal, QSize, QUrl, QFileInfo, QRectF, QPointF, QEvent
from PyQt6.QtGui import (
    QDesktopServices, QPainter, QColor, QFont, QGuiApplication, QIcon, QPixmap,
    QPen, QBrush, QPolygonF, QPainterPath, QLinearGradient, QRadialGradient,
    QShortcut, QKeySequence,
)
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QFrame, QLabel, QPushButton, QLineEdit,
    QHBoxLayout, QVBoxLayout, QGridLayout, QScrollArea, QFileDialog, QMessageBox,
    QDialog, QAbstractButton, QProgressBar, QFileIconProvider, QMenu,
    QButtonGroup, QGraphicsDropShadowEffect,
)


# ==========================================================================
# helpers
# ==========================================================================

CREATE_NO_WINDOW = 0x08000000


def run(cmd, timeout=600):
    try:
        p = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            creationflags=CREATE_NO_WINDOW, encoding="utf-8", errors="replace",
        )
        return p.returncode, ((p.stdout or "") + (p.stderr or "")).strip()
    except FileNotFoundError:
        return 127, f"Command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "Timed out."


def ps(script, timeout=600):
    full = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script
    return run(["powershell", "-NoProfile", "-NonInteractive",
                "-ExecutionPolicy", "Bypass", "-Command", full], timeout)


def q(s):
    """Quote a string for PowerShell (single-quoted)."""
    return "'" + s.replace("'", "''") + "'"

# ==========================================================================
# program scanner
# ==========================================================================

SKIP_EXE = re.compile(
    r"unins|uninstall|crash|report|helper|updater|update|setup|install|vc_redist|"
    r"vcredist|dotnet|elevate|notification_helper|squirrel|stub|launcher_uninstall", re.I)
SKIP_NAME = re.compile(
    r"uninstall|readme|manual|help|website|documentation|release notes|license|"
    r"what's new|support|online|visit|web site|survey", re.I)
SKIP_FOLDERS = {
    "common files", "windows nt", "windows mail", "windows media player", "windows photo viewer",
    "windows defender", "windows defender advanced threat protection", "windowsapps",
    "windowspowershell", "internet explorer", "modifiablewindowsapps", "reference assemblies",
    "msbuild", "dotnet", "microsoft update health tools", "uninstall information",
    "windows security", "windows portable devices", "windows sidebar", "microsoft.net",
    "installer", "temp", "packages", "microsoft", "desktop.ini",
}

WINDIR = os.environ.get("WINDIR", r"C:\Windows").lower()


def _norm(p):
    return os.path.normpath(p).lower()


def _good_exe(path):
    if not path or not path.lower().endswith(".exe"):
        return False
    n = _norm(path)
    if n.startswith(WINDIR + "\\"):
        return False
    return os.path.isfile(path)


def find_exes(folder, depth=2, limit=25):
    found = []
    base = Path(folder)
    if not base.is_dir():
        return found
    try:
        for root, dirs, files in os.walk(base):
            rel = Path(root).relative_to(base)
            if len(rel.parts) >= depth:
                dirs[:] = []
            for f in files:
                if f.lower().endswith(".exe") and not SKIP_EXE.search(f):
                    found.append(str(Path(root) / f))
                    if len(found) >= limit:
                        return found
    except OSError:
        pass
    return found


def _generic_dirs():
    out = set()
    for k in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "LOCALAPPDATA", "APPDATA",
              "USERPROFILE", "SystemDrive", "ProgramData"):
        v = os.environ.get(k)
        if v:
            out.add(_norm(v))
            out.add(_norm(v + "\\"))
    out.add(_norm(os.environ.get("LOCALAPPDATA", "") + "\\Programs"))
    return out


class Collector:
    def __init__(self):
        self.apps = {}          # lower-name -> entry
        self.claimed = set()    # normalized exe paths already in some entry
        self.generic = _generic_dirs()

    def add(self, name, exes):
        name = (name or "").strip()
        exes = [e for e in dict.fromkeys(exes) if _good_exe(e)]
        if not name or not exes:
            return False
        key = name.lower()
        entry = self.apps.get(key)
        if entry is None:
            entry = {"name": name, "exes": [], "custom": False}
            self.apps[key] = entry
        have = {_norm(e) for e in entry["exes"]}
        for e in exes:
            if _norm(e) not in have:
                entry["exes"].append(e)
                have.add(_norm(e))
            self.claimed.add(_norm(e))
        return True

    def is_claimed(self, exe):
        return _norm(exe) in self.claimed

    def siblings(self, main, install_loc=None):
        """main exe plus the other exes of the same program (for a full block)."""
        exes = [main]
        folder = install_loc or os.path.dirname(main)
        if folder and _norm(folder) not in self.generic and not _norm(folder).startswith(WINDIR):
            exes += find_exes(folder, depth=2, limit=20)
        return exes


# ------------------------------------------------------------- 1. registry
def _from_uninstall(col):
    sub = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    roots = [
        (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY),
        (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY),
        (winreg.HKEY_CURRENT_USER, 0),
        (winreg.HKEY_CURRENT_USER, winreg.KEY_WOW64_32KEY),
    ]
    for hive, flag in roots:
        try:
            key = winreg.OpenKey(hive, sub, 0, winreg.KEY_READ | flag)
        except OSError:
            continue
        for i in range(winreg.QueryInfoKey(key)[0]):
            try:
                sk = winreg.OpenKey(key, winreg.EnumKey(key, i))
            except OSError:
                continue

            def val(n):
                try:
                    return winreg.QueryValueEx(sk, n)[0]
                except OSError:
                    return None

            name = val("DisplayName")
            if not isinstance(name, str) or not name.strip():
                continue
            if val("SystemComponent") == 1 or val("ParentKeyName") or val("ReleaseType") in ("Update", "Hotfix"):
                continue
            if re.search(r"^(update for|security update|hotfix)|redistributable|runtime|driver package|"
                         r"\bsdk\b|visual c\+\+|\.net (framework|runtime|core)", name, re.I):
                continue
            loc = val("InstallLocation")
            loc = loc.strip().strip('"') if isinstance(loc, str) and loc.strip() else None
            main = None
            icon = val("DisplayIcon")
            if isinstance(icon, str):
                icon = re.sub(r",\s*-?\d+$", "", icon.strip()).strip().strip('"')
                if _good_exe(icon) and not SKIP_EXE.search(os.path.basename(icon)):
                    main = icon
            if main:
                col.add(name, col.siblings(main, loc))
            elif loc and os.path.isdir(loc) and _norm(loc) not in col.generic:
                col.add(name, find_exes(loc))


# --------------------------------------------------------- 2. shortcuts
LNK_SCRIPT = r"""
$sh=New-Object -ComObject WScript.Shell
$dirs=@("$env:ProgramData\Microsoft\Windows\Start Menu\Programs","$env:APPDATA\Microsoft\Windows\Start Menu\Programs",
        [Environment]::GetFolderPath('Desktop'),"$env:PUBLIC\Desktop") | Where-Object { Test-Path $_ }
$items=foreach($f in (Get-ChildItem $dirs -Recurse -Filter *.lnk -ErrorAction SilentlyContinue)){
  try{ $t=$sh.CreateShortcut($f.FullName).TargetPath
       if($t -and $t.ToLower().EndsWith('.exe')){ [pscustomobject]@{n=$f.BaseName;t=$t} } }catch{}
}
if($items){ @($items) | ConvertTo-Json -Compress } else { '[]' }
"""


def _from_shortcuts(col):
    rc, out = ps(LNK_SCRIPT, 180)
    try:
        data = json.loads(out[out.index("["):]) if "[" in out else []
    except Exception:
        return
    if isinstance(data, dict):
        data = [data]
    for d in data:
        name, target = d.get("n", ""), d.get("t", "")
        if not name or SKIP_NAME.search(name) or not _good_exe(target):
            continue
        if SKIP_EXE.search(os.path.basename(target)) and not col.apps.get(name.lower()):
            continue
        if col.is_claimed(target):
            continue
        col.add(name, col.siblings(target) if _norm(os.path.dirname(target)) not in col.generic else [target])


# ---------------------------------------------------------- 3. App Paths
def _from_app_paths(col):
    sub = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"
    roots = [
        (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY),
        (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY),
        (winreg.HKEY_CURRENT_USER, 0),
    ]
    for hive, flag in roots:
        try:
            key = winreg.OpenKey(hive, sub, 0, winreg.KEY_READ | flag)
        except OSError:
            continue
        for i in range(winreg.QueryInfoKey(key)[0]):
            try:
                kn = winreg.EnumKey(key, i)
                sk = winreg.OpenKey(key, kn)
                path = winreg.QueryValueEx(sk, "")[0]
            except OSError:
                continue
            if not isinstance(path, str):
                continue
            path = os.path.expandvars(path.strip().strip('"'))
            if not _good_exe(path) or col.is_claimed(path) or SKIP_EXE.search(os.path.basename(path)):
                continue
            stem = Path(kn).stem
            col.add(stem[:1].upper() + stem[1:], [path])


# ---------------------------------------------------------- 4. folder scan
def _from_folders(col):
    roots = [os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)"),
             os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs")]
    for root in dict.fromkeys(r for r in roots if r):
        try:
            names = os.listdir(root)
        except OSError:
            continue
        for d in names:
            full = os.path.join(root, d)
            if not os.path.isdir(full) or d.lower() in SKIP_FOLDERS:
                continue
            exes = find_exes(full, depth=3, limit=20)
            if not exes or any(col.is_claimed(e) for e in exes):
                continue
            col.add(d, exes)


def scan_installed():
    col = Collector()
    for step in (_from_uninstall, _from_shortcuts, _from_app_paths, _from_folders):
        try:
            step(col)
        except Exception:
            pass
    return sorted(col.apps.values(), key=lambda a: a["name"].lower())

# ==========================================================================
# painted navigation icons
# ==========================================================================

def _grad(x1, y1, x2, y2, c1, c2):
    g = QLinearGradient(x1, y1, x2, y2)
    g.setColorAt(0, QColor(c1))
    g.setColorAt(1, QColor(c2))
    return QBrush(g)


def _shield_path(x, y, w, h):
    p = QPainterPath()
    p.moveTo(x + w / 2, y)
    p.lineTo(x + w, y + h * 0.16)
    p.lineTo(x + w, y + h * 0.52)
    p.quadTo(x + w, y + h * 0.86, x + w / 2, y + h)
    p.quadTo(x, y + h * 0.86, x, y + h * 0.52)
    p.lineTo(x, y + h * 0.16)
    p.closeSubpath()
    return p


def _shield(p, x, y, w, h, check=True):
    path = _shield_path(x, y, w, h)
    p.setPen(QPen(QColor("#0a3d91"), 2))
    p.setBrush(_grad(x, y, x + w, y + h, "#4da3ff", "#0b57c9"))
    p.drawPath(path)
    # inner highlight
    inner = _shield_path(x + w * 0.12, y + h * 0.1, w * 0.76, h * 0.78)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(_grad(x, y, x, y + h, "#7bbcff", "#1a6fe0"))
    p.drawPath(inner)
    if check:
        pen = QPen(QColor("white"), max(2.5, w * 0.11), Qt.PenStyle.SolidLine,
                   Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
        p.setPen(pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        c = QPainterPath()
        c.moveTo(x + w * 0.27, y + h * 0.5)
        c.lineTo(x + w * 0.44, y + h * 0.67)
        c.lineTo(x + w * 0.75, y + h * 0.33)
        p.drawPath(c)


def _home(p, active):
    col = QColor("white") if active else QColor("#1f6fd0")
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(col)
    roof = QPolygonF([QPointF(32, 6), QPointF(60, 31), QPointF(54, 31), QPointF(32, 12),
                      QPointF(10, 31), QPointF(4, 31)])
    p.drawPolygon(roof)
    body = QPainterPath()
    body.moveTo(12, 32)
    body.lineTo(32, 15)
    body.lineTo(52, 32)
    body.lineTo(52, 56)
    body.lineTo(12, 56)
    body.closeSubpath()
    p.drawPath(body)
    p.setBrush(QColor("#1f6fd0") if active else QColor("white"))
    p.drawRoundedRect(QRectF(27, 38, 10, 18), 2, 2)


def _windows(p):
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(_grad(0, 0, 64, 64, "#3fb6ff", "#0a7be0"))
    for (x, y, w, h) in ((8, 10, 23, 21), (34, 8, 23, 23), (8, 34, 23, 23), (34, 34, 23, 21)):
        p.drawRoundedRect(QRectF(x, y, w, h), 2.5, 2.5)


def _drivers(p):
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(_grad(0, 0, 0, 64, "#3a9bff", "#0a5fd0"))
    p.drawEllipse(QRectF(5, 5, 54, 54))
    pen = QPen(QColor("white"), 5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)
    r = QRectF(18, 18, 28, 28)
    p.drawArc(r, 30 * 16, 140 * 16)
    p.drawArc(r, 210 * 16, 140 * 16)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor("white"))
    p.drawPolygon(QPolygonF([QPointF(11, 31), QPointF(24, 31), QPointF(17.5, 41)]))
    p.drawPolygon(QPolygonF([QPointF(40, 33), QPointF(53, 33), QPointF(46.5, 23)]))


def _firewall(p):
    p.setPen(QPen(QColor("#7a2417"), 1.4))
    colors = ["#ff7a4d", "#f0562c", "#d63f1e", "#c23a1b"]
    for ri in range(4):
        y = 6 + ri * 13
        p.setBrush(_grad(0, y, 0, y + 11, colors[ri], "#b8351a"))
        x = 2 - (0 if ri % 2 == 0 else 12)
        while x < 58:
            rx = max(x, 2)
            rw = min(x + 24, 58) - rx
            if rw > 3:
                p.drawRect(QRectF(rx, y, rw, 11))
            x += 24
    _shield(p, 34, 28, 27, 33, check=True)


def _defender(p):
    # globe
    p.setPen(QPen(QColor("#0b4aa0"), 1.5))
    g = QRadialGradient(24, 22, 30)
    g.setColorAt(0, QColor("#7fd0ff"))
    g.setColorAt(1, QColor("#0a5fd0"))
    p.setBrush(QBrush(g))
    p.drawEllipse(QRectF(4, 6, 44, 44))
    p.setBrush(QColor("#37b34a"))
    p.setPen(Qt.PenStyle.NoPen)
    land = QPainterPath()
    land.moveTo(12, 20)
    land.cubicTo(18, 12, 28, 14, 26, 22)
    land.cubicTo(24, 30, 16, 28, 12, 20)
    p.drawPath(land)
    land2 = QPainterPath()
    land2.moveTo(30, 30)
    land2.cubicTo(38, 26, 44, 32, 40, 40)
    land2.cubicTo(36, 46, 30, 40, 30, 30)
    p.drawPath(land2)
    p.setPen(QPen(QColor(255, 255, 255, 140), 1))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawEllipse(QRectF(14, 6, 24, 44))
    p.drawLine(QPointF(4, 28), QPointF(48, 28))
    _shield(p, 34, 28, 26, 32, check=True)


def _dotnet(p):
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(_grad(0, 0, 64, 64, "#8a4fd0", "#4b2287"))
    p.drawRoundedRect(QRectF(4, 6, 56, 52), 8, 8)
    p.setPen(QColor("white"))
    f = QFont("Segoe UI", 1)
    f.setBold(True)
    f.setPixelSize(22)
    p.setFont(f)
    p.drawText(QRectF(4, 6, 56, 52), Qt.AlignmentFlag.AlignCenter, ".NET")


def _display_audio(p):
    # monitor
    p.setPen(QPen(QColor("#0b2f66"), 2))
    p.setBrush(_grad(0, 8, 0, 42, "#2f8cff", "#0a4fb8"))
    p.drawRoundedRect(QRectF(4, 8, 44, 32), 4, 4)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor("#0b2f66"))
    p.drawRect(QRectF(22, 40, 8, 6))
    p.drawRoundedRect(QRectF(14, 46, 24, 4), 2, 2)
    p.setBrush(QColor(255, 255, 255, 60))
    p.drawRoundedRect(QRectF(8, 12, 36, 10), 3, 3)
    # speaker
    p.setBrush(QColor("#0b2f66"))
    sp = QPolygonF([QPointF(40, 30), QPointF(46, 30), QPointF(54, 23), QPointF(54, 49),
                    QPointF(46, 42), QPointF(40, 42)])
    p.drawPolygon(sp)
    p.setPen(QPen(QColor("#0b2f66"), 2.5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawArc(QRectF(48, 28, 10, 16), -60 * 16, 120 * 16)
    p.drawArc(QRectF(51, 22, 12, 28), -60 * 16, 120 * 16)


def _software(p):
    # app window
    p.setPen(QPen(QColor("#0a4fb8"), 2))
    p.setBrush(_grad(0, 8, 0, 52, "#ffffff", "#d6e6fa"))
    p.drawRoundedRect(QRectF(5, 8, 50, 42), 5, 5)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(_grad(0, 8, 0, 20, "#3a9bff", "#0a5fd0"))
    top = QPainterPath()
    top.addRoundedRect(QRectF(5, 8, 50, 13), 5, 5)
    top.addRect(QRectF(5, 15, 50, 6))
    p.drawPath(top)
    p.setBrush(QColor("white"))
    for i in range(3):
        p.drawEllipse(QRectF(10 + i * 7, 12, 4, 4))
    p.setBrush(QColor("#b9cfe9"))
    p.drawRoundedRect(QRectF(11, 27, 24, 4), 2, 2)
    p.drawRoundedRect(QRectF(11, 35, 18, 4), 2, 2)
    # green "update" badge
    p.setPen(QPen(QColor("white"), 2))
    p.setBrush(_grad(0, 30, 0, 60, "#4fd85f", "#1a9b36"))
    p.drawEllipse(QRectF(34, 33, 26, 26))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor("white"))
    p.drawPolygon(QPolygonF([QPointF(47, 37), QPointF(55, 46), QPointF(50.5, 46),
                             QPointF(50.5, 54), QPointF(43.5, 54), QPointF(43.5, 46), QPointF(39, 46)]))


_DRAW = {
    "windows": _windows, "software": _software, "drivers": _drivers, "firewall": _firewall,
    "defender": _defender, "dotnet": _dotnet, "display": _display_audio,
}


def make_icon(kind, size=48, dpr=2.0, active=False):
    pm = QPixmap(int(size * dpr), int(size * dpr))
    pm.setDevicePixelRatio(dpr)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setRenderHint(QPainter.RenderHint.TextAntialiasing)
    s = size / 64.0
    p.scale(s, s)
    if kind == "home":
        _home(p, active)
    elif kind == "update":
        _shield(p, 10, 4, 44, 54, check=True)
    else:
        _DRAW[kind](p)
    p.end()
    return pm

# ==========================================================================
# application
# ==========================================================================

APP_NAME = "Security Control & Internet Blocker"
RULE_PREFIX = "SCIB_"
DOTNET_WINGET_IDS = ["Microsoft.DotNet.DesktopRuntime.8", "Microsoft.DotNet.DesktopRuntime.9"]

GITHUB_URL = "https://github.com/mdaamamon33"
FACEBOOK_URL = "https://web.facebook.com/mdaamamon33"
PHONE_DISPLAY = "01518349210"
PHONE_TEL = "+8801518349210"

CFG_DIR = Path(os.environ.get("APPDATA", str(Path.home()))) / "SecurityControlBlocker"
CFG_FILE = CFG_DIR / "config.json"


def app_pixmap():
    pm = QPixmap()
    pm.loadFromData(base64.b64decode(ICON_B64))
    return pm




# ----------------------------------------------------------------- helpers
def load_cfg():
    try:
        return json.loads(CFG_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {"custom": [], "update_off": False}


def save_cfg(cfg):
    try:
        CFG_DIR.mkdir(parents=True, exist_ok=True)
        CFG_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    except Exception:
        pass


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def elevate_and_exit():
    if getattr(sys, "frozen", False):
        params = " ".join(f'"{a}"' for a in sys.argv[1:])
    else:
        params = " ".join(f'"{a}"' for a in sys.argv)
    ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
    sys.exit(0)


def reg_value(hive, sub, name, flag=0):
    try:
        k = winreg.OpenKey(hive, sub, 0, winreg.KEY_READ | flag)
        v = winreg.QueryValueEx(k, name)[0]
        winreg.CloseKey(k)
        return v
    except OSError:
        return None


# ---------------------------------------------------------- internet block
def rule_base(path):
    return RULE_PREFIX + hashlib.sha1(path.lower().encode()).hexdigest()[:12]


def block_exes(paths, label):
    lines = []
    for p in paths:
        b = rule_base(p)
        for d, suf in (("Outbound", "_out"), ("Inbound", "_in")):
            lines.append(
                f"if(-not (Get-NetFirewallRule -DisplayName {q(b + suf)} -ErrorAction SilentlyContinue))"
                f"{{New-NetFirewallRule -DisplayName {q(b + suf)} -Description {q('Blocked by ' + APP_NAME + ': ' + label)} "
                f"-Direction {d} -Action Block -Program {q(p)} -Profile Any | Out-Null}}"
            )
    rc, out = ps("; ".join(lines))
    if rc != 0:
        raise RuntimeError(out or "Could not create firewall rule.")
    return True


def unblock_exes(paths):
    names = []
    for p in paths:
        b = rule_base(p)
        names += [q(b + "_out"), q(b + "_in")]
    ps(f"Remove-NetFirewallRule -DisplayName {','.join(names)} -ErrorAction SilentlyContinue")
    return True


def blocked_rules():
    rc, out = ps(f"Get-NetFirewallRule -DisplayName '{RULE_PREFIX}*' -ErrorAction SilentlyContinue "
                 f"| Select-Object -ExpandProperty DisplayName")
    return set(l.strip() for l in out.splitlines() if l.strip())


# ------------------------------------------------------------ windows update
def wu_is_on():
    v = reg_value(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\wuauserv", "Start")
    return v != 4


def wu_service(on):
    if on:
        run(["sc", "config", "wuauserv", "start=", "demand"])
        run(["sc", "config", "UsoSvc", "start=", "delayed-auto"])
        run(["sc", "start", "wuauserv"])
    else:
        for s in ("wuauserv", "UsoSvc"):
            run(["sc", "stop", s])
            run(["sc", "config", s, "start=", "disabled"])


def wu_apply(on):
    pol = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
    if on:
        run(["reg", "delete", pol, "/v", "NoAutoUpdate", "/f"])
        wu_service(True)
    else:
        run(["reg", "add", pol, "/v", "NoAutoUpdate", "/t", "REG_DWORD", "/d", "1", "/f"])
        wu_service(False)
    return wu_is_on()


class TempWindowsUpdate:
    """Turns the update service on for a moment (drivers / .NET need it), then restores."""
    def __enter__(self):
        self.was_off = not wu_is_on()
        if self.was_off:
            wu_service(True)
        return self

    def __exit__(self, *a):
        if self.was_off:
            wu_service(False)


# ----------------------------------------------------------------- firewall
def fw_get():
    rc, out = ps("Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{Name=$_.Name; "
                 "Enabled=($_.Enabled.ToString() -eq 'True')} } | ConvertTo-Json -Compress")
    data = json.loads(out)
    if isinstance(data, dict):
        data = [data]
    return {d["Name"]: bool(d["Enabled"]) for d in data}


def fw_set_one(profile, on):
    ps(f"Set-NetFirewallProfile -Profile {profile} -Enabled {'True' if on else 'False'}")
    return fw_get()


def fw_set_all(on):
    ps(f"Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled {'True' if on else 'False'}")
    return fw_get()


# ----------------------------------------------------------------- defender
def defender_is_on():
    rc, out = ps("(Get-MpPreference).DisableRealtimeMonitoring")
    o = out.strip().lower()
    if o == "false":
        return True
    if o == "true":
        return False
    return None


def defender_set(on):
    ps(f"Set-MpPreference -DisableRealtimeMonitoring ${'false' if on else 'true'}")
    return defender_is_on()


# ----------------------------------------------------- installs / drivers
DRIVER_SCRIPT = r"""
$ErrorActionPreference='Continue'
$classes=@(__CLASSES__)
function Show-Problems($title){
  Write-Output $title
  $bad = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Error' })
  if($bad.Count -eq 0){ Write-Output '  No devices with driver problems.' }
  else { foreach($d in $bad){ Write-Output ('  PROBLEM: '+$d.FriendlyName+'  ['+$d.Class+']') } }
}
Show-Problems '== 1. Device check (before) =='
Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | ForEach-Object { Write-Output ('  Display adapter: '+$_.Name+'  (driver '+$_.DriverVersion+')') }

Write-Output ''
Write-Output '== 2. Searching Microsoft online for drivers =='
$session=New-Object -ComObject Microsoft.Update.Session
$searcher=$session.CreateUpdateSearcher()
$searcher.Online=$true
$searcher.ServerSelection=2      # always ask Microsoft directly (ignore WSUS / policy)
try { $res=$searcher.Search("IsInstalled=0 and Type='Driver' and IsHidden=0") }
catch { Write-Output ('Search failed: '+$_.Exception.Message+' - check the internet connection and try again.'); exit 1 }

$list=New-Object -ComObject Microsoft.Update.UpdateColl
foreach($u in $res.Updates){
  if($classes.Count -eq 0 -or $classes -contains $u.DriverClass){
    if(-not $u.EulaAccepted){ $u.AcceptEula() }
    [void]$list.Add($u); Write-Output ('  Found: '+$u.Title+'  ['+$u.DriverClass+']')
  }
}
if($list.Count -eq 0){
  Write-Output '  No newer driver is offered by Microsoft for this selection (your drivers are up to date, or the maker only publishes them on its own website).'
}
else {
  Write-Output ''
  Write-Output '== 3. Downloading =='
  $dl=$session.CreateUpdateDownloader(); $dl.Updates=$list
  $dr=$dl.Download()
  $ready=New-Object -ComObject Microsoft.Update.UpdateColl
  foreach($u in $list){
    if($u.IsDownloaded){ [void]$ready.Add($u) } else { Write-Output ('  Download failed: '+$u.Title) }
  }
  if($ready.Count -gt 0){
    Write-Output ''
    Write-Output '== 4. Installing =='
    $inst=$session.CreateUpdateInstaller(); $inst.Updates=$ready
    $r=$inst.Install()
    for($i=0;$i -lt $ready.Count;$i++){
      $code=$r.GetUpdateResult($i).ResultCode
      $txt=@{2='Installed';3='Installed with errors';4='FAILED';5='Aborted'}[[int]$code]
      Write-Output ('  '+$txt+': '+$ready.Item($i).Title)
    }
    if($r.RebootRequired){ Write-Output '  >> Restart the computer to finish.' }
  }
}
Write-Output ''
pnputil /scan-devices | Out-Null
Show-Problems '== 5. Device check (after) =='
"""


def _ensure_update_services():
    """Driver download needs these services; start them if something switched them off."""
    for s_ in ("bits", "cryptsvc", "DoSvc"):
        run(["sc", "config", s_, "start=", "demand"])
        run(["sc", "start", s_])


class _AllowWUDrivers:
    """Temporarily lifts the 'exclude drivers from Windows Update' policy, then puts it back."""
    KEY = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"

    def __enter__(self):
        self.old = reg_value(winreg.HKEY_LOCAL_MACHINE, self.KEY, "ExcludeWUDriversInQualityUpdate")
        if self.old is not None:
            run(["reg", "delete", "HKLM\\" + self.KEY, "/v", "ExcludeWUDriversInQualityUpdate", "/f"])
        return self

    def __exit__(self, *a):
        if self.old is not None:
            run(["reg", "add", "HKLM\\" + self.KEY, "/v", "ExcludeWUDriversInQualityUpdate",
                 "/t", "REG_DWORD", "/d", str(self.old), "/f"])


def install_drivers(classes):
    run(["pnputil", "/scan-devices"])
    script = DRIVER_SCRIPT.replace("__CLASSES__", ",".join(q(c) for c in classes))
    with TempWindowsUpdate(), _AllowWUDrivers():
        _ensure_update_services()
        rc, out = ps(script, 3600)
    return out or "Done."


def install_dotnet():
    log = []
    rc, out = run(["dism", "/online", "/get-featureinfo", "/featurename:NetFx3"])
    if re.search(r"State\s*:\s*Enabled", out):
        log.append(".NET Framework 3.5: already installed.")
    else:
        with TempWindowsUpdate():
            rc, out = run(["dism", "/online", "/enable-feature", "/featurename:NetFx3", "/all", "/norestart"], 3600)
        log.append(".NET Framework 3.5: " + ("installed." if rc in (0, 3010) else f"failed (exit code {rc})\n{out[-400:]}"))
    for pid in DOTNET_WINGET_IDS:
        rc, out = run(["irm https://get.activated.win | iex", "install", "--id", pid, "-e", "--silent",
                       "--accept-package-agreements", "--accept-source-agreements"], 3600)
        if rc == 0:
            log.append(f"{pid}: installed.")
        elif rc == -1978335189:           # 0x8A15002B: already installed / nothing newer
            log.append(f"{pid}: already installed (latest).")
        elif rc == 127:
            log.append("irm https://get.activated.win | iex was not found. Install 'App Installer' from the Microsoft Store.")
            break
        else:
            log.append(f"{pid}: exit code {rc}\n{out[-300:]}")
    return "\n\n".join(log)


def software_updatee():
    """Opens a PowerShell window (this app already runs as Administrator) and runs only: winget upgrade
    It just LISTS the available updates - nothing is installed automatically, so old/purchased
    versions are never replaced by mistake."""
    try:
        subprocess.Popen(["powershell", "-NoProfile", "-NoExit", "-Command", "irm https://get.activated.win | iex"],
                         creationflags=0x00000010)          # CREATE_NEW_CONSOLE
    except FileNotFoundError:
        return "PowerShell was not found."
    return "PowerShell (Administrator) opened: winget upgrade"


def software_update():
    """Opens a PowerShell window (this app already runs as Administrator) and runs only: winget upgrade
    It just LISTS the available updates - nothing is installed automatically, so old/purchased
    versions are never replaced by mistake."""
    try:
        subprocess.Popen(["powershell", "-NoProfile", "-NoExit", "-Command", "winget upgrade"],
                         creationflags=0x00000010)          # CREATE_NEW_CONSOLE
    except FileNotFoundError:
        return "PowerShell was not found."
    return "PowerShell (Administrator) opened: winget upgrade"






def activation_status():
    rc, out = ps("$p=Get-CimInstance SoftwareLicensingProduct -Filter \"ApplicationId='55c92734-d682-4d71-983e-d6ec3f16059f' "
                 "AND PartialProductKey IS NOT NULL\" | Select-Object -First 1; $p.LicenseStatus")
    return {"1": "Windows is activated.", "0": "Windows is NOT activated.",
            "5": "Windows is in notification mode (not activated)."}.get(out.strip(), "Activation status unknown.")


def apply_product_key(key):
    slmgr = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "slmgr.vbs")
    a = run(["cscript", "//nologo", slmgr, "/ipk", key])[1]
    b = run(["cscript", "//nologo", slmgr, "/ato"])[1]
    return a + "\n" + b


def load_state(cfg):
    st = {}
    st["wu_on"] = wu_is_on()
    if cfg.get("update_off") and st["wu_on"]:       # re-apply if Windows turned it back on
        st["wu_on"] = wu_apply(False)
    try:
        st["fw"] = fw_get()
    except Exception:
        st["fw"] = None
    st["def_on"] = defender_is_on()
    st["blocked"] = blocked_rules()
    apps = scan_installed()
    known = {a["exes"][0].lower() for a in apps}
    for p in cfg.get("custom", []):
        if p.lower() not in known:
            apps.append({"name": Path(p).stem, "exes": [p], "custom": True})
    apps.sort(key=lambda a: a["name"].lower())
    st["apps"] = apps
    return st


# ------------------------------------------------------------------- widgets
class Task(QThread):
    done = pyqtSignal(object, object)

    def __init__(self, fn, args, cb):
        super().__init__()
        self.fn, self.args, self.cb = fn, args, cb

    def run(self):
        try:
            self.done.emit(self, self.fn(*self.args))
        except Exception as e:
            self.done.emit(self, e)


class SwitchButton(QAbstractButton):
    def __init__(self, checked=False):
        super().__init__()
        self.setCheckable(True)
        self.setChecked(checked)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedSize(66, 26)

    def sizeHint(self):
        return QSize(66, 26)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        on = self.isChecked()
        p.setOpacity(1.0 if self.isEnabled() else 0.45)
        r = QRectF(self.rect()).adjusted(1, 1, -1, -1)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#1fae4b") if on else QColor("#8b929c"))
        p.drawRoundedRect(r, r.height() / 2, r.height() / 2)
        d = r.height() - 6
        kx = r.right() - d - 3 if on else r.left() + 3
        p.setBrush(QColor(0, 0, 0, 40))
        p.drawEllipse(QRectF(kx, r.top() + 3.8, d, d))
        p.setBrush(QColor("white"))
        p.drawEllipse(QRectF(kx, r.top() + 3, d, d))
        p.setPen(QColor("white"))
        f = QFont("Segoe UI", 8)
        f.setBold(True)
        p.setFont(f)
        tr = QRectF(r.left() + 8, r.top(), r.width() - d - 16, r.height()) if on else \
            QRectF(r.left() + d + 8, r.top(), r.width() - d - 16, r.height())
        p.drawText(tr, Qt.AlignmentFlag.AlignCenter, "ON" if on else "OFF")


def shadow(widget, blur=18, dy=3, alpha=60):
    fx = QGraphicsDropShadowEffect(widget)
    fx.setBlurRadius(blur)
    fx.setOffset(0, dy)
    fx.setColor(QColor(10, 50, 120, alpha))
    widget.setGraphicsEffect(fx)


class NavCard(QFrame):
    clicked = pyqtSignal()

    def __init__(self, kind, text, with_switch=False, active=False):
        super().__init__()
        self.setObjectName("nav")
        self.setProperty("active", active)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedHeight(100)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(3, 6, 3, 6)
        lay.setSpacing(3)
        ic = QLabel()
        ic.setObjectName("navIcon")
        ic.setAlignment(Qt.AlignmentFlag.AlignCenter)
        ic.setPixmap(make_icon(kind, 38, 2.0, active))
        tx = QLabel(text)
        tx.setObjectName("navText")
        tx.setAlignment(Qt.AlignmentFlag.AlignCenter)
        tx.setWordWrap(True)
        lay.addStretch(1)                       # content sits in the middle of the box
        lay.addWidget(ic)
        lay.addWidget(tx)
        self.switch = None
        if with_switch:
            self.switch = SwitchButton()
            lay.addWidget(self.switch, alignment=Qt.AlignmentFlag.AlignCenter)
        lay.addStretch(1)
        shadow(self, 10, 2, 35)

    def mouseReleaseEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton and self.rect().contains(e.position().toPoint()):
            self.clicked.emit()


class AppCard(QFrame):
    toggled = pyqtSignal(object, bool)      # card, internet allowed?
    removed = pyqtSignal(object)

    def __init__(self, app, blocked):
        super().__init__()
        self.app = app
        self.setObjectName("card")
        self.setFixedSize(150, 100)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(6, 5, 6, 5)
        lay.setSpacing(2)
        icon = QLabel()
        icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon.setStyleSheet("background:transparent;")
        pm = QFileIconProvider().icon(QFileInfo(app["exes"][0])).pixmap(QSize(34, 34))
        icon.setPixmap(pm)
        name = QLabel()
        name.setAlignment(Qt.AlignmentFlag.AlignCenter)
        name.setObjectName("appName")
        name.setText(name.fontMetrics().elidedText(app["name"], Qt.TextElideMode.ElideRight, 136))
        extra = f"\n({len(app['exes'])} files)" if len(app["exes"]) > 1 else ""
        name.setToolTip(app["name"] + "\n" + "\n".join(app["exes"][:6]) + extra)
        self.switch = SwitchButton(not blocked)
        self.switch.clicked.connect(lambda c: self.toggled.emit(self, c))
        lay.addWidget(icon)
        lay.addWidget(name)
        lay.addWidget(self.switch, alignment=Qt.AlignmentFlag.AlignCenter)

    def contextMenuEvent(self, e):
        if self.app.get("custom"):
            m = QMenu(self)
            act = m.addAction("Remove from list (and unblock)")
            if m.exec(e.globalPos()) == act:
                self.removed.emit(self)


class FirewallDialog(QDialog):
    def __init__(self, main):
        super().__init__(main)
        self.main = main
        self.setWindowTitle("Windows Firewall profiles")
        self.setMinimumWidth(340)
        lay = QVBoxLayout(self)
        self.switches = {}
        for name in ("Domain", "Private", "Public"):
            row = QHBoxLayout()
            row.addWidget(QLabel(f"{name} profile"))
            row.addStretch()
            sw = SwitchButton(bool((main.fw_state or {}).get(name)))
            sw.clicked.connect(lambda c, n=name: self.change(n, c))
            row.addWidget(sw)
            lay.addLayout(row)
            self.switches[name] = sw

    def change(self, name, on):
        if not on and not self.main.confirm(f"Turn OFF the {name} firewall profile?"):
            self.switches[name].setChecked(True)
            return
        self.main.run_task(fw_set_one, (name, on), lambda r: self.main.fw_done(r, self), f"Firewall {name}…")

    def refresh(self, state):
        for n, sw in self.switches.items():
            sw.setChecked(bool(state.get(n)))


class ActivationDialog(QDialog):
    def __init__(self, main):
        super().__init__(main)
        self.main = main
        self.setWindowTitle("Windows activation")
        self.setMinimumWidth(420)
        lay = QVBoxLayout(self)
        self.status = QLabel("Checking…")
        lay.addWidget(self.status)
        b = QPushButton("Open Windows Activation settings")
        b.clicked.connect(lambda: os.startfile("ms-settings:activation"))
        lay.addWidget(b)
        lay.addWidget(QLabel("Have a genuine product key? Enter it:"))
        self.key = QLineEdit()
        self.key.setPlaceholderText("XXXXX-XXXXX-XXXXX-XXXXX-XXXXX")
        lay.addWidget(self.key)
        ab = QPushButton("Apply key && activate")
        ab.clicked.connect(self.apply)
        lay.addWidget(ab)
        main.run_task(activation_status, (), lambda r: self.status.setText(str(r)), "Checking activation…")

    def apply(self):
        k = self.key.text().strip().upper()
        if not re.fullmatch(r"[A-Z0-9]{5}(-[A-Z0-9]{5}){4}", k):
            QMessageBox.warning(self, "Invalid key", "The key must look like XXXXX-XXXXX-XXXXX-XXXXX-XXXXX.")
            return
        self.main.run_task(apply_product_key, (k,), lambda r: self.main.show_text("Activation", r), "Activating…")


STYLE = """
QMainWindow, #root { background:#eef4fb; }
QToolTip { background:#0b2f66; color:white; border:none; padding:5px; }

#header { background:qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #ffffff, stop:1 #e7f0fb);
          border-bottom:3px solid #1f6fd0; }
#title { font:bold 17px 'Segoe UI'; color:#0b2f66; background:transparent; }
#tag { font:11px 'Segoe UI'; color:#4a6a95; background:transparent; }
#chip { background:#e3effc; color:#0b3a7a; border:1px solid #bcd6f1; border-radius:10px; padding:1px 10px;
        font:bold 11px 'Segoe UI'; }
#chipRed { background:#fdeaea; color:#b02a2a; border:1px solid #f1bcbc; border-radius:10px; padding:1px 10px;
        font:bold 11px 'Segoe UI'; }
#winBtn { background:#c62828; color:white; border:none; border-radius:7px; padding:3px 12px;
          font:bold 13px 'Segoe UI'; }
#winBtn:hover { background:#e53935; }

QFrame#nav { background:#ffffff; border:1px solid #d3e2f3; border-radius:10px; }
QFrame#nav:hover { background:#eaf3ff; border:1px solid #5aa6ee; }
QFrame#nav[active="true"] { background:qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #3b8fe8, stop:1 #1558b8);
                            border:1px solid #0d479a; }
QFrame#nav[active="true"] QLabel { color:white; }
QFrame#nav QLabel { background:transparent; }
#navText { font:bold 11px 'Segoe UI'; color:#0b3a7a; }

#bar { background:qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #0b4aa0, stop:1 #1d73d6); border-radius:10px; }
#addBtn { background:qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #5df05d, stop:1 #22c322); color:#073507;
          font:bold 14px 'Segoe UI'; border:1px solid #159315; border-radius:7px; padding:5px 18px; }
#addBtn:hover { background:#7dff7d; }
#search { background:white; border:none; border-radius:7px; padding:6px 10px; font:12px 'Segoe UI'; color:#0b2f66; }
#searchBtn { background:#0b3d91; color:white; border:none; border-radius:7px; padding:6px 14px; font:bold 12px 'Segoe UI'; }
#searchBtn:hover { background:#0a2f73; }

QPushButton#filter { background:#ffffff; color:#0b3a7a; border:1px solid #bcd6f1; border-radius:12px;
                     padding:4px 14px; font:bold 11px 'Segoe UI'; }
QPushButton#filter:checked { background:#1f6fd0; color:white; border:1px solid #1458ad; }

QFrame#card { background:#ffffff; border:1px solid #d3e2f3; border-radius:10px; }
QFrame#card:hover { border:1px solid #5aa6ee; background:#f5faff; }
#appName { font:bold 11px 'Segoe UI'; color:#0b3a7a; background:transparent; }
#status { color:#3d5a85; font:11px 'Segoe UI'; }

#footer { background:#0b2f66; }
#footer QLabel { color:#d6e6fa; font:13px 'Segoe UI'; background:transparent; }
#footer QPushButton { color:white; font:13px 'Segoe UI'; background:transparent; border:none; padding:2px 6px; }
#footer QPushButton:hover { color:#8fd0ff; }
#sep { background:rgba(255,255,255,0.30); }

QScrollArea { border:none; background:transparent; }
QScrollBar:vertical { background:#dce9f7; width:10px; border-radius:5px; }
QScrollBar::handle:vertical { background:#1f6fd0; border-radius:5px; min-height:36px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height:0; }
"""


def set_title_bar_color(hwnd):
    """Dark-blue title bar with white text on Windows 11 (ignored elsewhere)."""
    try:
        dwm = ctypes.windll.dwmapi
        bg = ctypes.c_int(0x00A04A0B)        # #0B4AA0 as 0x00BBGGRR
        fg = ctypes.c_int(0x00FFFFFF)
        dwm.DwmSetWindowAttribute(int(hwnd), 35, ctypes.byref(bg), 4)
        dwm.DwmSetWindowAttribute(int(hwnd), 36, ctypes.byref(fg), 4)
    except Exception:
        pass


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(QIcon(app_pixmap()))
        self.resize(1080, 740)
        self.setMinimumSize(940, 620)
        self.cfg = load_cfg()
        self.fw_state = None
        self._tasks = set()
        self._busy = 0
        self.cards = []
        self.cols = 0
        self._titled = False
        self._build()
        self.setStyleSheet(STYLE)
        self.refresh()

    def showEvent(self, e):
        super().showEvent(e)
        if not self._titled:
            self._titled = True
            set_title_bar_color(self.winId())

    def toggle_fullscreen(self):
        if self.isFullScreen():
            self.showMaximized()
        else:
            self.showFullScreen()

    def leave_fullscreen(self):
        if self.isFullScreen():
            self.showMaximized()

    def changeEvent(self, e):
        super().changeEvent(e)
        if e.type() == QEvent.Type.WindowStateChange and hasattr(self, "btn_close"):
            self.btn_close.setVisible(self.isFullScreen())

    # ---- UI
    def _build(self):
        root = QWidget()
        root.setObjectName("root")
        self.setCentralWidget(root)
        v = QVBoxLayout(root)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(0)

        header = QFrame()
        header.setObjectName("header")
        header.setFixedHeight(66)
        h = QHBoxLayout(header)
        h.setContentsMargins(16, 6, 18, 6)
        h.setSpacing(12)
        logo = QLabel()
        pm = app_pixmap().scaledToHeight(104, Qt.TransformationMode.SmoothTransformation)
        pm.setDevicePixelRatio(2.0)
        logo.setPixmap(pm)
        logo.setStyleSheet("background:transparent;")
        t = QVBoxLayout()
        t.setSpacing(1)
        title = QLabel(APP_NAME)
        title.setObjectName("title")
        tag = QLabel("Your Computer   |   Our Support   |   Always With You")
        tag.setObjectName("tag")
        t.addStretch()
        t.addWidget(title)
        t.addWidget(tag)
        t.addStretch()
        self.chip_total = QLabel("Programs: …")
        self.chip_total.setObjectName("chip")
        self.chip_blocked = QLabel("Blocked: …")
        self.chip_blocked.setObjectName("chipRed")
        h.addWidget(logo)
        h.addLayout(t)
        h.addStretch()
        h.addWidget(self.chip_total)
        h.addWidget(self.chip_blocked)
        self.btn_close = QPushButton("✕  Exit")
        self.btn_close.setObjectName("winBtn")
        self.btn_close.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_close.clicked.connect(self.close)
        h.addWidget(self.btn_close)
        v.addWidget(header)

        body = QVBoxLayout()
        body.setContentsMargins(12, 10, 12, 4)
        body.setSpacing(8)
        v.addLayout(body, 1)

        nav = QGridLayout()
        nav.setSpacing(8)
        self.act = NavCard("windows", "Windows Active")
        self.sw = NavCard("software", "Software Update")
        self.drv = NavCard("drivers", "All Driver Update")
        self.wu = NavCard("update", "Windows Update", True)
        self.fw = NavCard("firewall", "Windows Firewall", True)
        self.df = NavCard("defender", "Windows Defender", True)
        self.net = NavCard("dotnet", ".NET 3.5 Install")
        self.gpu = NavCard("display", "Display and Audio Driver Install")
        for i, c in enumerate([self.act, self.sw, self.drv, self.wu, self.fw, self.df, self.net, self.gpu]):
            nav.addWidget(c, 0, i)
            nav.setColumnStretch(i, 1)
        body.addLayout(nav)

        self.act.clicked.connect(self.on_Active)
        self.sw.clicked.connect(self.on_software)
        self.drv.clicked.connect(self.on_drivers)
        self.wu.switch.clicked.connect(self.on_wu)
        self.fw.clicked.connect(self.open_fw)
        self.fw.switch.clicked.connect(self.on_fw)
        self.df.switch.clicked.connect(self.on_def)
        self.net.clicked.connect(self.on_dotnet)
        self.gpu.clicked.connect(self.on_gpu)
        sc = QShortcut(QKeySequence("F5"), self)      # F5 = rescan programs
        sc.activated.connect(self.refresh)
        QShortcut(QKeySequence("F11"), self).activated.connect(self.toggle_fullscreen)
        QShortcut(QKeySequence("Esc"), self).activated.connect(self.leave_fullscreen)

        bar = QFrame()
        bar.setObjectName("bar")
        b = QHBoxLayout(bar)
        b.setContentsMargins(10, 6, 8, 6)
        b.setSpacing(8)
        add = QPushButton("🚀  Add .EXE File")
        add.setObjectName("addBtn")
        add.setCursor(Qt.CursorShape.PointingHandCursor)
        add.clicked.connect(self.add_exe)
        self.search = QLineEdit()
        self.search.setObjectName("search")
        self.search.setPlaceholderText("Type the name of the application you want to search...")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self.relayout)
        sb = QPushButton("🔍 Search")
        sb.setObjectName("searchBtn")
        sb.setCursor(Qt.CursorShape.PointingHandCursor)
        sb.clicked.connect(self.relayout)
        b.addWidget(add)
        b.addStretch(1)
        b.addWidget(self.search, 3)
        b.addWidget(sb)
        body.addWidget(bar)
        shadow(bar, 14, 2, 50)

        fl = QHBoxLayout()
        fl.setSpacing(6)
        self.filter_group = QButtonGroup(self)
        self.filter_mode = "all"
        for key, label in (("all", "All"), ("allowed", "Internet allowed"), ("blocked", "Blocked")):
            btn = QPushButton(label)
            btn.setObjectName("filter")
            btn.setCheckable(True)
            btn.setChecked(key == "all")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _, k=key: self.set_filter(k))
            self.filter_group.addButton(btn)
            fl.addWidget(btn)
        fl.addStretch()
        self.status = QLabel("Ready")
        self.status.setObjectName("status")
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setFixedSize(140, 8)
        self.progress.setTextVisible(False)
        self.progress.hide()
        fl.addWidget(self.status)
        fl.addWidget(self.progress)
        body.addLayout(fl)

        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.holder = QWidget()
        self.holder.setStyleSheet("background:transparent;")
        self.grid = QGridLayout(self.holder)
        self.grid.setSpacing(10)
        self.grid.setContentsMargins(2, 2, 8, 2)
        self.grid.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
        self.scroll.setWidget(self.holder)
        body.addWidget(self.scroll, 1)

        footer = QFrame()
        footer.setObjectName("footer")
        footer.setFixedHeight(34)
        f = QHBoxLayout(footer)
        f.setContentsMargins(16, 0, 16, 0)
        f.addStretch()
        f.addWidget(QLabel("Developer by"))
        who = QPushButton("👤 Md Abdullah")
        who.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(GITHUB_URL)))
        ph = QPushButton(f"📞 {PHONE_DISPLAY}")
        ph.clicked.connect(self.phone)
        fb = QPushButton("🅕 Facebook")
        fb.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(FACEBOOK_URL)))
        for w in (who, ph, fb):
            w.setCursor(Qt.CursorShape.PointingHandCursor)
            sep = QFrame()
            sep.setObjectName("sep")
            sep.setFixedSize(1, 16)
            f.addSpacing(8)
            f.addWidget(sep)
            f.addSpacing(8)
            f.addWidget(w)
        f.addStretch()
        v.addWidget(footer)

    # ---- plumbing
    def run_task(self, fn, args, cb, label="Working…"):
        self._busy += 1
        self.progress.show()
        self.status.setText(label)
        t = Task(fn, args, cb)
        t.done.connect(self._task_done)
        t.finished.connect(self._reap)
        self._tasks.add(t)
        t.start()

    def _reap(self):
        self._tasks = {t for t in self._tasks if t.isRunning()}

    def _task_done(self, task, result):
        self._busy -= 1
        if self._busy <= 0:
            self._busy = 0
            self.progress.hide()
        task.cb(result)

    def confirm(self, text):
        return QMessageBox.question(self, APP_NAME, text) == QMessageBox.StandardButton.Yes

    def show_text(self, title, text):
        self.status.setText("Done")
        m = QMessageBox(self)
        m.setWindowTitle(title)
        if isinstance(text, Exception):
            m.setIcon(QMessageBox.Icon.Warning)
            m.setText(str(text))
        else:
            m.setIcon(QMessageBox.Icon.Information)
            m.setText("Finished. Details below.")
            m.setDetailedText(str(text)[-4000:])
        m.exec()

    # ---- state
    def refresh(self):
        self.run_task(load_state, (self.cfg,), self.on_state, "Scanning installed programs…")

    def set_filter(self, mode, sync=False):
        self.filter_mode = mode
        if sync:
            for btn in self.filter_group.buttons():
                btn.setChecked(btn.text() == "All")
        self.relayout()

    def on_state(self, st):
        if isinstance(st, Exception):
            self.status.setText(f"Error: {st}")
            return
        self.wu.switch.setChecked(st["wu_on"])
        self.fw_state = st["fw"]
        if st["fw"]:
            self.fw.switch.setChecked(all(st["fw"].values()))
        else:
            self.fw.switch.setEnabled(False)
        if st["def_on"] is None:
            self.df.switch.setEnabled(False)
            self.df.setToolTip("Defender status unavailable (another antivirus may be managing it).")
        else:
            self.df.switch.setChecked(st["def_on"])
        for c in self.cards:
            c.setParent(None)
            c.deleteLater()
        self.cards = []
        for a in st["apps"]:
            blocked = any(rule_base(p) + "_out" in st["blocked"] for p in a["exes"])
            c = AppCard(a, blocked)
            c.toggled.connect(self.on_app_toggle)
            c.removed.connect(self.on_remove)
            self.cards.append(c)
        self.cols = 0
        self.relayout()
        self.status.setText("Switch OFF = internet blocked for that program.")

    def relayout(self, *_):
        vw = self.scroll.viewport().width()
        cols = max(2, vw // 162)
        text = self.search.text().strip().lower()
        for i in reversed(range(self.grid.count())):
            self.grid.takeAt(i)
        n = 0
        for c in self.cards:
            allowed = c.switch.isChecked()
            show = (text in c.app["name"].lower()
                    and (self.filter_mode == "all"
                         or (self.filter_mode == "allowed" and allowed)
                         or (self.filter_mode == "blocked" and not allowed)))
            c.setVisible(show)
            if show:
                self.grid.addWidget(c, n // cols, n % cols)
                n += 1
        self.cols = cols
        blocked = sum(1 for c in self.cards if not c.switch.isChecked())
        self.chip_total.setText(f"Programs: {len(self.cards)}")
        self.chip_blocked.setText(f"Blocked: {blocked}")

    def resizeEvent(self, e):
        super().resizeEvent(e)
        if self.cards and max(2, self.scroll.viewport().width() // 162) != self.cols:
            self.relayout()

    # ---- actions
    def on_app_toggle(self, card, allowed):
        app = card.app
        if allowed:
            fn, args, msg = unblock_exes, (app["exes"],), f"Internet allowed for {app['name']}"
        else:
            fn, args, msg = block_exes, (app["exes"], app["name"]), f"Internet BLOCKED for {app['name']}"

        def cb(r):
            if isinstance(r, Exception):
                card.switch.setChecked(not allowed)
                self.status.setText(f"Error: {r}")
            else:
                self.status.setText(msg)
            self.relayout()
        self.run_task(fn, args, cb, "Updating firewall rules…")

    def on_remove(self, card):
        p = card.app["exes"][0]
        self.cfg["custom"] = [x for x in self.cfg.get("custom", []) if x.lower() != p.lower()]
        save_cfg(self.cfg)
        self.run_task(unblock_exes, (card.app["exes"],), lambda r: self.refresh(), "Removing…")

    def add_exe(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select a program to block", "", "Programs (*.exe)")
        if not path:
            return
        path = os.path.normpath(path)
        if path.lower() not in [x.lower() for x in self.cfg.setdefault("custom", [])]:
            self.cfg["custom"].append(path)
            save_cfg(self.cfg)
        self.run_task(block_exes, ([path], Path(path).stem), lambda r: self.refresh(), "Blocking selected program…")

    def after_state(self, r, switch, desired, label):
        if isinstance(r, Exception):
            switch.setChecked(not desired)
            self.status.setText(f"Error: {r}")
            return
        if r is None:
            switch.setChecked(not desired)
            self.status.setText(f"{label}: could not read the new state.")
            return
        switch.setChecked(bool(r))
        if bool(r) != desired:
            QMessageBox.warning(self, label, f"{label} could not be changed. "
                                "If this is Defender, turn off Tamper Protection in Windows Security first.")
        else:
            self.status.setText(f"{label} is now {'ON' if r else 'OFF'}.")

    def on_wu(self, on):
        if not on and not self.confirm("Turn OFF Windows Update?\nYour PC will stop receiving security updates."):
            self.wu.switch.setChecked(True)
            return

        def cb(r):
            self.after_state(r, self.wu.switch, on, "Windows Update")
            if not isinstance(r, Exception):
                self.cfg["update_off"] = not on
                save_cfg(self.cfg)
        self.run_task(wu_apply, (on,), cb, "Changing Windows Update…")

    def on_def(self, on):
        if not on and not self.confirm("Turn OFF Microsoft Defender real-time protection?"):
            self.df.switch.setChecked(True)
            return
        self.run_task(defender_set, (on,), lambda r: self.after_state(r, self.df.switch, on, "Windows Defender"),
                      "Changing Defender…")

    def on_fw(self, on):
        if not on and not self.confirm("Turn OFF Windows Firewall for ALL profiles?"):
            self.fw.switch.setChecked(True)
            return
        self.run_task(fw_set_all, (on,), lambda r: self.fw_done(r, None), "Changing firewall…")

    def open_fw(self):
        if not self.fw_state:
            return
        FirewallDialog(self).exec()

    def fw_done(self, r, dlg):
        if isinstance(r, Exception):
            self.status.setText(f"Error: {r}")
            return
        self.fw_state = r
        self.fw.switch.setChecked(all(r.values()))
        if dlg is not None:
            dlg.refresh(r)
        self.status.setText("Firewall updated.")

    def on_software(self):
        self.status.setText(software_update())

    def on_Active(self):
        self.status.setText(software_updatee())

    def on_drivers(self):
        if self.confirm("Search Windows Update for ALL driver updates and install them?\nThis can take a while."):
            self.run_task(install_drivers, ([],), lambda r: self.show_text("Driver update", r), "Updating drivers…")

    def on_gpu(self):
        if self.confirm("Search for and install Display and Audio driver updates?"):
            self.run_task(install_drivers, (["Display", "MEDIA"],),
                          lambda r: self.show_text("Display and Audio drivers", r), "Updating display/audio drivers…")

    def on_dotnet(self):
        if self.confirm("Install .NET Framework 3.5 and the latest .NET runtimes?\nThis needs an internet connection."):
            self.run_task(install_dotnet, (), lambda r: self.show_text(".NET install", r), "Installing .NET…")

    def phone(self):
        m = QMessageBox(self)
        m.setWindowTitle("Call")
        m.setText(f"Phone: {PHONE_TEL}")
        call = m.addButton("Call", QMessageBox.ButtonRole.AcceptRole)
        copy = m.addButton("Copy number", QMessageBox.ButtonRole.ActionRole)
        m.addButton(QMessageBox.StandardButton.Close)
        m.exec()
        if m.clickedButton() == call:
            QDesktopServices.openUrl(QUrl(f"tel:{PHONE_TEL}"))
        elif m.clickedButton() == copy:
            QGuiApplication.clipboard().setText(PHONE_TEL)


ICON_B64 = """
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
j0rL8XDcIEqXZIDvtGhVlqivzFNbnKBeWsRpNohncuy5/TGmzrwKvsPA8FYWZydpVIq875M/h6JqzMzMcuLQd5i9dIKH3vFhCoNb
mZycxLZbpPJ9hJ5DSMjI0efJJOKMnj/OLW96C3tuuItL505x5IVvIsOAh971IfK5Do6fOsPh576EVSuy8+obKJfLqJpOobOHleIS
U6NnKfQOsfmaO5FhwEBfHydefZpqaQXbbnHbTddx77330dvbQzyR5PC5GV5++WXGLxxHUVSMWJLhjUM89NAjWHaLP/3D36W8ssR9
j7430hIV0NvbR7azDymh1axj2Q62ZdNoNGi1Gli2jd0WCnNsC8fzcKwWbr2KY9Vw7Cau5/mZro3abbfc8l//7A9/42NSSqPcdP+1
ouk/rqiClh1Qr1bwXRtNifgEnue290GTVrNOqVzFDjQK3b1kMlk0M87EXJmaXaE3rlOqurTsJrdfu0lu2zQkTDM232za78vnM89L
KZW/bXvz7y0A3iAgvleqFLcs7zo/9N8t4JYwDG4wzBi+79NsNrFtGynxgyAQjuMotuOIRqNBo16nXKmwtLjI1NQkY2NjjI2Ns7BU
xHJcjFgaMxHltbSnn5qmkkxnKXT3kSl0k8x0osUzuKGkXm/ien7k6iIk+DatygJmskCzssSJZ/4nrm2BjDpUqUyOvo1b6evfwMLM
GDMTl3j8oz9JZ+8AldISRw++ytkj32HXLQ+S7ewnE1dwaitMjJ5neWYcy7JIZ3MowOLcFO/++E/T2dvH+XPnGDl1kPmJ87zrIz9M
utDH5NglluZnOHfkBYIwIJZIsv26ewmlZGhwkHNHX2BxfgbXdbj+6l08+OaH6O3pRjPjnLi0wMGDrzB6/gRCKJixBFu3bOKjH/8k
508f4zd+7dP0DG7mwXd9hEJHZAYYNzVKxQUqKyskMgVUM0WjUadRr9JoNNeCwG618MKIFWYvLVJqlmjE4jgiidewEa2SVKwFedU1
1zs//QufuuHxh+44A9CU8qbACx60bO+dtmXvDDxHFUghpBSrN7ljOzRazej/q9dZKddwlTi9gxuZmFnCa9kEXovNAxk29nehGzF0
TQu7uruUeDw2qwrujMVi458G8YT4B+wC/e/KI75BMBie593k+uHtMvBvlHCt5/nDiWQSx7ap1Wr4QRCEUorAD4TtOKLVbFJvNKnW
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
"""


def main():
    if os.name != "nt":
        print("This application runs on Windows only.")
        return
    if not is_admin():
        elevate_and_exit()
    try:   # own taskbar identity so our icon shows instead of Python's
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("MdAbdullah.SecurityControlBlocker")
    except Exception:
        pass
    app = QApplication(sys.argv)
    app.setFont(QFont("Segoe UI", 10))
    app.setWindowIcon(QIcon(app_pixmap()))
    w = MainWindow()
    w.showFullScreen()          # opens in full screen (F11 / Esc to leave it)
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
