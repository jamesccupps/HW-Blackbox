r"""Build the folder the installer copies to C:\Program Files\HWBlackbox:

  python\          a private Python: the interpreter and the standard library (copied from the Python this runs on,
                   without its tests, tkinter, IDLE and its own site-packages), the packages HW Blackbox needs (copied
                   from this venv's site-packages), and python314._pth, which fixes the module path to these folders
                   only (no PYTHONPATH, no user site-packages, no current folder)
  app\hwblackbox\   the program
  app\lib\         LibreHardwareMonitorLib and its dependencies (from lib\)
  licenses\        the full license texts of the bundled .NET libraries (MPL-2.0, Apache-2.0, MIT)
  install.ps1, README.md, LICENSE, THIRD_PARTY_NOTICES.md, MANIFEST.json

The service runs as SYSTEM, so everything it loads has to be where only admins can write: hence a Python of its own
in Program Files, not the venv or the per-user Python install.

  python tools\build.py [--out build\HWBlackbox]     (run with the project's venv: .venv\Scripts\python.exe)
"""
import argparse
import fnmatch
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_LIB = {"site-packages", "test", "idlelib", "tkinter", "turtledemo", "ensurepip", "lib2to3", "pydoc_data",
            "__pycache__", "turtle.py"}
SKIP_DLLS = {"_tkinter.pyd", "tcl86t.dll", "tk86t.dll"}
# The Python a release is built with, and ships. Until 1.4.0 it was 3.12, but python.org has made no Windows build of
# 3.12 since 3.12.10, so its later security fixes never reached the release; 3.14's Windows builds have them.
PY = (3, 14)
PY_TAG = "%d%d" % PY
RUNTIME_FILES = ("python.exe", "pythonw.exe", "python3.dll", "python%s.dll" % PY_TAG, "vcruntime140.dll",
                 "vcruntime140_1.dll", "LICENSE.txt")
# The module path, and only it. No "import site" (until 1.4.0 there was): with it, Python also adds the user's own
# site-packages (%APPDATA%\Python\Python314\site-packages), whatever the ._pth says, and runs the .pth files there, so
# the session agent, run as the signed-in user, would load what that user had installed with pip for the same Python.
# (As 3.12 it was on too, with no Python312 folder there to load. The service, as SYSTEM, has a profile only admins can
# write to.) What site did for the shipped packages is pywin32.pth: its two folders are below, and its setup line in
# hwblackbox\__init__.py.
PTH = ("python%s.zip\n.\nDLLs\nLib\nLib\\site-packages\n..\\app\nLib\\site-packages\\win32\n"
       "Lib\\site-packages\\win32\\lib\n" % PY_TAG)
NEEDED = ("pythonnet", "clr_loader", "cffi", "pycparser", "psutil", "win32", "win32com", "pywin32_system32",
          "pynvml.py", "pywin32.pth")
# The packages the program uses, at the versions it's tested with (requirements.txt says the same): the build stops if
# the venv has other versions. Only these are copied, with their .dist-info (their licenses): anything else installed in
# the venv, for other tools, is left out, since everything in python\ runs as SYSTEM. (Until 1.1.0 the venv's whole
# site-packages was copied, less pip and setuptools.) pywin32's Pythonwin (its GUI) and win32comext aren't used.
PINS = {"pythonnet": "3.1.0", "clr_loader": "0.3.1", "cffi": "2.0.0", "pycparser": "3.0", "psutil": "7.2.2",
        "pywin32": "312", "nvidia-ml-py": "13.610.43"}
SITE_ALLOW = ("pythonnet", "pythonnet-*.dist-info", "clr.py", "clr_loader", "clr_loader-*.dist-info", "cffi",
              "cffi-*.dist-info", "_cffi_backend.cp%s-win_amd64.pyd" % PY_TAG, "pycparser", "pycparser-*.dist-info",
              "psutil",
              "psutil-*.dist-info", "win32", "win32com", "pywin32_system32", "pythoncom.py", "pywin32.pth",
              "pywin32.version.txt", "pywin32-*.dist-info", "pynvml.py", "nvidia_ml_py-*.dist-info")
# lib\: LibreHardwareMonitorLib 0.9.6 (the NuGet package LibreHardwareMonitorLib) and the .NET libraries it needs, as
# shipped since 1.0.0: the build stops on one that's different, missing or extra. (lib\ isn't in git: see the README's
# Building for where they come from.)
LIB_SHA256 = {
    "HidSharp.dll": "79f2bc8ddff102e6dbede84b2c211a3aea2ed675bf762fa0f02ecb65f61ee812",
    "LibreHardwareMonitorLib.dll": "6ebc194316536ba61af5be24508ad9fcbb2ecc685e716c12e787c79530f66bf0",
    "RAMSPDToolkit-NDD.dll": "b6882354c7c8ec186617e421507743dbfae09c5c1fc24cef76a1d0c0c26651de",
    "System.Buffers.dll": "2d78d770c9cb997199154ae8c018b9f1d1efbc86729f7264dde6dbad2a12cac3",
    "System.Memory.dll": "d5e8e4866f9cfa66f7765660f84b210198893e55335487afe5ebda342c0e913d",
    "System.Numerics.Vectors.dll": "20c2fa81b8c70d651099d762954f285fd4f942e63b2d7217c145dab8d4b2f4c9",
    "System.Runtime.CompilerServices.Unsafe.dll": "08cbd7278b66f1e68425a82d4b97181a4130d93e3dd91831407aba7212ccdacf",
    "System.Threading.AccessControl.dll": "f2ea3a373dd4964e9e98ca9f3d9d3de21ca4dbe870483a2765892b0cafb954a9",
    "System.Threading.Tasks.Extensions.dll": "af4e13ef418fd89b432de20cd1dfb7fa10a7179c8dd049c9856316e50c5949ca",
}
# Where each comes from: its NuGet package and version (tools\fetch_lib.py takes them from nuget.org for a build on
# GitHub, keeping only a file whose SHA-256 is the one above)
LIB_PACKAGES = {
    "HidSharp.dll": ("HidSharp", "2.6.4"),
    "LibreHardwareMonitorLib.dll": ("LibreHardwareMonitorLib", "0.9.6"),
    "RAMSPDToolkit-NDD.dll": ("RAMSPDToolkit-NDD", "1.4.2"),
    "System.Buffers.dll": ("System.Buffers", "4.6.1"),
    "System.Memory.dll": ("System.Memory", "4.6.3"),
    "System.Numerics.Vectors.dll": ("System.Numerics.Vectors", "4.6.1"),
    "System.Runtime.CompilerServices.Unsafe.dll": ("System.Runtime.CompilerServices.Unsafe", "6.1.2"),
    "System.Threading.AccessControl.dll": ("System.Threading.AccessControl", "10.0.9"),
    "System.Threading.Tasks.Extensions.dll": ("System.Threading.Tasks.Extensions", "4.6.3"),
}


def copytree(src, dst, skip=()):
    os.makedirs(dst, exist_ok=True)
    for e in os.scandir(src):
        if e.name in skip or e.name.endswith((".pyc", ".pyo")) or e.name.startswith("pip-"):
            continue
        target = os.path.join(dst, e.name)
        if e.is_dir():
            copytree(e.path, target, {"__pycache__"})
        else:
            shutil.copy2(e.path, target)


CSC = os.path.join(os.environ.get("SystemRoot") or r"C:\Windows", "Microsoft.NET", "Framework64", "v4.0.30319",
                   "csc.exe")


def build_setup(target):
    """Setup.exe (tools\\setup): compiled with the C# compiler every Windows has (.NET Framework 4's), with the
    version and the publisher in its file details, its manifest (it asks for an administrator) and its icon."""
    sys.path.insert(0, ROOT)
    import hwblackbox
    src = os.path.join(ROOT, "tools", "setup")
    tmp = tempfile.mkdtemp(prefix="hwb-setup-")
    try:
        info = os.path.join(tmp, "AssemblyInfo.cs")
        v = hwblackbox.VERSION
        with open(info, "w", encoding="utf-8") as f:
            f.write("using System.Reflection;\n"
                    "[assembly: AssemblyTitle(\"HW Blackbox setup\")]\n"
                    "[assembly: AssemblyDescription(\"Installs or updates HW Blackbox\")]\n"
                    "[assembly: AssemblyProduct(\"HW Blackbox\")]\n"
                    "[assembly: AssemblyCompany(\"James Cupps\")]\n"
                    "[assembly: AssemblyCopyright(\"MIT License\")]\n"
                    "[assembly: AssemblyVersion(\"%s.0\")]\n"
                    "[assembly: AssemblyFileVersion(\"%s.0\")]\n"
                    "[assembly: AssemblyInformationalVersion(\"%s\")]\n" % (v, v, v))
        r = subprocess.run([CSC, "/nologo", "/target:exe", "/platform:anycpu", "/optimize+",
                            "/win32manifest:" + os.path.join(src, "Setup.manifest"),
                            "/win32icon:" + os.path.join(src, "hwblackbox.ico"), "/out:" + target,
                            os.path.join(src, "Setup.cs"), info], capture_output=True, text=True)
        if r.returncode:
            sys.exit("Setup.exe didn't compile:\n" + r.stdout + r.stderr)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "build", "HWBlackbox"))
    ap.add_argument("--zip", action="store_true", help="also dist\\HWBlackbox-<version>-win64.zip, for a release")
    args = ap.parse_args()
    out = os.path.abspath(args.out)
    base = sys.base_prefix
    site = os.path.join(sys.prefix, "Lib", "site-packages")
    if sys.version_info[:2] != PY:
        sys.exit("build with Python %d.%d (python%s._pth and the packages' binaries are for it)" % (PY + (PY_TAG,)))
    if sys.prefix == base:
        sys.exit("run this with the project's venv (.venv\\Scripts\\python.exe): its site-packages are what's shipped")
    missing = [n for n in NEEDED if not os.path.exists(os.path.join(site, n))]
    if missing:
        sys.exit("the venv lacks %s" % ", ".join(missing))
    import importlib.metadata
    wrong = []
    for pkg, want in PINS.items():
        try:
            have = importlib.metadata.version(pkg)
        except importlib.metadata.PackageNotFoundError:
            have = None
        if have != want:
            wrong.append("%s %s (want %s)" % (pkg, have or "missing", want))
    if wrong:
        sys.exit("the venv's packages aren't the tested ones: %s (pip install -r requirements.txt)" % "; ".join(wrong))
    lib = os.path.join(ROOT, "lib")
    have = set(os.listdir(lib)) if os.path.isdir(lib) else set()
    bad = sorted((set(LIB_SHA256) ^ have) | {n for n in have & set(LIB_SHA256)
                                             if sha256(os.path.join(lib, n)) != LIB_SHA256[n]})
    if bad:
        sys.exit("lib\\ isn't LibreHardwareMonitorLib 0.9.6 as shipped (different, missing or extra: %s); see README: "
                 "Building" % ", ".join(bad))
    t0 = time.time()
    if os.path.exists(out):
        shutil.rmtree(out)
    py = os.path.join(out, "python")
    os.makedirs(py)
    for name in RUNTIME_FILES:
        shutil.copy2(os.path.join(base, name), os.path.join(py, name))
    copytree(os.path.join(base, "DLLs"), os.path.join(py, "DLLs"), SKIP_DLLS)
    copytree(os.path.join(base, "Lib"), os.path.join(py, "Lib"), SKIP_LIB)
    out_site = os.path.join(py, "Lib", "site-packages")
    os.makedirs(out_site, exist_ok=True)
    left_out = []
    for e in sorted(os.scandir(site), key=lambda e: e.name):
        if not any(fnmatch.fnmatchcase(e.name, pat) for pat in SITE_ALLOW):
            left_out.append(e.name)
        elif e.is_dir():
            copytree(e.path, os.path.join(out_site, e.name), {"__pycache__"})
        else:
            shutil.copy2(e.path, os.path.join(out_site, e.name))
    # pywin32's COM cache (win32com.client unpickles its dicts.dat as it's imported). Without a gen_py folder of its
    # own, pywin32 uses the temp folder: for the service, as SYSTEM, C:\Windows\Temp, where any user can make the
    # folder first. This one is under Program Files, which only admins can change.
    gen = os.path.join(py, "Lib", "site-packages", "win32com", "gen_py")
    os.makedirs(gen, exist_ok=True)
    open(os.path.join(gen, "__init__.py"), "w").close()
    with open(os.path.join(py, "python%s._pth" % PY_TAG), "w", encoding="ascii") as f:
        f.write(PTH)
    copytree(os.path.join(ROOT, "hwblackbox"), os.path.join(out, "app", "hwblackbox"), {"__pycache__"})
    copytree(os.path.join(ROOT, "lib"), os.path.join(out, "app", "lib"))
    for name in ("install.ps1", "Uninstall.cmd", "README.md", "LICENSE", "THIRD_PARTY_NOTICES.md"):
        if os.path.exists(os.path.join(ROOT, name)):
            shutil.copy2(os.path.join(ROOT, name), os.path.join(out, name))
    copytree(os.path.join(ROOT, "licenses"), os.path.join(out, "licenses"))     # (the bundled DLLs' license texts)
    build_setup(os.path.join(out, "Setup.exe"))
    exe = os.path.join(py, "python.exe")
    # Compiled now, so nothing is written next to the program at run time. Unchecked hash-based .pyc files: Python
    # never compares them with their sources' times, which an unzip resets, so the installed program never rewrites
    # them, and they stay as MANIFEST.json and the catalog list them (until 1.1.3 the service rewrote them in Program
    # Files after every install). The flip side: an edit to a .py in a built folder doesn't take; build again.
    subprocess.run([exe, "-m", "compileall", "-q", "-j", "0", "--invalidation-mode", "unchecked-hash",
                    os.path.join(py, "Lib"), os.path.join(out, "app")], check=True)
    # does it run on its own? (the module path comes only from python314._pth: every folder on it is in the build, and
    # the site module, which would add the user's own site-packages, isn't run)
    probe = subprocess.run([exe, "-c", "import os, sys, hwblackbox, hwblackbox.service, hwblackbox.agent, "
                            "hwblackbox.dashboard.server, hwblackbox.drives, hwblackbox.notify, win32api, win32evtlog, "
                            "win32com.client, win32security, win32file, win32gui, win32service, pythoncom, "
                            "pywintypes, clr_loader, psutil, pynvml; from hwblackbox import agents; "
                            "assert agents.com_cache_ok(), 'COM cache outside'; "
                            "assert sys.flags.no_site, 'the site module ran'; "
                            "out = [p for p in sys.path if not os.path.abspath(p).lower().startswith(%r)]; "
                            "assert not out, 'outside the build: %%s' %% out; "
                            "print(hwblackbox.VERSION, sys.flags.isolated, sys.path)" % (out.lower() + os.sep)],
                           capture_output=True, text=True, env={k: v for k, v in os.environ.items()
                                                                  if not k.startswith("PYTHON")})
    if probe.returncode:
        sys.exit("the built runtime doesn't import HW Blackbox:\n" + probe.stderr)
    tmp = tempfile.mkdtemp(prefix="hwb-build-")
    once = subprocess.run([exe, "-m", "hwblackbox", "once", "--no-sensors", "--data-dir", tmp],
                          capture_output=True, text=True, timeout=120)
    shutil.rmtree(tmp, ignore_errors=True)
    if once.returncode or '"kind": "watching"' not in once.stdout:
        sys.exit("the built runtime's 'once' failed:\n" + once.stdout[-2000:] + once.stderr[-2000:])
    files, total = {}, 0
    for dirpath, _dirs, names in os.walk(out):
        for n in names:
            p = os.path.join(dirpath, n)
            rel = os.path.relpath(p, out)
            if rel == "MANIFEST.json":
                continue
            files[rel.replace("\\", "/")] = sha256(p)
            total += os.path.getsize(p)
    sys.path.insert(0, ROOT)
    import hwblackbox
    with open(os.path.join(out, "MANIFEST.json"), "w", encoding="utf-8") as f:
        json.dump({"name": hwblackbox.NAME, "version": hwblackbox.VERSION, "built": time.strftime("%Y-%m-%dT%H:%M:%S"),
                   "python": sys.version.split()[0], "files": len(files), "bytes": total, "sha256": files}, f, indent=1)
    print("built %s %s: %d files, %.1f MB, in %.0f s -> %s" % (hwblackbox.NAME, hwblackbox.VERSION, len(files),
                                                              total / 2**20, time.time() - t0, out))
    print("probe: " + probe.stdout.strip())
    print("Python %s (say so in the release notes); left out of site-packages: %s" % (
        sys.version.split()[0], ", ".join(left_out) or "nothing"))
    if args.zip:
        # the release: the built folder in a zip, under a folder of the same name
        name = "HWBlackbox-%s-win64" % hwblackbox.VERSION
        dist = os.path.join(ROOT, "dist")
        os.makedirs(dist, exist_ok=True)
        archive = shutil.make_archive(os.path.join(dist, name), "zip", os.path.dirname(out), os.path.basename(out))
        final = os.path.join(dist, name + ".zip")
        if archive != final:
            os.replace(archive, final)
        print("release: %s (%.1f MB), SHA-256 %s" % (final, os.path.getsize(final) / 2**20, sha256(final)))


if __name__ == "__main__":
    main()
