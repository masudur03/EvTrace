"""Adds .NET to a built EvTrace app folder, so that nothing has to be installed. For computers that cannot reach NuGet.

The normal way is "dotnet publish --self-contained", which tools/package.ps1 does on Windows. This script takes the same runtime files from an
unpacked official PowerShell 7.6 ZIP for Windows x64, which contains Microsoft's complete .NET 10 Desktop Runtime.
Every file must carry Microsoft's signature and match it. Usage: standalone.py APP_FOLDER POWERSHELL_FOLDER   (needs osslsigncode)
"""
import json, pathlib, re, shutil, subprocess, sys
app, ps = map(pathlib.Path, sys.argv[1:]); target = ".NETCoreApp,Version=v10.0/win-x64"
packs = {k: v for t in json.loads((ps / "pwsh.deps.json").read_text("utf-8"))["targets"].values() for k, v in t.items() if k.startswith("runtimepack.")}
assert len(packs) == 2, "both runtime packs are needed"; version = {k.split("/")[1] for k in packs}; assert len(version) == 1; version = version.pop()
skip = {"createdump.exe"}  # writes crash dumps, which EvTrace does not need
for pack in packs.values():
    for kind in ("runtime", "native"):
        pack[kind] = {pathlib.PurePosixPath(n).name: v for n, v in pack.get(kind, {}).items() if pathlib.PurePosixPath(n).name not in skip}
        for name in pack[kind]:
            out = subprocess.run(["osslsigncode", "verify", "-in", str(ps / name)], capture_output=True, text=True).stdout
            now, signed = (re.search(rf"^{w} message digest\s*: (\S+)", out, re.M) for w in ("Current", "Calculated"))
            assert now and signed and now[1] == signed[1] and "O=Microsoft Corporation" in out, f"{name} is not signed by Microsoft, or was changed"
            shutil.copyfile(ps / name, app / name)
for program in ("EvTrace", "EvTrace.WindowsTests"):
    deps = json.loads((app / f"{program}.deps.json").read_text("utf-8")); own = {}
    for t in deps["targets"].values(): own.update(t)
    main = next(k for k in own if k.startswith(program + "/")); own[main].setdefault("dependencies", {}).update({k.split("/")[0]: version for k in packs})
    deps["runtimeTarget"] = {"name": target, "signature": ""}; deps["targets"] = {".NETCoreApp,Version=v10.0": {}, target: {**own, **packs}}
    deps["libraries"].update({k: {"type": "runtimepack", "serviceable": False, "sha512": ""} for k in packs})
    (app / f"{program}.deps.json").write_text(json.dumps(deps, indent=2), "utf-8")
    path = app / f"{program}.runtimeconfig.json"; c = json.loads(path.read_text("utf-8")); o = c["runtimeOptions"]; used = o.pop("frameworks", None) or [o.pop("framework")]
    o["includedFrameworks"] = [{"name": f["name"], "version": version} for f in used]; path.write_text(json.dumps(c, indent=2), "utf-8")
print(f"Added .NET {version}: {sum(len(p[k]) for p in packs.values() for k in ('runtime', 'native'))} files, all signed by Microsoft")
