"""Host-only synthetic unit tests for wb_tai_config.h and wb_watchdog_core.h."""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parents[1] / "source"


def find_gcc() -> str:
    g = shutil.which("gcc")
    if g:
        return g
    winlibs = Path(
        r"C:\Users\USER\AppData\Local\Microsoft\WinGet\Packages"
        r"\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe"
        r"\mingw64\bin\gcc.exe"
    )
    if winlibs.is_file():
        return str(winlibs)
    raise RuntimeError("gcc not found")


def main() -> int:
    gcc = find_gcc()
    with tempfile.TemporaryDirectory(prefix="wb-tai-wd-") as scratch:
        exe = Path(scratch) / ("tai_wd.exe" if os.name == "nt" else "tai_wd")
        subprocess.run(
            [gcc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", f"-I{SRC}", str(HERE / "fixture.c"), "-o", str(exe)],
            check=True,
        )
        proc = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
        assert proc.stderr == ""
        print(proc.stdout, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
