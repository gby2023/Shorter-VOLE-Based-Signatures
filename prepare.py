#!/usr/bin/env python3
"""Prepare an out-of-tree build for SD or for PKP and SD ring signatures."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent
SDITH = ("https://github.com/sdith/sdith.git",
         "ce7adf06476674d4ff990f378f83f9981cd6745b")


def export(source, revision, dest, paths):
    # git archive ignores the checkout's working tree, including local edits.
    with subprocess.Popen(["git", "-C", source, "archive", revision, "--", *paths],
                          stdout=subprocess.PIPE) as proc:
        subprocess.run(["tar", "-xf", "-", "-C", dest], stdin=proc.stdout, check=True)
        if proc.wait():
            raise RuntimeError(f"Could not export {revision} from {source}")


def overlay(src, dest):
    shutil.copytree(src, dest, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns(".DS_Store", ".build", "__pycache__"))


def prepare_sd(source, revision, out):
    base = out / "sdith-v3"
    base.mkdir()
    export(source, revision, base, ["CMakeLists.txt", "src", "lib", "test",
                                    "kat", "kat_r3", "python", "utils", "LICENSE.txt", "NOTICE",
                                    ":(exclude)kat/README.md", ":(exclude)python/round3/README.md",
                                    ":(exclude)python/round3/.gitignore"])
    overlay(ROOT / "sd/bench", out / "bench")
    for variant, directory in [("optimized", "sd-sdith-v3"),
                               ("unoptimized", "sd-sdith-v3-unoptimized")]:
        tree = out / directory
        shutil.copytree(base, tree)
        # Apply from the exported tree even if the output is in another Git checkout.
        subprocess.run(["git", "apply", "--no-index", "--whitespace=nowarn",
                        ROOT / "sd/modeling.patch"], cwd=tree, check=True,
                       env={**os.environ, "GIT_CEILING_DIRECTORIES": str(out)})
        overlay(ROOT / "sd/common", tree)
        overlay(ROOT / "sd" / variant, tree)


def prepare_vole(out):
    overlay(ROOT / "vole", out)
    for name in ("LICENSE", "NOTICE"):
        shutil.copy2(ROOT / name, out / name)
    for part in ["src", "test"]:
        overlay(ROOT / "pkp" / part, out / part)
        overlay(ROOT / "sd-ring" / part, out / part / "ring_signature")
    for folder, script in [("pkp", "bench_pkp.sh"), ("sd-ring", "bench_ring.sh")]:
        shutil.copy2(ROOT / folder / script, out / script)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=["sd", "vole"],
                        help="sd: SDitH comparison, vole: PKP signatures and SD ring signatures")
    parser.add_argument("output", type=Path, help="new directory outside this checkout")
    parser.add_argument("--source", type=Path, help="local SDitH Git checkout (sd only)")
    args = parser.parse_args()
    out = args.output.resolve()
    if out.exists() or ROOT in out.parents:
        parser.error("Choose a new output directory outside this repository.")
    if args.source and args.target != "sd":
        parser.error("--source is only used for SDitH.")
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".prepare-", dir=out.parent) as scratch:
        dest = Path(scratch) / "workspace"
        dest.mkdir()
        if args.target == "sd":
            upstream, revision = SDITH
            source = args.source
            if source is None:
                source = Path(scratch) / "source.git"
                subprocess.run(["git", "init", "-q", "--bare", source], check=True)
                subprocess.run(["git", "-C", source, "fetch", "--depth=1", "--no-tags",
                                upstream, revision], check=True)
            prepare_sd(source, revision, dest)
        else:
            prepare_vole(dest)
        dest.rename(out)
    print(f"Prepared {out}")


if __name__ == "__main__":
    main()
