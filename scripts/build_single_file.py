"""Build readable and compressed, module-preserving traceGRAND scripts.

Only project Python sources are embedded. Python 3.14 and the third-party
runtime libraries remain deployment prerequisites. The builder itself uses
only the standard library and never imports or runs the application.

Source discovery is recursive, not a dependency order. An in-memory importer
retains module globals, package initializers, relative/aliased/late imports,
and source inspection without extracting a package or writing bytecode.
Bootstrap also runs during multiprocessing's __mp_main__ reload; only the
application's final __main__ guard opens the dashboard.

Usage: python scripts/build_single_file.py [--output-dir PATH]
Both formats go to repository-relative dist/ by default. --keep-flat remains
accepted for compatibility; --shebang and --with-readme are optional.
There is no expiry, encryption, duplicate build, or build-time app self-test.
"""

from __future__ import annotations

import ast
import argparse
import base64
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile
import textwrap
import zlib


REPO_ROOT = Path(__file__).resolve().parents[1]
BUNDLE_NAME = "traceGRAND.py"
FLAT_NAME = "traceGRAND.flat.py"
SourceMap = dict[str, tuple[str, bool]]


class BuildError(Exception):
    """An ordinary source/configuration or output error, not a validity gate."""


def source_paths(root: Path) -> list[Path]:
    """Only runtime Python files; never walk captures, tests, or build output."""
    source = root / "src"
    if not source.is_dir():
        raise BuildError(f"missing source directory: {source}")
    return sorted(path for path in source.rglob("*.py")
                  if "__pycache__" not in path.relative_to(source).parts)


def collect_sources(root: Path = REPO_ROOT) -> SourceMap:
    """Capture each source once; sorting controls presentation, not execution."""
    sources: SourceMap = {}
    for path in source_paths(root):
        relative = path.relative_to(root / "src").with_suffix("")
        package = relative.name == "__init__"
        parts = relative.parts[:-1] if package else relative.parts
        if not parts or not all(part.isidentifier() for part in parts):
            raise BuildError(f"unsupported source module path: {path}")
        sources[".".join(parts)] = (path.read_bytes().decode("utf-8"), package)
    for name in ("traceGRAND", "tracegrand", "tracegrand.tui", "tracegrand._version"):
        if name not in sources:
            raise BuildError(f"missing application source module: {name}")
    return dict(sorted(sources.items()))


def read_version(sources: SourceMap) -> str:
    """Read the authored literal without importing application or build code."""
    try:
        tree = ast.parse(sources["tracegrand._version"][0])
        for node in tree.body:
            if isinstance(node, ast.Assign) and any(
                isinstance(target, ast.Name) and target.id == "__version__"
                for target in node.targets
            ):
                version = ast.literal_eval(node.value)
                if isinstance(version, str) and version:
                    return version
    except (KeyError, SyntaxError, ValueError, TypeError):
        pass
    raise BuildError("could not read __version__ from src/tracegrand/_version.py")


# This runtime is deliberately ordinary Python, using import specs rather than
# precreated/eager modules. compile(..., dont_inherit=True) keeps each source's
# own future-import semantics. The loader supplies source to inspect/tracebacks.
_IMPORT_RUNTIME = r'''
import importlib.abc as _bundle_abc
import importlib.util as _bundle_util
import linecache as _bundle_linecache
import os as _bundle_os
import sys as _bundle_sys

_BUNDLE_FILE = _bundle_os.path.realpath(__file__)


class _BundleImporter(_bundle_abc.MetaPathFinder, _bundle_abc.Loader):
    def __init__(self, filename, sources):
        self._tracegrand_bundle_file = filename
        self.sources = sources

    def find_spec(self, fullname, path=None, target=None):
        if fullname in self.sources:
            return _bundle_util.spec_from_loader(
                fullname, self, origin=self.get_filename(fullname),
                is_package=self.is_package(fullname),
            )
        if fullname.startswith("tracegrand."):
            raise ModuleNotFoundError(
                f"No embedded module named {fullname!r}", name=fullname,
            )
        return None

    def create_module(self, spec):
        return None

    def is_package(self, fullname):
        return self.sources[fullname][1]

    def get_filename(self, fullname):
        suffix = "/__init__.py" if self.is_package(fullname) else ".py"
        return self._tracegrand_bundle_file + "!/" + fullname.replace(".", "/") + suffix

    def get_source(self, fullname):
        return self.sources[fullname][0]

    def get_code(self, fullname):
        source = self.get_source(fullname)
        filename = self.get_filename(fullname)
        _bundle_linecache.cache[filename] = (
            len(source.encode("utf-8")), None, source.splitlines(True), filename,
        )
        return compile(source.encode("utf-8"), filename, "exec", dont_inherit=True)

    def exec_module(self, module):
        module.__file__ = self.get_filename(module.__name__)
        exec(self.get_code(module.__name__), module.__dict__)


def _install_bundle():
    for finder in _bundle_sys.meta_path:
        filename = getattr(finder, "_tracegrand_bundle_file", None)
        if filename is not None:
            if filename == _BUNDLE_FILE and finder.sources == _BUNDLE_SOURCES:
                return finder
            raise ImportError("A different traceGRAND bundle runtime is already loaded")
    if any(name == "tracegrand" or name.startswith("tracegrand.")
           for name in _bundle_sys.modules):
        raise ImportError("tracegrand is already imported from another runtime")
    finder = _BundleImporter(_BUNDLE_FILE, _BUNDLE_SOURCES)
    _bundle_sys.meta_path.insert(0, finder)
    return finder


_BUNDLE_IMPORTER = _install_bundle()

if __name__ == "__main__":
    from tracegrand.tui import main as _bundle_main
    _bundle_main()
'''


def artifact_header(version: str, kind: str, shebang: str | None = None) -> str:
    lines = [f"#!{shebang}"] if shebang else []
    lines.extend([
        f'"""traceGRAND {kind} single-file script (generated; do not edit).',
        f"Version: {version}",
        "Regenerate with scripts/build_single_file.py.",
        "Requires Python 3.14 and installed third-party runtime dependencies.",
        "Author: Sabi Szokoly",
        "Contact: https://github.com/sszokoly",
        '"""',
        "",
        f"__version__ = {version!r}",
    ])
    return "\n".join(lines) + "\n"


def assemble_flat_source(
    sources: SourceMap, version: str, shebang: str | None = None,
) -> str:
    """Readable per-line literals preserve source bytes after UTF-8 decoding."""
    lines = [artifact_header(version, "readable", shebang), "_BUNDLE_SOURCES = {"]
    for name, (source, package) in sources.items():
        lines.extend([f"    # {name}", f"    {name!r}: (", "        ("])
        lines.extend(f"            {line!r}" for line in source.splitlines(keepends=True))
        if not source:
            lines.append("            ''")
        lines.extend(["        ),", f"        {package!r},", "    ),"])
    lines.append("}")
    lines.append(_IMPORT_RUNTIME)
    return "\n".join(lines).rstrip("\n") + "\n"


def wrap_launcher(flat_source: str, version: str, shebang: str | None = None) -> str:
    """Decode on imports/child reloads too; the flat source owns the only guard."""
    encoded = base64.b64encode(zlib.compress(flat_source.encode("utf-8"), 9)).decode("ascii")
    lines = [
        artifact_header(version, "compressed", shebang),
        "import base64 as _bundle_base64",
        "import zlib as _bundle_zlib",
        "",
        "COMPRESSED_SCRIPT = (",
        *(f"    {line!r}" for line in textwrap.wrap(encoded, 76)),
        ")",
        "",
        'exec(compile(_bundle_zlib.decompress(_bundle_base64.b64decode(COMPRESSED_SCRIPT)),',
        '             __file__, "exec"), globals())',
    ]
    return "\n".join(lines) + "\n"


def deployment_notes(version: str) -> str:
    return f"""# traceGRAND single-file scripts

Version: {version}

Generated by `scripts/build_single_file.py`.

- `traceGRAND.flat.py`: readable, uncompressed project sources.
- `traceGRAND.py`: the same runtime, zlib-compressed and base64-encoded.

Both require Python 3.14 or newer and the project's third-party runtime
dependencies (`aiofiles`, `httpx2`, and `textual`, including their dependencies).
No traceGRAND package installation or adjacent source tree is required.

```sh
python traceGRAND.py --version
python traceGRAND.flat.py --help
python traceGRAND.py input.txt --no-discovery
```

Normal dashboard arguments and caller-relative input/output/export paths apply.
Compression and base64 are reversible packaging, not encryption or privacy.
There is no expiry or licence-validity mechanism.

Author: Sabi Szokoly
Contact: https://github.com/sszokoly

## Disclaimer

`traceGRAND` is an independent tool and is not affiliated with, developed by,
endorsed by, or supported by any vendor. It is provided "as is," without
warranties of any kind, expressed or implied. Users are responsible for
evaluating its suitability and assume all risks associated with its use.
"""


def _check_destinations(root: Path, targets: list[Path]) -> None:
    protected = source_paths(root) + [
        root / name for name in (
            "scripts/build_single_file.py", "README.md", "pyproject.toml", "uv.lock",
        )
    ]
    for target in targets:
        for source in protected:
            if target.resolve() == source.resolve() or (
                target.exists() and source.exists() and target.samefile(source)
            ):
                raise BuildError(f"output would replace a protected project file: {target}")


def _publish(path: Path, content: str) -> None:
    """Replace one complete output, cleaning only this call's owned temporary."""
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=path.parent,
            prefix=f".{path.name}.", suffix=".tmp", delete=False,
        ) as stream:
            temporary = Path(stream.name)
            stream.write(content)
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def build(
    output_dir: Path | None = None, *, shebang: str | None = None,
    with_readme: bool = False, root: Path = REPO_ROOT,
) -> tuple[Path, Path]:
    """One source snapshot, two outputs; publication is atomic per file only."""
    sources = collect_sources(root)
    version = read_version(sources)
    flat = assemble_flat_source(sources, version, shebang)
    directory = output_dir if output_dir is not None else root / "dist"
    outputs = {
        directory / FLAT_NAME: flat,
        directory / BUNDLE_NAME: wrap_launcher(flat, version, shebang),
    }
    if with_readme:
        outputs[directory / "README.md"] = deployment_notes(version)
    _check_destinations(root, list(outputs))
    directory.mkdir(parents=True, exist_ok=True)
    for path, content in outputs.items():
        _publish(path, content)
        print(f"wrote {path}")
    return directory / FLAT_NAME, directory / BUNDLE_NAME


def _shebang(value: str) -> str:
    value = value.removeprefix("#!")
    if not value or "\n" in value or "\r" in value:
        raise argparse.ArgumentTypeError("shebang must be one nonempty line")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, help="output directory (default: repository dist/)")
    parser.add_argument("--keep-flat", action="store_true",
                        help="compatibility option; both formats are always written")
    parser.add_argument("--shebang", type=_shebang, help="optional interpreter line for both scripts")
    parser.add_argument("--with-readme", action="store_true", help="also write deployment README.md")
    args = parser.parse_args(argv)
    try:
        build(args.output_dir, shebang=args.shebang, with_readme=args.with_readme)
    except (BuildError, OSError, UnicodeError) as error:
        print(f"build failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
