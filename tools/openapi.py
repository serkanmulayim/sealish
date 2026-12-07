"""Write docs/openapi.json (OpenAPI 3.1) from openapi.py, the same route table the server registers.

Usage, from the repository root:
    python tools/openapi.py           # write docs/openapi.json
    python tools/openapi.py --check   # exit 1 if docs/openapi.json is not current (for CI)
"""

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]  # repository root (the plugin package)
OUT = ROOT / "docs" / "openapi.json"  # the published spec


def load_openapi():
    """The plugin's openapi.py as a standalone module (it imports only the standard library)."""
    spec = importlib.util.spec_from_file_location("sealish_openapi", ROOT / "openapi.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # NamedTuple needs the module registered
    spec.loader.exec_module(module)
    return module


def plugin_version() -> str:
    """Sealish's version from plugin.yaml."""
    for line in (ROOT / "plugin.yaml").read_text().splitlines():
        if line.startswith("version:"):
            return line.split(":", 1)[1].strip()
    return ""


def render() -> str:
    """The spec as stable, readable JSON."""
    return json.dumps(load_openapi().document(plugin_version()), indent=2, ensure_ascii=False) + "\n"


def main() -> int:
    """Write the spec, or with --check report whether it is current."""
    text = render()
    if "--check" in sys.argv[1:]:
        if not OUT.exists() or OUT.read_text() != text:
            print(f"{OUT.relative_to(ROOT)} is out of date: run python tools/openapi.py", file=sys.stderr)
            return 1
        return 0
    OUT.write_text(text)
    print(f"wrote {OUT.relative_to(ROOT)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
