"""Verify actual import compatibility of pip-check-flagged dependencies."""

import importlib
import importlib.metadata as md
import platform
import sys

MODULES = {
    "charset-normalizer": "charset_normalizer",
    "jiter": "jiter",
    "MarkupSafe": "markupsafe",
    "numpy": "numpy",
    "pandas": "pandas",
    "pillow": "PIL",
    "pyarrow": "pyarrow",
    "PyYAML": "yaml",
    "rpds-py": "rpds",
    "websockets": "websockets",
    "streamlit": "streamlit",
    "python-dotenv": "dotenv",
}


def main() -> None:
    print(f"python={platform.python_version()} platform={sys.platform}")
    failures = []
    for pkg, mod in MODULES.items():
        try:
            version = md.version(pkg)
        except md.PackageNotFoundError:
            print(f"{pkg}: NOT_INSTALLED")
            failures.append(pkg)
            continue
        try:
            importlib.import_module(mod)
            print(f"{pkg}: IMPORT_OK version={version}")
        except Exception as exc:  # noqa: BLE001
            print(f"{pkg}: IMPORT_FAIL version={version} error={type(exc).__name__}: {exc}")
            failures.append(pkg)

    if failures:
        print(f"FAILURES={len(failures)}")
        sys.exit(1)
    print("ALL_IMPORTS_OK")


if __name__ == "__main__":
    main()
