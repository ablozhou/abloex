"""Public documentation and package metadata checks used by CI."""

from pathlib import Path
import re
import tomllib
import unittest
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]


def public_documents():
    return sorted(
        {*ROOT.glob("*.md"), *(ROOT / "docs").glob("*.md"), *(ROOT / "demos").rglob("*.md")}
    )


def headings(path):
    text = re.sub(r"```.*?```", "", path.read_text(encoding="utf-8"), flags=re.S)
    seen, anchors = {}, set()
    for heading in re.findall(r"^#{1,6}\s+(.+)$", text, flags=re.M):
        heading = re.sub(r"\[([^]]+)\]\([^)]*\)", r"\1", heading)
        slug = re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-")
        index = seen.get(slug, 0)
        seen[slug] = index + 1
        anchors.add(slug + (f"-{index}" if index else ""))
    return anchors


class RepositoryTests(unittest.TestCase):
    def test_public_links_resolve_inside_checkout(self):
        failures = []
        for source in public_documents():
            text = re.sub(r"```.*?```", "", source.read_text(encoding="utf-8"), flags=re.S)
            for link in re.findall(r"\]\(([^)]+)\)", text):
                if "://" in link or link.startswith("mailto:"):
                    continue
                location, _, fragment = unquote(link).partition("#")
                target = (source.parent / location).resolve() if location else source
                if (
                    not target.is_relative_to(ROOT)
                    or not target.exists()
                    or ".docs" in target.parts
                ):
                    failures.append(f"{source.relative_to(ROOT)} -> {link}")
                elif fragment and target.suffix == ".md" and fragment not in headings(target):
                    failures.append(f"{source.relative_to(ROOT)} -> missing heading {link}")
        self.assertEqual([], failures)

    def test_default_english_documents_have_chinese_pairs(self):
        for source in public_documents():
            if source.stem.endswith(("_cn", "_CN")):
                base = source.stem[:-3]
                expected_suffix = "_CN" if base.isupper() else "_cn"
                self.assertEqual(source.stem[-3:], expected_suffix, source)
                self.assertTrue(source.with_name(base + ".md").exists(), source)
            else:
                expected_suffix = "_CN" if source.stem.isupper() else "_cn"
                pair = source.with_name(source.stem + expected_suffix + ".md")
                self.assertTrue(pair.exists(), source)
                self.assertIn(pair.name, [p.name for p in source.parent.iterdir()], source)

    def test_distribution_version_license_and_package_scope(self):
        import abloex

        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(abloex.__version__, project["project"]["version"])
        self.assertEqual("Apache-2.0", project["project"]["license"])
        self.assertIn("END OF TERMS AND CONDITIONS", (ROOT / "LICENSE").read_text(encoding="utf-8"))
        self.assertEqual(["src"], project["tool"]["setuptools"]["packages"]["find"]["where"])
