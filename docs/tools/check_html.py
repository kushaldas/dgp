"""Validate built documentation links and assets without a browser or network."""

import argparse
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit


class Document(HTMLParser):
    """Collect actual output anchors and asset/document references."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.anchors = set()
        self.links = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        for attribute in ("id", "name"):
            if attribute in values:
                self.anchors.add(values[attribute])
        for attribute in ("href", "src"):
            if attribute in values:
                self.links.append(values[attribute])


def main():
    """Fail on missing output pages, local files or fragment targets."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    root = args.directory.resolve()
    documents = {}
    for path in root.rglob("*.html"):
        parsed = Document()
        parsed.feed(path.read_text())
        documents[path] = parsed
    expected = (
        "index.html", "getting-started.html", "user/portal.html",
        "admin/deployment.html", "integrations/unix.html", "integrations/sync.html",
        "reference/http-api.html", "reference/status.html",
        "development/documentation.html", "development/decisions.html",
    )
    errors = []
    for relative in expected:
        if root / relative not in documents:
            errors.append("Missing page: " + relative)
    for path, document in documents.items():
        for value in document.links:
            uri = urlsplit(value)
            if uri.scheme or uri.netloc:
                continue
            target = (path.parent / unquote(uri.path)).resolve() if uri.path else path
            if not target.is_relative_to(root):
                errors.append(f"Link escapes output: {path.relative_to(root)} -> {value}")
                continue
            if target.is_dir():
                target /= "index.html"
            if not target.is_file():
                errors.append(f"Missing target: {path.relative_to(root)} -> {value}")
            elif uri.fragment and target in documents and unquote(uri.fragment) not in documents[target].anchors:
                errors.append(f"Missing anchor: {path.relative_to(root)} -> {value}")
    for asset in ("_static/css/theme.css", "_static/dgp.css", "searchindex.js"):
        if not (root / asset).is_file():
            errors.append("Missing theme/search asset: " + asset)
    if errors:
        raise SystemExit("\n".join(errors))
    print(f"Validated {len(documents)} HTML pages, internal links/anchors, downloads and theme/search assets")


if __name__ == "__main__":
    main()
