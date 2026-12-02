"""Sphinx configuration for DGP's versioned, offline-readable manual."""

project = "DGP"
author = "Kushal Das <mail@kushaldas.in>"
copyright = "2026, Kushal Das"
version = "0.1"
release = "0.1.0"
root_doc = "index"
language = "en"
source_suffix = {".rst": "restructuredtext"}
extensions = ["sphinx_rtd_theme"]
exclude_patterns = ["_build", ".venv", "README.rst"]
nitpicky = True
html_theme = "sphinx_rtd_theme"
html_title = "DGP documentation"
html_static_path = ["_static"]
html_css_files = ["dgp.css"]
html_theme_options = {
    "collapse_navigation": True,
    "navigation_depth": 3,
    "style_external_links": True,
}
html_show_sourcelink = True
html_show_sphinx = False
html_last_updated_fmt = None
smartquotes = False
