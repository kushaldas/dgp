Building the DGP manual
=======================

The manual uses reStructuredText, Sphinx and ``sphinx_rtd_theme``. Its Python
3.15 dependencies are managed by uv in this directory's independent
``pyproject.toml`` and ``uv.lock``. The application environment is not modified.

From the repository root::

    sh docs/build.sh

This builds an isolated image, runs ``uv run --locked --no-sync sphinx-build``
with warnings as errors, and writes ``docs/_build/html/index.html``.
The Sphinx build runs with networking disabled. The image build downloads the
locked Python packages. All documentation validation stays in containers.

For an already prepared container environment, the equivalent uv command is::

    uv sync --locked
    uv run --locked sphinx-build -n -W --keep-going -b html . _build/html

Run that command from ``docs`` inside the container. Do not install Sphinx
or its theme with pip. Regenerate ``reference/http-api.rst`` after changes to the
OpenAPI document using ``uv run python tools/generate_reference.py`` in the same
container; ``--check`` reports whether the checked-in reference is current.

The sources distinguish implemented behavior from pending feature specifications.
Update the relevant workflow chapter and the implementation-status page when a
feature changes. Source inclusion and downloads preserve the canonical ADRs and
OpenAPI contract alongside the readable manual.
