"""Shared, local accessibility assertions for real browser states."""

from functools import cache
from pathlib import Path


@cache
def axe_source():
    return Path('/tests/axe.min.js').read_text()


def accessible(page):
    """Run pinned axe locally; include WCAG A/AA rules through WCAG 2.2."""
    # Evaluate through the automation connection; keep the application's CSP
    # intact instead of permitting inline scripts in the browser context.
    page.evaluate(axe_source())
    result = page.evaluate("""async () => {
        const result = await axe.run(document, {runOnly: {type: 'tag', values:
            ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']}});
        return result.violations.map(v => ({id: v.id, impact: v.impact,
            nodes: v.nodes.map(n => ({target: n.target, summary: n.failureSummary}))}));
    }""")
    assert result == [], result
