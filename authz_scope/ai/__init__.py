"""The AI layer: a local LLM plans tests and explains findings.

Design rule: AI SUGGESTS, the engine DECIDES. Nothing in this package changes a
verdict. The engine (detector.py) decides every finding from evidence; the LLM
only helps plan tests and write human-readable explanations. So even a prompt
injection in an API response cannot create a false finding.
"""
