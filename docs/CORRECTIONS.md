# Landscape Corrections

The receipt landscape is a dated, source-backed comparison. It should change when the underlying systems change or when a cell is wrong.

## Submit a correction

Open an issue in this repository with the title:

```text
Landscape correction: <system> — <field>
```

Include:

- the exact system and matrix field;
- the current text you are challenging;
- the proposed replacement text;
- a primary source;
- a version, release, or commit pin;
- the date the source was checked;
- a reproduction command or path when one exists;
- your affiliation with the system, if any.

## Review rule

A correction is accepted when the replacement is more precise, better sourced, or more current.

Disagreement over wording is resolved by narrowing the claim. A cell should say less rather than imply more than its source proves.

## Change record

Accepted corrections should update all three surfaces together:

1. `ai-agent-receipt-landscape.md`
2. `ai-agent-receipt-landscape.json`
3. `index.html`

The commit message should name the corrected system and field. The old text remains recoverable in Git history.

## Scope

This process is for factual capability claims, implementation status, limitations, version pins, and reproduction paths.

The landscape does not assign a universal winner. Different systems address different trust boundaries.
