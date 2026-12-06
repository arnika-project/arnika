# Archify diagrams

Interactive diagrams of Arnika v2, generated with [Archify](https://github.com/tt-a1i/archify) from the source code. They are published on the project website, <https://arnika-project.github.io/arnika/>.

| Diagram | Source | Rendered |
| --- | --- | --- |
| One node, ports and adapters | [`arnika-architecture.json`](arnika-architecture.json) | [`arnika-architecture.html`](arnika-architecture.html) |
| One key rotation interval | [`arnika-rotation.json`](arnika-rotation.json) | [`arnika-rotation.html`](arnika-rotation.html) |

Every component cites the files and lines it is drawn from, pinned to the commit in `meta.repository.revision`. The `*.delivery.json` files are Archify's delivery receipts.

## Regenerate

After a change to the code a diagram shows, update the candidate JSON (facts and `sources` line ranges), set `meta.repository.revision` to the new commit and run from the repository root:

```bash
node <archify>/bin/archify.mjs finalize architecture docs/archify/arnika-architecture.json \
  docs/archify/arnika-architecture.html --repo-root . --quality showcase
node <archify>/bin/archify.mjs finalize sequence docs/archify/arnika-rotation.json \
  docs/archify/arnika-rotation.html --repo-root . --quality showcase
```

The cited lines are checked against the committed bytes at that revision, so commit the code first.

The website shows a preview of each diagram (`site/img/preview-<name>-<light|dark>.webp`, 2:1). Refresh them from Archify's captures after a diagram changes:

```bash
node <archify>/bin/archify.mjs visual-check docs/archify/arnika-architecture.html --out-dir /tmp/av/architecture
node <archify>/bin/archify.mjs visual-check docs/archify/arnika-rotation.html --out-dir /tmp/av/rotation
for t in light dark; do
  magick /tmp/av/architecture/arnika-architecture.visual-check.2048x1320.$t.png -crop 1800x900+120+210 +repage -resize 968x -quality 82 site/img/preview-architecture-$t.webp
  magick /tmp/av/rotation/arnika-rotation.visual-check.2048x1320.$t.png -crop 1436x718+306+228 +repage -resize 968x -quality 82 site/img/preview-rotation-$t.webp
done
```

The crop boxes fit the current layouts; check the result if a diagram grows.

## Website

The site lives in [`site/`](../../site/). The [Pages workflow](../../.github/workflows/pages.yml) copies `site/`, the rendered diagrams (into `diagrams/`) and `favicon.ico` into one folder and deploys it on every push to `main` that touches them.
