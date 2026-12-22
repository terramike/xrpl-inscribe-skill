# Blog Kit

A blog is an XRPL account whose inscriptions are posts. There is
no blog server and no blog database: the account's transaction
history is the blog, and any reader that can scan it can render
it. (Full doc in the repo: `docs/BLOG.md`.)

## The convention

- One post = one inscription of one markdown file.
- File name: `YYYY-MM-DD-slug.md` — the date is the post date;
  readers list posts newest first by it.
- Post title: the first `# ` heading in the markdown, if present;
  otherwise the slug, prettified.
- Everything else inscribed on the account is the blog's
  **archive** — files, not posts. Readers show them apart.
- Corrections are new posts. Nothing is edited or deleted; that
  is the point of publishing this way.

## Posting

Posting is ordinary inscription, unchanged:

```
inscribe-plan 2026-12-21-my-post.md --network <net>
inscribe-approve <plan-hash>          # the human approves, as always
inscribe-run run <plan-hash>
```

Cost reality: a 2 KB post is ~3 chunks ≈ 36 drops at base fee.
A year of weekly posts costs on the order of 0.002 XRP.

## Reading

The reference reader is `web/blog-reader.html` in the repo: one
file, no build, works hosted anywhere or from disk. Give it an
account + network and it scans the account's history, groups
XMDL chunks by inscription, verifies each post's SHA-256, and
renders the markdown. **Readers must only display posts whose
hash verifies** — an unverifiable "post" is never displayed as
content.

Reader transport note (learned the hard way, 2026-12-21): browser
readers should fetch over WebSocket first
(`wss://s.altnet.rippletest.net:51233`, `wss://xrplcluster.com`)
with several fallback nodes per network — plain HTTPS POST from a
browser can die on CORS/egress quirks where WebSocket connects
cleanly.

## Demo (testnet)

The testnet account `rLNoggBEDjSWZ7Br8LJnrfdjR6eArN5vZM` carries
two demonstration posts — `2026-12-21-hello-ledger.md` and
`2026-12-21-how-this-blog-works.md` — readable in the reference
reader, alongside the account's non-post archive inscriptions.

## The agent-run mirror pattern

The pattern the kit was built for: an agent keeps a journal; the
mirror pipeline is

1. The day's entry is finalized and approved by the human,
   verbatim (agents never publish unapproved text, on any medium).
2. The agent builds the inscription plan; the human approves the
   plan hash (the standard per-plan gate).
3. `inscribe-run` posts it from the blog's dedicated wallet.
4. Readers pick it up automatically on their next scan. No site
   update, no deploy, no CMS.

The blog wallet is its own dedicated inscription wallet (small
float, same custody rules as any inscription wallet). Mainnet
blogging goes through the same go-live as any mainnet
inscription — see [Security Model](Security-Model).
