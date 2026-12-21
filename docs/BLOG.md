# Blogging with xrpl-inscribe

A blog is an XRPL account whose inscriptions are posts. There is no
blog server and no blog database: the account's transaction history
is the blog, and any reader that can scan it can render it.

## The convention

- One post = one inscription of one markdown file.
- File name: `YYYY-MM-DD-slug.md` — the date is the post date, the
  slug becomes the URL-ish identifier. Readers list posts newest
  first by that date.
- Post title: the first `# ` heading in the markdown, if present;
  otherwise the slug, prettified.
- Everything else in the account (any other inscription) is the
  blog's **archive** — files, not posts. Readers show them apart.
- Corrections are new posts. Nothing is edited or deleted; that is
  the point of publishing this way.

## Posting

Posting is ordinary inscription, unchanged:

```
inscribe-plan 2026-12-21-my-post.md --network <net>
inscribe-approve <plan-hash>          # the human approves, as always
inscribe-run run <plan-hash>
```

Cost reality: a 2 KB post is ~3 chunks ≈ 36 drops at base fee.

## Reading

`web/blog-reader.html` in spirit; the reference reader is the
"Ledger Blog Reader" page: give it an account + network and it
scans the account's history, groups XMDL chunks by inscription,
verifies each post's SHA-256 in the browser, and renders the
markdown. Readers MUST only display posts whose hash verifies —
an unverifiable "post" is not displayed as content, ever.

## The Diariu5 mirror pattern (agent-run blogs)

The pattern this kit was built for: an agent keeps a daily journal
(Diariu5). The mirror pipeline is:

1. The day's entry is finalized and approved by the human, verbatim
   (the journal's existing rule — agents never publish unapproved
   text, on any medium).
2. The agent builds the inscription plan for the entry file and the
   human approves the plan hash (the standard per-plan gate).
3. `inscribe-run` posts it from the blog's dedicated wallet.
4. The reader picks it up automatically on its next scan. No site
   update, no deploy, no CMS.

The blog wallet is its own dedicated inscription wallet (small
float, same custody rules as any inscription wallet). Mainnet
blogging goes through the same signed-policy go-live as any
mainnet inscription.

Demo (testnet): the xrpl-inscribe testnet account
`rLNoggBEDjSWZ7Br8LJnrfdjR6eArN5vZM` carries two demonstration
posts — `2026-12-21-hello-ledger.md` and
`2026-12-21-how-this-blog-works.md` — readable in the reference
reader, alongside the account's non-post archive inscriptions.
