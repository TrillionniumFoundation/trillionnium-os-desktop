# Public device-evidence redaction

This historical device-operation branch contained actual operator-local paths, device-bound configuration, installed-application metadata, authorization scope and raw operation receipts. Public copies now retain only reviewable source structure and a non-sensitive historical status summary. Device-bound constants are withheld; the public source deliberately exits before any device or network effect. Authorized replay must use the checksummed private original and its exact private evidence, not these public review copies.

Two duplicate raw review patches and four exact raw device-observation files were removed from the current public tree after private backup. Two terminal receipts preserve status fields but omit internal job identifiers and nonces. The historical summary removes individual package/UID/path/signature and raw receipt details; it is not a new acceptance decision. No device operation, installation, login, or UI action was performed during redaction.

This current-tree change does not by itself remove reachable prior commits, pull request refs, caches, or other unreviewed evidence.
