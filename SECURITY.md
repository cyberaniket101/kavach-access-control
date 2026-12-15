# Security policy

KAVACH is a research prototype. It has not had an independent security audit and must not
be used to protect real assets or identities.

## Reporting a problem

If you find a vulnerability in the contracts or the service, please report it privately
through GitHub's **Report a vulnerability** button on the repository's Security tab, or by
email to aniket@voiceguardai.co. Please include the affected file, a description of the
issue and, if possible, a failing test.

Defects found and fixed so far are listed in [`CHANGES.md`](CHANGES.md).

## Known limits

The paper and `CHANGES.md` list them in full. In short: administrative roles are single
keys, hardware key storage is simulated, the integrated run used validators on one
machine, and events that have not yet been sealed are not protected by an on-chain anchor.
