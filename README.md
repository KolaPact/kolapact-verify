# kolapact-verify

kolapact-verify checks the records KolaPact keeps of every job, offline and without asking KolaPact anything.

A records officer at an organisation that uses [KolaPact](https://kolapact.com) can export a signed entry for every job its people sent. Each entry holds the member's seat, the order, the registration of the verified machine that served it, what that machine delivered and the receipt KolaPact signed. An auditor, a regulator or the organisation's own compliance team can check those entries on any computer without trusting KolaPact or the provider and without seeing any content.

## What it checks

It runs these checks on each entry in order and reports the first one that fails:

| Check | What has to hold |
|---|---|
| `seat` | The seat is signed by one of the organisation's admin keys and belongs to the member who ordered, with the same records key |
| `order-signature` | The order is signed by that member's device |
| `node` | The machine's registration is signed by its own key, its name comes from that key, and it is the machine and build the order named |
| `delivery-signature` | What the machine delivered is signed by that machine |
| `delivery-matches-order` | The delivery is for that order, that request, that machine and that build, and it carries a records copy |
| `receipt-signature` | The receipt is signed by KolaPact |
| `receipt-matches` | The receipt names the same order, request, answer, machine and records copy as the delivery, at the order's price |
| `copy-digest` | The exported records copy is the one the receipt names |

These are the same checks under the same names that a records officer's device runs before it opens a copy.

## What it doesn't check

1. What a job contained. Copies stay sealed to the records officer's key, so only the records officer's device can open them.
2. The hardware evidence behind each machine. Security teams reviewing KolaPact get the tools for that from us directly.

## Install

kolapact-verify needs Python 3.10 or later and installs with pip from a clone of this repository:

    python -m pip install .

## Use

To check every entry a records officer exported to a folder, pass KolaPact's public key and each admin key that may have signed seats. Your organisation's devices already pin both.

    kolapact-verify entries ./export \
      --platform-key <KolaPact's public key> \
      --admin-key <an admin's public key> --admin-key <another admin's public key>

    0f1e2d3c4b5a69788796a5b4c3d2e1f0  ok  copy matches
    8a7b6c5d4e3f20112233445566778899  ok  copy matches
    2 of 2 entries passed

A copy that was sealed again to a new records key no longer matches its receipt, since that's what sealing it again does. If your copies were sealed again, pass `--resealed` and the tool reports them without failing them. `--json` prints the results for other tools to read.

To check a single signed record against the key and the purpose it was signed for:

    kolapact-verify record receipt.json --key <KolaPact's public key> --purpose receipt

It exits with 0 when everything passes and 1 when anything fails.

## Tests

    python -m unittest discover -s tests

## Reporting a problem

If you find a security issue, please report it through [kolapact.com/legal/request](https://kolapact.com/legal/request/) and not in a public issue.

## Licence

MIT. See `LICENSE`.
